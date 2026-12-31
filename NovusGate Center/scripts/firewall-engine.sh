#!/bin/bash
# Moves an installed NovusGate from the iptables firewall engine to the
# nftables engine, with a way back that needs nobody:
#
#   check    looks whether this server can switch. Changes nothing.
#   switch   check, then: arm a timer that puts iptables back by itself,
#            switch, and test the result from the server's side.
#   confirm  keeps the switch (stops the timer). The Center runs it over a
#            NEW SSH login: a firewall that cut SSH never gets confirmed, and
#            the timer brings iptables back.
#
# Exit codes: 0 done, @@EXIT_ALREADY_NFT@@ already on nftables,
# @@EXIT_NOTHING_TO_CONFIRM@@ no switch waits for a confirmation, 1 failed.
set -u
@@SHELL_HELPERS@@

INSTALL_DIR="${INSTALL_DIR:-/opt/NovusGate}"
STATE_DIR="${STATE_DIR:-/var/lib/novusgate}"
NFT_RULESET="${NFT_RULESET:-/etc/novusgate/firewall.nft}"
F2B_ACTION_DIR="${F2B_ACTION_DIR:-/etc/fail2ban/action.d}"
HANDOVER_WAIT="${HANDOVER_WAIT:-120}"    # seconds for the control plane to take over
CONFIRM_SECONDS=@@CONFIRM_SECONDS@@       # seconds until iptables comes back by itself

DOCKER_DIR="$INSTALL_DIR/server/deployments/docker"
ENV_FILE="$DOCKER_DIR/.env"
COMPOSE_FILE="server/deployments/docker/docker-compose.yml"
SETUP_FIREWALL="$DOCKER_DIR/setup-firewall.sh"
ROLLBACK="$STATE_DIR/fw-engine-rollback.sh"
ENV_BACKUP="$STATE_DIR/fw-engine.env"
UNIT=novusgate-fw-engine-rollback
BOOT_UNIT=novusgate-firewall.service
CONTAINER=novusgate-control-plane

info() { echo "[INFO] $1"; }
ok() { echo "[OK] $1"; }
warn() { echo "[WARN] $1"; }
bad() { echo "[ERROR] $1"; PROBLEMS=$((PROBLEMS + 1)); }

# engine_now prints FIREWALL_ENGINE from .env (iptables when unset), read as
# setup-firewall.sh reads it.
engine_now() {
  local v=""
  if [ -f "$ENV_FILE" ]; then
    v="$(grep -E '^FIREWALL_ENGINE=' "$ENV_FILE" | tail -n1 | cut -d= -f2- | cut -d'#' -f1 | tr -d "\"' \t\r" | tr '[:upper:]' '[:lower:]')"
  fi
  echo "${v:-iptables}"
}

# ssh_ports prints every port sshd listens on, plus the port of this session.
ssh_ports() {
  local sshd
  sshd="$(command -v sshd 2> /dev/null || true)"
  if [ -z "$sshd" ] && [ -x /usr/sbin/sshd ]; then sshd=/usr/sbin/sshd; fi
  {
    if [ -n "${SSH_CONNECTION:-}" ]; then echo "${SSH_CONNECTION##* }"; fi
    if [ -n "$sshd" ]; then "$sshd" -T 2> /dev/null | awk '$1 == "port" {print $2}'; fi
  } | grep -E '^[0-9]+$' | sort -un
}

# nft_new_enough: nft 1.0.2 or newer (older ones cannot read the ruleset).
nft_new_enough() {
  local v major minor patch
  v="$(nft --version 2> /dev/null | sed -nE 's/.*v([0-9]+)\.([0-9]+)\.([0-9]+).*/\1 \2 \3/p')"
  [ -n "$v" ] || return 1
  read -r major minor patch <<< "$v"
  [ "$major" -gt 1 ] || { [ "$major" -eq 1 ] && { [ "$minor" -gt 0 ] || [ "$patch" -ge 2 ]; }; }
}

timer_waiting() { [ "$(systemctl is-active "$UNIT.timer" 2> /dev/null)" = active ]; }

# check: every reason at once. Nothing is changed.
check() {
  PROBLEMS=0
  if [ ! -f "$ENV_FILE" ]; then
    bad "NovusGate is not installed on this server ($ENV_FILE is missing)."
    return 1
  fi
  if ! command -v nft > /dev/null 2>&1; then
    bad "nftables is not installed. Run Update first: it installs it."
  elif ! nft_new_enough; then
    bad "nftables here is older than 1.0.2 ($(nft --version 2> /dev/null)): this system is too old for the nftables engine."
  else
    ok "nftables: $(nft --version 2> /dev/null)"
  fi
  if iptables -V 2> /dev/null | grep -q nf_tables; then
    ok "iptables works on nftables (nf_tables backend)"
  else
    bad "iptables here uses the legacy backend ($(iptables -V 2> /dev/null)): the nftables engine cannot take over from it."
  fi
  if [ "$(systemctl is-enabled "$BOOT_UNIT" 2> /dev/null)" = enabled ]; then
    ok "the firewall is loaded at boot ($BOOT_UNIT)"
  else
    bad "$BOOT_UNIT is not enabled: after a reboot the server would start without its firewall. Run Update first."
  fi
  if ! command -v systemd-run > /dev/null 2>&1; then
    bad "systemd-run is missing: the automatic way back cannot be armed."
  fi
  if [ ! -f "$SETUP_FIREWALL" ]; then
    bad "$SETUP_FIREWALL is missing. Run Update first."
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2> /dev/null)" != true ]; then
    bad "the control plane ($CONTAINER) does not run. Start it (Update or Reinstall) first."
  else
    # The ruleset the control plane would load, tested by this kernel.
    local rules err want missing=""
    err="$(mktemp)"
    if rules="$(docker exec "$CONTAINER" ./novusgate-server firewall preview 2> "$err")" && [ -n "$rules" ]; then
      if echo "$rules" | nft -c -f - 2> "$err"; then
        ok "the firewall rules compile and this kernel accepts them"
      else
        bad "this kernel refuses the compiled firewall rules: $(head -n 3 "$err" | tr '\n' ' ')"
      fi
      # SSH must stay open: every SSH port has to be in the ruleset.
      want="$(echo "$rules" | awk '/set ssh_ports/ {f=1} f && /elements/ {print; exit}' | tr -c '0-9\n' ' ')"
      for p in $(ssh_ports); do
        case " $want " in *" $p "*) ;; *) missing="$missing $p" ;; esac
      done
      if [ -z "$(ssh_ports)" ]; then
        bad "the SSH port of this server could not be found (sshd -T): the switch could close SSH."
      elif [ -n "$missing" ]; then
        bad "the new rules would not open SSH port$missing: the switch would lock you out."
      else
        ok "SSH stays open on port $(ssh_ports | paste -sd, -)"
      fi
    else
      bad "the control plane could not compile its firewall rules: $(head -n 3 "$err" | tr '\n' ' ')"
    fi
    rm -f "$err"
  fi
  if command -v fail2ban-client > /dev/null 2>&1 && [ ! -f "$F2B_ACTION_DIR/nftables-multiport.conf" ]; then
    bad "fail2ban here has no nftables actions (action.d/nftables-multiport.conf): its bans would stop working."
  fi
  # Not a reason to stop, but a change the admin must know.
  local others
  others="$(docker ps --format '{{.Names}}' 2> /dev/null | grep -vi '^novusgate' | paste -sd, -)"
  if [ -n "$others" ]; then
    warn "other containers run here ($others). With the nftables engine the VPN devices and these containers reach each other only when a rule allows it: panel, Firewall, Between networks, VPN Rule, \"Containers on this server\"."
  fi
  [ "$PROBLEMS" -eq 0 ]
}

# write_rollback puts the way back on the server, as a script of its own:
# the timer runs it when nobody confirms, also when this session is gone.
write_rollback() {
  mkdir -p "$STATE_DIR"
  cp -p "$ENV_FILE" "$ENV_BACKUP"
  chmod 600 "$ENV_BACKUP"
  cat > "$ROLLBACK" << ROLLBACK
#!/bin/bash
# NovusGate: back to the iptables firewall engine. The switch to nftables
# failed or was not confirmed in time.
if [ ! -f "$ENV_BACKUP" ]; then
  echo "[ROLLBACK] nothing to undo: the switch was undone or confirmed already."
  exit 0
fi
echo "[ROLLBACK] back to the iptables firewall engine..."
cp -p "$ENV_BACKUP" "$ENV_FILE"
# The control plane stops first: while it runs in nftables mode it could
# load its table again behind setup-firewall.sh.
docker stop "$CONTAINER" > /dev/null 2>&1 || true
# setup-firewall.sh builds the iptables rules (INPUT DROP comes last), only
# then removes the nftables table, and restarts Docker and the NovusGate
# containers; the control plane comes up with the old .env and applies its
# VPN rules to iptables.
bash "$SETUP_FIREWALL"
status=\$?
rm -f "$ENV_BACKUP"
echo "[ROLLBACK] done (setup-firewall.sh exit \$status); FIREWALL_ENGINE is \$(grep -E '^FIREWALL_ENGINE=' "$ENV_FILE" | tail -n1 | cut -d= -f2-)"
exit \$status
ROLLBACK
  chmod 700 "$ROLLBACK"
}

# arm_timer <seconds> runs the way back after that time (a timer already
# armed is replaced).
arm_timer() {
  # Leftovers of an earlier run would block a new timer with this name.
  systemctl stop "$UNIT.timer" > /dev/null 2>&1 || true
  systemctl reset-failed "$UNIT.service" "$UNIT.timer" > /dev/null 2>&1 || true
  systemd-run --unit="$UNIT" --on-active="${1}s" --timer-property=AccuracySec=1s bash "$ROLLBACK" > /dev/null
}

disarm_timer() {
  systemctl stop "$UNIT.timer" > /dev/null 2>&1 || true
  systemctl reset-failed "$UNIT.service" "$UNIT.timer" > /dev/null 2>&1 || true
}

# undo runs the way back now and reports why.
undo() {
  echo "[ERROR] $1"
  disarm_timer
  bash "$ROLLBACK"
  rm -f "$ROLLBACK"
  echo "[ERROR] The server is back on the iptables engine. Nothing else was changed."
  exit 1
}

set_engine() {
  if grep -qE '^FIREWALL_ENGINE=' "$ENV_FILE"; then
    sed -i "s/^FIREWALL_ENGINE=.*/FIREWALL_ENGINE=$1/" "$ENV_FILE"
  else
    echo "FIREWALL_ENGINE=$1" >> "$ENV_FILE"
  fi
}

# wait_handover waits for the control plane to say that nftables enforces.
wait_handover() {
  local since="$1" waited=0 logs
  while [ "$waited" -lt "$HANDOVER_WAIT" ]; do
    logs="$(docker logs --since "$since" "$CONTAINER" 2>&1)"
    if echo "$logs" | grep -q 'handed over to nftables'; then return 0; fi
    if echo "$logs" | grep -qE 'host not ready for FIREWALL_ENGINE=nft|initial apply failed|\[Firewall\] startup failed'; then
      echo "$logs" | grep -E 'Firewall' | tail -n 3
      return 1
    fi
    sleep 3
    waited=$((waited + 3))
  done
  echo "[ERROR] no answer from the control plane within $HANDOVER_WAIT seconds; its last firewall lines:"
  echo "$logs" | grep -E 'Firewall' | tail -n 3
  return 1
}

do_switch() {
  if [ "$(engine_now)" = nft ] && nft list table inet novusgate > /dev/null 2>&1; then
    ok "this server already uses the nftables engine."
    exit @@EXIT_ALREADY_NFT@@
  fi
  if timer_waiting; then
    echo "[ERROR] an earlier switch still waits for its confirmation. Wait until it is undone (at most $CONFIRM_SECONDS seconds) and try again."
    exit 1
  fi
  info "Checking this server (nothing is changed yet)..."
  if ! check; then
    echo "[ERROR] This server cannot switch yet: $PROBLEMS problem(s) above. Nothing was changed."
    exit 1
  fi

  # The first timer covers the switch itself, also when this session dies
  # in the middle of it; it must not fire while the switch still runs.
  info "Arming the way back: without a confirmation iptables returns by itself."
  write_rollback
  if ! arm_timer "$((HANDOVER_WAIT + CONFIRM_SECONDS))"; then
    rm -f "$ROLLBACK" "$ENV_BACKUP"
    echo "[ERROR] The automatic way back could not be armed, so nothing was changed."
    exit 1
  fi

  info "Switching the control plane to the nftables engine..."
  local since
  since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  set_engine nft
  if ! (cd "$INSTALL_DIR" && compose -f "$COMPOSE_FILE" up -d control-plane); then
    undo "The control plane could not be restarted."
  fi
  wait_handover "$since" || undo "The control plane did not take the firewall over."
  ok "the control plane loaded its rules and took INPUT filtering over"

  # The result, seen from the server.
  nft list table inet novusgate > /dev/null 2>&1 || undo "table inet novusgate is not there after the hand-over."
  [ -f "$NFT_RULESET" ] || undo "$NFT_RULESET was not written: the firewall would not come back after a reboot."
  local live missing=""
  live="$(nft list set inet novusgate ssh_ports 2> /dev/null | tr -c '0-9\n' ' ')"
  for p in $(ssh_ports); do
    case " $live " in *" $p "*) ;; *) missing="$missing $p" ;; esac
  done
  [ -z "$missing" ] || undo "SSH port$missing is not open in the new rules."
  ok "SSH is open in the new rules (port $(ssh_ports | paste -sd, -))"

  info "Pointing fail2ban at nftables..."
  bash "$SETUP_FIREWALL" || undo "setup-firewall.sh failed in nftables mode."
  if command -v fail2ban-client > /dev/null 2>&1; then
    fail2ban-client status sshd > /dev/null 2>&1 || undo "the fail2ban SSH jail does not run after the switch."
    # A jail can run without any ban action (a reload after the action
    # changed leaves it so): it would ban nobody.
    if fail2ban-client get sshd actions 2>&1 | grep -qi "no actions"; then
      undo "the fail2ban SSH jail has no ban action after the switch: it would ban nobody."
    fi
    ok "fail2ban bans through $(fail2ban-client get sshd actions 2> /dev/null | tail -n 1)"
  fi

  # The switch is made: from now the confirmation has its full time.
  arm_timer "$CONFIRM_SECONDS" || undo "The way back could not be armed again."

  echo ""
  ok "The switch is made. It is kept only when the Center can log in again over SSH;"
  echo "     otherwise this server returns to iptables by itself within $CONFIRM_SECONDS seconds."
}

do_confirm() {
  if ! timer_waiting; then
    if [ "$(engine_now)" = nft ]; then
      ok "nothing waits for a confirmation; the server is on the nftables engine."
    else
      echo "[ERROR] nothing waits for a confirmation: the switch was undone already (FIREWALL_ENGINE is $(engine_now))."
    fi
    exit @@EXIT_NOTHING_TO_CONFIRM@@
  fi
  disarm_timer
  rm -f "$ROLLBACK" "$ENV_BACKUP"
  ok "Confirmed: this server keeps the nftables firewall engine."
  info "The panel's Firewall page now has limits, the traffic quota and the Advanced tab; every change there waits for your confirmation."
}

case "${1:-}" in
  check)
    info "Checking this server (nothing is changed)..."
    if [ "$(engine_now)" = nft ] && nft list table inet novusgate > /dev/null 2>&1; then
      ok "this server already uses the nftables engine."
      exit @@EXIT_ALREADY_NFT@@
    fi
    if check; then ok "This server can switch to the nftables engine."; else
      echo "[ERROR] This server cannot switch yet: $PROBLEMS problem(s) above."
      exit 1
    fi
    ;;
  switch) do_switch ;;
  confirm) do_confirm ;;
  *)
    echo "usage: $0 check|switch|confirm" >&2
    exit 2
    ;;
esac
