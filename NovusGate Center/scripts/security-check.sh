#!/bin/bash
# Center > Security overview: the part no other check covers. Is the
# firewall loaded (IPv4 and IPv6) and does it come back after a reboot, does
# fail2ban really ban, which security updates wait, does a reboot wait.
# Password login, keys, automatic updates and the clock are asked by
# ssh-access.sh and host-setup-run.sh in the same job.
#
# Nothing is changed on the server. The facts are printed as one [FACTS]
# line, which the Center reads and judges (lib/security.js):
#
#   installed  yes | no               NovusGate is installed here
#   engine     nft | iptables | none  the engine NovusGate is set to
#   fw4, fw6   on | off | na          incoming connections are dropped unless
#                                     a rule allows them (na: no public IPv6)
#   fwboot     on | off | unknown     the firewall is loaded at boot
#   f2b        missing | stopped | on
#   f2bboot    on | off | na          fail2ban starts at boot
#   jail       on | off | na          the SSH jail runs
#   ban        yes | no | na          the SSH jail has a ban action
#   uncovered  - | 22,2222            SSH ports the jail does not ban on
#   banned     number                 addresses banned now
#   updates    number | unknown       security updates that wait
#   lists      number | unknown       days since the package lists were refreshed
#   reboot     yes | no               an installed update waits for a reboot
set -u
@@SHELL_HELPERS@@

INSTALL_DIR="${INSTALL_DIR:-/opt/NovusGate}"
NFT_RULESET="${NFT_RULESET:-/etc/novusgate/firewall.nft}"
RULES_V4="${RULES_V4:-/etc/iptables/rules.v4}"
APT_LISTS="${APT_LISTS:-/var/lib/apt/lists}"
REBOOT_REQUIRED="${REBOOT_REQUIRED:-/var/run/reboot-required}"
BOOT_DIR="${BOOT_DIR:-/boot}"
ENV_FILE="$INSTALL_DIR/server/deployments/docker/.env"

info() { echo "[INFO] $1"; }

is_enabled() { [ "$(systemctl is-enabled "$1" 2> /dev/null)" = enabled ]; }

# engine_now prints FIREWALL_ENGINE from .env (iptables when unset), read as
# setup-firewall.sh reads it.
engine_now() {
  local v
  v="$(grep -E '^FIREWALL_ENGINE=' "$ENV_FILE" 2> /dev/null | tail -n1 | cut -d= -f2- | cut -d'#' -f1 | tr -d "\"' \t\r" | tr '[:upper:]' '[:lower:]')"
  if [ "$v" = nft ]; then echo nft; else echo iptables; fi
}

# drops <iptables|ip6tables>: INPUT drops what no rule allows.
drops() { "$1" -S INPUT 2> /dev/null | grep -qE '^-P INPUT (DROP|REJECT)$'; }

# nft_drops <family>...: an nftables chain of one of these families, made
# without iptables, drops incoming connections no rule allows.
nft_drops() {
  local families=" $* "
  nft list ruleset 2> /dev/null | awk -v families="$families" '
    $1 == "table" { family = $2; next }
    /hook input/ && /policy drop/ && index(families, " " family " ") { found = 1 }
    END { exit !found }'
}

# other_firewall <iptables|ip6tables>: any firewall of the server itself
# (ufw, firewalld, rules made by hand).
other_firewall() {
  if drops "$1"; then return 0; fi
  if [ "$(systemctl is-active firewalld 2> /dev/null)" = active ]; then return 0; fi
  if [ "$1" = iptables ]; then nft_drops inet ip; else nft_drops inet ip6; fi
}

# public_ipv6: the server has an IPv6 address the internet can reach
# (2000::/3; fc00::/7 are private ones, like the addresses Docker uses).
public_ipv6() { ip -6 -o addr show scope global 2> /dev/null | awk '{ print $4 }' | grep -qE '^[23][0-9a-f]{3}:'; }

on_off() { if "$@"; then echo on; else echo off; fi; }

check_firewall() {
  FWBOOT=unknown
  if [ "$INSTALLED" = no ]; then
    ENGINE=none
    FW4="$(on_off other_firewall iptables)"
    FW6="$(on_off other_firewall ip6tables)"
  elif [ "$ENGINE" = nft ]; then
    # table inet: one chain for IPv4 and IPv6.
    FW4=off
    if nft list chain inet novusgate input 2> /dev/null | grep -q 'policy drop'; then FW4=on; fi
    FW6="$FW4"
    FWBOOT=off
    if is_enabled novusgate-firewall.service && [ -s "$NFT_RULESET" ]; then FWBOOT=on; fi
  else
    FW4="$(on_off drops iptables)"
    FW6="$(on_off drops ip6tables)"
    FWBOOT=off
    if is_enabled netfilter-persistent.service && grep -qE '^:INPUT DROP' "$RULES_V4" 2> /dev/null; then FWBOOT=on; fi
  fi
  if ! public_ipv6; then FW6=na; fi
  info "Firewall: engine $ENGINE, IPv4 $FW4, IPv6 $FW6, loaded at boot: $FWBOOT"
}

# ssh_ports prints every port sshd listens on.
ssh_ports() {
  local sshd
  sshd="$(command -v sshd 2> /dev/null || true)"
  if [ -z "$sshd" ] && [ -x /usr/sbin/sshd ]; then sshd=/usr/sbin/sshd; fi
  if [ -n "$sshd" ]; then "$sshd" -T 2> /dev/null | awk '$1 == "port" { print $2 }' | sort -un; fi
}

# covers <port> <ports of the jail>: names, numbers and ranges as fail2ban
# writes them ("ssh", "22,2222", "0:65535").
covers() {
  local port="$1" item
  for item in ${2//,/ }; do
    if [ "$item" = "$port" ]; then return 0; fi
    if [ "$item" = ssh ] && [ "$port" = 22 ]; then return 0; fi
    if [[ "$item" =~ ^([0-9]+)[:-]([0-9]+)$ ]] && [ "$port" -ge "${BASH_REMATCH[1]}" ] && [ "$port" -le "${BASH_REMATCH[2]}" ]; then return 0; fi
  done
  return 1
}

check_fail2ban() {
  local actions action ports="" port missing=""
  F2B=missing F2BBOOT=na JAIL=na BAN=na UNCOVERED=- BANNED=0
  if command -v fail2ban-client > /dev/null 2>&1; then
    F2B=stopped
    F2BBOOT="$(on_off is_enabled fail2ban.service)"
    if fail2ban-client ping > /dev/null 2>&1; then
      F2B=on
      JAIL=off
      if fail2ban-client status sshd > /dev/null 2>&1; then
        JAIL=on
        BANNED="$(fail2ban-client status sshd 2> /dev/null | sed -n 's/.*Currently banned:[^0-9]*\([0-9][0-9]*\).*/\1/p')"
        BANNED="${BANNED:-0}"
        # The first line is a title, the names of the actions follow. A jail
        # without an action runs, counts and bans nobody.
        actions="$(fail2ban-client get sshd actions 2> /dev/null | tail -n +2 | tr ',' ' ')"
        BAN=no
        for action in $actions; do
          BAN=yes
          ports="$ports $(fail2ban-client get sshd action "$action" port 2> /dev/null)"
        done
        if [ "$BAN" = yes ] && [ -n "${ports// /}" ]; then
          for port in $(ssh_ports); do
            covers "$port" "$ports" || missing="$missing,$port"
          done
          if [ -n "$missing" ]; then UNCOVERED="${missing#,}"; fi
        fi
      fi
    fi
  fi
  info "Fail2ban: $F2B, SSH jail $JAIL, ban action $BAN, SSH ports not covered: $UNCOVERED, banned now: $BANNED"
}

# newest_kernel prints the newest installed kernel of the same flavour as
# the running one (generic, amd64, cloud-amd64 ...).
newest_kernel() {
  local flavour file
  flavour="$(uname -r | sed -E 's/^[^-]+(-[0-9]+)?-//')"
  for file in "$BOOT_DIR"/vmlinuz-*"-$flavour"; do
    [ -e "$file" ] || continue
    file="${file##*/vmlinuz-}"
    if [ "$(echo "$file" | sed -E 's/^[^-]+(-[0-9]+)?-//')" = "$flavour" ]; then echo "$file"; fi
  done | sort -V | tail -n 1
}

check_updates() {
  local out newest seen
  UPDATES=unknown LISTS=unknown REBOOT=no
  if command -v apt-get > /dev/null 2>&1 && ls "$APT_LISTS"/*Release > /dev/null 2>&1; then
    # Simulated (-s): nothing is installed, and no lock is taken that would
    # collide with an update that runs. A new kernel comes as a new package.
    if out="$(LC_ALL=C apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2> /dev/null)"; then
      # Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])
      UPDATES="$(echo "$out" | grep -E '^Inst ' | grep -ciE '\([^)]*security')"
    fi
    # The list files carry the time the repository was published. The folder
    # apt downloads into changes with every "apt update", also when nothing
    # was new (measured).
    seen="$(stat -c %Y "$APT_LISTS/partial" 2> /dev/null)"
    if [ -n "$seen" ]; then LISTS=$((($(date +%s) - seen) / 86400)); fi
    if [ "$LISTS" != unknown ] && [ "$LISTS" -lt 0 ]; then LISTS=0; fi
  fi
  # The flag comes from packages that may be missing; a newer kernel than
  # the running one says the same.
  if [ -f "$REBOOT_REQUIRED" ]; then REBOOT=yes; fi
  if [ -e "$BOOT_DIR/vmlinuz-$(uname -r)" ]; then
    newest="$(newest_kernel)"
    if [ -n "$newest" ] && [ "$newest" != "$(uname -r)" ]; then REBOOT=yes; fi
  fi
  info "Security updates waiting: $UPDATES (package lists $LISTS days old); reboot waiting: $REBOOT"
}

INSTALLED=no ENGINE=none
if [ -f "$ENV_FILE" ]; then
  INSTALLED=yes
  ENGINE="$(engine_now)"
fi
info "Checking the firewall, fail2ban and updates (nothing is changed)..."
check_firewall
check_fail2ban
check_updates
echo "[FACTS] installed=$INSTALLED engine=$ENGINE fw4=$FW4 fw6=$FW6 fwboot=$FWBOOT f2b=$F2B f2bboot=$F2BBOOT jail=$JAIL ban=$BAN uncovered=$UNCOVERED banned=$BANNED updates=$UPDATES lists=$LISTS reboot=$REBOOT"
