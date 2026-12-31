
# Host setup: three things a server that runs for months needs. Each one is
# detected, set up only where it is missing, and verified afterwards:
#   updates      security updates install by themselves (unattended-upgrades)
#   time         a time service keeps the clock right
#   docker-logs  container logs cannot fill the disk (Docker's log limit)
# The installer runs them on a fresh server; host-setup-run.sh runs them from
# the Center (Server setup) on servers installed earlier. Needs apt_get and
# compose (helpers.sh). APT_DROPIN, DOCKER_DAEMON_JSON, REBOOT_REQUIRED,
# HS_INSTALL_DIR, TIME_WAIT and DOCKER_WAIT are overridable for tests.
HS_APT_DROPIN="${APT_DROPIN:-/etc/apt/apt.conf.d/52novusgate-auto-upgrades}"
HS_DAEMON_JSON="${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}"
HS_DAEMON_BAK="$HS_DAEMON_JSON.novusgate.bak"
HS_REBOOT_FLAG="${REBOOT_REQUIRED:-/var/run/reboot-required}"
HS_INSTALL_DIR="${HS_INSTALL_DIR:-/opt/NovusGate}"
HS_TIME_WAIT="${TIME_WAIT:-60}"     # seconds for the clock to synchronize
HS_DOCKER_WAIT="${DOCKER_WAIT:-90}" # seconds for Docker to answer after a restart
HS_LOG_MAX_SIZE=10m                 # per log file
HS_LOG_MAX_FILE=3                   # log files kept per container
HS_COMPOSE_FILE=server/deployments/docker/docker-compose.yml
HS_UPDATES="" HS_UPDATES_WHY="" HS_TIME="" HS_TIME_SERVICE=""
HS_DOCKER="" HS_DOCKER_WHY="" HS_DOCKER_DRIVER="" HS_DOCKER_DEFAULT="" HS_DOCKER_LIMIT="" HS_DOCKER_UNLIMITED=""

hs_ok() { echo "[OK] $1"; }
hs_info() { echo "[INFO] $1"; }
hs_warn() { echo "[WARN] $1"; }
hs_err() { echo "[ERROR] $1"; }
hs_miss() { echo "[MISSING] $1"; }
hs_reasons() { printf '%s' "$1" | sed 's/^/          - /'; }

# ---------- updates ----------

# hs_apt NAME prints the value apt itself ends up with for NAME, after every
# file in apt.conf.d (a later file wins over an earlier one).
hs_apt() { apt-config dump "$1" 2> /dev/null | sed -n 's/^[^ ]* "\(.*\)";$/\1/p' | tail -n 1; }
hs_off() {
  case "$1" in "" | 0 | false | no) return 0 ;; esac
  return 1
}
hs_pkg_installed() { [ "$(dpkg-query -W -f='${Status}' "$1" 2> /dev/null)" = "install ok installed" ]; }

# hs_updates_state sets HS_UPDATES (ok | missing) and HS_UPDATES_WHY (one
# reason per line).
hs_updates_state() {
  local why="" t state
  HS_UPDATES=missing
  HS_UPDATES_WHY=""
  if ! command -v apt-config > /dev/null 2>&1; then
    HS_UPDATES_WHY="this system has no apt (only Debian and Ubuntu are supported)"$'\n'
    return 0
  fi
  if ! hs_pkg_installed unattended-upgrades; then
    why="${why}the unattended-upgrades package is not installed"$'\n'
  elif ! apt-config dump 2> /dev/null | grep -qE '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern):: '; then
    why="${why}no update source is allowed (Unattended-Upgrade::Allowed-Origins is empty)"$'\n'
  fi
  # Unset means on here; the two below are off when unset.
  case "$(hs_apt APT::Periodic::Enable)" in
    0 | false | no) why="${why}apt's periodic jobs are switched off (APT::Periodic::Enable is 0)"$'\n' ;;
  esac
  if hs_off "$(hs_apt APT::Periodic::Update-Package-Lists)"; then
    why="${why}the package lists are not refreshed (APT::Periodic::Update-Package-Lists is off)"$'\n'
  fi
  if hs_off "$(hs_apt APT::Periodic::Unattended-Upgrade)"; then
    why="${why}updates are not installed (APT::Periodic::Unattended-Upgrade is off)"$'\n'
  fi
  for t in apt-daily.timer apt-daily-upgrade.timer; do
    state="$(systemctl is-enabled "$t" 2> /dev/null)"
    if [ "$state" != enabled ]; then
      why="${why}the $t timer is ${state:-not found}"$'\n'
    elif [ "$(systemctl is-active "$t" 2> /dev/null)" != active ]; then
      why="${why}the $t timer does not run"$'\n'
    fi
  done
  HS_UPDATES_WHY="$why"
  if [ -z "$why" ]; then HS_UPDATES=ok; fi
  return 0
}

hs_updates_report() {
  hs_updates_state
  if [ "$HS_UPDATES" = ok ]; then
    hs_ok "Security updates: they install by themselves, every day (unattended-upgrades)."
  else
    hs_miss "Security updates: not automatic. A security hole that is fixed upstream stays open here until somebody updates by hand."
    hs_reasons "$HS_UPDATES_WHY"
  fi
  case "$(hs_apt Unattended-Upgrade::Automatic-Reboot)" in
    true | 1 | yes) hs_warn "This server is set to reboot by itself after updates (Unattended-Upgrade::Automatic-Reboot); the VPN is down while it reboots." ;;
  esac
  if [ -f "$HS_REBOOT_FLAG" ]; then
    hs_warn "A reboot is waiting: an update that is installed already (often the kernel) takes effect only after it."
  fi
}

hs_updates_apply() {
  local out t extra="" dir others
  hs_updates_state
  if [ "$HS_UPDATES" = ok ]; then
    hs_updates_report
    return 0
  fi
  if ! command -v apt-config > /dev/null 2>&1; then
    hs_err "Security updates: this system has no apt (only Debian and Ubuntu are supported)."
    return 1
  fi
  hs_info "Security updates: switching them on..."
  if ! hs_pkg_installed unattended-upgrades; then
    apt_get update -qq > /dev/null 2>&1 || true
    if ! out="$(DEBIAN_FRONTEND=noninteractive apt_get install -y unattended-upgrades 2>&1)"; then
      hs_err "Security updates: unattended-upgrades could not be installed: $(echo "$out" | tail -n 3 | tr '\n' ' ')"
      return 1
    fi
  fi
  # The package's own file usually switches both on already. Ours is written
  # only when the values apt ends up with are still off.
  case "$(hs_apt APT::Periodic::Enable)" in
    0 | false | no) extra='APT::Periodic::Enable "1";'$'\n' ;;
  esac
  if [ -n "$extra" ] || hs_off "$(hs_apt APT::Periodic::Update-Package-Lists)" || hs_off "$(hs_apt APT::Periodic::Unattended-Upgrade)"; then
    {
      echo "// NovusGate (Center > Server setup): security updates install by themselves."
      echo "// Without this file the files read before it decide again."
      printf '%s' "$extra"
      echo 'APT::Periodic::Update-Package-Lists "1";'
      echo 'APT::Periodic::Unattended-Upgrade "1";'
    } > "$HS_APT_DROPIN"
    chmod 644 "$HS_APT_DROPIN"
  fi
  for t in apt-daily.timer apt-daily-upgrade.timer; do
    if [ "$(systemctl is-enabled "$t" 2> /dev/null)" != enabled ] || [ "$(systemctl is-active "$t" 2> /dev/null)" != active ]; then
      systemctl enable --now "$t" > /dev/null 2>&1 || true
    fi
  done
  hs_updates_state
  if [ "$HS_UPDATES" = ok ]; then
    hs_updates_report
    return 0
  fi
  hs_err "Security updates: they are still not automatic:"
  hs_reasons "$HS_UPDATES_WHY"
  # A file that apt reads after ours can switch them off again.
  dir="$(dirname "$HS_APT_DROPIN")"
  others="$(grep -lE 'APT::Periodic::(Enable|Update-Package-Lists|Unattended-Upgrade) +"(0|false|no)?"' "$dir"/* 2> /dev/null | paste -sd, -)"
  if [ -n "$others" ]; then
    echo "          A file that apt reads later wins, and this one switches them off: $others"
  fi
  return 1
}

# ---------- time ----------

# hs_time_service prints the time service that runs, if one does.
hs_time_service() {
  local u
  for u in systemd-timesyncd chrony chronyd ntpsec ntp ntpd ntpd-rs openntpd; do
    if [ "$(systemctl is-active "$u" 2> /dev/null)" = active ]; then
      echo "$u"
      return 0
    fi
  done
  return 1
}

# hs_time_state sets HS_TIME: ok (a service runs and the kernel says the clock
# is synchronized), waiting (it runs, not synchronized yet) or missing.
hs_time_state() {
  HS_TIME_SERVICE="$(hs_time_service || true)"
  if [ -z "$HS_TIME_SERVICE" ]; then
    HS_TIME=missing
  elif [ "$(timedatectl show -p NTPSynchronized --value 2> /dev/null)" = yes ]; then
    HS_TIME=ok
  else
    HS_TIME=waiting
  fi
  return 0
}

hs_time_report() {
  hs_time_state
  case "$HS_TIME" in
    ok) hs_ok "Time: the clock is kept right by $HS_TIME_SERVICE (synchronized)." ;;
    waiting) hs_miss "Time: $HS_TIME_SERVICE runs, but the clock is not synchronized yet." ;;
    *) hs_miss "Time: no time service runs, so the clock drifts. The panel's two-step login codes and sign-in sessions need the right time." ;;
  esac
}

hs_time_apply() {
  local out waited=0 virt
  hs_time_state
  if [ "$HS_TIME" = ok ]; then
    hs_time_report
    return 0
  fi
  if ! command -v timedatectl > /dev/null 2>&1; then
    hs_err "Time: timedatectl is missing (no systemd?): the time service cannot be switched on here."
    return 1
  fi
  if [ "$HS_TIME" = missing ]; then
    hs_info "Time: switching the time service on..."
    # No time service is installed at all: systemd's own small one.
    if [ "$(timedatectl show -p CanNTP --value 2> /dev/null)" != yes ]; then
      apt_get update -qq > /dev/null 2>&1 || true
      if ! out="$(DEBIAN_FRONTEND=noninteractive apt_get install -y systemd-timesyncd 2>&1)"; then
        hs_err "Time: systemd-timesyncd could not be installed: $(echo "$out" | tail -n 3 | tr '\n' ' ')"
        return 1
      fi
    fi
    out="$(timedatectl set-ntp true 2>&1)" || hs_warn "Time: timedatectl set-ntp true said: $out"
  else
    hs_info "Time: $HS_TIME_SERVICE runs; waiting for the clock to synchronize..."
  fi
  while [ "$waited" -lt "$HS_TIME_WAIT" ]; do
    hs_time_state
    if [ "$HS_TIME" = ok ]; then break; fi
    sleep 3
    waited=$((waited + 3))
  done
  hs_time_state
  case "$HS_TIME" in
    ok)
      hs_time_report
      return 0
      ;;
    waiting)
      hs_err "Time: $HS_TIME_SERVICE runs, but the clock is still not synchronized after $HS_TIME_WAIT seconds. It needs outgoing UDP port 123: look at the provider's firewall, then check again."
      return 1
      ;;
  esac
  # In a container (LXC, OpenVZ) the clock is the host's and no service may set it.
  virt="$(systemd-detect-virt --container 2> /dev/null || true)"
  if [ -n "$virt" ] && [ "$virt" != none ]; then
    HS_TIME=na
    hs_warn "Time: this server is a container ($virt). Its clock belongs to the machine it runs on, and no time service can run here: nothing to set up."
    return 0
  fi
  hs_err "Time: no time service runs after it was switched on. 'systemctl status systemd-timesyncd' says why."
  return 1
}

# ---------- docker-logs ----------

# hs_daemon_limit prints the default log size limit in daemon.json: empty when
# there is none, "?" when the file cannot be read as JSON.
hs_daemon_limit() {
  [ -s "$HS_DAEMON_JSON" ] || return 0
  if command -v python3 > /dev/null 2>&1; then
    python3 -c 'import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print((d.get("log-opts") or {}).get("max-size", ""))
except Exception:
    print("?")' "$HS_DAEMON_JSON" 2> /dev/null
  elif grep -q '"max-size"' "$HS_DAEMON_JSON"; then
    echo set
  fi
  return 0
}

# hs_dockerd_cmdline prints the running dockerd's command line, NUL separated.
hs_dockerd_cmdline() {
  local pid
  pid="$(pidof dockerd 2> /dev/null | cut -d' ' -f1)"
  if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ]; then cat "/proc/$pid/cmdline"; fi
}

hs_novusgate_containers() { docker ps -a --format '{{.Names}}' 2> /dev/null | grep -i '^novusgate' || true; }

# hs_unlimited NAME...: the containers among them whose log is a json-file
# without a size limit. A container keeps the log settings it was created with.
hs_unlimited() {
  local n cfg
  for n in "$@"; do
    cfg="$(docker inspect -f '{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config "max-size"}}' "$n" 2> /dev/null)"
    if [ "$cfg" = "json-file|" ]; then echo "$n"; fi
  done
}

# hs_log_size NAME prints how large the container's log is now.
hs_log_size() {
  local p
  p="$(docker inspect -f '{{.LogPath}}' "$1" 2> /dev/null)"
  if [ -n "$p" ]; then du -ch "$p"* 2> /dev/null | tail -n 1 | cut -f1; fi
}

# hs_docker_state sets HS_DOCKER (ok | missing), HS_DOCKER_DEFAULT (ok when
# new containers get a limit), HS_DOCKER_LIMIT (that limit),
# HS_DOCKER_UNLIMITED (NovusGate containers without one) and HS_DOCKER_WHY.
hs_docker_state() {
  local limit why="" n
  HS_DOCKER=missing
  HS_DOCKER_WHY=""
  HS_DOCKER_DEFAULT=""
  HS_DOCKER_LIMIT=""
  HS_DOCKER_UNLIMITED=""
  HS_DOCKER_DRIVER="$(docker info -f '{{.LoggingDriver}}' 2> /dev/null || true)"
  if [ -z "$HS_DOCKER_DRIVER" ]; then
    HS_DOCKER_WHY="Docker does not answer"$'\n'
    return 0
  fi
  if [ "$HS_DOCKER_DRIVER" != json-file ]; then
    # Another log driver was chosen on this server; it is left alone.
    HS_DOCKER_DEFAULT=ok
  else
    limit="$(hs_daemon_limit)"
    # The limit can also be an option dockerd is started with.
    case "$(hs_dockerd_cmdline | tr '\0' ' ')" in
      *max-size=*) limit=option ;;
    esac
    case "$limit" in
      "") why="${why}new containers get no limit ($HS_DAEMON_JSON has no log-opts)"$'\n' ;;
      "?") why="${why}$HS_DAEMON_JSON cannot be read as JSON"$'\n' ;;
      option)
        HS_DOCKER_DEFAULT=ok
        HS_DOCKER_LIMIT="set by an option Docker is started with"
        ;;
      *)
        HS_DOCKER_DEFAULT=ok
        HS_DOCKER_LIMIT="at most $limit per log file"
        ;;
    esac
  fi
  # shellcheck disable=SC2046
  HS_DOCKER_UNLIMITED="$(hs_unlimited $(hs_novusgate_containers) | paste -sd' ' -)"
  for n in $HS_DOCKER_UNLIMITED; do
    why="${why}$n has no limit; its log is $(hs_log_size "$n") now"$'\n'
  done
  HS_DOCKER_WHY="$why"
  if [ -z "$why" ]; then HS_DOCKER=ok; fi
  return 0
}

hs_docker_report() {
  local others
  hs_docker_state
  if [ "$HS_DOCKER" != ok ]; then
    hs_miss "Docker log limit: container logs grow without a limit and can fill the disk."
    hs_reasons "$HS_DOCKER_WHY"
    return 0
  fi
  if [ "$HS_DOCKER_DRIVER" = json-file ]; then
    hs_ok "Docker log limit: on for new containers ($HS_DOCKER_LIMIT); every NovusGate container has a limit."
  else
    hs_ok "Docker log limit: Docker logs through '$HS_DOCKER_DRIVER' here, which is not changed; no NovusGate container has an unlimited log file."
  fi
  # shellcheck disable=SC2046
  others="$(hs_unlimited $(docker ps -a --format '{{.Names}}' 2> /dev/null | grep -vi '^novusgate') | paste -sd, -)"
  if [ -n "$others" ]; then
    hs_info "Other containers were created before the limit and keep an unlimited log until they are created again: $others"
  fi
}

# hs_docker_validate lets Docker itself read daemon.json, together with the
# options it is started with (an option given in both places stops Docker
# from starting). Docker older than 23.0 cannot do this; the restart and its
# way back are the test there.
hs_docker_validate() {
  local args=() a has_file=0
  dockerd --help 2>&1 | grep -q -- '--validate' || return 0
  while IFS= read -r -d '' a; do args+=("$a"); done < <(hs_dockerd_cmdline)
  args=("${args[@]:1}")
  for a in "${args[@]}"; do
    case "$a" in --config-file | --config-file=*) has_file=1 ;; esac
  done
  if [ "$has_file" -eq 0 ]; then args+=(--config-file "$HS_DAEMON_JSON"); fi
  dockerd "${args[@]}" --validate 2>&1
}

# hs_docker_write puts the limit into daemon.json (other settings stay) and
# lets Docker read the file before it is used. The old file is kept as
# daemon.json.novusgate.bak.
hs_docker_write() {
  local out
  mkdir -p "$(dirname "$HS_DAEMON_JSON")"
  rm -f "$HS_DAEMON_BAK"
  if [ -s "$HS_DAEMON_JSON" ]; then
    if ! command -v python3 > /dev/null 2>&1; then
      hs_err "Docker log limit: $HS_DAEMON_JSON exists and python3 is missing, so it cannot be changed safely. Add \"log-opts\": {\"max-size\": \"$HS_LOG_MAX_SIZE\", \"max-file\": \"$HS_LOG_MAX_FILE\"} by hand."
      return 1
    fi
    cp -p "$HS_DAEMON_JSON" "$HS_DAEMON_BAK"
    if ! python3 -c 'import json, os, shutil, sys
path, size, files = sys.argv[1:4]
with open(path) as f:
    d = json.load(f)
if not isinstance(d, dict):
    sys.exit(1)
opts = d.setdefault("log-opts", {})
if not isinstance(opts, dict):
    sys.exit(1)
opts.setdefault("max-size", size)
opts.setdefault("max-file", files)
tmp = path + ".novusgate.tmp"
with open(tmp, "w") as f:
    json.dump(d, f, indent=2)
    f.write("\n")
shutil.copymode(path, tmp)
os.replace(tmp, path)' "$HS_DAEMON_JSON" "$HS_LOG_MAX_SIZE" "$HS_LOG_MAX_FILE" 2> /dev/null; then
      rm -f "$HS_DAEMON_BAK" "$HS_DAEMON_JSON.novusgate.tmp"
      hs_err "Docker log limit: $HS_DAEMON_JSON is not valid JSON, or its log-opts have another form. Nothing was changed."
      return 1
    fi
  else
    printf '{\n  "log-opts": {\n    "max-size": "%s",\n    "max-file": "%s"\n  }\n}\n' "$HS_LOG_MAX_SIZE" "$HS_LOG_MAX_FILE" > "$HS_DAEMON_JSON"
    chmod 644 "$HS_DAEMON_JSON"
  fi
  if ! out="$(hs_docker_validate)"; then
    hs_docker_restore
    hs_err "Docker log limit: Docker refuses the new settings, so nothing was changed: $(echo "$out" | tail -n 2 | tr '\n' ' ')"
    return 1
  fi
  return 0
}

# hs_docker_restore puts back what hs_docker_write found.
hs_docker_restore() {
  if [ -f "$HS_DAEMON_BAK" ]; then
    cp -p "$HS_DAEMON_BAK" "$HS_DAEMON_JSON"
    rm -f "$HS_DAEMON_BAK"
  else
    rm -f "$HS_DAEMON_JSON"
  fi
}

# hs_docker_restart restarts Docker and waits until it answers.
hs_docker_restart() {
  local waited=0
  systemctl restart docker > /dev/null 2>&1 || true
  while [ "$waited" -lt "$HS_DOCKER_WAIT" ]; do
    if docker info > /dev/null 2>&1; then return 0; fi
    sleep 2
    waited=$((waited + 2))
  done
  return 1
}

# hs_novusgate_up creates the NovusGate containers again (a container gets
# its log settings when it is created) and waits until they run.
hs_novusgate_up() {
  local out waited=0 n down=""
  if ! out="$(cd "$HS_INSTALL_DIR" && compose -f "$HS_COMPOSE_FILE" up -d --force-recreate 2>&1)"; then
    hs_err "Docker log limit: the NovusGate containers could not be created again (Update repairs the installation): $(echo "$out" | tail -n 3 | tr '\n' ' ')"
    return 1
  fi
  while [ "$waited" -lt 30 ]; do
    down=""
    for n in $(hs_novusgate_containers); do
      if [ "$(docker inspect -f '{{.State.Running}}' "$n" 2> /dev/null)" != true ]; then down="$down $n"; fi
    done
    if [ -z "$down" ]; then return 0; fi
    sleep 2
    waited=$((waited + 2))
  done
  hs_err "Docker log limit: these containers do not run after they were created again:$down"
  return 1
}

hs_docker_apply() {
  local wrote=0
  hs_docker_state
  if [ "$HS_DOCKER" = ok ]; then
    hs_docker_report
    return 0
  fi
  if [ -z "$HS_DOCKER_DRIVER" ]; then
    hs_err "Docker log limit: Docker does not answer, so nothing was changed."
    return 1
  fi
  if [ "$HS_DOCKER_DEFAULT" != ok ]; then
    hs_info "Docker log limit: writing the limit ($HS_LOG_MAX_SIZE x $HS_LOG_MAX_FILE files per container) to $HS_DAEMON_JSON..."
    hs_docker_write || return 1
    wrote=1
    # Docker reads its log settings only when it starts.
    hs_info "Docker log limit: restarting Docker (every container on this server restarts once)..."
    if ! hs_docker_restart; then
      hs_err "Docker log limit: Docker did not come back with the new settings. Putting the old ones back..."
      hs_docker_restore
      if hs_docker_restart; then
        hs_err "Docker runs again with its old settings; the limit was not set. 'journalctl -u docker' says why Docker refused it."
      else
        hs_err "Docker does not start with its old settings either. Look at 'journalctl -u docker' on the server."
      fi
      return 1
    fi
    hs_docker_state
  fi
  if [ -n "$HS_DOCKER_UNLIMITED" ]; then
    hs_info "Docker log limit: creating the NovusGate containers again so that they get the limit (their old logs go with them)..."
    hs_novusgate_up || return 1
    hs_docker_state
    # The limit was in daemon.json before, but Docker never loaded it.
    if [ -n "$HS_DOCKER_UNLIMITED" ] && [ "$wrote" -eq 0 ] && [ "$HS_DOCKER_DRIVER" = json-file ]; then
      hs_info "Docker log limit: Docker has not loaded the limit in $HS_DAEMON_JSON yet; restarting Docker..."
      if ! hs_docker_restart; then
        hs_err "Docker log limit: Docker did not come back after the restart. Look at 'journalctl -u docker' on the server."
        return 1
      fi
      hs_novusgate_up || return 1
      hs_docker_state
    fi
  fi
  if [ "$HS_DOCKER" = ok ]; then
    hs_docker_report
    return 0
  fi
  hs_err "Docker log limit: still missing:"
  hs_reasons "$HS_DOCKER_WHY"
  return 1
}

# ---------- all three ----------

hs_state_line() { echo "[STATE] updates=$HS_UPDATES time=$HS_TIME docker-logs=$HS_DOCKER"; }

# host_setup_check prints the state of every component and one [STATE] line.
# Nothing is changed. It returns 0 when nothing is missing.
host_setup_check() {
  hs_updates_report
  hs_time_report
  hs_docker_report
  hs_state_line
  [ "$HS_UPDATES" = ok ] && [ "$HS_TIME" = ok ] && [ "$HS_DOCKER" = ok ]
}

# host_setup_apply LIST sets up the components named in LIST (comma
# separated: updates,time,docker-logs), each only where it is missing, and
# prints one [STATE] line for all three. It returns 0 when every named
# component is set up and verified.
host_setup_apply() {
  local failed=0 c list=" $(echo "$1" | tr ',' ' ') "
  for c in $list; do
    case "$c" in
      updates) hs_updates_apply || failed=$((failed + 1)) ;;
      time) hs_time_apply || failed=$((failed + 1)) ;;
      docker-logs) hs_docker_apply || failed=$((failed + 1)) ;;
      *)
        hs_err "unknown component: $c"
        failed=$((failed + 1))
        ;;
    esac
  done
  # The [STATE] line also covers what was not asked for.
  case "$list" in *" updates "*) ;; *) hs_updates_state ;; esac
  case "$list" in *" time "*) ;; *) hs_time_state ;; esac
  case "$list" in *" docker-logs "*) ;; *) hs_docker_state ;; esac
  hs_state_line
  [ "$failed" -eq 0 ]
}
