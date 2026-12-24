#!/bin/bash
# Center > SSH access: how people get into this server over SSH.
#
#   check <user>            says how sshd lets people in and lists the keys of
#                           <user>. Changes nothing.
#   add-key <user> <file>   adds the public key in <file> to the keys of <user>.
#   remove-key <user> <fp>  takes the key with that fingerprint out (the file
#                           as it was is kept beside it).
#   password-off <user>     turns password login off, with a way back that
#                           needs nobody: a timer puts the old settings back
#                           unless "confirm" comes in time.
#   confirm                 keeps password-off (stops the timer). The Center
#                           runs it over a NEW SSH login: a change that locked
#                           the Center out is never confirmed.
#   undo                    puts the old settings back now.
#   password-on <user>      takes the Center's setting away again.
#
# <user> is the account the Center logs in with.
# Exit codes: 0 done, @@EXIT_NO_CHANGE@@ it was so already,
# @@EXIT_NOTHING_TO_CONFIRM@@ no change waits for a confirmation, 1 failed,
# 2 usage.
set -u
@@SHELL_HELPERS@@

SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
SSHD_DROPIN_DIR="${SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}"
STATE_DIR="${STATE_DIR:-/var/lib/novusgate}"
CONFIRM_SECONDS="${CONFIRM_SECONDS:-@@CONFIRM_SECONDS@@}" # seconds until the old settings come back by themselves

# sshd keeps the FIRST value it reads for a setting, and the main file
# includes sshd_config.d/*.conf at its top: a name that sorts first wins
# over the files of the system and of cloud images (50-cloud-init.conf).
DROPIN="$SSHD_DROPIN_DIR/00-novusgate.conf"
ROLLBACK="$STATE_DIR/ssh-access-rollback.sh"
PENDING="$STATE_DIR/ssh-access.pending"
DROPIN_BACKUP="$STATE_DIR/ssh-access-dropin.bak"
UNIT=novusgate-ssh-access-rollback
KEPT=.novusgate.bak

COMMAND="${1:-}"
SSH_USER="${2:-}"

info() { echo "[INFO] $1"; }
ok() { echo "[OK] $1"; }
warn() { echo "[WARN] $1"; }
bad() { echo "[ERROR] $1"; PROBLEMS=$((PROBLEMS + 1)); }
die() { echo "[ERROR] $1"; exit 1; }
usage() {
  echo "usage: $0 check|password-off|password-on <user> | add-key <user> <file> | remove-key <user> <fingerprint> | confirm | undo" >&2
  exit 2
}

SSHD="$(command -v sshd 2> /dev/null || true)"
if [ -z "$SSHD" ] && [ -x /usr/sbin/sshd ]; then SSHD=/usr/sbin/sshd; fi

# ssh_unit prints the running SSH service (ssh.service on Debian and Ubuntu).
ssh_unit() {
  local u
  for u in ssh sshd; do
    if [ "$(systemctl is-active "$u.service" 2> /dev/null)" = active ]; then
      echo "$u.service"
      return 0
    fi
  done
  return 1
}

# unread_changes prints the settings files (and the settings folder, when a
# file was added to or taken out of it) that changed after the SSH service
# last read them: its last start or reload, which systemd remembers as the
# unit's last state change. A reload applies such changes too, whoever made
# them, and the way back of this script cannot undo them.
unread_changes() {
  local unit="$1" since path
  # Asked for in UTC and turned into seconds here: systemd 249 (Ubuntu
  # 22.04) cannot print seconds itself (--timestamp=unix).
  since="$(TZ=UTC systemctl show "$unit" -p StateChangeTimestamp --value 2> /dev/null)"
  [ -n "$since" ] || return 0
  since="$(date -u -d "$since" +%s 2> /dev/null)" || return 0
  [[ "$since" =~ ^[0-9]+$ ]] || return 0
  for path in "$SSHD_CONFIG" "$SSHD_DROPIN_DIR" "$SSHD_DROPIN_DIR"/*.conf; do
    [ -e "$path" ] || continue
    if [ "$(stat -c %Y "$path" 2> /dev/null || echo 0)" -gt "$since" ]; then echo "$path"; fi
  done
}
UNREAD_HELP="A reload would apply those changes too, and they could not be undone from here. Reload the SSH service yourself first, make sure you can still log in, then try again."

# read_settings loads into SETTINGS what sshd would apply to a login of
# $SSH_USER, its Match blocks included.
read_settings() {
  SETTINGS="$("$SSHD" -T -C "user=$SSH_USER" 2> /dev/null)" && [ -n "$SETTINGS" ]
}
setting() { echo "$SETTINGS" | awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }'; }

# who_sets prints where PasswordAuthentication is set besides the Center's file.
who_sets() {
  grep -nHiE '^[[:space:]]*PasswordAuthentication[[:space:]=]' "$SSHD_CONFIG" "$SSHD_DROPIN_DIR"/*.conf 2> /dev/null \
    | grep -vF "$DROPIN:" | cut -d: -f1,2 | paste -sd' ' -
}

# ---- the keys of $SSH_USER

# key_files prints the files sshd reads the keys of $SSH_USER from
# (AuthorizedKeysFile: %h is the home folder, %u the user; other names are
# relative to the home folder).
key_files() {
  local patterns pattern
  read -ra patterns <<< "$(setting authorizedkeysfile)"
  for pattern in "${patterns[@]}"; do
    [ "$pattern" != none ] || continue
    pattern="${pattern//%h/$HOME_DIR}"
    pattern="${pattern//%u/$SSH_USER}"
    case "$pattern" in
      /*) echo "$pattern" ;;
      *) echo "$HOME_DIR/$pattern" ;;
    esac
  done
}

# key_print prints "<bits> <fingerprint> <comment> (<TYPE>)" for one line of
# a key file; it fails for a line that is not a key. One line at a time:
# reading the whole file, older ssh-keygen gives a key without a comment the
# comment of the key before it.
key_print() { printf '%s\n' "$1" | ssh-keygen -lf - 2> /dev/null; }

# scan_keys prints one record per line of the key files (tab separated):
#   K <fingerprint> <type> <bits> <plain|options> <file> <comment>
#   X <file>                         a line that is neither a key nor a comment
scan_keys() {
  local file line out bits fp rest type comment kind
  while IFS= read -r file; do
    [ -f "$file" ] || continue
    while IFS= read -r line || [ -n "$line" ]; do
      line="${line%$'\r'}"
      case "$line" in '' | '#'*) continue ;; esac
      if ! out="$(key_print "$line")" || [ -z "$out" ]; then
        printf 'X\t%s\n' "$file"
        continue
      fi
      bits="${out%% *}"
      rest="${out#* }"
      fp="${rest%% *}"
      rest="${rest#* }"
      type="${rest##*(}"
      type="${type%)}"
      comment="${rest% (*}"
      if [ "$comment" = "no comment" ]; then comment=""; fi
      # A key line starts with its type; anything before it is an option
      # (from=, command=...) that limits what the key may do.
      case "$line" in
        ssh-* | ecdsa-* | sk-*) kind=plain ;;
        *) kind=options ;;
      esac
      printf 'K\t%s\t%s\t%s\t%s\t%s\t%s\n' "$fp" "$type" "$bits" "$kind" "$file" "$comment"
    done < "$file"
  done < <(key_files)
}

has_key() { scan_keys | awk -F'\t' -v fp="$1" '$1 == "K" && $2 == fp { found = 1 } END { exit !found }'; }
key_count() { scan_keys | grep -c '^K'; }

# strict_problems prints a warning for each folder or file that makes sshd
# ignore the keys (StrictModes): one that belongs to somebody else, or one
# everybody can write. Write access for the group is not warned about:
# sshd on Debian and Ubuntu lets it pass (measured with the user's own group).
strict_problems() {
  local file path owner
  [ "$(setting strictmodes)" = yes ] || return 0
  while IFS= read -r file; do
    [ -f "$file" ] || continue
    for path in "$HOME_DIR" "$(dirname "$file")" "$file"; do
      owner="$(stat -c '%U' "$path" 2> /dev/null)"
      if [ "$owner" != "$SSH_USER" ] && [ "$owner" != root ]; then
        warn "sshd ignores the keys in $file: $path belongs to $owner, not to $SSH_USER."
      elif [ -n "$(find "$path" -maxdepth 0 -perm /002 2> /dev/null)" ]; then
        warn "sshd ignores the keys in $file: everybody can write $path (fix: chmod o-w $path)."
      fi
    done
  done < <(key_files)
}

# ---- check

# report prints what was found, each key as a [KEY] line and one [STATE]
# line; the Center reads those two.
report() {
  local password kbd pubkey root ports managed pending keys junk
  if [ "$(setting passwordauthentication)" = no ]; then password=off; else password=on; fi
  if [ "$(setting kbdinteractiveauthentication)" = yes ]; then kbd=on; else kbd=off; fi
  if [ "$(setting pubkeyauthentication)" = no ]; then pubkey=off; else pubkey=on; fi
  root="$(setting permitrootlogin)"
  if [ "$root" = without-password ]; then root=prohibit-password; fi
  ports="$(echo "$SETTINGS" | awk '$1 == "port" { print $2 }' | paste -sd, -)"
  if [ -f "$DROPIN" ]; then managed=yes; else managed=no; fi
  if timer_waiting; then pending=yes; else pending=no; fi

  if [ "$password" = on ]; then
    warn "Password login is on: whoever guesses the password of an account gets in."
  elif [ "$managed" = yes ]; then
    ok "Password login is off (turned off by the Center: $DROPIN)."
  else
    ok "Password login is off (this server's own configuration: $(who_sets))."
  fi
  if [ "$kbd" = on ]; then
    warn "Keyboard-interactive login is on (this server's own setting, left as it is): where it asks for the account password, a password still gets someone in."
  fi
  if [ "$pubkey" = on ]; then ok "Key login is on."; else warn "Key login is off (PubkeyAuthentication no)."; fi
  case "$root" in
    no) ok "root cannot log in over SSH." ;;
    yes)
      if [ "$password" = on ]; then warn "root may log in with a password."; else ok "root logs in with a key only (password login is off)."; fi
      ;;
    *) ok "root logs in with a key only." ;;
  esac
  info "SSH port: ${ports:-unknown}"
  if [ "$pending" = yes ]; then
    warn "A change waits for its confirmation; without one the old settings return by themselves."
  fi
  local unit unread
  if unit="$(ssh_unit)"; then
    unread="$(unread_changes "$unit" | paste -sd' ' -)"
    if [ -n "$unread" ]; then
      warn "The SSH settings were changed after the SSH service last read them ($unread): what is shown here applies from its next reload or restart."
    fi
  fi

  keys="$(scan_keys)"
  junk="$(echo "$keys" | grep -c '^X')"
  info "Keys of $SSH_USER: $(echo "$keys" | grep -c '^K')"
  echo "$keys" | awk -F'\t' '$1 == "K" { print "[KEY] " $2 " " $3 " " $4 " " $5 " " $7 }'
  if [ "$junk" -gt 0 ]; then
    warn "$junk line(s) in the key file are neither a key nor a comment; they are left as they are."
  fi
  strict_problems
  echo "[STATE] password=$password kbd=$kbd pubkey=$pubkey root=${root:-unknown} ports=${ports:-unknown} managed=$managed pending=$pending"
}

# ---- keys

do_add_key() {
  local file="$1" lines line out fp target dir
  [ -f "$file" ] || die "The key did not arrive on the server ($file is missing)."
  lines="$(grep -cv '^[[:space:]]*$' "$file")"
  [ "$lines" -eq 1 ] || die "A public key is exactly one line; this text has $lines."
  line="$(grep -v '^[[:space:]]*$' "$file")"
  line="${line%$'\r'}"
  case "$line" in
    ssh-* | ecdsa-* | sk-*) ;;
    *) die "This is not a public key line: it must start with the key type, like ssh-ed25519." ;;
  esac
  out="$(key_print "$line")" || die "This server's ssh-keygen does not accept the key: it is damaged or of a type this server does not know."
  fp="$(echo "$out" | awk '{ print $2 }')"
  if has_key "$fp"; then
    ok "This key is there already: $fp"
    exit @@EXIT_NO_CHANGE@@
  fi
  target="$(key_files | head -n 1)"
  [ -n "$target" ] || die "sshd reads no key file for $SSH_USER (AuthorizedKeysFile is none)."
  case "$target" in
    "$HOME_DIR"/*) ;;
    *) die "The keys of $SSH_USER are kept in $target, outside the home folder; the Center changes only key files in the home folder." ;;
  esac
  dir="$(dirname "$target")"
  # sshd ignores a key file that others can write: the folder and the file
  # belong to the user alone.
  if [ ! -d "$dir" ]; then
    install -d -m 700 -o "$SSH_USER" -g "$USER_GROUP" "$dir" || die "$dir could not be created."
  fi
  if [ ! -e "$target" ]; then
    install -m 600 -o "$SSH_USER" -g "$USER_GROUP" /dev/null "$target" || die "$target could not be created."
  elif [ -s "$target" ] && [ -n "$(tail -c 1 "$target")" ]; then
    echo >> "$target" # the last line had no line end
  fi
  printf '%s\n' "$line" >> "$target" || die "$target could not be written."
  has_key "$fp" || die "The key was written to $target, but it is not found there afterwards."
  ok "Added to $target: $fp"
}

do_remove_key() {
  local fp="$1" file tmp line out left
  [[ "$fp" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || usage
  if ! has_key "$fp"; then
    ok "No key with this fingerprint is there (anymore): $fp"
    exit @@EXIT_NO_CHANGE@@
  fi
  left="$(scan_keys | awk -F'\t' -v fp="$fp" '$1 == "K" && $2 != fp' | grep -c .)"
  if [ "$left" -eq 0 ] && [ "$(setting passwordauthentication)" = no ]; then
    die "This is the last key of $SSH_USER and password login is off: nobody could log in as $SSH_USER anymore. Nothing was changed."
  fi
  while IFS= read -r file; do
    [ -f "$file" ] || continue
    tmp="$(mktemp)"
    while IFS= read -r line || [ -n "$line" ]; do
      out="$(key_print "${line%$'\r'}")" || out=""
      if [ "$(echo "$out" | awk '{ print $2 }')" = "$fp" ]; then continue; fi
      printf '%s\n' "$line"
    done < "$file" > "$tmp"
    if ! cmp -s "$tmp" "$file"; then
      cp -p "$file" "$file$KEPT"
      # Written into the same file: its owner and mode stay.
      cat "$tmp" > "$file" || die "$file could not be written; it is unchanged or in $file$KEPT."
      info "The file as it was: $file$KEPT"
    fi
    rm -f "$tmp"
  done < <(key_files)
  if has_key "$fp"; then die "The key is still there after the change: $fp"; fi
  ok "Removed: $fp"
}

# ---- password login

timer_waiting() { [ "$(systemctl is-active "$UNIT.timer" 2> /dev/null)" = active ]; }

# arm_timer <seconds> runs the way back after that time (a timer already
# armed is replaced).
arm_timer() {
  # Leftovers of an earlier run would block a new timer with this name.
  systemctl stop "$UNIT.timer" > /dev/null 2>&1 || true
  systemctl reset-failed "$UNIT.service" "$UNIT.timer" > /dev/null 2>&1 || true
  local out
  # systemd-run names the units it made on stderr; only a failure is shown.
  if ! out="$(systemd-run --unit="$UNIT" --on-active="${1}s" --timer-property=AccuracySec=1s bash "$ROLLBACK" 2>&1)"; then
    echo "$out"
    return 1
  fi
}

disarm_timer() {
  systemctl stop "$UNIT.timer" > /dev/null 2>&1 || true
  systemctl reset-failed "$UNIT.service" "$UNIT.timer" > /dev/null 2>&1 || true
}

# reload_ssh makes the SSH service read its settings and waits until it
# listens again: sshd starts itself anew for a reload, and a login in that
# moment is refused.
reload_ssh() {
  local port waited=0
  systemctl reload "$UNIT_SSH" || return 1
  sleep 1
  port="$(echo "$SETTINGS" | awk '$1 == "port" { print $2; exit }')"
  if ! command -v ss > /dev/null 2>&1 || [ -z "$port" ]; then
    sleep 2
    return 0
  fi
  while [ "$waited" -lt 15 ]; do
    if [ -n "$(ss -H -ltn "sport = :$port" 2> /dev/null)" ]; then return 0; fi
    sleep 1
    waited=$((waited + 1))
  done
  echo "[ERROR] Nothing listens on SSH port $port 15 seconds after the reload."
  return 1
}

# write_rollback puts the way back on the server as a script of its own: the
# timer runs it when nobody confirms, also when this session is gone.
write_rollback() {
  mkdir -p "$STATE_DIR"
  if [ -f "$DROPIN" ]; then cp -p "$DROPIN" "$DROPIN_BACKUP"; else rm -f "$DROPIN_BACKUP"; fi
  : > "$PENDING"
  cat > "$ROLLBACK" << ROLLBACK
#!/bin/bash
# NovusGate: the SSH settings as they were. Turning password login off
# failed or was not confirmed in time.
if [ ! -f "$PENDING" ]; then
  echo "[ROLLBACK] nothing to undo: the change was undone or confirmed already."
  exit 0
fi
echo "[ROLLBACK] putting the SSH settings back..."
if [ -f "$DROPIN_BACKUP" ]; then cp -p "$DROPIN_BACKUP" "$DROPIN"; else rm -f "$DROPIN"; fi
# The service is asked to read the settings only when they are valid:
# a reload with a broken file would stop it.
if "$SSHD" -t; then
  systemctl reload "$UNIT_SSH"
  status=\$?
else
  status=1
fi
# This script goes too: it has nothing left to undo.
rm -f "$PENDING" "$DROPIN_BACKUP" "$ROLLBACK"
echo "[ROLLBACK] done (exit \$status): password login is as it was before."
exit \$status
ROLLBACK
  chmod 700 "$ROLLBACK"
}

# undo runs the way back now and reports why.
undo() {
  echo "[ERROR] $1"
  disarm_timer
  bash "$ROLLBACK"
  rm -f "$ROLLBACK"
  echo "[ERROR] The SSH settings are as they were before. Nothing else was changed."
  exit 1
}

do_password_off() {
  local err unread
  # First: an unconfirmed change reads as "off" too, and it is about to be undone.
  if timer_waiting; then
    die "An earlier change still waits for its confirmation. Wait until it is undone (at most $CONFIRM_SECONDS seconds) and try again."
  fi
  if [ "$(setting passwordauthentication)" = no ]; then
    ok "Password login is off already."
    exit @@EXIT_NO_CHANGE@@
  fi

  # Every reason at once. Nothing is changed yet.
  PROBLEMS=0
  if ! err="$("$SSHD" -t 2>&1)"; then
    bad "The SSH configuration of this server has an error already: $(echo "$err" | head -n 2 | tr '\n' ' ')"
  fi
  if [ "$(setting pubkeyauthentication)" = no ]; then
    bad "Key login is off on this server (PubkeyAuthentication no): without passwords nobody could log in."
  fi
  if [ "$(key_count)" -eq 0 ]; then
    bad "$SSH_USER has no key on this server: without passwords the Center could not log in."
  fi
  if ! command -v systemd-run > /dev/null 2>&1; then
    bad "systemd-run is missing: the automatic way back cannot be armed."
  fi
  if ! UNIT_SSH="$(ssh_unit)"; then
    bad "The SSH service was not found: ssh.service or sshd.service has to be running."
  else
    unread="$(unread_changes "$UNIT_SSH" | paste -sd' ' -)"
    if [ -n "$unread" ]; then
      bad "The SSH settings were changed after the SSH service last read them ($unread). $UNREAD_HELP"
    fi
  fi
  if [ ! -d "$SSHD_DROPIN_DIR" ]; then
    bad "$SSHD_DROPIN_DIR does not exist: the sshd of this server reads no extra settings files."
  fi
  if [ "$PROBLEMS" -ne 0 ]; then
    echo "[ERROR] Password login stays on: $PROBLEMS problem(s) above. Nothing was changed."
    exit 1
  fi

  info "Arming the way back: without a confirmation the old settings return by themselves."
  write_rollback
  if ! arm_timer "$CONFIRM_SECONDS"; then
    rm -f "$ROLLBACK" "$PENDING" "$DROPIN_BACKUP"
    die "The automatic way back could not be armed, so nothing was changed."
  fi

  info "Turning password login off ($DROPIN)..."
  cat > "$DROPIN" << DROPIN
# NovusGate Center > SSH access: password login is off.
# To allow passwords again use the Center (SSH access), or remove this file
# and run: systemctl reload ${UNIT_SSH%.service}
PasswordAuthentication no
DROPIN
  chmod 644 "$DROPIN"
  if ! err="$("$SSHD" -t 2>&1)"; then
    undo "sshd refuses the new settings: $(echo "$err" | head -n 2 | tr '\n' ' ')"
  fi
  read_settings || undo "sshd cannot read its settings anymore."
  if [ "$(setting passwordauthentication)" != no ]; then
    if grep -qiE '^[[:space:]]*Include[[:space:]]' "$SSHD_CONFIG"; then
      undo "Password login is still on with the new file: another setting is read before it ($(who_sets)). Remove that line, then try again."
    else
      undo "Password login is still on with the new file: $SSHD_CONFIG does not include $SSHD_DROPIN_DIR/*.conf."
    fi
  fi
  reload_ssh || undo "The SSH service could not take the new settings (reload failed)."
  if [ "$(systemctl is-active "$UNIT_SSH" 2> /dev/null)" != active ]; then
    undo "The SSH service does not run after the reload."
  fi

  echo ""
  ok "Password login is off in the settings and the SSH service took them."
  echo "     This is kept only when the Center can log in again with its key;"
  echo "     otherwise the old settings return by themselves within $CONFIRM_SECONDS seconds."
}

do_confirm() {
  if ! timer_waiting; then
    echo "[ERROR] Nothing waits for a confirmation: the change was undone already."
    exit @@EXIT_NOTHING_TO_CONFIRM@@
  fi
  disarm_timer
  rm -f "$ROLLBACK" "$PENDING" "$DROPIN_BACKUP"
  ok "Confirmed: password login stays off."
}

do_undo() {
  if [ ! -f "$ROLLBACK" ]; then
    info "Nothing to undo."
    exit 0
  fi
  disarm_timer
  bash "$ROLLBACK"
  status=$?
  rm -f "$ROLLBACK"
  exit "$status"
}

do_password_on() {
  local err unread
  if timer_waiting; then
    die "An earlier change still waits for its confirmation. Wait until it is undone (at most $CONFIRM_SECONDS seconds) and try again."
  fi
  if [ "$(setting passwordauthentication)" != no ]; then
    ok "Password login is on already."
    exit @@EXIT_NO_CHANGE@@
  fi
  if [ ! -f "$DROPIN" ]; then
    die "Password login was turned off by this server's own configuration ($(who_sets)), not by the Center. It is left as it is."
  fi
  UNIT_SSH="$(ssh_unit)" || die "The SSH service was not found: ssh.service or sshd.service has to be running."
  unread="$(unread_changes "$UNIT_SSH" | paste -sd' ' -)"
  if [ -n "$unread" ]; then
    die "The SSH settings were changed after the SSH service last read them ($unread). $UNREAD_HELP"
  fi
  mkdir -p "$STATE_DIR"
  cp -p "$DROPIN" "$DROPIN_BACKUP"
  rm -f "$DROPIN"
  if ! err="$("$SSHD" -t 2>&1)" || ! reload_ssh; then
    cp -p "$DROPIN_BACKUP" "$DROPIN"
    rm -f "$DROPIN_BACKUP"
    die "The SSH service could not take the settings (${err:-reload failed}). The Center's file was put back; password login stays off."
  fi
  rm -f "$DROPIN_BACKUP"
  read_settings || die "sshd cannot read its settings anymore."
  if [ "$(setting passwordauthentication)" = no ]; then
    die "The Center's file is removed, but password login is still off: it is also set in $(who_sets)."
  fi
  ok "Password login is on again, as this server's own configuration has it."
}

# ---- run

case "$COMMAND" in
  confirm)
    do_confirm
    exit 0
    ;;
  undo) do_undo ;;
  check | add-key | remove-key | password-off | password-on) ;;
  *) usage ;;
esac

[ -n "$SSH_USER" ] || usage
[ -n "$SSHD" ] || die "No SSH server (sshd) was found on this server."
HOME_DIR="$(getent passwd "$SSH_USER" | cut -d: -f6)"
[ -n "$HOME_DIR" ] || die "There is no account $SSH_USER on this server."
USER_GROUP="$(id -gn "$SSH_USER" 2> /dev/null)"
if ! read_settings; then
  die "sshd cannot read its configuration: $("$SSHD" -t 2>&1 | head -n 2 | tr '\n' ' ')"
fi

case "$COMMAND" in
  check)
    info "Checking SSH access (nothing is changed)..."
    report
    ;;
  add-key)
    [ -n "${3:-}" ] || usage
    do_add_key "$3"
    ;;
  remove-key)
    [ -n "${3:-}" ] || usage
    do_remove_key "$3"
    ;;
  password-off) do_password_off ;;
  password-on) do_password_on ;;
esac
