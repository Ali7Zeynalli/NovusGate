package rest

import (
	"net/http"
	"regexp"
	"strings"
	"time"
)

// enrollmentTTL is how long an install script's token can check in.
const enrollmentTTL = 15 * time.Minute

// enrollmentHeader carries the one-time token of an install script.
const enrollmentHeader = "X-Enrollment-Token"

var checkinPathRe = regexp.MustCompile(`^/api/v1/nodes/[^/]+/checkin$`)

// isEnrollmentCheckin reports whether r is a node checking in with an
// enrollment token. The auth middlewares let only this request shape
// through; handleNodeCheckIn then validates the token.
func isEnrollmentCheckin(r *http.Request) bool {
	return r.Method == http.MethodPost && checkinPathRe.MatchString(r.URL.Path) && r.Header.Get(enrollmentHeader) != ""
}

// installScript returns the shell script that installs WireGuard with
// config, brings the tunnel up and then checks in over it. pool is the
// address pool the configs route: the script names the setting to change
// when the pool takes the server's own addresses.
func installScript(config, checkinURL, token, pool string) string {
	return strings.NewReplacer(
		"{{CONFIG}}", config,
		"{{CHECKIN_URL}}", checkinURL,
		"{{TOKEN}}", token,
		"{{POOL}}", pool,
	).Replace(installScriptTemplate)
}

// The config heredoc is quoted so nothing in it expands. The checkin runs
// after the tunnel is up because the API is reachable only over the VPN.
// NovusGate Center reads the exit codes 40 to 42 (lib/join.js).
const installScriptTemplate = `#!/bin/bash
# NovusGate node installer. The enrollment token in it works once, for 15
# minutes. Run as root on the new server.
#
# It looks at the server first and changes nothing when it stops there:
#   exit 40  the server has another VPN connection      go on with --replace
#   exit 41  the VPN takes addresses the server uses    go on with --ignore-routes
#   exit 42  the VPN cannot work beside the server's own networks
set -euo pipefail
umask 077 # wg0.conf holds the private key: never readable by others

REPLACE=no
IGNORE_ROUTES=no
for option in "$@"; do
    case "$option" in
    --replace) REPLACE=yes ;;
    --ignore-routes) IGNORE_ROUTES=yes ;;
    *)
        echo "Unknown option $option. The options are --replace and --ignore-routes." >&2
        exit 2
        ;;
    esac
done
if [ "$(id -u)" != 0 ]; then
    echo "Run this script as root, for example with sudo bash." >&2
    exit 1
fi
if [ -d /opt/NovusGate ]; then
    echo "STOPPED. Nothing was changed. This server runs NovusGate itself and is in every network of the VPN already. The script is for the other servers." >&2
    exit 42
fi

CONF=/etc/wireguard/wg0.conf
CHECKIN_URL="{{CHECKIN_URL}}"
POOL="{{POOL}}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
NEW=$WORK/wg0.conf
cat > "$NEW" <<'WGCONF'
{{CONFIG}}
WGCONF
if ! command -v ip > /dev/null 2>&1; then
    apt-get update
    apt-get install -y iproute2
fi

# setting FILE NAME prints the values of a wg-quick setting, one per line.
setting() {
    awk -v name="$2" '{
        sub(/#.*/, "")
        gsub(/[ \t\r]/, "")
        at = index($0, "=")
        if (!at || tolower(substr($0, 1, at - 1)) != tolower(name)) next
        n = split(substr($0, at + 1), value, ",")
        for (i = 1; i <= n; i++) print value[i]
    }' "$1"
}

is_ip4() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

# number 10.0.0.4 prints the address as a number.
number() {
    local IFS=.
    # shellcheck disable=SC2086
    set -- $1
    echo $((($1 << 24) | ($2 << 16) | ($3 << 8) | $4))
}

# within BLOCK ADDRESS: the address (or block) is inside the block.
within() {
    local host_bits=$((32 - ${1#*/}))
    [ $(($(number "${1%/*}") >> host_bits)) -eq $(($(number "${2%/*}") >> host_bits)) ]
}

# holder LIST ADDRESS prints the smallest block of the list with the address.
holder() {
    local block found=""
    while read -r block _; do
        if [ -n "$block" ] && within "$block" "$2" && { [ -z "$found" ] || [ "${block#*/}" -gt "${found#*/}" ]; }; then
            found=$block
        fi
    done <<< "$1"
    echo "$found"
}

# into_vpn LIST ADDRESS prints the block of the list that would take the
# address into the tunnel; nothing when a route of the server keeps it.
into_vpn() {
    local vpn own
    vpn=$(holder "$1" "$2")
    own=$(holder "$OWN" "$2")
    if [ -n "$vpn" ] && { [ -z "$own" ] || [ "${vpn#*/}" -gt "${own#*/}" ]; }; then
        echo "$vpn"
    fi
}

# over_wg0 ADDRESS: the address is reached through the connection of today.
over_wg0() {
    case "$(ip -4 -o route get "$1" 2> /dev/null || true)" in
    *" dev wg0 "*) return 0 ;;
    esac
    return 1
}

# ssh_client prints where this SSH session comes from. sudo hides it from
# the script; the processes above it still have it.
ssh_client() {
    local pid=$$ from
    while [ "${pid:-0}" -gt 1 ]; do
        from=$(tr '\0' '\n' 2> /dev/null < "/proc/$pid/environ" | sed -n 's/^SSH_CONNECTION=\([^ ]*\) .*/\1/p' || true)
        if [ -n "$from" ]; then
            echo "${from#::ffff:}"
            return
        fi
        pid=$(awk '$1 == "PPid:" { print $2 }' "/proc/$pid/status" 2> /dev/null || true)
    done
}

# same_device: wg0.conf is an earlier configuration of this same device
# (its key, or its address at the same VPN server after a new key).
same_device() {
    local before after
    [ "$(setting "$CONF" PrivateKey)" != "$(setting "$NEW" PrivateKey)" ] || return 0
    before=$(setting "$CONF" Address)
    after=$(setting "$NEW" Address)
    [ "${before%/*}" = "${after%/*}" ] || return 1
    [ "$(setting "$CONF" PublicKey)" = "$(setting "$NEW" PublicKey)" ] ||
        [ "$(setting "$CONF" Endpoint)" = "$(setting "$NEW" Endpoint)" ]
}

CANNOT="" # the VPN would not work
TAKES=""  # the VPN would work, the server would lose something
BLAME=""  # the blocks that are the reason
cannot() { CANNOT+="  - $2"$'\n' BLAME+="$1"$'\n'; }
takes() { TAKES+="  - $2"$'\n' BLAME+="$1"$'\n'; }

# What the new connection sends into the VPN, and the server's own routes
# ("block device") without the default route and those of wg0.
TUNNEL=$(setting "$NEW" AllowedIPs | awk '!/:/ { if ($0 !~ /\//) $0 = $0 "/32"; print }')
SPLIT=$(awk '!/\/0$/' <<< "$TUNNEL")
OWN=$(ip -4 -o route show table main | awk '
    $1 ~ /^(unicast|blackhole|unreachable|prohibit|throw)$/ { $1 = ""; $0 = $0 }
    $1 ~ /^[0-9]/ {
        block = $1
        if (block !~ /\//) block = block "/32"
        device = "-"
        for (i = 2; i < NF; i++) if ($i == "dev") device = $(i + 1)
        if (device != "wg0") print block, device
    }')

while read -r block; do
    [ -n "$block" ] || continue
    while read -r own device; do
        if [ -z "$own" ] || ! within "$own" "$block"; then
            continue
        elif [ "${own#*/}" -eq "${block#*/}" ]; then
            cannot "$block" "$block is also this server's own network ($device). The same addresses cannot be in both."
        elif [ "${own#*/}" -lt "${block#*/}" ]; then
            takes "$block" "$block is a part of this server's own network $own ($device). The computers there would no longer be reachable."
        fi
    done <<< "$OWN"
done <<< "$SPLIT"

# A cloud server knows only its own subnet; the other subnets of its network
# are behind the default gateway, and the VPN would take them.
for device in $(ip -4 -o route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev" && $(i + 1) != "wg0") print $(i + 1) }' | sort -u); do
    for address in $(ip -4 -o addr show dev "$device" scope global | awk '{ for (i = 1; i < NF; i++) if ($i == "inet") print $(i + 1) }'); do
        case "$address" in */*) ;; *) address=$address/32 ;; esac
        block=$(holder "$SPLIT" "$address")
        if [ -n "$block" ] && [ "${block#*/}" -lt "${address#*/}" ]; then
            takes "$block" "This server's own address $address ($device) is inside $block. If its network has other parts (other subnets, a database, servers there), they would no longer be reachable."
        fi
    done
done

HUB=${CHECKIN_URL#http://}
HUB=${HUB%%[:/]*}
if [ -z "$CANNOT" ] && is_ip4 "$HUB" && [ -z "$(into_vpn "$TUNNEL" "$HUB")" ]; then
    block=$(holder "$POOL"$'\n'"$SPLIT" "$HUB")
    cannot "${block:-$HUB/32}" "The VPN's address $HUB is inside this server's own network $(holder "$OWN" "$HUB"). The VPN would not be reachable."
fi
SERVER=$(setting "$NEW" Endpoint)
SERVER=${SERVER%:*}
if ! is_ip4 "$SERVER"; then
    SERVER=$(getent ahostsv4 "$SERVER" 2> /dev/null | awk 'NR == 1 { print $1 }' || true)
fi
if is_ip4 "$SERVER"; then
    block=$(into_vpn "$SPLIT" "$SERVER")
    [ -z "$block" ] || cannot "$block" "The address of the VPN server, $SERVER, is inside $block. The connection would be sent into itself."
fi

CLIENT=$(ssh_client)
if is_ip4 "$CLIENT" && ! over_wg0 "$CLIENT"; then
    block=$(into_vpn "$TUNNEL" "$CLIENT")
    [ -z "$block" ] || takes "$block" "You are connected over SSH from $CLIENT. This SSH connection would be cut."
fi
if [ -z "$(setting "$NEW" DNS)" ]; then
    for server in $(cat /run/systemd/resolve/resolv.conf /etc/resolv.conf 2> /dev/null | awk '$1 == "nameserver" { print $2 }' | sort -u); do
        if is_ip4 "$server" && [[ "$server" != 127.* ]] && ! over_wg0 "$server"; then
            block=$(into_vpn "$TUNNEL" "$server")
            [ -z "$block" ] || takes "$block" "This server asks $server for names (DNS). It would no longer be reachable."
        fi
    done
fi

OTHER=no
if [ -s "$CONF" ]; then
    same_device || OTHER=yes
elif ip link show dev wg0 > /dev/null 2>&1; then
    echo "STOPPED. Nothing was changed. This server has a network interface wg0, but no $CONF: another program made it. Stop that program first, then run this script again." >&2
    exit 42
fi

CODE=0
[ -z "$TAKES" ] || [ "$IGNORE_ROUTES" = yes ] || CODE=41
[ "$OTHER" = no ] || [ "$REPLACE" = yes ] || CODE=40
[ -z "$CANNOT" ] || CODE=42
if [ "$CODE" != 0 ]; then
    echo "STOPPED. Nothing on this server was changed."
    if [ "$OTHER" = yes ] && [ "$REPLACE" = no ]; then
        server=$(setting "$CONF" Endpoint | head -n 1)
        seen=$(wg show wg0 latest-handshakes 2> /dev/null | awk '$2 > last { last = $2 } END { print last + 0 }' || true)
        contact="no contact with it at the moment"
        if [ "${seen:-0}" -gt 0 ]; then
            contact="last contact $((($(date +%s) - seen) / 60)) minutes ago"
        fi
        echo
        echo "This server already has a VPN connection (wg0): address $(setting "$CONF" Address | head -n 1), VPN server ${server:-none}, $contact."
        if [ -n "$server" ] && [ "${server%:*}" = "$(setting "$NEW" Endpoint | sed 's/:[0-9]*$//')" ]; then
            echo "It goes to the same NovusGate server, as another device. To reach one more network this server needs no second connection: add a VPN rule in the panel (Firewall > VPN rules)."
        fi
        echo "To replace it with the new connection, run this script again with the option --replace. The old configuration is kept as a copy."
        if is_ip4 "$CLIENT" && over_wg0 "$CLIENT"; then
            echo "You are connected to this server through it: replace it only if you can also reach the server another way."
        fi
    fi
    if [ -n "$CANNOT$TAKES" ]; then
        echo
        echo "The VPN does not fit this server's network:"
        printf '%s' "$CANNOT$TAKES"
        echo "What to do:"
        for block in $(sort -u <<< "$BLAME"); do
            if [ "$block" = 0.0.0.0/0 ]; then
                echo "  - The device is set to full tunnel: all internet traffic of this server would go through the VPN. For a server choose VPN (split): panel > Devices > the device > Tunnel."
            elif [ "$block" = "$POOL" ]; then
                example=""
                [ "$POOL" = 100.64.0.0/10 ] || example=", for example 100.64.0.0/10"
                echo "  - $block is the address pool of the VPN. Choose one that this server does not use$example: panel > Settings > System > VPN address pool. The other devices keep working."
            else
                echo "  - $block belongs to a network outside the address pool or to an address range in a VPN rule. Change it in the panel."
            fi
        done
        echo "  Then generate a new script for this device and run it."
        if [ -z "$CANNOT" ]; then
            echo "If this server does not need these addresses, run this script again with the option --ignore-routes."
        fi
    fi
    exit "$CODE"
fi >&2
if [ -n "$TAKES" ]; then
    printf 'Going on, because of --ignore-routes, although:\n%s' "$TAKES"
fi

echo "Installing WireGuard..."
if ! command -v wg > /dev/null 2>&1; then
    apt-get update
    apt-get install -y wireguard wireguard-tools
fi
if ! command -v curl > /dev/null 2>&1; then
    apt-get update
    apt-get install -y curl
fi

# wg-quick applies a DNS line through resolvconf, which Ubuntu does not ship;
# resolvectl (systemd-resolved) speaks it when called by that name.
if grep -q '^DNS *=' "$NEW" && ! command -v resolvconf > /dev/null 2>&1; then
    if command -v resolvectl > /dev/null 2>&1; then
        ln -sf "$(command -v resolvectl)" /usr/local/sbin/resolvconf
    else
        apt-get update
        apt-get install -y openresolv
    fi
fi

trap '' HUP # this SSH session may run through the connection that is stopped
mkdir -p /etc/wireguard
COPY=""
if [ -s "$CONF" ]; then
    # Stopped with its own configuration, so its PostDown commands run.
    systemctl stop wg-quick@wg0 2> /dev/null || true
    if ip link show dev wg0 > /dev/null 2>&1; then
        wg-quick down wg0 || ip link delete dev wg0
    fi
    cp -p "$CONF" "$WORK/before.conf"
    if [ "$OTHER" = yes ]; then
        COPY=$CONF.before-$(date +%Y%m%d-%H%M%S)
        cp -p "$CONF" "$COPY"
        echo "The old configuration is kept in $COPY"
    fi
fi
install -m 600 "$NEW" "$CONF"

systemctl enable wg-quick@wg0
if ! systemctl restart wg-quick@wg0; then
    echo "WireGuard did not start:" >&2
    journalctl -u wg-quick@wg0 -n 12 --no-pager -o cat >&2 || true
    if [ -f "$WORK/before.conf" ]; then
        install -m 600 "$WORK/before.conf" "$CONF"
        if systemctl restart wg-quick@wg0; then
            echo "The connection this server had before runs again." >&2
        else
            echo "The configuration this server had before is back in $CONF, but it does not start either." >&2
        fi
    fi
    exit 1
fi

echo "Checking in over the VPN..."
# The token goes to curl through a private file, so it never shows in ps.
HDR=$WORK/header
printf 'X-Enrollment-Token: %s\n' '{{TOKEN}}' > "$HDR"
# Only safe characters reach the JSON body.
ARCH=$(uname -m | tr -cd 'A-Za-z0-9._-')
HOST=$(hostname | tr -cd 'A-Za-z0-9._-')
BODY=$(printf '{"node_info":{"os":"Linux","arch":"%s","hostname":"%s"}}' "$ARCH" "$HOST")
for i in $(seq 1 30); do
    CODE=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -X POST "$CHECKIN_URL" \
        -H "Content-Type: application/json" -H @"$HDR" -d "$BODY" || true)
    case "$CODE" in
    200)
        echo "Installation complete. This server is connected to the VPN."
        exit 0
        ;;
    401)
        echo "The enrollment token was already used or has expired. If an earlier attempt timed out, the check-in may already have succeeded: check the node in the panel; otherwise generate a new install script." >&2
        exit 1
        ;;
    esac
    sleep 2
done
echo "WireGuard is up, but the check-in failed. Check the tunnel with: wg show" >&2
if [ -n "$COPY" ]; then
    echo "To go back to the old connection: cp $COPY $CONF && systemctl restart wg-quick@wg0" >&2
fi
exit 1
`

// withoutWireguardLabels drops label keys starting with "wireguard_": keys
// and WireGuard settings are never set through labels.
func withoutWireguardLabels(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if !strings.HasPrefix(k, "wireguard_") {
			out[k] = v
		}
	}
	return out
}

// checkinBodyLimit caps a checkin body: it may come from a caller without a
// session, and a node's report is a few hundred bytes.
const checkinBodyLimit = 64 << 10
