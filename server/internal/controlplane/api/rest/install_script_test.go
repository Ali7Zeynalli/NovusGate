package rest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The install script looks at the server before it changes anything. These
// tests run the real script with stand-ins for the programs it calls (ip, wg,
// systemctl, curl ...) and with its paths moved into a temporary directory.

const azureRoutes = `default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.4 metric 100
10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.4 metric 100
168.63.129.16 via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.4 metric 100
169.254.169.254 via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.4 metric 100
`

const publicRoutes = `default via 203.0.113.1 dev eth0 proto static
203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.9
`

const dockerRoute = "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n"

// joinHost is the server the script runs on.
type joinHost struct {
	routes   string            // ip route show table main
	addr     string            // ip addr show, of the device with the default route
	via      map[string]string // ip route get: address -> device
	existing string            // wg0.conf that is already there
	link     bool              // wg0 exists although no wg0.conf does
	resolv   string            // /etc/resolv.conf
	client   string            // the address of the SSH client
	hub      bool              // /opt/NovusGate exists
	broken   bool              // the new tunnel does not start
	notRoot  bool
}

type joinResult struct {
	code   int
	out    string
	conf   string   // wg0.conf afterwards
	copies []string // contents of the kept copies
	calls  string   // what was called that changes the server
}

func stub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/bash\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// deviceConfig is a config as the server generates it.
func deviceConfig(key, address, endpoint, allowed string) string {
	return "[Interface]\nPrivateKey = " + key + "\nAddress = " + address + "\n\n[Peer]\nPublicKey = HUBKEY=\nEndpoint = " +
		endpoint + "\nAllowedIPs = " + allowed + "\nPersistentKeepalive = 25\n"
}

func runJoin(t *testing.T, h joinHost, config, pool string, args ...string) joinResult {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	root := t.TempDir()
	bin, etc := filepath.Join(root, "bin"), filepath.Join(root, "wireguard")
	for _, d := range []string{bin, etc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("routes", h.routes)
	write("addr", h.addr)
	write("resolv", h.resolv)
	write("calls", "")
	via := ""
	for a, dev := range h.via {
		via += a + " dev " + dev + " src 1.1.1.1 uid 0\n"
	}
	write("via", via)
	if h.existing != "" {
		write("wireguard/wg0.conf", h.existing)
	}
	if h.link || h.existing != "" {
		write("link", "")
	}
	if h.hub {
		write("hub", "")
	}
	broken := ""
	if h.broken {
		broken = "yes"
	}
	uid := "0"
	if h.notRoot {
		uid = "1000"
	}
	stub(t, bin, "id", "echo "+uid)
	stub(t, bin, "ip", `case "$*" in
*"route show table main") cat "$ROOT/routes" ;;
*"route show default") grep ^default "$ROOT/routes" || true ;;
*"addr show"*) cat "$ROOT/addr" ;;
*"route get "*)
    a="$*"
    a=${a##*get }
    grep "^$a " "$ROOT/via" || echo "$a via 203.0.113.1 dev eth0 src 203.0.113.9 uid 0"
    ;;
"link show dev wg0") [ -e "$ROOT/link" ] ;;
*) echo "ip $*" >> "$ROOT/calls" ;;
esac`)
	stub(t, bin, "wg", `[ "$*" = "show wg0 latest-handshakes" ] && printf 'HUBKEY=\t%s\n' "$(($(date +%s) - 125))"`)
	stub(t, bin, "wg-quick", `echo "wg-quick $*" >> "$ROOT/calls"; rm -f "$ROOT/link"`)
	stub(t, bin, "systemctl", `echo "systemctl $*" >> "$ROOT/calls"
case "$1" in
stop) rm -f "$ROOT/link" ;;
restart) if [ -n "$BROKEN" ] && grep -q 'PrivateKey = NEW' "$ROOT/wireguard/wg0.conf"; then exit 1; fi ;;
esac`)
	stub(t, bin, "journalctl", `echo "RTNETLINK answers: File exists"`)
	stub(t, bin, "curl", `echo "curl" >> "$ROOT/calls"; printf 200`)
	stub(t, bin, "getent", `[ "$2" = inside.example.com ] && echo "10.5.5.5 STREAM inside.example.com"`)
	for _, name := range []string{"apt-get", "resolvconf"} {
		stub(t, bin, name, `echo "`+name+` $*" >> "$ROOT/calls"`)
	}

	// The hub's address is the first of the device's network, as in the server.
	address := regexp.MustCompile(`Address = (\d+\.\d+\.\d+)\.`).FindStringSubmatch(config)[1]
	script := strings.NewReplacer(
		"/etc/wireguard", etc,
		"/etc/resolv.conf", filepath.Join(root, "resolv"),
		"/run/systemd/resolve/resolv.conf", filepath.Join(root, "no-resolved"),
		"/opt/NovusGate", filepath.Join(root, "hub.d"),
	).Replace(installScript(config, "http://"+address+".1:8080/api/v1/nodes/n/checkin", strings.Repeat("a", 64), pool))
	if h.hub {
		if err := os.Mkdir(filepath.Join(root, "hub.d"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(root, "join.sh")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, append([]string{file}, args...)...)
	cmd.Env = []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "ROOT=" + root, "BROKEN=" + broken, "TMPDIR=" + root}
	if h.client != "" {
		cmd.Env = append(cmd.Env, "SSH_CONNECTION="+h.client+" 50022 10.0.0.4 22")
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	res := joinResult{out: out.String()}
	if exit, ok := err.(*exec.ExitError); ok {
		res.code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
	res.conf, res.calls = read(filepath.Join(etc, "wg0.conf")), read(filepath.Join(root, "calls"))
	copies, _ := filepath.Glob(filepath.Join(etc, "wg0.conf.before-*"))
	for _, c := range copies {
		res.copies = append(res.copies, read(c))
	}
	return res
}

const (
	newPool = "100.64.0.0/10"
	oldPool = "10.0.0.0/8"
	hubAt   = "198.51.100.10:51821"
)

func TestInstallScriptChecksTheServersNetwork(t *testing.T) {
	inNew := deviceConfig("NEW=", "100.74.0.3", hubAt, newPool)
	inOld := deviceConfig("NEW=", "10.10.0.3", hubAt, oldPool)
	const eth0 = "2: eth0    inet 203.0.113.9/24 brd 203.0.113.255 scope global eth0\n"
	const azureAddr = "2: eth0    inet 10.0.0.4/24 metric 100 brd 10.0.0.255 scope global eth0\n"
	for name, c := range map[string]struct {
		host   joinHost
		config string
		pool   string
		code   int
		says   []string
		silent []string
	}{
		"a server with nothing but the internet": {joinHost{routes: publicRoutes, addr: eth0}, inNew, newPool, 0,
			[]string{"Installation complete"}, []string{"STOPPED", "although"}},
		"Azure, old pool": {joinHost{routes: azureRoutes, addr: azureAddr}, inOld, oldPool, 41,
			[]string{"10.0.0.4/24 (eth0) is inside 10.0.0.0/8", "for example 100.64.0.0/10", "VPN address pool", "--ignore-routes"}, nil},
		"Azure, pool of new installations": {joinHost{routes: azureRoutes, addr: azureAddr}, inNew, newPool, 0, nil, []string{"STOPPED"}},
		"Google Cloud: a /32 and a route to the gateway": {joinHost{addr: "2: ens4    inet 10.128.0.5/32 scope global ens4\n",
			routes: "default via 10.128.0.1 dev ens4 proto dhcp\n10.128.0.1 dev ens4 proto dhcp scope link\n"}, inOld, oldPool, 41,
			[]string{"10.128.0.5/32 (ens4)"}, nil},
		"Hetzner: the private network has routes of its own": {joinHost{addr: eth0,
			routes: publicRoutes + "10.0.0.0/16 via 10.0.0.1 dev enp7s0\n10.0.0.1 dev enp7s0 scope link\n"}, inOld, oldPool, 0, nil, []string{"STOPPED"}},
		"Hetzner's gateway in the pool is not a network": {joinHost{addr: eth0,
			routes: "default via 172.31.1.1 dev eth0\n172.31.1.1 dev eth0 scope link\n"},
			deviceConfig("NEW=", "172.26.0.3", hubAt, "172.16.0.0/12"), "172.16.0.0/12", 0, nil, []string{"STOPPED"}},
		"the pool is the server's own network": {joinHost{addr: eth0, routes: publicRoutes + "10.0.0.0/8 via 10.0.0.1 dev enp7s0\n"}, inOld, oldPool, 42,
			[]string{"10.0.0.0/8 is also this server's own network (enp7s0)"}, []string{"--ignore-routes"}},
		"the server's own network holds the VPN network": {joinHost{addr: eth0, routes: publicRoutes + "10.0.0.0/12 via 10.0.0.1 dev enp7s0\n"}, inOld, oldPool, 42,
			[]string{"10.10.0.1 is inside this server's own network 10.0.0.0/12"}, []string{"--ignore-routes"}},
		"a rule names the range Docker uses here": {joinHost{addr: eth0, routes: publicRoutes + dockerRoute},
			deviceConfig("NEW=", "100.74.0.3", hubAt, newPool+", 172.17.0.0/16"), newPool, 42,
			[]string{"172.17.0.0/16 is also this server's own network (docker0)", "address range in a VPN rule"}, []string{"address pool of the VPN"}},
		"a rule names a part of the server's own network": {joinHost{addr: eth0, routes: publicRoutes},
			deviceConfig("NEW=", "100.74.0.3", hubAt, newPool+", 203.0.113.128/25"), newPool, 41,
			[]string{"203.0.113.128/25 is a part of this server's own network 203.0.113.0/24 (eth0)"}, nil},
		"a rule names one computer of the server's own network": {joinHost{addr: eth0, routes: publicRoutes},
			deviceConfig("NEW=", "100.74.0.3", hubAt, newPool+", 203.0.113.77"), newPool, 41, []string{"203.0.113.77/32 is a part"}, nil},
		"SSH from an address in the pool": {joinHost{addr: eth0, routes: publicRoutes, client: "10.20.0.7"}, inOld, oldPool, 41,
			[]string{"SSH from 10.20.0.7"}, nil},
		"SSH through the VPN of today": {joinHost{addr: eth0, routes: publicRoutes, client: "10.20.0.7", via: map[string]string{"10.20.0.7": "wg0"}},
			inOld, oldPool, 0, nil, []string{"STOPPED"}},
		"names are asked at an address in the pool": {joinHost{addr: eth0, routes: publicRoutes, resolv: "nameserver 127.0.0.53\nnameserver 10.1.1.1\n"},
			inOld, oldPool, 41, []string{"asks 10.1.1.1 for names"}, []string{"127.0.0.53"}},
		"the VPN brings its own name server": {joinHost{addr: eth0, routes: publicRoutes, resolv: "nameserver 10.1.1.1\n"},
			strings.Replace(inOld, "\n\n[Peer]", "\nDNS = 10.10.0.1\n\n[Peer]", 1), oldPool, 0, nil, []string{"STOPPED"}},
		"full tunnel, SSH from the internet": {joinHost{addr: eth0, routes: publicRoutes, client: "192.0.2.77"},
			deviceConfig("NEW=", "100.74.0.3", hubAt, "0.0.0.0/0"), newPool, 41, []string{"SSH from 192.0.2.77", "VPN (split)"}, []string{"address pool of the VPN"}},
		"full tunnel, SSH from the same network": {joinHost{addr: eth0, routes: publicRoutes, client: "203.0.113.50"},
			deviceConfig("NEW=", "100.74.0.3", hubAt, "0.0.0.0/0"), newPool, 0, nil, []string{"STOPPED"}},
		"the VPN server's name leads into the pool": {joinHost{addr: eth0, routes: publicRoutes},
			deviceConfig("NEW=", "10.10.0.3", "inside.example.com:51821", oldPool), oldPool, 42, []string{"10.5.5.5, is inside 10.0.0.0/8"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := runJoin(t, c.host, c.config, c.pool)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d\n%s", r.code, c.code, r.out)
			}
			for _, s := range c.says {
				if !strings.Contains(r.out, s) {
					t.Errorf("the output lacks %q:\n%s", s, r.out)
				}
			}
			for _, s := range append(c.silent, "NEW=") {
				if strings.Contains(r.out, s) {
					t.Errorf("the output has %q:\n%s", s, r.out)
				}
			}
			if c.code == 0 {
				if strings.TrimSpace(r.conf) != strings.TrimSpace(c.config) || !strings.Contains(r.calls, "systemctl restart wg-quick@wg0") {
					t.Errorf("not joined: calls\n%s\nconfig\n%s", r.calls, r.conf)
				}
				return
			}
			if r.calls != "" || r.conf != "" {
				t.Errorf("it stopped but changed the server: calls\n%s\nconfig\n%s", r.calls, r.conf)
			}
			if c.code != 41 {
				if r := runJoin(t, c.host, c.config, c.pool, "--replace", "--ignore-routes"); r.code != 42 || r.calls != "" {
					t.Errorf("what cannot work is not forced: exit %d, calls\n%s", r.code, r.calls)
				}
				return
			}
			if r := runJoin(t, c.host, c.config, c.pool, "--ignore-routes"); r.code != 0 || !strings.Contains(r.out, "Going on, because of --ignore-routes") {
				t.Errorf("--ignore-routes: exit %d\n%s", r.code, r.out)
			}
		})
	}
}

func TestInstallScriptKeepsAnotherConnection(t *testing.T) {
	host := joinHost{routes: publicRoutes, addr: "2: eth0    inet 203.0.113.9/24 scope global eth0\n"}
	config := deviceConfig("NEW=", "100.74.0.3", hubAt, newPool)
	with := func(existing string) joinHost { h := host; h.existing = existing; return h }
	other := deviceConfig("OLDSECRET=", "10.66.0.9/24", "vpn.other.example:51820", "10.66.0.0/24")
	sameHub := deviceConfig("OLDSECRET=", "10.20.0.9", "198.51.100.10:51825", oldPool)

	for name, c := range map[string]struct {
		existing string
		says     []string
		silent   string
	}{
		"another VPN":                  {other, []string{"address 10.66.0.9/24", "VPN server vpn.other.example:51820", "last contact 2 minutes ago", "--replace"}, "Firewall > VPN rules"},
		"another device of this VPN":   {sameHub, []string{"address 10.20.0.9", "Firewall > VPN rules", "--replace"}, ""},
		"a VPN server of another kind": {"[Interface]\nPrivateKey = OLDSECRET=\nAddress = 10.9.0.1/24\nListenPort = 51820\n", []string{"VPN server none"}, "Firewall > VPN rules"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runJoin(t, with(c.existing), config, newPool)
			if r.code != 40 || r.conf != c.existing || r.calls != "" || len(r.copies) != 0 {
				t.Fatalf("exit %d, calls %q, %d copies, config\n%s\noutput\n%s", r.code, r.calls, len(r.copies), r.conf, r.out)
			}
			for _, s := range c.says {
				if !strings.Contains(r.out, s) {
					t.Errorf("the output lacks %q:\n%s", s, r.out)
				}
			}
			if strings.Contains(r.out, "SECRET") || c.silent != "" && strings.Contains(r.out, c.silent) {
				t.Errorf("the output says too much:\n%s", r.out)
			}
			r = runJoin(t, with(c.existing), config, newPool, "--replace")
			if r.code != 0 || strings.TrimSpace(r.conf) != strings.TrimSpace(config) || len(r.copies) != 1 || r.copies[0] != c.existing {
				t.Fatalf("--replace: exit %d, copies %q, config\n%s\noutput\n%s", r.code, r.copies, r.conf, r.out)
			}
			if stop, start := strings.Index(r.calls, "systemctl stop"), strings.Index(r.calls, "systemctl restart"); stop < 0 || start < stop {
				t.Errorf("the old connection is not stopped first:\n%s", r.calls)
			}
		})
	}

	// The same device gets its configuration again (another pool, a new key):
	// nothing to ask, no copy to keep.
	for name, existing := range map[string]string{
		"same key":                 deviceConfig("NEW=", "100.74.0.3", hubAt, oldPool),
		"new key, same address":    deviceConfig("OLDSECRET=", "100.74.0.3/32", "vpn.example.com:51821", newPool),
		"new key, written by hand": strings.ToLower("[Interface]\nPRIVATEKEY=oldsecret= # laptop\nADDRESS=100.74.0.3/24\n[Peer]\n") + "publickey=HUBKEY=\n",
	} {
		if r := runJoin(t, with(existing), config, newPool); r.code != 0 || len(r.copies) != 0 || strings.TrimSpace(r.conf) != strings.TrimSpace(config) {
			t.Errorf("%s: exit %d, %d copies\n%s", name, r.code, len(r.copies), r.out)
		}
	}

	// Two reasons to stop are said at once; each has its own option.
	azure := joinHost{routes: azureRoutes, addr: "2: eth0    inet 10.0.0.4/24 scope global eth0\n", existing: other, client: "10.66.0.2",
		via: map[string]string{"10.66.0.2": "wg0"}}
	inOld := deviceConfig("NEW=", "10.10.0.3", hubAt, oldPool)
	r := runJoin(t, azure, inOld, oldPool)
	if r.code != 40 || !strings.Contains(r.out, "10.66.0.9/24") || !strings.Contains(r.out, "10.0.0.4/24") || !strings.Contains(r.out, "connected to this server through it") {
		t.Errorf("both reasons: exit %d\n%s", r.code, r.out)
	}
	if r := runJoin(t, azure, inOld, oldPool, "--replace"); r.code != 41 || r.conf != other || r.calls != "" {
		t.Errorf("--replace does not answer the other question: exit %d\n%s", r.code, r.out)
	}
	if r := runJoin(t, azure, inOld, oldPool, "--replace", "--ignore-routes"); r.code != 0 {
		t.Errorf("both options: exit %d\n%s", r.code, r.out)
	}
}

func TestInstallScriptPutsTheOldConnectionBack(t *testing.T) {
	host := joinHost{routes: publicRoutes, addr: "2: eth0    inet 203.0.113.9/24 scope global eth0\n", broken: true}
	config := deviceConfig("NEW=", "100.74.0.3", hubAt, newPool)
	r := runJoin(t, host, config, newPool)
	if r.code != 1 || !strings.Contains(r.out, "WireGuard did not start") || !strings.Contains(r.out, "RTNETLINK answers: File exists") || strings.Contains(r.calls, "curl") {
		t.Errorf("first installation: exit %d, calls\n%s\n%s", r.code, r.calls, r.out)
	}
	host.existing = deviceConfig("OLDSECRET=", "100.74.0.3", hubAt, newPool)
	r = runJoin(t, host, config, newPool)
	if r.code != 1 || r.conf != host.existing || !strings.Contains(r.out, "had before runs again") || strings.Count(r.calls, "systemctl restart") != 2 {
		t.Errorf("exit %d, calls\n%s\nconfig\n%s\n%s", r.code, r.calls, r.conf, r.out)
	}
}

func TestInstallScriptRefusals(t *testing.T) {
	host := joinHost{routes: publicRoutes, addr: "2: eth0    inet 203.0.113.9/24 scope global eth0\n"}
	config := deviceConfig("NEW=", "100.74.0.3", hubAt, newPool)
	link, hub, user := host, host, host
	link.link, hub.hub, user.notRoot = true, true, true
	for name, c := range map[string]struct {
		host joinHost
		args []string
		code int
		says string
	}{
		"wg0 of another program": {link, []string{"--replace"}, 42, "another program made it"},
		"the hub itself":         {hub, []string{"--replace"}, 42, "runs NovusGate itself"},
		"not root":               {user, nil, 1, "as root"},
		"a mistyped option":      {host, []string{"--replce"}, 2, "Unknown option --replce"},
	} {
		if r := runJoin(t, c.host, config, newPool, c.args...); r.code != c.code || r.calls != "" || r.conf != "" || !strings.Contains(r.out, c.says) {
			t.Errorf("%s: exit %d, want %d; calls %q\n%s", name, r.code, c.code, r.calls, r.out)
		}
	}
}
