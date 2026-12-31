package wireguard

import "testing"

// The texts are from real wg-quick@ units on Debian 12, Ubuntu 22.04 and
// 24.04.
func TestCause(t *testing.T) {
	const hint = "Job for wg-quick@wg7.service failed because the control process exited with error code.\n" +
		"See \"systemctl status wg-quick@wg7.service\" and \"journalctl -xeu wg-quick@wg7.service\" for details."
	const end = "\nwg-quick@wg7.service: Main process exited, code=exited, status=1/FAILURE\n" +
		"wg-quick@wg7.service: Failed with result 'exit-code'.\nFailed to start wg-quick@wg7.service - WireGuard via wg-quick(8) for wg7."
	const undo = "\n[#] ip link delete dev wg7" + end
	const steps = "[#] ip -4 address add 10.77.0.1/24 dev wg7\n[#] ip link set mtu 1420 up dev wg7\n" +
		"[#] iptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o eth0 -j MASQUERADE\n[#] iptables -A INPUT -p udp --dport 51907 -j ACCEPT\n"
	const noFile = "wg-quick: `/etc/wireguard/wg7.conf' does not exist"
	for name, c := range map[string]struct{ said, journal, want string }{
		"steps before it": {hint, steps + "[#] nosuchcommand\n/usr/bin/wg-quick: line 295: nosuchcommand: command not found" + undo,
			"[#] nosuchcommand\n/usr/bin/wg-quick: line 295: nosuchcommand: command not found"},
		"a command that says nothing": {hint, steps + "[#] false" + undo, "[#] false"},
		"an earlier try": {hint, "[#] ip link set mtu 1420 up dev wg7\nRTNETLINK answers: Address already in use" + undo +
			"\nStarting WireGuard via wg-quick(8) for wg7...\n" + noFile + end, noFile},
		"killed": {hint, "wg-quick@wg7.service: Main process exited, code=killed, status=9/KILL\nwg-quick@wg7.service: Failed with result 'signal'.",
			"wg-quick@wg7.service: Main process exited, code=killed, status=9/KILL\nwg-quick@wg7.service: Failed with result 'signal'."},
		"no journal":             {hint, "(journal not readable: exit status 1)", "(journal not readable: exit status 1)"},
		"no cause":               {hint, "Failed to start wg-quick@wg7.service.", hint + "\nFailed to start wg-quick@wg7.service."},
		"systemctl says another": {"Unit wg-quick@wg7.service not found.", "-- No entries --", "Unit wg-quick@wg7.service not found.\n-- No entries --"},
	} {
		if got := cause(c.said, c.journal); got != c.want {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, c.want)
		}
	}
}
