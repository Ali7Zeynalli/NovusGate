package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/hostadmin"
	"github.com/novusgate/novusgate/internal/shared/models"
)

// healthStand is a watcher over values the test sets; minute moves the
// clock and checks once, like the real loop.
type healthStand struct {
	t        *testing.T
	settings models.NotificationSettings
	now      time.Time
	hubs     []Hub
	hubErr   error
	webErr   error
	disks    []hostadmin.Disk
	diskErr  error
	memory   int
	cpu      int
	busy     uint64
	total    uint64
	updates  hostadmin.Updates
	asked    int
	sent     *fakeSender
	w        *HealthWatcher
	seen     int
}

func newHealthStand(t *testing.T) *healthStand {
	h := &healthStand{t: t, now: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC), sent: &fakeSender{}, memory: 40, cpu: 5, total: 1000,
		hubs:  []Hub{{NetworkID: "a", Network: "Office", Interface: "wg1", Up: true}, {NetworkID: "b", Network: "Home", Interface: "wg2", Up: true}},
		disks: []hostadmin.Disk{{Mount: "/", Free: 50 << 30, Percent: 40}}, updates: hostadmin.Updates{Known: true},
		settings: models.NotificationSettings{Enabled: true, ChatID: "42", DiskFull: true, MemoryHigh: true, CPUHigh: true,
			RebootRequired: true, SecurityUpdates: true, WireGuardDown: true, WebDown: true, DiskThreshold: 85, MemoryThreshold: 90, CPUThreshold: 90}}
	n := &Notifier{
		Settings: func(context.Context) (models.NotificationSettings, models.NotificationSecrets, error) {
			return h.settings, models.NotificationSecrets{BotToken: "T"}, nil
		},
		Channels: map[string]Sender{ChannelTelegram: h.sent}, Host: "vpn1",
		Now: func() time.Time { return h.now }, Repeat: 30 * time.Minute,
	}
	h.w = &HealthWatcher{Notifier: n, Now: n.Now,
		Hubs:   func(context.Context) ([]Hub, error) { return h.hubs, h.hubErr },
		Panel:  func(context.Context) error { return h.webErr },
		Disks:  func() ([]hostadmin.Disk, error) { return h.disks, h.diskErr },
		Memory: func() (int, error) { return h.memory, nil },
		CPU: func() (uint64, uint64, error) {
			h.busy += uint64(h.cpu)
			h.total += 100
			return h.busy, h.total, nil
		},
		Updates: func() (hostadmin.Updates, error) { h.asked++; return h.updates, nil },
	}
	return h
}

func (h *healthStand) minutes(n int) {
	for i := 0; i < n; i++ {
		h.now = h.now.Add(time.Minute)
		h.w.RunOnce(context.Background())
	}
}

// expect checks the messages since the last call, in order.
func (h *healthStand) expect(parts ...string) {
	h.t.Helper()
	all := h.sent.messages()
	got := all[h.seen:]
	h.seen = len(all)
	if len(got) != len(parts) {
		h.t.Fatalf("messages = %q, want %d: %q", got, len(parts), parts)
	}
	for i, p := range parts {
		if !strings.Contains(got[i], p) || !strings.Contains(got[i], "server vpn1") {
			h.t.Fatalf("message %d = %q, want %q", i, got[i], p)
		}
	}
}

func TestHealthyServerIsSilent(t *testing.T) {
	h := newHealthStand(t)
	h.minutes(200)
	h.expect()
}

func TestWireGuardThatDoesNotRunIsReported(t *testing.T) {
	h := newHealthStand(t)
	h.hubs[0].Up = false
	h.minutes(1)
	h.hubs[0].Up = true
	h.minutes(1)
	h.expect() // the control plane started it again in time

	h.hubs[0].Up, h.hubs[0].Reason = false, "systemctl start wg-quick@wg1 failed:\n  no route"
	h.minutes(2)
	h.expect("⚠️ NovusGate: server vpn1: WireGuard of network Office (wg1) does not run, its devices have no VPN: systemctl start wg-quick@wg1 failed: no route")
	h.minutes(60)
	h.expect()
	h.hubErr = errors.New("db down") // not known is not "fine again"
	h.minutes(5)
	h.expect()
	h.hubErr = nil
	h.hubs[0].Up = true
	h.minutes(3)
	h.expect("✅ NovusGate: server vpn1: WireGuard of network Office (wg1) runs again")

	h.hubs[0].Up = false
	h.minutes(2)
	h.expect("network Office (wg1) does not run") // again, minutes later
	h.hubs[0].Up = true
	h.minutes(2)
	h.expect("network Office (wg1) runs again")

	h.hubs[1].Up, h.hubs[1].Reason = false, strings.Repeat("ə", 5000)
	h.minutes(2)
	h.expect("network Home (wg2) does not run")
	if all := h.sent.messages(); len(all[len(all)-1]) > 1000 {
		t.Fatalf("a whole journal was sent: %d bytes", len(all[len(all)-1]))
	}
	h.hubs = h.hubs[:1] // the network was deleted
	h.minutes(3)
	h.expect()
	if len(h.w.conditions) == 0 || h.w.conditions["wireguard_down|b"] != nil {
		t.Fatalf("deleted network remembered: %v", h.w.conditions)
	}

	h.settings.WireGuardDown = false
	h.hubs[0].Up = false
	h.minutes(5)
	h.expect()
}

func TestDiskIsReportedOnceAndWhenItIsFine(t *testing.T) {
	h := newHealthStand(t)
	h.disks = []hostadmin.Disk{{Mount: "/", Free: 3 << 30, Percent: 91}, {Mount: "/data", Free: 200 << 20, Percent: 86}}
	h.minutes(1)
	h.expect("⚠️ NovusGate: server vpn1: disk / is 91% full, 3.0 GB free", "disk /data is 86% full, 200 MB free")
	h.minutes(120)
	h.expect()
	h.disks[0].Percent, h.disks[1].Percent = 82, 86 // just under the limit: not fine yet
	h.minutes(5)
	h.expect()
	h.disks[0].Percent = 80
	h.minutes(5)
	h.expect("✅ NovusGate: server vpn1: disk / is back to 80%")
	h.disks[0].Percent = 95
	h.minutes(1)
	h.expect("disk / is 95% full") // full again, long after the first message
	h.minutes(24 * 60)             // both last: one reminder each
	h.expect("disk /data is 86% full", "disk / is 95% full")
}

func TestWebPanelThatDoesNotAnswerIsReported(t *testing.T) {
	h := newHealthStand(t)
	h.webErr = errors.New("connection refused")
	h.minutes(2)
	h.webErr = nil
	h.minutes(1)
	h.expect() // Docker started it again, or it was updated

	h.webErr = errors.New("it answered 500")
	h.minutes(3)
	h.expect("⚠️ NovusGate: server vpn1: the web panel does not work (it answered 500). The VPN goes on")
	h.minutes(60)
	h.expect()
	h.webErr = nil
	h.minutes(2)
	h.expect() // not sure yet
	h.webErr = errors.New("connection refused")
	h.minutes(1)
	h.webErr = nil
	h.minutes(2)
	h.expect() // one look failed: it does not run steadily
	h.minutes(1)
	h.expect("✅ NovusGate: server vpn1: the web panel works again")

	// Down again a few minutes later is a new outage, not a repeat.
	for i := 0; i < 3; i++ {
		h.webErr = errors.New("connection refused")
		h.minutes(3)
		h.expect("the web panel does not work (connection refused)")
		h.webErr = nil
		h.minutes(3)
		h.expect("the web panel works again")
	}

	h.settings.WebDown = false
	h.webErr = errors.New("connection refused")
	h.minutes(10)
	h.expect()
}

// The reason as systemd gives it: the cause is told, a key is not.
func TestBriefReason(t *testing.T) {
	got := brief("systemctl start wg-quick@wg1 failed: Job for wg-quick@wg1.service failed because the control process exited with error code.\n" +
		"See \"systemctl status wg-quick@wg1.service\" and \"journalctl -xeu wg-quick@wg1.service\" for details. " +
		"Key is not the correct length or format: `" + strings.Repeat("aB3+", 11) + "='\nConfiguration parsing error")
	want := "systemctl start wg-quick@wg1 failed: Key is not the correct length or format: `[key]' Configuration parsing error"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// A disk that was taken out and comes back full is a new problem.
func TestUnmountedDiskIsForgotten(t *testing.T) {
	h := newHealthStand(t)
	full := []hostadmin.Disk{{Mount: "/data", Free: 1 << 30, Percent: 95}}
	h.disks = full
	h.minutes(1)
	h.expect("disk /data is 95% full")
	h.disks = nil
	h.minutes(60)
	h.disks = full
	h.minutes(1)
	h.expect("disk /data is 95% full")
}

// A value that jumps around the limit is not a message each time.
func TestFlappingDiskIsQuiet(t *testing.T) {
	h := newHealthStand(t)
	for i := 0; i < 28; i++ {
		h.disks[0].Percent = 70 + 20*(i%2)
		h.minutes(1)
	}
	h.expect("is 90% full", "is back to 70%")
}

func TestInodesCount(t *testing.T) {
	h := newHealthStand(t)
	h.disks[0].InodePercent = 97
	h.minutes(1)
	h.expect("disk / holds 97% of the files it can hold")
}

func TestMemoryAndCPUMustLast(t *testing.T) {
	h := newHealthStand(t)
	h.memory = 95
	h.minutes(4)
	h.memory = 50
	h.minutes(1)
	h.memory = 95
	h.minutes(4)
	h.expect() // never five minutes in a row
	h.minutes(1)
	h.expect("memory use has been at 90% or more for 5 minutes (now 95%)")
	h.memory = 60
	h.minutes(1)
	h.expect("memory use is back to 60%")

	h.cpu = 97
	h.minutes(9)
	h.expect()
	h.minutes(1)
	h.expect("CPU use has been at 90% or more for 10 minutes (now 97%)")
	h.cpu = 10
	h.minutes(1)
	h.expect("CPU use is back to 10%")
}

func TestRebootAndUpdates(t *testing.T) {
	h := newHealthStand(t)
	h.updates = hostadmin.Updates{Known: true, Security: 7, Reboot: true}
	h.minutes(1)
	h.expect("waits for a reboot")
	h.minutes(47 * 60)
	h.expect() // automatic updates may still install them
	h.minutes(60)
	h.expect("7 security updates have not been installed for 2 days")
	if h.asked > 50 {
		t.Fatalf("apt was asked %d times in 48 hours", h.asked)
	}
	h.updates = hostadmin.Updates{Known: true}
	h.minutes(60)
	h.updates.Security = 2 // new ones: the two days start again
	h.minutes(24 * 60)
	h.expect()
}

func TestUpdatesThatCannotBeReadAreNotNews(t *testing.T) {
	h := newHealthStand(t)
	h.updates = hostadmin.Updates{}
	h.minutes(72 * 60)
	h.expect()
}

// A message no channel took is tried again until one does.
func TestHealthRetriesUntilDelivered(t *testing.T) {
	h := newHealthStand(t)
	h.disks[0].Percent = 91
	h.sent.fail(errors.New("down"))
	h.minutes(5)
	h.expect()
	h.sent.fail(nil)
	h.minutes(5)
	h.expect("is 91% full")
	h.sent.fail(errors.New("down"))
	h.disks[0].Percent = 50
	h.minutes(5)
	h.sent.fail(nil)
	h.minutes(1)
	h.expect("is back to 50%")
}

// Nothing is asked while every channel is off; a problem that is there when
// a channel is switched on is reported.
func TestHealthFollowsTheSwitches(t *testing.T) {
	h := newHealthStand(t)
	h.settings.Enabled = false
	h.disks[0].Percent, h.updates.Reboot = 91, true
	h.minutes(30)
	if h.asked != 0 || h.total != 1000 {
		t.Fatal("the server was read although nothing is sent")
	}
	h.settings.Enabled = true
	h.minutes(1)
	h.expect("is 91% full", "waits for a reboot")

	h.settings.DiskFull = false
	h.disks[0].Percent = 50
	h.minutes(60)
	h.settings.DiskFull = true
	h.minutes(1)
	h.expect() // it was solved while nobody wanted to know

	h.disks[0].Percent = 80
	h.minutes(1)
	h.expect()
	h.settings.DiskThreshold = 75 // a new limit counts at once
	h.minutes(1)
	h.expect("is 80% full")
}

func TestUnreadableDisksAndGoneDisks(t *testing.T) {
	h := newHealthStand(t)
	h.disks = append(h.disks, hostadmin.Disk{Mount: "/mnt/usb", Percent: 99})
	h.minutes(1)
	h.expect("/mnt/usb is 99% full")
	h.diskErr = errors.New("df: timeout")
	h.minutes(3)
	h.diskErr = nil
	h.disks = h.disks[:1]
	h.minutes(3)
	h.expect() // unplugged is not "fine again"
}

func TestParseMemoryAndCPU(t *testing.T) {
	if p, err := parseMemory("MemTotal:       8000 kB\nMemFree:         100 kB\nMemAvailable:   2000 kB\n"); err != nil || p != 75 {
		t.Fatalf("memory = %d %v", p, err)
	}
	if _, err := parseMemory("MemTotal: 8000 kB\n"); err == nil {
		t.Fatal("no MemAvailable: unknown, not 100%")
	}
	//                             user nice sys idle iowait irq softirq steal guest guest_nice
	busy, total, err := parseCPU("cpu  10 1 5 100 20 2 3 4 7 8\ncpu0 1 1 1 1 1 1 1 1 1 1\n")
	if err != nil || busy != 25 || total != 145 {
		t.Fatalf("cpu = %d/%d %v", busy, total, err)
	}
	if _, _, err := parseCPU("intr 1 2 3 4 5 6"); err == nil {
		t.Fatal("not a cpu line")
	}
}

// On Linux the real files are readable (the tests run in a container).
func TestReadsTheRealFiles(t *testing.T) {
	if p, err := MemoryUse(); err != nil || p <= 0 || p > 100 {
		t.Errorf("memory = %d %v", p, err)
	}
	if busy, total, err := CPUCounters(); err != nil || busy == 0 || total <= busy {
		t.Errorf("cpu = %d/%d %v", busy, total, err)
	}
}
