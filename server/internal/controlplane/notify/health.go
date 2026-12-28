package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/hostadmin"
)

// When the state of the server becomes news.
const (
	memorySamples = 5  // minutes in a row
	cpuSamples    = 10 // a package upgrade or a backup may take a few
	clearBelow    = 5  // percent under the limit before it counts as over
	remindLoad    = 24 * time.Hour
	remindUpdates = 7 * 24 * time.Hour
	updatesEvery  = time.Hour
	// Automatic updates install within a day; only what stays is news.
	updatesGrace = 48 * time.Hour
	// The control plane looks every 30 seconds and starts an interface that
	// is missing; one that is back by the next check is not news.
	hubSamples = 2
	// Docker starts a web panel that crashed again; an update replaces it.
	webSamples = 3
	// The first check waits: a control plane that restarts again and again
	// must not report the same full disk each time.
	healthDelay = 2 * time.Minute
)

// Hub is the WireGuard interface of a network on this server.
type Hub struct {
	NetworkID, Network, Interface string
	Up                            bool
	Reason                        string // why it did not come up, "" when not known
}

// HealthWatcher reports a WireGuard interface that does not run, a web panel
// that does not answer, a disk that fills up, memory and CPU use that stays
// high, a reboot that waits and security updates that are not installed.
// Each is reported once, again after a while if it lasts, and all but the
// last two also when they are fine again.
type HealthWatcher struct {
	Notifier *Notifier
	Hubs     func(ctx context.Context) ([]Hub, error)
	Panel    func(ctx context.Context) error // why the web panel does not answer
	Disks    func() ([]hostadmin.Disk, error)
	Memory   func() (int, error)                    // percent in use
	CPU      func() (busy, total uint64, err error) // counters since boot
	Updates  func() (hostadmin.Updates, error)      // slow: asked every hour
	Now      func() time.Time

	conditions map[string]*condition
	broken     map[string]bool // checks whose failure is already in the log

	cpuBusy, cpuTotal uint64
	updatesAt         time.Time
	updates           hostadmin.Updates
	updatesSince      time.Time
}

// condition is something that is wrong, or was.
type condition struct {
	samples int // checks in a row over the limit
	fine    int // checks in a row without the problem, for an outage
	told    bool
	toldAt  time.Time
}

func (w *HealthWatcher) condition(key string) *condition {
	c := w.conditions[key]
	if c == nil {
		c = &condition{}
		w.conditions[key] = c
	}
	return c
}

// forget drops what is known about an event that is switched off.
func (w *HealthWatcher) forget(kind Kind) {
	for key := range w.conditions {
		if strings.HasPrefix(key, string(kind)+"|") {
			delete(w.conditions, key)
		}
	}
}

// RunOnce checks everything once. While every channel is off nothing is
// read and nothing is remembered: a problem that is there when a channel is
// switched on is reported then.
func (w *HealthWatcher) RunOnce(ctx context.Context) {
	t, err := w.Notifier.target(ctx)
	if err != nil {
		slog.Warn("server watcher: settings not read", "error", err)
		return
	}
	if w.conditions == nil || len(w.Notifier.channels(t)) == 0 {
		w.conditions = map[string]*condition{}
		w.cpuTotal, w.updatesAt, w.updatesSince = 0, time.Time{}, time.Time{}
	}
	if w.broken == nil {
		w.broken = map[string]bool{}
	}
	if len(w.Notifier.channels(t)) == 0 {
		return
	}
	if t.WireGuardDown {
		w.checkHubs(ctx)
	} else {
		w.forget(WireGuardDown)
	}
	if t.WebDown {
		err := w.Panel(ctx)
		w.outage(ctx, WebDown, "", err != nil, webSamples,
			fmt.Sprintf("the web panel does not work (%v). The VPN goes on without it. To start it again, on the server: docker restart novusgate-web", err),
			"the web panel works again")
	} else {
		w.forget(WebDown)
	}
	if t.DiskFull {
		w.checkDisks(ctx, t.DiskThreshold)
	} else {
		w.forget(DiskFull)
	}
	if t.MemoryHigh {
		if used, err := w.Memory(); w.readable("memory", err) {
			w.level(ctx, MemoryHigh, "", used, t.MemoryThreshold, memorySamples,
				fmt.Sprintf("memory use has been at %d%% or more for %d minutes (now %d%%)", t.MemoryThreshold, memorySamples, used),
				fmt.Sprintf("memory use is back to %d%%", used))
		}
	} else {
		w.forget(MemoryHigh)
	}
	if t.CPUHigh {
		w.checkCPU(ctx, t.CPUThreshold)
	} else {
		w.forget(CPUHigh)
		w.cpuTotal = 0
	}
	if !t.RebootRequired {
		w.forget(RebootRequired)
	}
	if !t.SecurityUpdates {
		w.forget(SecurityUpdates)
	}
	if t.RebootRequired || t.SecurityUpdates {
		w.checkUpdates(ctx)
	}
}

func (w *HealthWatcher) checkHubs(ctx context.Context) {
	hubs, err := w.Hubs(ctx)
	if !w.readable("WireGuard", err) {
		return
	}
	names := map[string]bool{}
	for _, h := range hubs {
		names[h.NetworkID] = true
		problem := fmt.Sprintf("WireGuard of network %s (%s) does not run, its devices have no VPN", h.Network, h.Interface)
		if h.Reason != "" {
			problem += ": " + brief(h.Reason)
		}
		w.outage(ctx, WireGuardDown, h.NetworkID, !h.Up, hubSamples, problem,
			fmt.Sprintf("WireGuard of network %s (%s) runs again", h.Network, h.Interface))
	}
	w.keepOnly(WireGuardDown, names) // a deleted network
}

var (
	// What systemctl says about every failure; the journal after it says why.
	systemctlHint = regexp.MustCompile(`Job for \S+ failed because .*? for details\. ?`)
	// wg repeats a key it does not accept.
	keyLike = regexp.MustCompile(`[A-Za-z0-9+/]{40,}=*`)
)

// brief is the start of a reason on one line, fit to leave the server:
// systemd's may be a whole journal.
func brief(reason string) string {
	reason = systemctlHint.ReplaceAllString(strings.Join(strings.Fields(reason), " "), "")
	r := []rune(keyLike.ReplaceAllString(reason, "[key]"))
	if len(r) > 300 {
		return string(r[:300]) + "..."
	}
	return string(r)
}

func (w *HealthWatcher) checkDisks(ctx context.Context, limit int) {
	disks, err := w.Disks()
	if !w.readable("disks", err) {
		return
	}
	mounted := map[string]bool{}
	for _, d := range disks {
		mounted[d.Mount] = true
		problem := fmt.Sprintf("disk %s is %d%% full, %s free", d.Mount, d.Percent, size(d.Free))
		used := d.Percent
		if d.InodePercent > used {
			used = d.InodePercent
			problem = fmt.Sprintf("disk %s holds %d%% of the files it can hold (inodes); new files will fail at 100%%", d.Mount, used)
		}
		w.level(ctx, DiskFull, d.Mount, used, limit, 1, problem, fmt.Sprintf("disk %s is back to %d%%", d.Mount, used))
	}
	w.keepOnly(DiskFull, mounted)
}

// keepOnly drops what is known about things that no longer exist.
func (w *HealthWatcher) keepOnly(kind Kind, names map[string]bool) {
	for key := range w.conditions {
		if name, ok := strings.CutPrefix(key, string(kind)+"|"); ok && !names[name] {
			delete(w.conditions, key)
		}
	}
}

func (w *HealthWatcher) checkCPU(ctx context.Context, limit int) {
	busy, total, err := w.CPU()
	if !w.readable("CPU", err) {
		return
	}
	prevBusy, prevTotal := w.cpuBusy, w.cpuTotal
	w.cpuBusy, w.cpuTotal = busy, total
	if prevTotal == 0 || total <= prevTotal || busy < prevBusy {
		return // the first reading has nothing to compare with
	}
	used := int((busy - prevBusy) * 100 / (total - prevTotal))
	w.level(ctx, CPUHigh, "", used, limit, cpuSamples,
		fmt.Sprintf("CPU use has been at %d%% or more for %d minutes (now %d%%)", limit, cpuSamples, used),
		fmt.Sprintf("CPU use is back to %d%%", used))
}

func (w *HealthWatcher) checkUpdates(ctx context.Context) {
	now := w.Now()
	if w.updatesAt.IsZero() || now.Sub(w.updatesAt) >= updatesEvery {
		w.updatesAt = now // a failure is not repeated every minute
		u, err := w.Updates()
		if !w.readable("updates", err) {
			return
		}
		w.updates = u
	}
	if w.updates.Known && w.updates.Security > 0 {
		if w.updatesSince.IsZero() {
			w.updatesSince = now
		}
	} else if w.updates.Known {
		w.updatesSince = time.Time{}
	}
	w.state(ctx, RebootRequired, w.updates.Reboot, "an installed update waits for a reboot (Server > System)")
	waiting := !w.updatesSince.IsZero() && now.Sub(w.updatesSince) >= updatesGrace
	w.state(ctx, SecurityUpdates, waiting, fmt.Sprintf(
		"%d security updates have not been installed for 2 days (Server > System)", w.updates.Security))
}

// outage handles something that must run: it is down, and runs again, after
// some checks in a row. Every outage is told, also one soon after another
// (the time makes the event new to the Notifier): "runs again" must not be
// the last word while it is down.
func (w *HealthWatcher) outage(ctx context.Context, kind Kind, name string, down bool, samples int, problem, fine string) {
	c := w.condition(string(kind) + "|" + name)
	at := fmt.Sprintf("|%d", w.Now().Unix())
	if down {
		c.fine = 0
		c.samples++
		if c.samples >= samples {
			w.tell(ctx, c, kind, name+at, problem, remindLoad)
		}
		return
	}
	c.samples = 0
	if !c.told {
		return
	}
	c.fine++
	if c.fine < samples {
		return
	}
	switch w.deliver(ctx, kind, name+at+"|ok", "✅", fine) {
	case Sent, Off:
		c.told, c.fine = false, 0
	}
}

// level handles a percentage: over the limit for some checks in a row is a
// problem, clearly under it ends the problem.
func (w *HealthWatcher) level(ctx context.Context, kind Kind, name string, used, limit, samples int, problem, fine string) {
	c := w.condition(string(kind) + "|" + name)
	if used >= limit {
		c.samples++
		if c.samples >= samples {
			w.tell(ctx, c, kind, name, problem, remindLoad)
		}
		return
	}
	c.samples = 0
	if c.told && used <= limit-clearBelow {
		switch w.deliver(ctx, kind, name+"|ok", "✅", fine) {
		case Sent, Off:
			c.told = false
		}
	}
}

// state handles something that is so or not; its end is not news.
func (w *HealthWatcher) state(ctx context.Context, kind Kind, on bool, problem string) {
	c := w.condition(string(kind) + "|")
	if !on {
		c.told = false
		return
	}
	w.tell(ctx, c, kind, "", problem, remindUpdates)
}

// tell reports a problem unless it was told; a message that no channel took
// is tried again at the next check.
func (w *HealthWatcher) tell(ctx context.Context, c *condition, kind Kind, name, problem string, remind time.Duration) {
	now := w.Now()
	if c.told && now.Sub(c.toldAt) < remind {
		return
	}
	if w.deliver(ctx, kind, name+"|problem", "⚠️", problem) == Sent {
		c.told, c.toldAt = true, now
	}
}

func (w *HealthWatcher) deliver(ctx context.Context, kind Kind, key, sign, text string) Outcome {
	return w.Notifier.Deliver(ctx, Event{Kind: kind, Key: key,
		Text: fmt.Sprintf("%s NovusGate: server %s: %s", sign, w.Notifier.Host, text)})
}

// readable logs the first failure of a check, not one per minute.
func (w *HealthWatcher) readable(what string, err error) bool {
	if err != nil && !w.broken[what] {
		slog.Warn("server watcher: not readable", "what", what, "error", err)
	}
	w.broken[what] = err != nil
	return err == nil
}

// Run checks every minute until ctx ends.
func (w *HealthWatcher) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(healthDelay):
	}
	runEvery(ctx, watchInterval, w.RunOnce)
}

func size(b uint64) string {
	const gb = 1 << 30
	if b >= gb {
		return fmt.Sprintf("%.1f GB", float64(b)/gb)
	}
	return fmt.Sprintf("%d MB", b>>20)
}

// MemoryUse reads the memory in use, in percent. Like the panel it counts
// what programs can still get (MemAvailable), not the page cache.
func MemoryUse() (int, error) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	return parseMemory(string(raw))
}

func parseMemory(text string) (int, error) {
	kb := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			kb[strings.TrimSuffix(f[0], ":")], _ = strconv.ParseUint(f[1], 10, 64)
		}
	}
	total, available := kb["MemTotal"], kb["MemAvailable"]
	if total == 0 || available == 0 || available > total {
		return 0, errors.New("unexpected /proc/meminfo")
	}
	return int((total - available) * 100 / total), nil
}

// CPUCounters reads how long the CPUs were busy, and in total, since boot.
func CPUCounters() (busy, total uint64, err error) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, err
	}
	return parseCPU(string(raw))
}

// parseCPU reads "cpu user nice system idle iowait irq softirq steal ...".
// Guest time is already in user; waiting for a disk is not work.
func parseCPU(text string) (busy, total uint64, err error) {
	line, _, _ := strings.Cut(text, "\n")
	f := strings.Fields(line)
	if len(f) < 6 || f[0] != "cpu" {
		return 0, 0, errors.New("unexpected /proc/stat")
	}
	for i, v := range f[1:] {
		if i == 8 {
			break
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, 0, errors.New("unexpected /proc/stat")
		}
		total += n
		if i != 3 && i != 4 {
			busy += n
		}
	}
	return busy, total, nil
}
