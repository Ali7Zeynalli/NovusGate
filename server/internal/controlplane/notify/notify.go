// Package notify sends notifications (P8): nodes going offline or expiring,
// Fail2Ban bans, firewall changes, traffic quotas and the state of the
// server itself. Channels: Telegram, email and a webhook.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/novusgate/novusgate/internal/shared/models"
)

// Kind is an event type; each one has its own switch in the settings.
type Kind string

const (
	NodeOffline    Kind = "node_offline"
	NodeExpired    Kind = "node_expired"
	Fail2BanBan    Kind = "fail2ban_ban"
	FirewallChange Kind = "firewall_change"
	// QuotaExceeded: a node used 80% or all of its traffic quota (P9c).
	QuotaExceeded Kind = "quota_exceeded"
	// The server itself (HealthWatcher).
	DiskFull        Kind = "disk_full"
	MemoryHigh      Kind = "memory_high"
	CPUHigh         Kind = "cpu_high"
	RebootRequired  Kind = "reboot_required"
	SecurityUpdates Kind = "security_updates"
	// WireGuardDown: the VPN interface of a network does not run.
	WireGuardDown Kind = "wireguard_down"
	// WebDown: the web panel does not answer.
	WebDown Kind = "web_down"
	// Test is the message behind "Send test message".
	Test Kind = "test"
)

// Event is one notification. Events with the same Kind and Key within
// Notifier.Repeat are sent once.
type Event struct {
	Kind Kind
	Key  string
	Text string
}

// Message is an event on its way to a channel.
type Message struct {
	Kind Kind
	Text string
	Host string // the server's name
	Time time.Time
}

// The channels, as the API names them.
const (
	ChannelTelegram = "telegram"
	ChannelEmail    = "email"
	ChannelWebhook  = "webhook"
	// ChannelHeartbeat carries no messages (Heartbeat); it is here for its
	// test and its status.
	ChannelHeartbeat = "heartbeat"
)

// ChannelNames lists the channels for messages in the order the panel shows
// them.
var ChannelNames = []string{ChannelTelegram, ChannelEmail, ChannelWebhook}

// Target is where a message goes: the settings with their opened secrets.
type Target struct {
	models.NotificationSettings
	Secrets models.NotificationSecrets
}

// Sender delivers a message through one channel. Its error is shown in the
// panel, so it must not contain a secret.
type Sender interface {
	Send(ctx context.Context, t Target, m Message) error
}

// Complete reports whether a channel has everything it needs to send.
func (t Target) Complete(channel string) bool {
	switch channel {
	case ChannelTelegram:
		return t.ChatID != "" && t.Secrets.BotToken != ""
	case ChannelEmail:
		return t.SMTPHost != "" && t.EmailFrom != "" && len(t.EmailTo) > 0 &&
			(t.SMTPUsername == "" || t.Secrets.SMTPPassword != "")
	case ChannelWebhook:
		return t.Secrets.WebhookURL != ""
	case ChannelHeartbeat:
		return t.Secrets.HeartbeatURL != ""
	}
	return false
}

func (t Target) on(channel string) bool {
	switch channel {
	case ChannelTelegram:
		return t.Enabled
	case ChannelEmail:
		return t.EmailEnabled
	case ChannelWebhook:
		return t.WebhookEnabled
	}
	return false
}

// Outcome is what became of an event.
type Outcome int

const (
	Off      Outcome = iota // no channel is on, or the event is switched off
	Repeated                // the same event was sent within Repeat
	Failed                  // no channel took it
	Sent                    // at least one channel took it
)

// ChannelStatus is how a channel's last deliveries went, since the control
// plane started.
type ChannelStatus struct {
	Channel     string     `json:"channel"`
	LastSentAt  *time.Time `json:"last_sent_at"`
	LastErrorAt *time.Time `json:"last_error_at"` // null when the last delivery worked
	LastError   string     `json:"last_error"`
}

// Notifier filters events by the current settings, drops repeats and sends
// them. Notify queues an event and never blocks; Run delivers the queue.
type Notifier struct {
	Settings func(ctx context.Context) (models.NotificationSettings, models.NotificationSecrets, error)
	Channels map[string]Sender
	Host     string
	Now      func() time.Time
	Repeat   time.Duration
	Hubs     func(ctx context.Context) ([]Hub, error) // nil: the sign of life does not depend on WireGuard

	once   sync.Once
	queue  chan Event
	mu     sync.Mutex
	last   map[string]time.Time
	status map[string]ChannelStatus
}

// sendTimeout bounds one delivery through one channel. The HTTP server cuts
// an answer after 15 seconds, and a test message is sent while it waits.
const sendTimeout = 12 * time.Second

func (n *Notifier) init() {
	n.once.Do(func() {
		n.queue = make(chan Event, 256)
		n.last = map[string]time.Time{}
		n.status = map[string]ChannelStatus{}
	})
}

// Notify queues an event; when the queue is full the event is dropped.
func (n *Notifier) Notify(e Event) {
	if n == nil {
		return
	}
	n.init()
	select {
	case n.queue <- e:
	default:
		slog.Warn("notification queue full; event dropped", "kind", e.Kind)
	}
}

// Run delivers queued events until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	n.init()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-n.queue:
			n.Deliver(ctx, e)
		}
	}
}

func (n *Notifier) target(ctx context.Context) (Target, error) {
	s, secrets, err := n.Settings(ctx)
	return Target{NotificationSettings: s, Secrets: secrets}, err
}

// channels lists the channels that are on and complete.
func (n *Notifier) channels(t Target) []string {
	var out []string
	for _, name := range ChannelNames {
		if n.Channels[name] != nil && t.on(name) && t.Complete(name) {
			out = append(out, name)
		}
	}
	return out
}

// Deliver sends one event now, through every channel that is on, if the
// settings allow it.
func (n *Notifier) Deliver(ctx context.Context, e Event) Outcome {
	n.init()
	t, err := n.target(ctx)
	if err != nil {
		slog.Warn("notification settings not read", "error", err)
		return Failed
	}
	channels := n.channels(t)
	if len(channels) == 0 || !wanted(t.NotificationSettings, e.Kind) {
		return Off
	}
	key := string(e.Kind) + "|" + e.Key
	now := n.Now()
	n.mu.Lock()
	if prev, ok := n.last[key]; ok && now.Sub(prev) < n.Repeat {
		n.mu.Unlock()
		return Repeated
	}
	for k, at := range n.last { // keys such as firewall changes are used once
		if now.Sub(at) >= n.Repeat {
			delete(n.last, k)
		}
	}
	n.last[key] = now
	n.mu.Unlock()

	// At the same time: a mail server that hangs must not hold Telegram up.
	m := Message{Kind: e.Kind, Text: e.Text, Host: n.Host, Time: now}
	errs := make([]error, len(channels))
	var wg sync.WaitGroup
	for i, name := range channels {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = n.send(ctx, name, t, m)
		}()
	}
	wg.Wait()
	outcome := Failed
	for i, err := range errs {
		if err == nil {
			outcome = Sent
			continue
		}
		slog.Warn("notification not sent", "channel", channels[i], "kind", e.Kind, "error", err)
	}
	if outcome == Sent {
		slog.Info("notification sent", "kind", e.Kind, "text", e.Text)
	}
	if outcome == Failed { // nobody saw it: the same event may be sent again
		n.mu.Lock()
		delete(n.last, key)
		n.mu.Unlock()
	}
	return outcome
}

// send delivers through one channel and remembers how it went.
func (n *Notifier) send(ctx context.Context, channel string, t Target, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	err := n.Channels[channel].Send(ctx, t, m)
	n.record(channel, err)
	return err
}

// record remembers how the last delivery through a channel went.
func (n *Notifier) record(channel string, err error) {
	at := n.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.status[channel]
	if err != nil {
		st.LastErrorAt, st.LastError = &at, err.Error()
	} else {
		st.LastSentAt, st.LastErrorAt, st.LastError = &at, nil, ""
	}
	n.status[channel] = st
}

// SendTest sends a test message through one channel, on or off; it needs a
// complete channel (Target.Complete).
func (n *Notifier) SendTest(ctx context.Context, channel string, t Target) error {
	n.init()
	if n.Channels[channel] == nil {
		return fmt.Errorf("%s: this channel does not exist", channel)
	}
	return n.send(ctx, channel, t, Message{Kind: Test, Host: n.Host, Time: n.Now(),
		Text: "✅ NovusGate: test message. Notifications reach you here."})
}

// Status reports the last deliveries of every channel, the heartbeat last.
func (n *Notifier) Status() []ChannelStatus {
	n.init()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]ChannelStatus, 0, len(ChannelNames)+1)
	for _, name := range append(ChannelNames[:len(ChannelNames):len(ChannelNames)], ChannelHeartbeat) {
		st := n.status[name]
		st.Channel = name
		out = append(out, st)
	}
	return out
}

func wanted(s models.NotificationSettings, k Kind) bool {
	switch k {
	case NodeOffline:
		return s.NodeOffline
	case NodeExpired:
		return s.NodeExpired
	case Fail2BanBan:
		return s.Fail2BanBan
	case FirewallChange:
		return s.FirewallChange
	case QuotaExceeded:
		return s.QuotaExceeded
	case DiskFull:
		return s.DiskFull
	case MemoryHigh:
		return s.MemoryHigh
	case CPUHigh:
		return s.CPUHigh
	case RebootRequired:
		return s.RebootRequired
	case SecurityUpdates:
		return s.SecurityUpdates
	case WireGuardDown:
		return s.WireGuardDown
	case WebDown:
		return s.WebDown
	}
	return false
}
