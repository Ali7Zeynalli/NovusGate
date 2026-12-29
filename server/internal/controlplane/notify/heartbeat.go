package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// Heartbeat asks for the address an outside monitor (Healthchecks.io, Uptime
// Kuma "push") gave the user. It is no channel for messages: the monitor
// itself tells the user when the sign of life stops coming.
type Heartbeat struct {
	loopback bool // tests listen on 127.0.0.1
}

// Send gives one sign of life. Nothing about the server is in the request.
func (h *Heartbeat) Send(ctx context.Context, to Target, _ Message) error {
	u, err := parseOutboundURL(to.Secrets.HeartbeatURL, h.loopback)
	if err != nil {
		return fmt.Errorf("outside monitor: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return errors.New("outside monitor: invalid URL")
	}
	req.Header.Set("User-Agent", "NovusGate")
	resp, err := outboundClient(u.Scheme, h.loopback).Do(req)
	if err != nil {
		return fmt.Errorf("outside monitor unreachable: %s", WithoutURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode == http.StatusNotFound {
		return errors.New("outside monitor does not know this address (404): copy it again from there")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("outside monitor answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return nil
}

// errNoWireGuard: a VPN server without WireGuard counts as down.
var errNoWireGuard = errors.New("not sent on purpose: WireGuard does not run for any network")

// vpnRuns reports whether the server still does its work: at least one
// network has its interface. One broken network among others does not stop
// the sign of life, or the monitor could no longer tell when the server goes
// down as well; it has a message of its own (WireGuardDown).
func (n *Notifier) vpnRuns(ctx context.Context) error {
	if n.Hubs == nil {
		return nil
	}
	hubs, err := n.Hubs(ctx)
	if err != nil {
		return fmt.Errorf("networks not read: %w", err)
	}
	for _, h := range hubs {
		if h.Up {
			return nil
		}
	}
	if len(hubs) > 0 {
		return errNoWireGuard
	}
	return nil
}

// Beat gives one sign of life if it is switched on and the VPN runs. The
// settings come from the database, so a control plane that has lost it stays
// silent too.
func (n *Notifier) Beat(ctx context.Context) {
	n.init()
	t, err := n.target(ctx)
	if err != nil {
		slog.Warn("no sign of life sent: settings not read", "error", err)
		return
	}
	if !t.HeartbeatEnabled || !t.Complete(ChannelHeartbeat) || n.Channels[ChannelHeartbeat] == nil {
		return
	}
	n.mu.Lock()
	failing := n.status[ChannelHeartbeat].LastErrorAt != nil
	n.mu.Unlock()
	if err = n.vpnRuns(ctx); err != nil {
		n.record(ChannelHeartbeat, err)
	} else {
		err = n.send(ctx, ChannelHeartbeat, t, Message{Host: n.Host, Time: n.Now()})
	}
	switch { // one line when it starts to fail, not one per minute
	case err != nil && !failing:
		slog.Warn("sign of life not sent", "error", err)
	case err == nil && failing:
		slog.Info("signs of life are sent again")
	}
}

// RunHeartbeat gives a sign of life every minute until ctx ends.
func (n *Notifier) RunHeartbeat(ctx context.Context) {
	runEvery(ctx, time.Minute, n.Beat)
}
