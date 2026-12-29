package rest

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/firewall"
	"github.com/novusgate/novusgate/internal/controlplane/metrics"
	"github.com/novusgate/novusgate/internal/shared/models"
	"github.com/novusgate/novusgate/internal/shared/version"
	"github.com/novusgate/novusgate/internal/wireguard"
)

// The numbers the monitoring modules pass on. They hold no key and no
// address of a device; device names are in the device families only, which
// an admin switches on (device_metrics).

// metricsSnapshot is one reading of the server's numbers.
type metricsSnapshot struct {
	at              time.Time
	common, devices []metrics.Family
}

// metricsCache keeps the last reading: collecting runs wg and
// fail2ban-client on the host, so several readers share one.
type metricsCache struct {
	mu   sync.Mutex
	last metricsSnapshot
}

const metricsFresh = 5 * time.Second

var (
	metricsNow = time.Now
	// readNetDev is the interface counters of the host's network namespace,
	// which the control plane shares (replaced in tests).
	readNetDev = func() (string, error) {
		b, err := os.ReadFile("/proc/net/dev")
		return string(b), err
	}
	// livePeers reads the devices on a network's interface (replaced in tests).
	livePeers = func(s *Server, networkID string) (map[string]wireguard.PeerStatus, error) {
		mgr := s.getManager(networkID)
		if mgr == nil {
			return nil, nil
		}
		return mgr.GetPeers()
	}
)

// Metrics returns the server's numbers, at most metricsFresh old.
func (s *Server) Metrics(ctx context.Context, devices bool) ([]metrics.Family, error) {
	s.metrics.mu.Lock()
	defer s.metrics.mu.Unlock()
	if age := metricsNow().Sub(s.metrics.last.at); s.metrics.last.at.IsZero() || age < 0 || age >= metricsFresh {
		snap, err := s.collectMetrics(ctx)
		if err != nil {
			return nil, err
		}
		s.metrics.last = snap
	}
	last := s.metrics.last
	if !devices {
		return last.common, nil
	}
	return append(append([]metrics.Family{}, last.common...), last.devices...), nil
}

func (s *Server) collectMetrics(ctx context.Context) (metricsSnapshot, error) {
	snap := metricsSnapshot{at: metricsNow()}
	gauge := func(name, help string) metrics.Family {
		return metrics.Family{Name: name, Help: help, Type: metrics.Gauge}
	}
	counter := func(name, help string) metrics.Family {
		return metrics.Family{Name: name, Help: help, Type: metrics.Counter}
	}
	info := gauge("novusgate_build_info", "Always 1; the label is the NovusGate release.")
	info.Add(1, "version", version.Version)
	netUp := gauge("novusgate_network_up", "1 when the network's WireGuard interface runs on the server.")
	dnsUp := gauge("novusgate_network_dns_up", "1 when the server answers DNS for the network's devices.")
	count := gauge("novusgate_network_devices", "Devices of the network by status (online, offline, pending, expired).")
	netRx := counter("novusgate_network_receive_bytes_total", "Bytes the server received from the network's devices since its interface started.")
	netTx := counter("novusgate_network_transmit_bytes_total", "Bytes the server sent to the network's devices since its interface started.")
	devUp := gauge("novusgate_device_up", "1 when the device is online.")
	devRx := counter("novusgate_device_receive_bytes_total", "Bytes the server received from the device since it was put on the interface.")
	devTx := counter("novusgate_device_transmit_bytes_total", "Bytes the server sent to the device since it was put on the interface.")
	devSeen := gauge("novusgate_device_last_seen_timestamp_seconds", "When the server last heard from the device, as a Unix time.")

	// Without the database there is nothing to say; the reader then sees a
	// failed read instead of numbers that are not true.
	networks, err := s.store.ListNetworks(ctx)
	if err != nil {
		return snap, fmt.Errorf("list networks: %w", err)
	}
	dev, err := readNetDev()
	if err != nil {
		return snap, fmt.Errorf("interface counters: %w", err)
	}
	traffic := metrics.InterfaceBytes(dev)
	for _, n := range networks {
		if n.InterfaceName == "" {
			continue
		}
		net := []string{"network", n.Name, "interface", n.InterfaceName}
		up := interfaceUp(n.InterfaceName)
		netUp.Add(metrics.Bool(up), net...)
		if hub, err := hubIP(n.CIDR); err == nil && s.dns != nil {
			dnsUp.Add(metrics.Bool(s.dns.Listening(dnsListenAddr(hub))), net...)
		}
		if b, ok := traffic[n.InterfaceName]; ok {
			netRx.Add(float64(b[0]), net...)
			netTx.Add(float64(b[1]), net...)
		}

		nodes, err := s.store.ListNodes(ctx, n.ID)
		if err != nil {
			return snap, fmt.Errorf("list devices of %s: %w", n.InterfaceName, err)
		}
		var peers map[string]wireguard.PeerStatus
		if up {
			if peers, err = livePeers(s, n.ID); err != nil {
				return snap, fmt.Errorf("peers of %s: %w", n.InterfaceName, err)
			}
		}
		byStatus := map[models.NodeStatus]int{}
		for _, node := range nodes {
			s.enrichNode(node, peers)
			if peers == nil && node.Status == models.NodeStatusOnline {
				node.Status = models.NodeStatusOffline // the stored status; nobody is connected
			}
			byStatus[node.Status]++
			device := append(append([]string{}, net...), "device", node.Name)
			devUp.Add(metrics.Bool(node.Status == models.NodeStatusOnline), device...)
			if p, ok := peers[node.PublicKey]; ok {
				devRx.Add(float64(p.TransferRx), device...)
				devTx.Add(float64(p.TransferTx), device...)
			}
			if !node.LastSeen.IsZero() {
				devSeen.Add(float64(node.LastSeen.Unix()), device...)
			}
		}
		for _, st := range []models.NodeStatus{models.NodeStatusOnline, models.NodeStatusOffline, models.NodeStatusPending, models.NodeStatusExpired} {
			count.Add(float64(byStatus[st]), append(append([]string{}, net...), "status", string(st))...)
		}
	}

	f2bUp := gauge("novusgate_fail2ban_up", "1 when Fail2Ban runs on the server.")
	f2bNow := gauge("novusgate_fail2ban_banned", "Addresses banned now, by jail.")
	f2bTotal := counter("novusgate_fail2ban_bans_total", "Bans since Fail2Ban started, by jail.")
	f2b := fail2BanStatus()
	f2bUp.Add(metrics.Bool(f2b.Running))
	for _, j := range f2b.Jails {
		if j.BannedCount != nil {
			f2bNow.Add(float64(*j.BannedCount), "jail", j.Name)
		}
		if j.TotalBanned != nil {
			f2bTotal.Add(float64(*j.TotalBanned), "jail", j.Name)
		}
	}
	snap.common = []metrics.Family{info, netUp, dnsUp, count, netRx, netTx, f2bUp, f2bNow, f2bTotal}

	if s.firewall != nil && s.firewall.Mode == firewall.ModeNft {
		fw := gauge("novusgate_firewall_up", "1 when the firewall the panel describes is loaded on the server (nftables engine).")
		fw.Add(metrics.Bool(s.firewall.Ready()))
		snap.common = append(snap.common, fw)
	}
	if s.reconciler != nil {
		rc := gauge("novusgate_peers_in_sync", "1 when the last check found the devices on the WireGuard interfaces as the panel describes them.")
		rc.Add(metrics.Bool(s.reconciler.Status().OK()))
		snap.common = append(snap.common, rc)
	}
	snap.devices = []metrics.Family{devUp, devRx, devTx, devSeen}
	return snap, nil
}
