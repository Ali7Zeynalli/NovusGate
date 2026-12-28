package notify

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var sharedRange = netip.MustParsePrefix("100.64.0.0/10") // carrier-grade NAT, also used by VPNs

func privateAddr(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || sharedRange.Contains(a)
}

// refuseAddr says why a message must not go to an address. Link-local ones
// are never a mail or web server of the user; 169.254.169.254 hands out the
// credentials of a cloud server.
func refuseAddr(a netip.Addr) error {
	if a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return fmt.Errorf("the address %s is not allowed", a)
	}
	return nil
}

// dialer checks the address a name resolved to at the moment of connecting,
// so a DNS answer that changes in between cannot get around check.
func dialer(check func(netip.Addr) error) *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return errors.New("unexpected address")
		}
		return check(ap.Addr().WithZone("").Unmap())
	}}
}
