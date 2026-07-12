//go:build windows

package quicdesync

import (
	"net"

	"golang.org/x/sys/windows"
)

// setConnTTL sets the IPv4 TTL (and IPv6 hop limit) on the UDP socket underlying
// pc to ttl. Best-effort, matching ttl_unix.go: ttl <= 0, an un-unwrappable
// socket, or a Winsock error are all silent no-ops (fail-open). The wrong-family
// option errors harmlessly.
func setConnTTL(pc net.PacketConn, ttl int) error {
	if ttl <= 0 {
		return nil
	}
	u := unwrapUDPConn(pc)
	if u == nil {
		return nil
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return nil
	}
	_ = raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL, ttl)
		_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
	})
	return nil
}
