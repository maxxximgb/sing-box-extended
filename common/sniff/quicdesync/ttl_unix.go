//go:build unix

package quicdesync

import (
	"net"

	"golang.org/x/sys/unix"
)

// setConnTTL sets the IPv4 TTL (and IPv6 hop limit) on the UDP socket underlying
// pc to ttl. It is best-effort: ttl <= 0, a socket that cannot be unwrapped to a
// *net.UDPConn, or a setsockopt error are all silent no-ops — a failed TTL only
// makes the decoys less effective, never the connection worse (fail-open). The
// wrong-family option (e.g. IPv6 hops on a v4 socket) errors harmlessly.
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
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	})
	return nil
}
