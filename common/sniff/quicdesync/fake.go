package quicdesync

import (
	"net"
	"sync"
)

// defaultTTL is the IP TTL restored on the underlying socket after the decoys are
// sent, so the real Initial (and everything after it) leaves with a normal TTL.
const defaultTTL = 64

// FakeOptions controls the decoy ("fake Initial") desync method.
type FakeOptions struct {
	// Count is the number of decoy QUIC Initials emitted before the real one
	// (default 1 when <1).
	Count int
	// SNI is the server name carried by each decoy ClientHello.
	SNI string
	// TTL is the IP TTL set on the socket while the decoys are written, so they
	// reach an on-path DPI but expire before the real server. <=0 skips TTL
	// manipulation (decoys go out at the default TTL).
	TTL int
}

// fakePacketConn wraps an inner net.PacketConn and, on the FIRST QUIC Initial
// written to each destination, injects Count decoy Initials (at a lowered TTL)
// ahead of the real datagram. Everything else is forwarded untouched. It is the
// runtime seam route/conn.go installs on a desync-out UDP:443 packet connection.
// Pattern mirrors packetConn (first-packet-only action, transparent otherwise).
type fakePacketConn struct {
	net.PacketConn
	opts    FakeOptions
	handled sync.Map // flow key (addr string) -> struct{}, marks first Initial seen
}

// NewFakePacketConn returns inner wrapped so that the first QUIC Initial written
// to each destination is preceded by decoy Initials built from opts. On any
// failure it forwards the real datagram unchanged (fail-open). All reads and
// control methods delegate to inner.
func NewFakePacketConn(inner net.PacketConn, opts FakeOptions) net.PacketConn {
	return &fakePacketConn{PacketConn: inner, opts: opts}
}

func (c *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	key := addr.String()
	if _, seen := c.handled.Load(key); !seen && IsQUICInitial(p) {
		// Mark the flow handled before sending so retransmits of the first Initial
		// do not re-trigger decoys (decoys are emitted once per flow).
		c.handled.Store(key, struct{}{})
		c.sendFake(addr)
	}
	return c.PacketConn.WriteTo(p, addr)
}

// sendFake builds one decoy Initial and writes it Count times at the lowered TTL,
// then restores the TTL. Failures are swallowed: the caller still sends the real
// datagram afterwards (fail-open).
func (c *fakePacketConn) sendFake(addr net.Addr) {
	fake, ok := BuildFakeInitial(c.opts.SNI)
	if !ok {
		return
	}
	count := c.opts.Count
	if count < 1 {
		count = 1
	}
	_ = setConnTTL(c.PacketConn, c.opts.TTL)
	for i := 0; i < count; i++ {
		_, _ = c.PacketConn.WriteTo(fake, addr)
	}
	_ = setConnTTL(c.PacketConn, defaultTTL)
}

// unwrapUDPConn peels sing-box packet-conn wrappers off pc until it reaches the
// underlying *net.UDPConn, or returns nil if it cannot (in which case setConnTTL
// becomes a no-op — the decoys simply go out at the default TTL). The bound is a
// safety stop against a wrapper cycle.
func unwrapUDPConn(pc net.PacketConn) *net.UDPConn {
	for i := 0; i < 16; i++ {
		if u, ok := pc.(*net.UDPConn); ok {
			return u
		}
		up, ok := pc.(interface{ Upstream() any })
		if !ok {
			return nil
		}
		next, ok := up.Upstream().(net.PacketConn)
		if !ok {
			return nil
		}
		pc = next
	}
	return nil
}
