package quicdesync

import (
	"net"
	"sync"
)

// packetConn wraps an inner net.PacketConn and re-frames the FIRST QUIC Initial
// datagram of each flow (destination address) via Transform, forwarding
// everything else untouched. It is the runtime seam that route/conn.go installs
// on a desync-out UDP:443 packet connection. Pattern mirrors
// common/tlsfragment/conn.go (first-packet-only rewrite, transparent otherwise).
type packetConn struct {
	net.PacketConn
	opts    Options
	handled sync.Map // flow key (addr string) -> struct{}, marks first Initial seen
}

// NewPacketConn returns inner wrapped so that the first QUIC Initial written to
// each destination is re-framed with the given Options. On any transform failure
// the original datagram is forwarded unchanged (fail-open). All reads and control
// methods delegate to inner.
func NewPacketConn(inner net.PacketConn, opts Options) net.PacketConn {
	return &packetConn{PacketConn: inner, opts: opts}
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	key := addr.String()
	if _, seen := c.handled.Load(key); !seen && IsQUICInitial(p) {
		// Mark the flow handled before transforming so retransmits of the first
		// Initial pass straight through (one transform per flow).
		c.handled.Store(key, struct{}{})
		if out, ok := Transform(p, c.opts); ok {
			for _, d := range out {
				if _, err := c.PacketConn.WriteTo(d, addr); err != nil {
					return 0, err
				}
			}
			return len(p), nil
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}
