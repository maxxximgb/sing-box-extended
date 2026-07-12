//go:build !unix && !windows

package quicdesync

import "net"

// setConnTTL is a no-op on platforms without a supported socket-option API. The
// decoys still go out, just at the default TTL.
func setConnTTL(_ net.PacketConn, _ int) error { return nil }
