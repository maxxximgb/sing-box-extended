package quicdesync

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

// capturingConn records the first datagram written and drops the rest.
// Used to extract a genuine client QUIC Initial produced by quic-go, so the
// tests never depend on a captured hex blob.
type capturingConn struct {
	first  chan []byte
	local  net.Addr
	closed chan struct{}
}

func newCapturingConn() *capturingConn {
	return &capturingConn{
		first:  make(chan []byte, 1),
		local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555},
		closed: make(chan struct{}),
	}
}

func (c *capturingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case c.first <- append([]byte(nil), p...):
	default:
	}
	return len(p), nil
}

func (c *capturingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *capturingConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *capturingConn) LocalAddr() net.Addr                { return c.local }
func (c *capturingConn) SetDeadline(t time.Time) error      { return nil }
func (c *capturingConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *capturingConn) SetWriteDeadline(t time.Time) error { return nil }

// genClientInitial returns a genuine QUIC v1 client Initial datagram carrying a
// TLS ClientHello with the given SNI, produced independently by quic-go.
func genClientInitial(t *testing.T, sni string) []byte {
	t.Helper()
	conn := newCapturingConn()
	defer conn.Close()
	tlsConf := &tls.Config{
		ServerName: sni,
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
		// Force classical X25519 (no ML-KEM). The default X25519MLKEM768 key
		// share balloons the ClientHello past 1200 bytes, so quic-go spreads it
		// across two Initial datagrams (non-contiguous from offset 0 in the first
		// datagram) -> that is the Kyber pass-through case, not a single-datagram
		// fixture. Restricting the curve keeps the ClientHello in one datagram
		// with a single contiguous CRYPTO frame.
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	serverAddr := &net.UDPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 443}
	go func() {
		_, _ = quicgo.Dial(ctx, conn, serverAddr, tlsConf, &quicgo.Config{})
	}()
	select {
	case pkt := <-conn.first:
		if !IsQUICInitial(pkt) {
			t.Fatalf("quic-go produced a non-Initial first datagram (first byte 0x%02x)", pkt[0])
		}
		return pkt
	case <-ctx.Done():
		t.Fatal("quic-go produced no datagram before timeout")
		return nil
	}
}

// containsFrameType walks a decrypted QUIC Initial payload and reports whether
// any frame of the given type is present. It understands exactly the frame
// types a client Initial can contain (PADDING, PING, ACK, CRYPTO). It is an
// independent walker used only by tests.
func containsFrameType(plaintext []byte, want byte) bool {
	i := 0
	for i < len(plaintext) {
		ft := plaintext[i]
		if ft == want {
			return true
		}
		i++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK
			// largest, delay, range count, first range
			for k := 0; k < 3; k++ {
				_, n := readVarintAt(plaintext, i)
				if n == 0 {
					return false
				}
				i += n
			}
			// we do not need full ACK parsing for the test's purposes
			return false
		case 0x06: // CRYPTO
			_, n1 := readVarintAt(plaintext, i)
			i += n1
			ln, n2 := readVarintAt(plaintext, i)
			i += n2
			i += int(ln)
		default:
			return false
		}
	}
	return false
}

// readVarintAt decodes a QUIC varint at offset i, returning the value and the
// number of bytes consumed (0 on overrun). Independent test helper.
func readVarintAt(b []byte, i int) (uint64, int) {
	if i >= len(b) {
		return 0, 0
	}
	l := 1 << (b[i] >> 6)
	if i+l > len(b) {
		return 0, 0
	}
	switch l {
	case 1:
		return uint64(b[i] & 0x3f), 1
	case 2:
		return uint64(b[i]&0x3f)<<8 | uint64(b[i+1]), 2
	case 4:
		return uint64(b[i]&0x3f)<<24 | uint64(b[i+1])<<16 | uint64(b[i+2])<<8 | uint64(b[i+3]), 4
	default:
		v := uint64(b[i] & 0x3f)
		for k := 1; k < 8; k++ {
			v = v<<8 | uint64(b[i+k])
		}
		return v, 8
	}
}

// dcidOf extracts the Destination Connection ID from a long-header packet.
func dcidOf(p []byte) []byte {
	if len(p) < 6 {
		return nil
	}
	dl := int(p[5])
	if 6+dl > len(p) {
		return nil
	}
	return append([]byte(nil), p[6:6+dl]...)
}

var _ = binary.BigEndian

// appendVarint encodes v as a minimal-width QUIC varint and appends it to b.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v <= 63:
		return append(b, byte(v))
	case v <= 16383:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v <= 1073741823:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

// buildCryptoFrame emits a CRYPTO frame (type 0x06) for the given offset+payload.
func buildCryptoFrame(offset uint64, payload []byte) []byte {
	b := []byte{0x06}
	b = appendVarint(b, offset)
	b = appendVarint(b, uint64(len(payload)))
	return append(b, payload...)
}
