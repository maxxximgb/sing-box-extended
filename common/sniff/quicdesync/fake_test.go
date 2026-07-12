package quicdesync

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// recordingConn captures every datagram written, in order. Not a *net.UDPConn,
// so setConnTTL falls through to a no-op — the send sequence is still exercised.
type recordingConn struct {
	pkts  [][]byte
	local net.Addr
}

func (c *recordingConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.pkts = append(c.pkts, append([]byte(nil), p...))
	return len(p), nil
}
func (c *recordingConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (c *recordingConn) Close() error                             { return nil }
func (c *recordingConn) LocalAddr() net.Addr {
	if c.local == nil {
		c.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555}
	}
	return c.local
}
func (c *recordingConn) SetDeadline(time.Time) error      { return nil }
func (c *recordingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordingConn) SetWriteDeadline(time.Time) error { return nil }

// A fake Initial must be a genuine, decryptable QUIC v1 client Initial of at
// least the RFC 9000 §14.1 minimum, carrying exactly the requested SNI — that is
// what makes a DPI treat it as a real handshake and mis-bind the flow.
func TestBuildFakeInitial_DecryptableWithRequestedSNI(t *testing.T) {
	for _, sni := range []string{"www.google.com", "www.microsoft.com", "a.io"} {
		pkt, ok := BuildFakeInitial(sni)
		if !ok {
			t.Fatalf("BuildFakeInitial(%q) ok=false", sni)
		}
		if len(pkt) < minInitialDatagram {
			t.Fatalf("fake initial for %q is %d bytes, want >= %d", sni, len(pkt), minInitialDatagram)
		}
		if !IsQUICInitial(pkt) {
			t.Fatalf("fake initial for %q not recognised as a QUIC Initial (first byte 0x%02x)", sni, pkt[0])
		}
		// Independent oracle (shares no framing code with production) must decrypt it.
		_, pt, ok := oracleDecrypt(pkt)
		if !ok {
			t.Fatalf("oracle could not decrypt fake initial for %q", sni)
		}
		ch := oracleReassemble(pt)
		s, e, ok := locateSNIHost(ch)
		if !ok {
			t.Fatalf("no SNI extension in fake ClientHello for %q", sni)
		}
		if got := string(ch[s:e]); got != sni {
			t.Fatalf("fake ClientHello SNI = %q, want %q", got, sni)
		}
	}
}

// Each fresh fake Initial must use a distinct (random) DCID, so a DPI cannot
// trivially correlate the decoys with each other or the real flow.
func TestBuildFakeInitial_RandomDCID(t *testing.T) {
	a, _ := BuildFakeInitial("www.google.com")
	b, _ := BuildFakeInitial("www.google.com")
	if bytes.Equal(dcidOf(a), dcidOf(b)) {
		t.Fatal("two fake Initials share a DCID; expected random per call")
	}
}

// On the first QUIC Initial of a flow the wrapper emits Count decoys and then the
// real datagram last; the real bytes must pass through byte-for-byte.
func TestFakePacketConn_DecoysThenRealOncePerFlow(t *testing.T) {
	real := genClientInitial(t, "example.com")
	rec := &recordingConn{}
	fc := NewFakePacketConn(rec, FakeOptions{Count: 2, SNI: "www.google.com", TTL: 5})
	addr := &net.UDPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 443}

	n, err := fc.WriteTo(real, addr)
	if err != nil || n != len(real) {
		t.Fatalf("WriteTo = (%d,%v), want (%d,nil)", n, err, len(real))
	}
	if len(rec.pkts) != 3 {
		t.Fatalf("emitted %d datagrams, want 3 (2 decoys + real)", len(rec.pkts))
	}
	if !bytes.Equal(rec.pkts[2], real) {
		t.Fatal("real datagram is not the last one written")
	}
	// Decoys must be valid Initials carrying the fake SNI, not the real one.
	for i := 0; i < 2; i++ {
		_, pt, ok := oracleDecrypt(rec.pkts[i])
		if !ok {
			t.Fatalf("decoy %d not decryptable", i)
		}
		s, e, ok := locateSNIHost(oracleReassemble(pt))
		if !ok || string(oracleReassemble(pt)[s:e]) != "www.google.com" {
			t.Fatalf("decoy %d SNI wrong", i)
		}
	}
	// A second Initial to the same flow must NOT re-emit decoys (once per flow).
	if _, err := fc.WriteTo(real, addr); err != nil {
		t.Fatal(err)
	}
	if len(rec.pkts) != 4 {
		t.Fatalf("second write emitted decoys again: total %d, want 4", len(rec.pkts))
	}
}

// A non-Initial datagram passes straight through with no decoys.
func TestFakePacketConn_NonInitialPassthrough(t *testing.T) {
	rec := &recordingConn{}
	fc := NewFakePacketConn(rec, FakeOptions{Count: 2, SNI: "www.google.com", TTL: 5})
	short := []byte{0x40, 0x00, 0x00} // short header, not an Initial
	if _, err := fc.WriteTo(short, &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 443}); err != nil {
		t.Fatal(err)
	}
	if len(rec.pkts) != 1 || !bytes.Equal(rec.pkts[0], short) {
		t.Fatalf("non-Initial not passed through cleanly: %d datagrams", len(rec.pkts))
	}
}
