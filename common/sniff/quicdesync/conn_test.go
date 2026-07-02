package quicdesync

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// recordConn is a fake inner net.PacketConn that records every datagram written.
type recordConn struct {
	writes [][]byte
}

func (r *recordConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	r.writes = append(r.writes, append([]byte(nil), p...))
	return len(p), nil
}
func (r *recordConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (r *recordConn) Close() error                             { return nil }
func (r *recordConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555}
}
func (r *recordConn) SetDeadline(t time.Time) error      { return nil }
func (r *recordConn) SetReadDeadline(t time.Time) error  { return nil }
func (r *recordConn) SetWriteDeadline(t time.Time) error { return nil }

func TestPacketConn_TransformsFirstInitialOnly(t *testing.T) {
	const sni = "rr1---sn-example.googlevideo.com"
	initial := genClientInitial(t, sni)
	origDCID, origPT, ok := oracleDecrypt(initial)
	if !ok {
		t.Fatal("oracle failed to decrypt the source Initial")
	}
	origCH := oracleReassemble(origPT)

	rec := &recordConn{}
	pc := NewPacketConn(rec, Options{Count: 2})
	addr := &net.UDPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 443}

	// 1) First Initial -> rewritten.
	n, err := pc.WriteTo(initial, addr)
	if err != nil {
		t.Fatalf("WriteTo initial: %v", err)
	}
	if n != len(initial) {
		t.Fatalf("WriteTo reported %d bytes, want %d", n, len(initial))
	}

	// 2) A non-Initial datagram -> passthrough verbatim.
	nonInitial := []byte{0x40, 0xaa, 0xbb, 0xcc}
	if _, err = pc.WriteTo(nonInitial, addr); err != nil {
		t.Fatalf("WriteTo non-initial: %v", err)
	}

	// 3) A second Initial to the same flow -> passthrough (first-Initial-only).
	if _, err = pc.WriteTo(initial, addr); err != nil {
		t.Fatalf("WriteTo second initial: %v", err)
	}

	if len(rec.writes) != 3 {
		t.Fatalf("expected 3 datagrams written to inner, got %d", len(rec.writes))
	}

	// The first write must be a REWRITTEN Initial: different bytes, still valid,
	// same DCID, and reassembling to the identical ClientHello.
	rewritten := rec.writes[0]
	if bytes.Equal(rewritten, initial) {
		t.Fatal("first Initial was not rewritten (bytes identical to input)")
	}
	tDCID, tPT, ok2 := oracleDecrypt(rewritten)
	if !ok2 {
		t.Fatal("rewritten Initial does not decrypt")
	}
	if !bytes.Equal(tDCID, origDCID) {
		t.Fatal("rewritten Initial changed the DCID")
	}
	if !bytes.Equal(oracleReassemble(tPT), origCH) {
		t.Fatal("rewritten Initial reassembles to a different ClientHello")
	}

	// The non-Initial is byte-identical.
	if !bytes.Equal(rec.writes[1], nonInitial) {
		t.Fatal("non-Initial datagram was altered")
	}
	// The second Initial passed through untouched.
	if !bytes.Equal(rec.writes[2], initial) {
		t.Fatal("second Initial was transformed (must be first-Initial-only)")
	}
}

// TestPacketConn_FailOpenPassthrough proves that when Transform fails open on a
// first Initial (undersized here), the ORIGINAL datagram is forwarded unchanged.
func TestPacketConn_FailOpenPassthrough(t *testing.T) {
	undersized := sealInitialV1(t, testDCID, buildCryptoFrame(0, extractClientHello(t)), 64)
	rec := &recordConn{}
	pc := NewPacketConn(rec, Options{Count: 2})
	addr := &net.UDPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 443}
	if _, err := pc.WriteTo(undersized, addr); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if len(rec.writes) != 1 || !bytes.Equal(rec.writes[0], undersized) {
		t.Fatal("fail-open must forward the original datagram unchanged")
	}
}

// TestPacketConn_Delegation confirms Close/LocalAddr/ReadFrom delegate to inner.
func TestPacketConn_Delegation(t *testing.T) {
	rec := &recordConn{}
	pc := NewPacketConn(rec, Options{})
	if pc.LocalAddr().String() != rec.LocalAddr().String() {
		t.Fatal("LocalAddr not delegated")
	}
	if _, _, err := pc.ReadFrom(make([]byte, 4)); err != io.EOF {
		t.Fatal("ReadFrom not delegated")
	}
	if err := pc.Close(); err != nil {
		t.Fatal("Close not delegated")
	}
}
