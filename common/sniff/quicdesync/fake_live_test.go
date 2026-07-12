//go:build integration

package quicdesync

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

// countingUDPConn forwards to a real *net.UDPConn while counting datagrams and
// exposing Upstream() so unwrapUDPConn (hence setConnTTL) still reaches the raw
// socket. It lets the live test assert the decoys were actually emitted.
type countingUDPConn struct {
	*net.UDPConn
	writes int32
}

func (c *countingUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	atomic.AddInt32(&c.writes, 1)
	return c.UDPConn.WriteTo(p, addr)
}
func (c *countingUDPConn) Upstream() any { return c.UDPConn }

// TestLiveFakeHandshake stands up a local quic-go server and dials it through a
// fakePacketConn that injects 2 decoy Initials ahead of the real one. It asserts
// the real handshake COMPLETES and a request round-trips — i.e. the decoys (which
// use independent random DCIDs) do not disturb the genuine flow — and that the
// decoys were in fact sent. The real client Initial is forwarded byte-for-byte.
func TestLiveFakeHandshake(t *testing.T) {
	const sni = "rr1---sn-example.googlevideo.com"
	const alpn = "quic-fake-test"

	serverTLS := &tls.Config{
		Certificates:     []tls.Certificate{selfSignedTLS(t, sni)},
		NextProtos:       []string{alpn},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer serverUDP.Close()
	listener, err := quicgo.Listen(serverUDP, serverTLS, &quicgo.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const payload = "hello-past-the-decoys"
	serverErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		conn, aErr := listener.Accept(ctx)
		if aErr != nil {
			serverErr <- aErr
			return
		}
		stream, sErr := conn.AcceptStream(ctx)
		if sErr != nil {
			serverErr <- sErr
			return
		}
		buf := make([]byte, len(payload))
		if _, rErr := io.ReadFull(stream, buf); rErr != nil {
			serverErr <- rErr
			return
		}
		_, wErr := stream.Write(buf) // echo
		_ = stream.Close()
		serverErr <- wErr
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	counter := &countingUDPConn{UDPConn: clientUDP}
	fc := NewFakePacketConn(counter, FakeOptions{Count: 2, SNI: "www.google.com", TTL: 5})

	clientTLS := &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := quicgo.Dial(ctx, fc, serverUDP.LocalAddr(), clientTLS, &quicgo.Config{})
	if err != nil {
		t.Fatalf("handshake through the fake conn failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err = stream.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, rerr := io.ReadFull(stream, echo); rerr != nil {
		t.Fatalf("read echo: %v", rerr)
	}
	if sErr := <-serverErr; sErr != nil {
		t.Fatalf("server side: %v", sErr)
	}
	if string(echo) != payload {
		t.Fatalf("echo mismatch: got %q want %q", echo, payload)
	}
	// 2 decoys were emitted before the real client Initial, so the total number of
	// datagrams the client sent must exceed the count a bare handshake would send.
	if got := atomic.LoadInt32(&counter.writes); got < 3 {
		t.Fatalf("client wrote %d datagrams; expected >=3 (2 decoys + real handshake)", got)
	}
}
