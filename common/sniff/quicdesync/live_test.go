//go:build integration

package quicdesync

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

// interposingConn wraps a real UDP socket and runs Transform on the FIRST QUIC
// Initial datagram it writes, forwarding the rewritten datagram(s) to the wire.
// Every subsequent datagram passes through untouched. It is the live-test analog
// of the production NewPacketConn wrapper (Task 1.8), kept inline so this test is
// self-contained.
type interposingConn struct {
	net.PacketConn
	opts        Options
	once        sync.Once
	transformed *int32
}

func (c *interposingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	handled := false
	c.once.Do(func() {
		handled = true
		out, ok := Transform(p, c.opts)
		if !ok {
			// Fail-open: forward the original datagram unchanged.
			_, err := c.PacketConn.WriteTo(p, addr)
			if err != nil {
				return
			}
			return
		}
		atomic.AddInt32(c.transformed, 1)
		for _, d := range out {
			if _, err := c.PacketConn.WriteTo(d, addr); err != nil {
				return
			}
		}
	})
	if handled {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// selfSignedTLS builds a throwaway ECDSA self-signed leaf for the local server.
func selfSignedTLS(t *testing.T, host string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// TestLiveHandshake stands up a local quic-go server (self-signed), dials it while
// interposing Transform on the client's first Initial datagram, and asserts the
// handshake COMPLETES and a request round-trips. A failure here means the re-seal
// is malformed even though the roundtrip test passed (e.g., wrong AAD/HP sample).
func TestLiveHandshake(t *testing.T) {
	const sni = "rr1---sn-example.googlevideo.com"
	const alpn = "quic-desync-test"

	// Force classical X25519 so the ClientHello stays in a single Initial
	// datagram with one contiguous CRYPTO frame (the case Transform rewrites).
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

	const payload = "hello-through-the-transform"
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
		if _, wErr := stream.Write(buf); wErr != nil { // echo
			serverErr <- wErr
			return
		}
		_ = stream.Close()
		serverErr <- nil
	}()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()

	var transformed int32
	ic := &interposingConn{PacketConn: clientUDP, opts: Options{Count: 2}, transformed: &transformed}

	clientTLS := &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := quicgo.Dial(ctx, ic, serverUDP.LocalAddr(), clientTLS, &quicgo.Config{})
	if err != nil {
		t.Fatalf("handshake through the transform failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	if atomic.LoadInt32(&transformed) == 0 {
		t.Fatal("Transform never engaged — the first Initial was not rewritten (test would not prove re-seal validity)")
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err = stream.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len(payload))
	n, rerr := io.ReadFull(stream, echo)
	if sErr := <-serverErr; sErr != nil {
		t.Fatalf("server side: %v", sErr)
	}
	if rerr != nil {
		t.Fatalf("read echo (got %d/%d bytes %q): %v", n, len(payload), echo[:n], rerr)
	}
	if string(echo) != payload {
		t.Fatalf("echo mismatch: got %q want %q", echo, payload)
	}
}
