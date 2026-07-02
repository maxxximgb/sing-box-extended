package quicdesync

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/sniff/internal/qtls"

	quicgo "github.com/quic-go/quic-go"
	"golang.org/x/crypto/hkdf"
)

// --- Independent QUIC Initial decryptor (test oracle) --------------------------
//
// This is a from-scratch RFC 9001 v1 Initial decryptor written for the tests.
// It shares NO framing/parsing code with the production Transform/decryptInitial
// under test; it uses only stdlib crypto (aes, gcm, sha256, hkdf) plus the salt
// constant. It is the independent oracle that verifies a transformed packet.

func oracleHKDFExpandLabel(secret []byte, label string, length int) []byte {
	info := []byte{byte(length >> 8), byte(length)}
	full := "tls13 " + label
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0x00) // empty context
	out := make([]byte, length)
	r := hkdf.Expand(sha256.New, secret, info)
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return out
}

// oracleDecrypt decrypts a QUIC v1 client Initial, returning the DCID and the
// decrypted frame payload. ok=false on any parse/AEAD failure.
func oracleDecrypt(p []byte) (dcid []byte, plaintext []byte, ok bool) {
	if len(p) < 7 || binary.BigEndian.Uint32(p[1:5]) != qtls.Version1 {
		return nil, nil, false
	}
	pos := 5
	dcidLen := int(p[pos])
	pos++
	if pos+dcidLen > len(p) {
		return nil, nil, false
	}
	dcid = append([]byte(nil), p[pos:pos+dcidLen]...)
	pos += dcidLen
	scidLen := int(p[pos])
	pos++
	pos += scidLen
	tokenLen, n := readVarintAt(p, pos)
	if n == 0 {
		return nil, nil, false
	}
	pos += n + int(tokenLen)
	length, n2 := readVarintAt(p, pos)
	if n2 == 0 {
		return nil, nil, false
	}
	pos += n2
	hdrLen := pos
	if hdrLen+4+16 > len(p) || hdrLen+int(length) > len(p) {
		return nil, nil, false
	}

	initialSecret := hkdf.Extract(sha256.New, dcid, qtls.SaltV1)
	clientSecret := oracleHKDFExpandLabel(initialSecret, "client in", 32)
	key := oracleHKDFExpandLabel(clientSecret, "quic key", 16)
	iv := oracleHKDFExpandLabel(clientSecret, "quic iv", 12)
	hpKey := oracleHKDFExpandLabel(clientSecret, "quic hp", 16)

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, nil, false
	}
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, p[hdrLen+4:hdrLen+4+16])

	firstByte := p[0] ^ (mask[0] & 0x0f)
	pnLen := int(firstByte&0x03) + 1
	extHdr := hdrLen + pnLen
	aad := make([]byte, extHdr)
	copy(aad, p[:extHdr])
	aad[0] = firstByte
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := p[hdrLen+i] ^ mask[1+i]
		aad[hdrLen+i] = b
		pn = pn<<8 | uint64(b)
	}

	ct := p[extHdr : hdrLen+int(length)]
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, false
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, false
	}
	nonce := make([]byte, 12)
	copy(nonce, iv)
	var pnb [8]byte
	binary.BigEndian.PutUint64(pnb[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnb[i]
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return dcid, nil, false
	}
	return dcid, pt, true
}

// oracleFrag is a decoded CRYPTO frame (independent test type).
type oracleFrag struct {
	offset  int
	payload []byte
}

// oracleCryptoFrames walks a decrypted payload and returns each CRYPTO frame's
// (offset, payload). Independent of production framing code.
func oracleCryptoFrames(pt []byte) []oracleFrag {
	var out []oracleFrag
	i := 0
	for i < len(pt) {
		ft := pt[i]
		i++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x06: // CRYPTO
			off, n1 := readVarintAt(pt, i)
			i += n1
			ln, n2 := readVarintAt(pt, i)
			i += n2
			if i+int(ln) > len(pt) {
				return out
			}
			out = append(out, oracleFrag{int(off), append([]byte(nil), pt[i:i+int(ln)]...)})
			i += int(ln)
		default:
			return out
		}
	}
	return out
}

// oracleReassemble concatenates CRYPTO frames by offset into the ClientHello.
func oracleReassemble(pt []byte) []byte {
	frags := oracleCryptoFrames(pt)
	var out []byte
	idx := 0
	for progress := true; progress; {
		progress = false
		for _, f := range frags {
			if f.offset == idx {
				out = append(out, f.payload...)
				idx += len(f.payload)
				progress = true
				break
			}
		}
	}
	return out
}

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

// buildCryptoFrame emits a CRYPTO frame (type 0x06) for the given offset+payload.
func buildCryptoFrame(offset uint64, payload []byte) []byte {
	b := []byte{0x06}
	b = appendVarint(b, offset)
	b = appendVarint(b, uint64(len(payload)))
	return append(b, payload...)
}
