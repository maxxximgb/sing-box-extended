package quicdesync

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"encoding/binary"
	"testing"

	"github.com/sagernet/sing-box/common/sniff/internal/qtls"

	"golang.org/x/crypto/hkdf"
)

// sealInitialV1 builds a valid, header-protected QUIC v1 client Initial datagram
// carrying the given frame bytes, PADDING-padded so the plaintext reaches
// padPlaintextTo. It is a test-only input generator (the inverse of the
// production decryptInitial), used to synthesize the fail-open matrix inputs. It
// derives the public Initial keys with the in-tree qtls primitives — no
// hand-rolled crypto.
func sealInitialV1(t *testing.T, dcid, frames []byte, padPlaintextTo int) []byte {
	t.Helper()
	pt := append([]byte(nil), frames...)
	for len(pt) < padPlaintextTo {
		pt = append(pt, 0x00) // PADDING frame
	}

	initialSecret := hkdf.Extract(crypto.SHA256.New, dcid, qtls.SaltV1)
	clientSecret := qtls.HKDFExpandLabel(crypto.SHA256, initialSecret, []byte{}, "client in", crypto.SHA256.Size())
	key := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, qtls.HKDFLabelKeyV1, 16)
	iv := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, qtls.HKDFLabelIVV1, 12)
	hp := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, qtls.HKDFLabelHeaderProtectionV1, 16)

	const pnLen = 1
	const pn uint64 = 1
	hdr := []byte{0xC0 | byte(pnLen-1)}
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01) // version 1
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00)     // SCID length 0
	hdr = appendVarint(hdr, 0)  // token length 0
	length := pnLen + len(pt) + 16
	hdr = appendVarint(hdr, uint64(length))
	pnOffset := len(hdr)
	hdr = append(hdr, byte(pn)) // single PN byte
	aad := append([]byte(nil), hdr...)

	aead := qtls.AEADAESGCMTLS13(key, iv)
	nonce := make([]byte, 8)
	binary.BigEndian.PutUint64(nonce, pn)
	ct := aead.Seal(nil, nonce, pt, aad)

	out := append(append([]byte(nil), hdr...), ct...)

	block, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatal(err)
	}
	sample := out[pnOffset+4 : pnOffset+4+16]
	mask := make([]byte, aes.BlockSize)
	block.Encrypt(mask, sample)
	out[0] ^= mask[0] & 0x0f
	out[pnOffset] ^= mask[1]
	return out
}

// padTo1200 right-pads a header-type-only datagram (never decrypted) to 1200 so
// length-based guards do not preempt the header-type guard under test.
func padTo1200(b []byte) []byte {
	for len(b) < 1200 {
		b = append(b, 0x00)
	}
	return b
}

var testDCID = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

func TestTransform_FailOpenMatrix(t *testing.T) {
	// A real, contiguous ClientHello-with-SNI Initial we can corrupt/reframe.
	realCH := extractClientHello(t)
	realSealed := sealInitialV1(t, testDCID, buildCryptoFrame(0, realCH), 1200)

	// AEAD tag mismatch: flip the final ciphertext byte (well past the HP sample).
	tampered := append([]byte(nil), realSealed...)
	tampered[len(tampered)-1] ^= 0xff

	// Corrupt DCID length (claims 0) -> decryptInitial parse guard trips, still >=1200.
	corruptDCIDLen := append([]byte(nil), realSealed...)
	corruptDCIDLen[5] = 0x00

	// No-SNI ClientHello sealed as a single contiguous CRYPTO frame.
	noSNI := sealInitialV1(t, testDCID, buildCryptoFrame(0, buildNoSNIClientHello()), 1200)

	// Already-split: two CRYPTO frames with a 10-byte gap (non-contiguous-from-0).
	a := bytes.Repeat([]byte("A"), 40)
	b := bytes.Repeat([]byte("B"), 40)
	splitFrames := append(buildCryptoFrame(0, a), buildCryptoFrame(uint64(len(a)+10), b)...)
	alreadySplit := sealInitialV1(t, testDCID, splitFrames, 1200)

	cases := []struct {
		name string
		pkt  []byte
	}{
		{"short header", []byte{0x40, 0x00, 0x01, 0x02, 0x03, 0x04}},
		{"handshake type", padTo1200([]byte{0xE0, 0x00, 0x00, 0x00, 0x01, 0x08})},
		{"0-RTT type", padTo1200([]byte{0xD0, 0x00, 0x00, 0x00, 0x01, 0x08})},
		{"retry type", padTo1200([]byte{0xF0, 0x00, 0x00, 0x00, 0x01, 0x08})},
		{"version negotiation", padTo1200([]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x08})},
		{"grease/unknown version", padTo1200([]byte{0xC0, 0x1a, 0x2a, 0x3a, 0x4a, 0x08})},
		{"truncated header", []byte{0xC3, 0x00, 0x00, 0x00, 0x01}},
		{"corrupt dcid length", corruptDCIDLen},
		{"aead tag mismatch", tampered},
		{"no-SNI clienthello", noSNI},
		{"already-split clienthello", alreadySplit},
		{"undersized <1200", sealInitialV1(t, testDCID, buildCryptoFrame(0, realCH), 64)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := append([]byte(nil), tc.pkt...)
			out, ok := func() (o [][]byte, k bool) {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("Transform panicked: %v", r)
					}
				}()
				return Transform(tc.pkt, Options{Count: 2})
			}()
			if ok {
				t.Fatalf("expected fail-open (ok=false), got ok=true out=%d", len(out))
			}
			if out != nil {
				t.Fatalf("fail-open must return nil datagrams, got %d", len(out))
			}
			if !bytes.Equal(tc.pkt, orig) {
				t.Fatal("Transform mutated the input datagram")
			}
		})
	}
}

// TestTransform_Coalesced verifies a coalesced datagram (Initial followed by a
// second packet) is handled safely: never panics, and if transformed, the Initial
// is rewritten while the trailing packet is appended verbatim (RFC 9000 §12.2).
func TestTransform_Coalesced(t *testing.T) {
	realCH := extractClientHello(t)
	initial := sealInitialV1(t, testDCID, buildCryptoFrame(0, realCH), 1200)
	tail := []byte{0xD0, 0x00, 0x00, 0x00, 0x01, 0x04, 0xde, 0xad, 0xbe, 0xef} // pseudo 0-RTT
	coalesced := append(append([]byte(nil), initial...), tail...)

	out, ok := func() (o [][]byte, k bool) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Transform panicked on coalesced input: %v", r)
			}
		}()
		return Transform(coalesced, Options{Count: 2})
	}()
	if !ok {
		return // fail-open is acceptable
	}
	if len(out) != 1 {
		t.Fatalf("expected one datagram, got %d", len(out))
	}
	// The trailing (0-RTT) packet must survive verbatim at the datagram tail.
	if !bytes.HasSuffix(out[0], tail) {
		t.Fatal("coalesced tail packet was not appended verbatim")
	}
	// The rewritten Initial must still decrypt to the same ClientHello.
	_, pt, ok2 := oracleDecrypt(out[0])
	if !ok2 {
		t.Fatal("rewritten Initial in a coalesced datagram does not decrypt")
	}
	if !bytes.Equal(oracleReassemble(pt), realCH) {
		t.Fatal("coalesced Initial's ClientHello changed after transform")
	}
}

// extractClientHello dials via quic-go to produce a genuine ClientHello, then
// returns just the reassembled ClientHello bytes so tests can re-seal them into
// synthetic layouts under a known DCID.
func extractClientHello(t *testing.T) []byte {
	t.Helper()
	pkt := genClientInitial(t, "rr1---sn-example.googlevideo.com")
	_, pt, ok := oracleDecrypt(pkt)
	if !ok {
		t.Fatal("oracle failed to decrypt generated Initial")
	}
	ch := oracleReassemble(pt)
	if len(ch) == 0 {
		t.Fatal("empty ClientHello")
	}
	return ch
}
