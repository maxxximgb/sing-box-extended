package quicdesync

import (
	"crypto"
	"crypto/rand"
	"encoding/binary"

	"github.com/sagernet/sing-box/common/sniff/internal/qtls"

	"golang.org/x/crypto/hkdf"
)

// BuildFakeInitial constructs a complete, self-consistent QUIC v1 client Initial
// datagram of exactly minInitialDatagram bytes whose ClientHello advertises sni.
// The DCID/SCID are random, and the packet is sealed with the public Initial
// keys derived from that DCID — so it decrypts as a genuine Initial and a DPI
// treats it as the start of a real handshake, yet it never completes one.
//
// It is the decoy the fakePacketConn injects (at a low IP TTL) ahead of the real
// Initial to poison a stateful DPI's per-flow record. ok=false only if the
// ClientHello somehow will not fit the datagram (never for a normal SNI).
func BuildFakeInitial(sni string) ([]byte, bool) {
	ch := buildClientHello(sni)
	cf := buildCryptoFrameV1(ch)

	const (
		dcidLen = 8
		scidLen = 8
		pnLen   = 1
	)
	// Fixed header up to the end of the packet-number field. The Length is always
	// encoded as a 2-byte varint (valid for any value < 16384, which 1200 is).
	pnOffset := 1 + 4 + 1 + dcidLen + 1 + scidLen + 1 + 2 // first byte..length varint
	extHdrLen := pnOffset + pnLen

	const target = minInitialDatagram
	ciphertextLen := target - extHdrLen
	plaintextLen := ciphertextLen - 16 // AEAD tag
	if len(cf) > plaintextLen {
		return nil, false
	}
	lengthValue := pnLen + ciphertextLen

	dcid := make([]byte, dcidLen)
	scid := make([]byte, scidLen)
	if _, err := rand.Read(dcid); err != nil {
		return nil, false
	}
	if _, err := rand.Read(scid); err != nil {
		return nil, false
	}

	// Unprotected long header — the AEAD additional data and the immutable prefix.
	aad := make([]byte, 0, extHdrLen)
	aad = append(aad, 0xc0) // long header + fixed bit + Initial + (pnLen-1)=0
	aad = binary.BigEndian.AppendUint32(aad, qtls.Version1)
	aad = append(aad, byte(dcidLen))
	aad = append(aad, dcid...)
	aad = append(aad, byte(scidLen))
	aad = append(aad, scid...)
	aad = append(aad, 0x00)                                         // token length = 0
	aad = append(aad, 0x40|byte(lengthValue>>8), byte(lengthValue)) // 2-byte Length varint
	aad = append(aad, 0x00)                                         // packet number = 0
	if len(aad) != extHdrLen {
		return nil, false
	}

	// Plaintext: the CRYPTO frame, zero-padded (0x00 == PADDING frames) so the
	// sealed ciphertext matches the declared Length exactly.
	plaintext := make([]byte, plaintextLen)
	copy(plaintext, cf)

	// Public Initial keys derived from the random DCID (RFC 9001 §5.2).
	initialSecret := hkdf.Extract(crypto.SHA256.New, dcid, qtls.SaltV1)
	clientSecret := qtls.HKDFExpandLabel(crypto.SHA256, initialSecret, []byte{}, "client in", crypto.SHA256.Size())
	key := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, qtls.HKDFLabelKeyV1, 16)
	iv := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, qtls.HKDFLabelIVV1, 12)
	hp := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, qtls.HKDFLabelHeaderProtectionV1, 16)

	hdr := initialHeader{
		version:   qtls.Version1,
		dcid:      dcid,
		aad:       aad,
		pnOffset:  pnOffset,
		pnLen:     pnLen,
		pn:        0,
		packetEnd: extHdrLen + ciphertextLen,
		key:       key,
		iv:        iv,
		hp:        hp,
	}
	return sealInitial(hdr, plaintext)
}

// buildClientHello assembles a minimal but well-formed TLS 1.3 ClientHello
// carrying serverName in the SNI extension. It is only ever decoy traffic: it
// must parse as a real ClientHello (so a DPI classifies the datagram as a QUIC
// handshake) but is never used to complete one.
func buildClientHello(serverName string) []byte {
	host := []byte(serverName)

	// server_name extension body: server_name_list { name_type=host_name, name }.
	sniList := make([]byte, 0, 3+len(host))
	sniList = append(sniList, 0x00) // name_type = host_name
	sniList = append(sniList, byte(len(host)>>8), byte(len(host)))
	sniList = append(sniList, host...)
	sniExtBody := make([]byte, 0, 2+len(sniList))
	sniExtBody = append(sniExtBody, byte(len(sniList)>>8), byte(len(sniList)))
	sniExtBody = append(sniExtBody, sniList...)

	ext := make([]byte, 0, 8+len(sniExtBody))
	ext = append(ext, 0x00, 0x00) // server_name
	ext = append(ext, byte(len(sniExtBody)>>8), byte(len(sniExtBody)))
	ext = append(ext, sniExtBody...)
	// supported_versions = TLS 1.3.
	ext = append(ext, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)

	body := make([]byte, 0, 40+len(ext))
	body = append(body, 0x03, 0x03)             // client_version (legacy) = TLS 1.2
	body = append(body, make([]byte, 32)...)    // random (decoy: zero)
	body = append(body, 0x00)                   // session_id length = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites: TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // compression_methods: null
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	msg := make([]byte, 0, 4+len(body))
	msg = append(msg, 0x01) // handshake type = client_hello
	msg = append(msg, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	msg = append(msg, body...)
	return msg
}

// buildCryptoFrameV1 wraps payload in a single QUIC CRYPTO frame at offset 0.
func buildCryptoFrameV1(payload []byte) []byte {
	fr := []byte{0x06} // CRYPTO
	fr = appendVarint(fr, 0)
	fr = appendVarint(fr, uint64(len(payload)))
	return append(fr, payload...)
}
