package quicdesync

import (
	"crypto"
	"crypto/aes"
	"encoding/binary"

	"github.com/sagernet/sing-box/common/sniff/internal/qtls"

	"golang.org/x/crypto/hkdf"
)

// IsQUICInitial reports whether p begins with a QUIC long-header Initial packet
// (v1 or v2). Cheap pre-filter; false -> pass the datagram through untouched.
func IsQUICInitial(p []byte) bool {
	if len(p) < 5 {
		return false
	}
	if p[0]&0x80 == 0 { // short header
		return false
	}
	version := binary.BigEndian.Uint32(p[1:5])
	switch version {
	case qtls.Version1:
		return p[0]&0x30 == 0x00 // long packet type bits 00 = Initial
	case qtls.Version2:
		return p[0]&0x30 == 0x10 // v2 remaps Initial to type 01
	default:
		return false // unknown/GREASE version -> pass through
	}
}

// minInitialDatagram is the RFC 9000 §14.1 minimum size of a datagram carrying a
// client Initial. Shorter datagrams cannot be genuine client Initials -> fail open.
const minInitialDatagram = 1200

// Options controls how a QUIC Initial's ClientHello is re-framed.
type Options struct {
	// Count is the number of CRYPTO frames to carve the ClientHello into
	// (default 2 when <2). Split points fall inside the SNI host_name value.
	Count int
	// Reorder emits the CRYPTO frames in reverse wire order (offsets are
	// preserved, so the server still reassembles correctly). Some DPI reads
	// only the first frame in wire order.
	Reorder bool
}

// Transform re-frames the ClientHello of a QUIC Initial into Count CRYPTO frames
// split inside the SNI host_name value, re-seals it with the public Initial keys,
// and returns the rewritten datagram(s). v1 is single-datagram: on success it
// returns a slice of length 1. ok=false means "not transformed" — the caller
// MUST forward the original datagram p unchanged (fail-open). It never mutates p.
func Transform(p []byte, opts Options) ([][]byte, bool) {
	if !IsQUICInitial(p) {
		return nil, false
	}
	// A genuine QUIC client Initial is always padded to at least 1200 bytes
	// (RFC 9000 §14.1). Anything shorter is anomalous — fail open.
	if len(p) < minInitialDatagram {
		return nil, false
	}
	hdr, plaintext, ok := decryptInitial(p)
	if !ok {
		return nil, false
	}
	ch, contiguous := reassembleClientHello(plaintext)
	if !contiguous {
		return nil, false // already split across datagrams -> pass through
	}
	pts, ok := splitPoints(ch, opts.Count)
	if !ok {
		return nil, false
	}

	// Build the CRYPTO frames carrying the SAME ch bytes at the split boundaries.
	boundaries := make([]int, 0, len(pts)+2)
	boundaries = append(boundaries, 0)
	boundaries = append(boundaries, pts...)
	boundaries = append(boundaries, len(ch))
	frames := make([][]byte, 0, len(boundaries)-1)
	for i := 0; i+1 < len(boundaries); i++ {
		off := boundaries[i]
		seg := ch[off:boundaries[i+1]]
		fr := []byte{0x06} // CRYPTO
		fr = appendVarint(fr, uint64(off))
		fr = appendVarint(fr, uint64(len(seg)))
		fr = append(fr, seg...)
		frames = append(frames, fr)
	}
	if opts.Reorder {
		for i, j := 0, len(frames)-1; i < j; i, j = i+1, j-1 {
			frames[i], frames[j] = frames[j], frames[i]
		}
	}

	// Assemble the new plaintext: frames + PADDING to the original length so the
	// ciphertext length (hence the Length varint and pnOffset) is unchanged.
	framesLen := 0
	for _, fr := range frames {
		framesLen += len(fr)
	}
	if framesLen > len(plaintext) {
		return nil, false // no room to preserve length -> fail open
	}
	newPlaintext := make([]byte, len(plaintext))
	pos := 0
	for _, fr := range frames {
		pos += copy(newPlaintext[pos:], fr)
	}
	// remainder stays zero-filled == PADDING frames.

	// Re-seal with the same key/iv/pn, then append the coalesced tail verbatim.
	sealed, ok := sealInitial(hdr, newPlaintext)
	if !ok {
		return nil, false // length drift -> fail open (should not happen)
	}
	out := make([]byte, 0, len(p))
	out = append(out, sealed...)
	out = append(out, p[hdr.packetEnd:]...)
	return [][]byte{out}, true
}

// sealInitial encrypts newPlaintext under hdr's Initial keys and returns the
// on-wire bytes of this single packet: the unprotected header (hdr.aad) followed
// by the AEAD ciphertext, with QUIC header protection applied. The caller appends
// any coalesced tail after the returned slice. It is the symmetric partner of
// decryptInitial, shared by Transform (re-frame path) and BuildFakeInitial (decoy
// path). ok=false only on an internal length drift, which never happens for a
// correctly built header.
func sealInitial(hdr initialHeader, newPlaintext []byte) ([]byte, bool) {
	extHdrLen := hdr.pnOffset + hdr.pnLen
	aead := qtls.AEADAESGCMTLS13(hdr.key, hdr.iv)
	nonce := make([]byte, 8)
	binary.BigEndian.PutUint64(nonce, hdr.pn)
	ciphertext := aead.Seal(nil, nonce, newPlaintext, hdr.aad)
	if extHdrLen+len(ciphertext) != hdr.packetEnd {
		return nil, false
	}
	out := make([]byte, 0, hdr.packetEnd)
	out = append(out, hdr.aad...) // unprotected first byte + header body + PN
	out = append(out, ciphertext...)

	// Apply header protection with a sample from the ciphertext.
	block, err := aes.NewCipher(hdr.hp)
	if err != nil {
		return nil, false
	}
	sample := out[hdr.pnOffset+4 : hdr.pnOffset+4+16]
	mask := make([]byte, aes.BlockSize)
	block.Encrypt(mask, sample)
	out[0] ^= mask[0] & 0x0f
	for i := 0; i < hdr.pnLen; i++ {
		out[hdr.pnOffset+i] ^= mask[1+i]
	}
	return out, true
}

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

// initialHeader records everything needed to re-seal an Initial symmetrically:
// the derived key material, the packet number, and the exact byte layout of the
// long header so re-encryption reproduces the same wire framing.
type initialHeader struct {
	version uint32
	dcid    []byte

	// aad is the unprotected header (first byte + ... + unprotected PN bytes),
	// i.e. packet[:extHdrLen]. It is the AEAD additional-data and the immutable
	// prefix of the re-sealed packet.
	aad []byte

	pnOffset int    // offset of the packet-number field within the datagram (== hdrLen)
	pnLen    int    // 1..4
	pn       uint64 // decoded (truncated) packet number, used verbatim as the nonce

	// packetEnd is the offset one past this Initial's ciphertext+tag within the
	// datagram (== hdrLen + Length). Bytes at [packetEnd:] are coalesced
	// packets that must be appended verbatim.
	packetEnd int

	lengthVarintOffset int // offset of the Length varint field
	lengthVarintLen    int // encoded width of the Length varint (1,2,4,8)

	key []byte
	iv  []byte
	hp  []byte
}

// decryptInitial parses and decrypts a QUIC long-header Initial using the public
// Initial keys (derived from the DCID). It mirrors common/sniff/quic.go's recipe
// but preserves the header field byte-ranges so re-encryption is symmetric.
// ok=false -> the caller must fail open (forward the original datagram).
func decryptInitial(p []byte) (hdr initialHeader, plaintext []byte, ok bool) {
	if len(p) < 5 || p[0]&0x80 == 0 {
		return
	}
	version := binary.BigEndian.Uint32(p[1:5])
	switch version {
	case qtls.Version1:
		if p[0]&0x30 != 0x00 {
			return
		}
	case qtls.Version2:
		if p[0]&0x30 != 0x10 {
			return
		}
	default:
		return
	}

	// Parse the long header: version(4), DCID(len+bytes), SCID(len+bytes),
	// token(varint len + bytes), Length(varint), then the packet number.
	pos := 5
	if pos >= len(p) {
		return
	}
	dcidLen := int(p[pos])
	pos++
	if dcidLen == 0 || dcidLen > 20 || pos+dcidLen > len(p) {
		return
	}
	dcid := p[pos : pos+dcidLen]
	pos += dcidLen
	if pos >= len(p) {
		return
	}
	scidLen := int(p[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(p) {
		return
	}
	pos += scidLen

	tokenLen, n := readVarint(p, pos)
	if n == 0 {
		return
	}
	pos += n
	if pos+int(tokenLen) > len(p) {
		return
	}
	pos += int(tokenLen)

	lengthVarintOffset := pos
	length, ln := readVarint(p, pos)
	if ln == 0 {
		return
	}
	pos += ln
	hdrLen := pos // == pnOffset; start of the packet-number field
	if hdrLen+int(length) > len(p) {
		return
	}
	// Need at least 4 (max PN) + 16 (HP sample) bytes after pnOffset.
	if hdrLen+4+16 > len(p) {
		return
	}

	// Derive Initial secrets from the DCID.
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case qtls.Version2:
		salt = qtls.SaltV2
		keyLabel, ivLabel, hpLabel = qtls.HKDFLabelKeyV2, qtls.HKDFLabelIVV2, qtls.HKDFLabelHeaderProtectionV2
	default:
		salt = qtls.SaltV1
		keyLabel, ivLabel, hpLabel = qtls.HKDFLabelKeyV1, qtls.HKDFLabelIVV1, qtls.HKDFLabelHeaderProtectionV1
	}
	initialSecret := hkdf.Extract(crypto.SHA256.New, dcid, salt)
	clientSecret := qtls.HKDFExpandLabel(crypto.SHA256, initialSecret, []byte{}, "client in", crypto.SHA256.Size())
	key := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, keyLabel, 16)
	iv := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, ivLabel, 12)
	hpKey := qtls.HKDFExpandLabel(crypto.SHA256, clientSecret, []byte{}, hpLabel, 16)

	// Remove header protection. Sample starts 4 bytes past pnOffset.
	block, err := aes.NewCipher(hpKey)
	if err != nil {
		return
	}
	sample := p[hdrLen+4 : hdrLen+4+16]
	mask := make([]byte, aes.BlockSize)
	block.Encrypt(mask, sample)

	firstByte := p[0] ^ (mask[0] & 0x0f)
	pnLen := int(firstByte&0x03) + 1
	if hdrLen+pnLen > hdrLen+int(length) {
		return
	}
	extHdrLen := hdrLen + pnLen

	// Build the unprotected header (AAD) = first byte + header body + unprotected PN.
	aad := make([]byte, extHdrLen)
	copy(aad, p[:extHdrLen])
	aad[0] = firstByte
	var pn uint64
	for i := 0; i < pnLen; i++ {
		unmasked := p[hdrLen+i] ^ mask[1+i]
		aad[hdrLen+i] = unmasked
		pn = pn<<8 | uint64(unmasked)
	}

	// Ciphertext (payload + 16-byte tag) spans [extHdrLen : hdrLen+length].
	ciphertext := p[extHdrLen : hdrLen+int(length)]
	aead := qtls.AEADAESGCMTLS13(key, iv)
	nonce := make([]byte, 8)
	binary.BigEndian.PutUint64(nonce, pn)
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return
	}

	hdr = initialHeader{
		version:            version,
		dcid:               append([]byte(nil), dcid...),
		aad:                aad,
		pnOffset:           hdrLen,
		pnLen:              pnLen,
		pn:                 pn,
		packetEnd:          hdrLen + int(length),
		lengthVarintOffset: lengthVarintOffset,
		lengthVarintLen:    ln,
		key:                key,
		iv:                 iv,
		hp:                 hpKey,
	}
	return hdr, pt, true
}

// cryptoFragment is one CRYPTO frame's contribution to the ClientHello stream.
type cryptoFragment struct {
	offset  uint64
	length  uint64
	payload []byte
}

// reassembleClientHello walks the CRYPTO/PADDING/PING frames of a decrypted
// Initial payload and concatenates the CRYPTO payloads by offset. It returns the
// reassembled ClientHello bytes and contiguousFromZero=true only when the CRYPTO
// stream is a single gap-free run starting at offset 0. When the ClientHello was
// already split across datagrams (e.g. Chrome-124 Kyber), the run is not
// contiguous-from-zero and the caller passes the datagram through untouched.
func reassembleClientHello(plaintext []byte) (ch []byte, contiguousFromZero bool) {
	frags, ok := collectCryptoFragments(plaintext)
	if !ok || len(frags) == 0 {
		return nil, false
	}
	var out []byte
	var idx uint64
	remaining := len(frags)
	for remaining > 0 {
		found := false
		for _, f := range frags {
			if f.offset == idx {
				out = append(out, f.payload...)
				idx = f.offset + f.length
				remaining--
				found = true
				break
			}
		}
		if !found {
			return nil, false // gap or non-contiguous-from-zero
		}
	}
	return out, true
}

// collectCryptoFragments extracts every CRYPTO frame from a decrypted Initial
// payload, skipping PADDING and PING. Any other frame type -> ok=false (the
// caller then fails open), because we cannot safely skip a frame of unknown
// length.
func collectCryptoFragments(plaintext []byte) ([]cryptoFragment, bool) {
	var frags []cryptoFragment
	i := 0
	for i < len(plaintext) {
		ft := plaintext[i]
		i++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x06: // CRYPTO
			off, n1 := readVarint(plaintext, i)
			if n1 == 0 {
				return nil, false
			}
			i += n1
			ln, n2 := readVarint(plaintext, i)
			if n2 == 0 {
				return nil, false
			}
			i += n2
			if i+int(ln) > len(plaintext) {
				return nil, false
			}
			frags = append(frags, cryptoFragment{off, ln, plaintext[i : i+int(ln)]})
			i += int(ln)
		default:
			return nil, false
		}
	}
	return frags, true
}

// splitPoints returns count-1 byte offsets INTO the CRYPTO stream (i.e. into the
// reassembled ClientHello bytes) that fall strictly inside the SNI host_name
// value, so that re-framing at these points leaves no single CRYPTO frame
// holding the whole SNI. count<2 defaults to 2. ok=false (caller fails open) if
// the SNI host cannot be located or is too short to split.
func splitPoints(ch []byte, count int) ([]int, bool) {
	if count < 2 {
		count = 2
	}
	hostStart, hostEnd, ok := locateSNIHost(ch)
	if !ok {
		return nil, false
	}
	hostLen := hostEnd - hostStart
	if hostLen < 2 {
		return nil, false // cannot place an interior split point
	}
	interior := count - 1
	if interior > hostLen-1 {
		interior = hostLen - 1 // at most one boundary between each pair of host bytes
	}
	out := make([]int, 0, interior)
	for k := 1; k <= interior; k++ {
		p := hostStart + (hostLen*k)/(interior+1)
		if p <= hostStart {
			p = hostStart + 1
		}
		if p >= hostEnd {
			p = hostEnd - 1
		}
		if len(out) > 0 && p <= out[len(out)-1] {
			p = out[len(out)-1] + 1
		}
		if p >= hostEnd {
			break
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// locateSNIHost parses a TLS ClientHello handshake message (as carried raw in a
// QUIC CRYPTO stream, with no TLS record header) and returns the [start,end)
// byte range of the server_name host_name value within ch. ok=false if there is
// no such extension or the message is malformed.
func locateSNIHost(ch []byte) (start, end int, ok bool) {
	if len(ch) < 4 || ch[0] != 0x01 { // handshake type client_hello
		return 0, 0, false
	}
	p := 4             // skip handshake type(1) + length(3)
	p += 2 + 32        // client_version(2) + random(32)
	if p+1 > len(ch) { // session_id length
		return 0, 0, false
	}
	p += 1 + int(ch[p]) // session_id
	if p+2 > len(ch) {  // cipher_suites length
		return 0, 0, false
	}
	csLen := int(ch[p])<<8 | int(ch[p+1])
	p += 2 + csLen
	if p+1 > len(ch) { // compression_methods length
		return 0, 0, false
	}
	p += 1 + int(ch[p])
	if p+2 > len(ch) { // extensions total length
		return 0, 0, false
	}
	extEnd := p + 2 + (int(ch[p])<<8 | int(ch[p+1]))
	p += 2
	if extEnd > len(ch) {
		return 0, 0, false
	}
	for p+4 <= extEnd {
		etype := int(ch[p])<<8 | int(ch[p+1])
		elen := int(ch[p+2])<<8 | int(ch[p+3])
		p += 4
		if p+elen > extEnd {
			return 0, 0, false
		}
		if etype == 0x0000 { // server_name
			q := p
			if q+2 > p+elen {
				return 0, 0, false
			}
			listEnd := q + 2 + (int(ch[q])<<8 | int(ch[q+1]))
			q += 2
			if listEnd > p+elen {
				return 0, 0, false
			}
			for q+3 <= listEnd {
				nameType := ch[q]
				nameLen := int(ch[q+1])<<8 | int(ch[q+2])
				q += 3
				if q+nameLen > listEnd {
					return 0, 0, false
				}
				if nameType == 0x00 { // host_name
					return q, q + nameLen, true
				}
				q += nameLen
			}
			return 0, 0, false
		}
		p += elen
	}
	return 0, 0, false
}

// readVarint decodes a QUIC variable-length integer at offset i, returning the
// value and the number of bytes consumed (0 on overrun).
func readVarint(b []byte, i int) (uint64, int) {
	if i < 0 || i >= len(b) {
		return 0, 0
	}
	l := 1 << (b[i] >> 6)
	if i+l > len(b) {
		return 0, 0
	}
	v := uint64(b[i] & 0x3f)
	for k := 1; k < l; k++ {
		v = v<<8 | uint64(b[i+k])
	}
	return v, l
}
