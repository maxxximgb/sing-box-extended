package quicdesync

import (
	"bytes"
	"testing"
)

func TestIsQUICInitial(t *testing.T) {
	// v1 long header, Initial type (first byte 0xC0..0xCF), version 00000001
	init := []byte{0xC3, 0x00, 0x00, 0x00, 0x01, 0x08 /*dcidlen*/}
	if !IsQUICInitial(init) {
		t.Fatal("v1 Initial not detected")
	}
	// short header (first byte high bit 0) -> not Initial
	if IsQUICInitial([]byte{0x40, 0x00}) {
		t.Fatal("short header misdetected as Initial")
	}
	// long header but Handshake type (v1 type bits 0b10) -> not Initial
	if IsQUICInitial([]byte{0xE3, 0x00, 0x00, 0x00, 0x01}) {
		t.Fatal("Handshake misdetected as Initial")
	}
	if IsQUICInitial([]byte{0x00}) {
		t.Fatal("too-short packet misdetected")
	}
}

func TestDecryptInitial_RecoversCryptoFrame(t *testing.T) {
	pkt := genClientInitial(t, "rr1---sn-example.googlevideo.com")
	hdr, plaintext, ok := decryptInitial(pkt)
	if !ok {
		t.Fatal("decrypt failed on a real client Initial")
	}
	if len(hdr.dcid) == 0 {
		t.Fatal("DCID not parsed")
	}
	if !containsFrameType(plaintext, 0x06) { // CRYPTO
		t.Fatal("no CRYPTO frame in decrypted payload")
	}
}

func TestReassembleClientHello_SingleFrame(t *testing.T) {
	ch := []byte("hello-clienthello-bytes")
	pt := buildCryptoFrame(0, ch)
	pt = append(pt, 0x00, 0x00) // trailing PADDING
	got, contiguous := reassembleClientHello(pt)
	if !contiguous {
		t.Fatal("single frame at offset 0 should be contiguous")
	}
	if !bytes.Equal(got, ch) {
		t.Fatalf("bytes not preserved: got %q want %q", got, ch)
	}
}

func TestReassembleClientHello_TwoFrames(t *testing.T) {
	a := []byte("AAAAAAAA")
	b := []byte("BBBBBB")
	pt := buildCryptoFrame(0, a)
	pt = append(pt, buildCryptoFrame(uint64(len(a)), b)...)
	got, contiguous := reassembleClientHello(pt)
	if !contiguous {
		t.Fatal("two contiguous frames should reassemble contiguous")
	}
	if !bytes.Equal(got, append(append([]byte(nil), a...), b...)) {
		t.Fatalf("reassembly wrong: got %q", got)
	}
}

func TestReassembleClientHello_Gap(t *testing.T) {
	a := []byte("AAAAAAAA")
	b := []byte("BBBBBB")
	pt := buildCryptoFrame(0, a)
	// offset jumps past end of a by 10 -> gap
	pt = append(pt, buildCryptoFrame(uint64(len(a)+10), b)...)
	_, contiguous := reassembleClientHello(pt)
	if contiguous {
		t.Fatal("a gap must yield contiguousFromZero=false")
	}
}

func TestSplitPoints_InsideSNIHost(t *testing.T) {
	const sni = "rr1---sn-example.googlevideo.com"
	pkt := genClientInitial(t, sni)
	_, plaintext, ok := decryptInitial(pkt)
	if !ok {
		t.Fatal("decrypt failed")
	}
	ch, contiguous := reassembleClientHello(plaintext)
	if !contiguous {
		t.Fatal("ClientHello not contiguous")
	}
	// Independently locate the host bytes by searching for the known SNI string.
	hostStart := bytes.Index(ch, []byte(sni))
	if hostStart < 0 {
		t.Fatal("SNI string not found in ClientHello (fixture assumption broken)")
	}
	hostEnd := hostStart + len(sni)

	pts, ok := splitPoints(ch, 2)
	if !ok {
		t.Fatal("splitPoints returned ok=false on a ClientHello with SNI")
	}
	if len(pts) != 1 {
		t.Fatalf("count=2 must yield exactly one split point, got %d", len(pts))
	}
	if pts[0] <= hostStart || pts[0] >= hostEnd {
		t.Fatalf("split point %d not strictly inside host range [%d,%d)", pts[0], hostStart, hostEnd)
	}
}

func TestSplitPoints_NoSNI(t *testing.T) {
	ch := buildNoSNIClientHello()
	if _, _, ok := locateSNIHost(ch); ok {
		t.Fatal("locateSNIHost should not find SNI in a no-SNI ClientHello")
	}
	if _, ok := splitPoints(ch, 2); ok {
		t.Fatal("splitPoints must return ok=false when there is no SNI")
	}
}

func TestTransform_SNIUnreadablePerFrame_ButRecoverableByReassembly(t *testing.T) {
	const sni = "rr1---sn-example.googlevideo.com"
	pkt := genClientInitial(t, sni)

	// Independent baseline: original DCID + ClientHello via the oracle only.
	origDCID, origPT, ok := oracleDecrypt(pkt)
	if !ok {
		t.Fatal("oracle failed to decrypt the original packet")
	}
	origCH := oracleReassemble(origPT)
	host := []byte(sni)
	if !bytes.Contains(origCH, host) {
		t.Fatal("fixture assumption broken: SNI not in original ClientHello")
	}

	out, ok := Transform(pkt, Options{Count: 2})
	if !ok || len(out) != 1 {
		t.Fatalf("transform failed: ok=%v n=%d", ok, len(out))
	}

	// Decode the TRANSFORMED packet with the INDEPENDENT oracle only.
	tDCID, tPT, ok2 := oracleDecrypt(out[0])
	if !ok2 {
		t.Fatal("transformed packet does not decrypt (invalid re-seal)")
	}
	// DCID preserved (Initial keys depend on it).
	if !bytes.Equal(origDCID, tDCID) {
		t.Fatal("DCID changed — keys would mismatch the server")
	}
	// No single CRYPTO frame in isolation may contain the whole SNI host.
	frames := oracleCryptoFrames(tPT)
	if len(frames) < 2 {
		t.Fatalf("expected the ClientHello carved into >=2 CRYPTO frames, got %d", len(frames))
	}
	for _, fr := range frames {
		if bytes.Contains(fr.payload, host) {
			t.Fatal("a single frame still contains the whole SNI — DPI would read it")
		}
	}
	// Reassembly recovers the byte-identical original ClientHello.
	tCH := oracleReassemble(tPT)
	if !bytes.Equal(tCH, origCH) {
		t.Fatalf("reassembled ClientHello differs from original (len %d vs %d)", len(tCH), len(origCH))
	}
}

// buildNoSNIClientHello constructs a minimal valid ClientHello handshake message
// with an empty extensions block (no server_name).
func buildNoSNIClientHello() []byte {
	body := []byte{0x03, 0x03} // client_version TLS1.2 legacy
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                 // session_id length 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites: len 2, TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // compression_methods: len 1, null
	body = append(body, 0x00, 0x00)             // extensions: total length 0
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(hs, body...)
}
