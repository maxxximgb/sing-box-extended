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
