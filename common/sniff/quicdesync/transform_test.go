package quicdesync

import "testing"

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
