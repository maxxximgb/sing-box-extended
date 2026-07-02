package quicdesync

import (
	"encoding/binary"

	"github.com/sagernet/sing-box/common/sniff/internal/qtls"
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
