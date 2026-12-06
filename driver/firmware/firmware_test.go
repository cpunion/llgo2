package firmware

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
)

func TestEncodeIntelHex32BitAndChecksums(t *testing.T) {
	payload := make([]byte, 40)
	for i := range payload {
		payload[i] = byte(i*3 + 1)
	}
	hexOut := string(EncodeIntelHex(0x0800FFFC, payload))
	lines := strings.Split(strings.TrimSpace(hexOut), "\r\n")
	if len(lines) < 5 {
		t.Fatalf("expected ELA + data + boundary ELA + EOF records, got %d lines:\n%s", len(lines), hexOut)
	}
	// First line must set upper 16 bits to 0x0800 (Extended Linear Address record type 04).
	if lines[0] != ":020000040800F2" {
		t.Fatalf("unexpected first ELA record: %q", lines[0])
	}
	// Must switch to 0x0801 across 64 KiB boundary!
	foundNextHi := false
	for _, ln := range lines {
		if !strings.HasPrefix(ln, ":") {
			t.Fatalf("invalid IHEX line %q", ln)
		}
		if ln == ":020000040801F1" {
			foundNextHi = true
		}
		// Validate record checksum: sum of all hex bytes mod 256 must be 0.
		raw := ln[1:]
		var sum byte
		for i := 0; i < len(raw); i += 2 {
			var b byte
			for j := 0; j < 2; j++ {
				c := raw[i+j]
				var nib byte
				switch {
				case c >= '0' && c <= '9':
					nib = c - '0'
				case c >= 'A' && c <= 'F':
					nib = c - 'A' + 10
				default:
					t.Fatalf("bad hex char %q in %q", c, ln)
				}
				b = (b << 4) | nib
			}
			sum += b
		}
		if sum != 0 {
			t.Fatalf("checksum failed for %q (sum=0x%02x)", ln, sum)
		}
	}
	if !foundNextHi {
		t.Fatalf("expected 0x0801 ELA record across 64KiB wrap:\n%s", hexOut)
	}
	if lines[len(lines)-1] != ":00000001FF" {
		t.Fatalf("expected EOF record, got %q", lines[len(lines)-1])
	}
}

func TestEncodeUF2RoundTripAndFamilyID(t *testing.T) {
	payload := bytes.Repeat([]byte{0xA5, 0x5A, 0x12, 0x34}, 150) // 600 bytes -> 3 UF2 blocks
	uf2, err := EncodeUF2(0x10000000, payload, "0xe48bff56")
	if err != nil {
		t.Fatalf("EncodeUF2: %v", err)
	}
	if len(uf2) != 3*512 {
		t.Fatalf("got %d bytes, want %d", len(uf2), 3*512)
	}
	var recovered []byte
	for i := 0; i < 3; i++ {
		blk := uf2[i*512 : (i+1)*512]
		if got := binary.LittleEndian.Uint32(blk[0:4]); got != uf2MagicStart0 {
			t.Fatalf("block %d bad magic0: 0x%x", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[4:8]); got != uf2MagicStart1 {
			t.Fatalf("block %d bad magic1: 0x%x", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[8:12]); got != uf2FlagFamilyID {
			t.Fatalf("block %d bad flags: 0x%x", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[12:16]); got != 0x10000000+uint32(i*256) {
			t.Fatalf("block %d bad targetAddr: 0x%x", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[20:24]); got != uint32(i) {
			t.Fatalf("block %d bad blockNo: %d", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[24:28]); got != 3 {
			t.Fatalf("block %d bad numBlocks: %d", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[28:32]); got != 0xe48bff56 {
			t.Fatalf("block %d bad familyID: 0x%x", i, got)
		}
		if got := binary.LittleEndian.Uint32(blk[508:512]); got != uf2MagicEnd {
			t.Fatalf("block %d bad magicEnd: 0x%x", i, got)
		}
		recovered = append(recovered, blk[32:32+256]...)
	}
	if !bytes.Equal(recovered[:len(payload)], payload) {
		t.Fatalf("UF2 payload mismatch after round-trip")
	}
}

func TestResolveESPChipIDs(t *testing.T) {
	cases := map[string]uint16{
		"esp32":   0x0000,
		"esp32s2": 0x0002,
		"esp32c3": 0x0005,
		"esp32s3": 0x0009,
		"esp32c6": 0x000D,
	}
	for name, wantID := range cases {
		info, err := resolveESPChip(name)
		if err != nil || info.chipID != wantID {
			t.Fatalf("resolveESPChip(%q) = (%+v, %v), want chipID=0x%04x", name, info, err, wantID)
		}
	}
	// Verify SHA-256 helper sanity.
	sum := sha256.Sum256([]byte("llgo2-esp"))
	if len(sum) != 32 {
		t.Fatal("unexpected sha256 size")
	}
}
