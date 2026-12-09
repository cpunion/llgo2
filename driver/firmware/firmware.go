// Package firmware implements pure-Go (Go 1.20, zero external deps) firmware
// image conversion from embedded ELF executables to raw .bin, Intel .hex,
// Microsoft .uf2, and Espressif ESP32/ESP32-S2/ESP32-C3/ESP32-S3/ESP32-C6
// bootloader application images (.bin / 4 MiB QEMU .img), compatible with
// llgo/cmd/compiler/firmware and TinyGo targets/*.json conventions.
package firmware

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

const (
	maxPadBytes         = 64 * 1024 // match TinyGo/objcopy padding for aligned flash segments (e.g. nRF52840 SoftDevice)
	uf2MagicStart0      = 0x0A324655 // "UF2\n"
	uf2MagicStart1      = 0x9E5D5157
	uf2MagicEnd         = 0x0AB16F30
	uf2FlagFamilyID     = 0x00002000
	espImageMagic       = 0xE9
	espChecksumMagic    = 0xEF
	espFlashImageSize   = 4 * 1024 * 1024 // 4 MiB standard QEMU/esptool flash image
)

// ConvertELF converts an embedded ELF file at elfPath into outPath according
// to format:
//   - "bin": raw flat binary (PT_LOAD ROM image)
//   - "hex": Intel HEX (with Extended Linear Address records for 32-bit addresses)
//   - "uf2": Microsoft UF2 512-byte bootloader blocks (optional uf2FamilyID e.g. "0xe48bff56")
//   - "esp32", "esp32s2", "esp32c3", "esp32s3", "esp32c6": Espressif app image (0xE9 + XOR + SHA-256)
//   - "esp32-img", "esp32s2-img", "esp32c3-img", "esp32s3-img", "esp32c6-img": 4 MiB raw flash image
func ConvertELF(elfPath, outPath, format, uf2FamilyID string) error {
	f := strings.ToLower(strings.TrimSpace(format))
	switch {
	case f == "bin":
		return WriteBin(elfPath, outPath)
	case f == "hex" || f == "ihex":
		return WriteIntelHex(elfPath, outPath)
	case f == "uf2":
		return WriteUF2(elfPath, outPath, uf2FamilyID)
	case f == "zip" || f == "dfu-zip":
		return WriteDFUZip(elfPath, outPath)
	case strings.HasPrefix(f, "esp32"):
		return WriteESPImage(elfPath, outPath, f)
	default:
		return fmt.Errorf("firmware: unsupported format %q", format)
	}
}

// ExtractROM extracts the contiguous loadable ROM bytes and lowest load address
// from an ELF file, mirroring GNU objcopy -O binary / TinyGo extractROM.
func ExtractROM(elfPath string) (uint64, []byte, error) {
	f, err := elf.Open(elfPath)
	if err != nil {
		return 0, nil, fmt.Errorf("firmware: open ELF %q: %w", elfPath, err)
	}
	defer f.Close()

	startAddr := ^uint64(0)
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		if s.Addr < startAddr {
			startAddr = s.Addr
		}
	}

	var progs []*elf.Prog
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Filesz == 0 {
			continue
		}
		progs = append(progs, p)
	}
	if len(progs) == 0 {
		return 0, nil, fmt.Errorf("firmware: ELF %q contains no PT_LOAD segments", elfPath)
	}
	sort.Slice(progs, func(i, j int) bool { return progs[i].Paddr < progs[j].Paddr })

	baseAddr := progs[0].Paddr
	var rom []byte
	for _, p := range progs {
		romEnd := baseAddr + uint64(len(rom))
		if p.Paddr > romEnd {
			diff := p.Paddr - romEnd
			if diff > maxPadBytes {
				return 0, nil, fmt.Errorf("firmware: non-contiguous PT_LOAD segments in %q (gap %d bytes)", elfPath, diff)
			}
			rom = append(rom, make([]byte, diff)...)
		} else if p.Paddr < romEnd {
			// Overlapping segment offset: skip already covered prefix if any.
			continue
		}
		data, err := io.ReadAll(p.Open())
		if err != nil {
			return 0, nil, fmt.Errorf("firmware: read segment from %q: %w", elfPath, err)
		}
		rom = append(rom, data...)
	}

	if startAddr != ^uint64(0) && baseAddr < startAddr && startAddr-baseAddr <= uint64(len(rom)) {
		return startAddr, rom[startAddr-baseAddr:], nil
	}
	return baseAddr, rom, nil
}

// WriteBin extracts a flat raw binary from elfPath and writes it to outPath.
func WriteBin(elfPath, outPath string) error {
	_, rom, err := ExtractROM(elfPath)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, rom, 0o644)
}

// WriteIntelHex converts elfPath to an Intel HEX file (16-byte records with
// Extended Linear Address 0x04 records for 32-bit load addresses).
func WriteIntelHex(elfPath, outPath string) error {
	addr, rom, err := ExtractROM(elfPath)
	if err != nil {
		return err
	}
	hexBytes := EncodeIntelHex(uint32(addr), rom)
	return os.WriteFile(outPath, hexBytes, 0o644)
}

// EncodeIntelHex encodes raw bytes at baseAddr into standard Intel HEX format.
func EncodeIntelHex(baseAddr uint32, data []byte) []byte {
	var buf bytes.Buffer
	writeRec := func(addr16 uint16, recType byte, payload []byte) {
		sum := byte(len(payload)) + byte(addr16>>8) + byte(addr16) + recType
		fmt.Fprintf(&buf, ":%02X%04X%02X", len(payload), addr16, recType)
		for _, b := range payload {
			sum += b
			fmt.Fprintf(&buf, "%02X", b)
		}
		chk := byte(-int8(sum))
		fmt.Fprintf(&buf, "%02X\r\n", chk)
	}

	curHi := uint16(0xFFFF)
	hasHi := false
	curAddr := baseAddr
	for len(data) > 0 {
		hi := uint16(curAddr >> 16)
		if !hasHi || hi != curHi {
			if hi != 0 || hasHi {
				writeRec(0, 0x04, []byte{byte(hi >> 8), byte(hi)})
			}
			curHi = hi
			hasHi = true
		}
		lo := uint16(curAddr & 0xFFFF)
		n := 16
		if len(data) < n {
			n = len(data)
		}
		// Never cross a 64 KiB boundary inside a single Data record.
		rem64k := int(0x10000 - uint32(lo))
		if n > rem64k {
			n = rem64k
		}
		writeRec(lo, 0x00, data[:n])
		data = data[n:]
		curAddr += uint32(n)
	}
	writeRec(0, 0x01, nil)
	return buf.Bytes()
}

// WriteUF2 converts elfPath into a Microsoft UF2 bootloader image at outPath.
func WriteUF2(elfPath, outPath, familyID string) error {
	addr, rom, err := ExtractROM(elfPath)
	if err != nil {
		return err
	}
	uf2Bytes, err := EncodeUF2(uint32(addr), rom, familyID)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, uf2Bytes, 0o644)
}

// EncodeUF2 converts raw bytes at targetAddr into 512-byte UF2 blocks.
func EncodeUF2(targetAddr uint32, input []byte, uf2FamilyID string) ([]byte, error) {
	var flags uint32
	var fam uint32
	if strings.TrimSpace(uf2FamilyID) != "" {
		flags |= uf2FlagFamilyID
		v, err := strconv.ParseUint(strings.TrimSpace(uf2FamilyID), 0, 32)
		if err != nil {
			return nil, fmt.Errorf("firmware: invalid uf2-family-id %q: %w", uf2FamilyID, err)
		}
		fam = uint32(v)
	}
	const chunkSz = 256
	numBlocks := (len(input) + chunkSz - 1) / chunkSz
	if numBlocks == 0 {
		numBlocks = 1
	}
	out := make([]byte, 0, numBlocks*512)
	var blk [512]byte
	for i := 0; i < numBlocks; i++ {
		for j := range blk {
			blk[j] = 0
		}
		off := i * chunkSz
		end := off + chunkSz
		if end > len(input) {
			end = len(input)
		}
		payload := input[off:end]
		binary.LittleEndian.PutUint32(blk[0:4], uf2MagicStart0)
		binary.LittleEndian.PutUint32(blk[4:8], uf2MagicStart1)
		binary.LittleEndian.PutUint32(blk[8:12], flags)
		binary.LittleEndian.PutUint32(blk[12:16], targetAddr+uint32(off))
		binary.LittleEndian.PutUint32(blk[16:20], chunkSz)
		binary.LittleEndian.PutUint32(blk[20:24], uint32(i))
		binary.LittleEndian.PutUint32(blk[24:28], uint32(numBlocks))
		binary.LittleEndian.PutUint32(blk[28:32], fam)
		copy(blk[32:32+476], payload)
		binary.LittleEndian.PutUint32(blk[508:512], uf2MagicEnd)
		out = append(out, blk[:]...)
	}
	return out, nil
}

type espChipInfo struct {
	chipID      uint16
	bootOffset  int64
}

func resolveESPChip(chip string) (espChipInfo, error) {
	switch chip {
	case "esp32":
		return espChipInfo{chipID: 0x0000, bootOffset: 0x1000}, nil
	case "esp32s2":
		return espChipInfo{chipID: 0x0002, bootOffset: 0x1000}, nil
	case "esp32c3":
		return espChipInfo{chipID: 0x0005, bootOffset: 0x0000}, nil
	case "esp32s3":
		return espChipInfo{chipID: 0x0009, bootOffset: 0x0000}, nil
	case "esp32c6":
		return espChipInfo{chipID: 0x000D, bootOffset: 0x0000}, nil
	default:
		return espChipInfo{}, fmt.Errorf("firmware: unsupported ESP chip format %q", chip)
	}
}

// WriteESPImage converts elfPath into an Espressif application image (0xE9 magic,
// sorted 4B-aligned segments, 0xEF XOR checksum, trailing SHA-256 digest).
// When chipFormat ends with "-img" (e.g. "esp32c3-img"), writes a 4 MiB raw
// flash image suitable for QEMU / direct flash programming.
func WriteESPImage(elfPath, outPath, chipFormat string) error {
	f, err := elf.Open(elfPath)
	if err != nil {
		return fmt.Errorf("firmware: open ELF %q: %w", elfPath, err)
	}
	defer f.Close()

	makeFlashImg := strings.HasSuffix(chipFormat, "-img")
	chip := strings.TrimSuffix(chipFormat, "-img")
	info, err := resolveESPChip(chip)
	if err != nil {
		return err
	}

	type seg struct {
		addr uint32
		data []byte
	}
	var segs []seg
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC == 0 || s.Type == elf.SHT_NOBITS || s.Size == 0 {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return fmt.Errorf("firmware: read section %s: %w", s.Name, err)
		}
		// Pad each segment to 4-byte boundary per Espressif bootloader image spec.
		if rem := len(data) % 4; rem != 0 {
			padded := make([]byte, len(data)+(4-rem))
			copy(padded, data)
			data = padded
		}
		segs = append(segs, seg{addr: uint32(s.Addr), data: data})
	}
	if len(segs) == 0 {
		return fmt.Errorf("firmware: ELF %q has no loadable PROGBITS sections", elfPath)
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].addr < segs[j].addr })

	// Merge adjacent contiguous segments to stay well under the 16-segment ROM limit.
	merged := segs[:0]
	for _, sg := range segs {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			if last.addr+uint32(len(last.data)) == sg.addr {
				last.data = append(last.data, sg.data...)
				continue
			}
		}
		merged = append(merged, sg)
	}
	segs = merged
	if len(segs) > 255 {
		return fmt.Errorf("firmware: too many segments (%d) for ESP image", len(segs))
	}

	var img bytes.Buffer
	// 8-byte common header + 16-byte extended header = 24 bytes total.
	hdr := make([]byte, 24)
	hdr[0] = espImageMagic
	hdr[1] = byte(len(segs))
	hdr[2] = 0x02 // DIO SPI mode
	hdr[3] = 0x20 // 4MB flash size (0x2 << 4) | 40MHz SPI speed (0x0)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(f.Entry))
	hdr[8] = 0xEE // WP pin disabled
	// hdr[9..11] = SPI pin drive settings (0)
	binary.LittleEndian.PutUint16(hdr[12:14], info.chipID)
	// hdr[14..22] = min/max chip rev + reserved
	hdr[23] = 0x01 // hash_appended = 1 (SHA-256 appended after checksum)
	img.Write(hdr)

	checksum := byte(espChecksumMagic)
	var segHdr [8]byte
	for _, sg := range segs {
		binary.LittleEndian.PutUint32(segHdr[0:4], sg.addr)
		binary.LittleEndian.PutUint32(segHdr[4:8], uint32(len(sg.data)))
		img.Write(segHdr[:])
		img.Write(sg.data)
		for _, b := range sg.data {
			checksum ^= b
		}
	}

	// Pad to 16-byte boundary minus 1 byte, then write XOR checksum byte.
	padLen := 15 - (img.Len() % 16)
	for i := 0; i < padLen; i++ {
		img.WriteByte(0)
	}
	img.WriteByte(checksum)

	// Append SHA-256 over all preceding bytes (header + segments + padding + checksum).
	sum := sha256.Sum256(img.Bytes())
	img.Write(sum[:])

	appBytes := img.Bytes()
	if !makeFlashImg {
		return os.WriteFile(outPath, appBytes, 0o644)
	}

	// Build 4 MiB flash image with 0xFF erased flash fill and app placed at bootOffset.
	outF, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer outF.Close()
	if err := outF.Truncate(espFlashImageSize); err != nil {
		return err
	}
	if _, err := outF.WriteAt(appBytes, info.bootOffset); err != nil {
		return err
	}
	return nil
}
