package obj

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/internal/fsutil"
)

// ExternalPCLNMagic identifies a native external `.pcln` sidecar emitted by
// `-pclntab=external` on Darwin (Mach-O) and Linux (ELF).
//
// Binary layout (little-endian):
//   Header (28 bytes):
//     [8]byte  magic ("LLGO2EP1")
//     uint32   flags     (bit 0: ELF PIE; runtime base = &__ehdr_start on Linux, &_mh_execute_header on Darwin)
//     uint32   nEntries
//     uint32   nFiles    (1-based file index table; entry 0 is "")
//     uint32   nRows
//     uint32   strTabLen
//   Entries (nEntries * 24 bytes, sorted by rva ascending):
//     uint64   rva           (offset from image base)
//     uint32   sizeAndFlags  (bits 0..29 = size, bit 30 = isWrapper)
//     uint32   nameOff       (offset in strTab, NUL-terminated)
//     uint32   rowsStart     (index into Rows)
//     uint32   nRows         (row count for this function)
//   FileOffs (nFiles * 4 bytes):
//     uint32   strOff        (offset in strTab, NUL-terminated)
//   Rows (nRows * 12 bytes):
//     uint32   relPC
//     uint32   fileIdx
//     uint32   line
//   StrTab (strTabLen bytes, NUL-terminated strings, byte 0 == '\0')
const ExternalPCLNMagic = "LLGO2EP1"

const extPCLNFlagELFPIE = 1 << 0

type extSymInfo struct {
	rva  uint64
	size uint32
	name string
}

type objSymLineInfo struct {
	size  uint32
	files []string
	rows  []pclnRow
}

// WriteExternalPCLN builds a compact `<binPath>.pcln` sidecar from the linked
// executable's symbol table and per-object DWARF line info, allowing lean
// release binaries built with `-pclntab=external` to symbolize stack traces
// and pprof profiles lazily on demand without embedding pclntab sections.
func WriteExternalPCLN(binPath, goos, goarch string, objPaths []string) (string, error) {
	if goos != "darwin" && goos != "linux" {
		return "", nil
	}

	// 1. Collect per-symbol line tables from all compiled .o files.
	bySym := make(map[string]objSymLineInfo, 1024)
	hasResume := make(map[string]bool, 128)
	for _, op := range objPaths {
		if op == "" || !strings.HasSuffix(op, ".o") {
			continue
		}
		p, err := loadOrExtractObjPCLN(op, goos)
		if err != nil || p == nil {
			continue
		}
		for _, fn := range p.funcs {
			clean := fn.sym
			if goos == "darwin" {
				clean = strings.TrimPrefix(clean, "_")
			}
			if strings.HasSuffix(clean, "$resume") {
				hasResume[strings.TrimSuffix(clean, "$resume")] = true
			}
			if _, exists := bySym[clean]; !exists || len(fn.rows) > len(bySym[clean].rows) {
				bySym[clean] = objSymLineInfo{
					size:  fn.size,
					files: p.files,
					rows:  fn.rows,
				}
			}
		}
	}

	// 2. Read final linked symbol addresses from the executable.
	var syms []extSymInfo
	var flags uint32
	var err error
	switch goos {
	case "darwin":
		syms, err = readLinkedMachoSyms(binPath)
	case "linux":
		syms, flags, err = readLinkedELFSyms(binPath)
	}
	if err != nil {
		return "", err
	}
	for _, s := range syms {
		if strings.HasSuffix(s.name, "$resume") {
			hasResume[strings.TrimSuffix(s.name, "$resume")] = true
		}
	}

	// 3. Intern strings, files, and rows.
	strTab := []byte{0}
	strIdx := map[string]uint32{"": 0}
	internStr := func(s string) uint32 {
		if off, ok := strIdx[s]; ok {
			return off
		}
		off := uint32(len(strTab))
		strTab = append(strTab, s...)
		strTab = append(strTab, 0)
		strIdx[s] = off
		return off
	}

	fileOffs := []uint32{0} // 1-based; index 0 is ""
	fileIdx := map[string]uint32{"": 0}
	internFile := func(f string) uint32 {
		if idx, ok := fileIdx[f]; ok {
			return idx
		}
		idx := uint32(len(fileOffs))
		fileOffs = append(fileOffs, internStr(f))
		fileIdx[f] = idx
		return idx
	}

	type encodedEntry struct {
		rva          uint64
		sizeAndFlags uint32
		nameOff      uint32
		rowsStart    uint32
		nRows        uint32
	}
	entries := make([]encodedEntry, 0, len(syms))
	var rows []pclnRow

	for _, s := range syms {
		sz := s.size
		info, hasInfo := bySym[s.name]
		if sz == 0 && hasInfo {
			sz = info.size
		}
		if sz == 0 {
			continue
		}
		if sz > 0x3FFFFFFF {
			sz = 0x3FFFFFFF
		}
		sf := sz
		if isWrapperPCLNSym(s.name, hasResume) {
			sf |= 0x40000000
		}
		nameOff := internStr(s.name)
		rStart := uint32(len(rows))
		rCount := uint32(0)
		if hasInfo && len(info.rows) > 0 {
			for _, r := range info.rows {
				var gFile uint32
				if int(r.fileIdx) < len(info.files) {
					gFile = internFile(info.files[r.fileIdx])
				}
				rows = append(rows, pclnRow{
					relPC:   r.relPC,
					fileIdx: gFile,
					line:    r.line,
				})
				rCount++
			}
		}
		entries = append(entries, encodedEntry{
			rva:          s.rva,
			sizeAndFlags: sf,
			nameOff:      nameOff,
			rowsStart:    rStart,
			nRows:        rCount,
		})
	}

	// 4. Serialize header + tables.
	totalSize := 28 + len(entries)*24 + len(fileOffs)*4 + len(rows)*12 + len(strTab)
	buf := bytes.NewBuffer(make([]byte, 0, totalSize))
	buf.WriteString(ExternalPCLNMagic)
	var hdr [20]byte
	binary.LittleEndian.PutUint32(hdr[0:4], flags)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(entries)))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(fileOffs)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(rows)))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(strTab)))
	buf.Write(hdr[:])

	var eb [24]byte
	for _, e := range entries {
		binary.LittleEndian.PutUint64(eb[0:8], e.rva)
		binary.LittleEndian.PutUint32(eb[8:12], e.sizeAndFlags)
		binary.LittleEndian.PutUint32(eb[12:16], e.nameOff)
		binary.LittleEndian.PutUint32(eb[16:20], e.rowsStart)
		binary.LittleEndian.PutUint32(eb[20:24], e.nRows)
		buf.Write(eb[:])
	}
	var fb [4]byte
	for _, fo := range fileOffs {
		binary.LittleEndian.PutUint32(fb[:], fo)
		buf.Write(fb[:])
	}
	var rb [12]byte
	for _, r := range rows {
		binary.LittleEndian.PutUint32(rb[0:4], r.relPC)
		binary.LittleEndian.PutUint32(rb[4:8], r.fileIdx)
		binary.LittleEndian.PutUint32(rb[8:12], r.line)
		buf.Write(rb[:])
	}
	buf.Write(strTab)

	sidecarPath := binPath + ".pcln"
	if err := fsutil.WriteAtomic(sidecarPath, buf.Bytes()); err != nil {
		return "", fmt.Errorf("write external pcln %q: %w", sidecarPath, err)
	}
	return sidecarPath, nil
}

func readLinkedMachoSyms(binPath string) ([]extSymInfo, error) {
	mf, err := macho.Open(binPath)
	if err != nil {
		return nil, fmt.Errorf("open Mach-O %q: %w", binPath, err)
	}
	defer mf.Close()
	if mf.Symtab == nil {
		return nil, nil
	}
	textSeg := mf.Segment("__TEXT")
	if textSeg == nil {
		return nil, nil
	}
	linkBase := textSeg.Addr
	textSects := make(map[uint8]*macho.Section)
	for i, sec := range mf.Sections {
		if sec.Seg == "__TEXT" && (sec.Name == "__text" || sec.Name == "__textcoal_nt" || sec.Name == "__text_startup") {
			textSects[uint8(i+1)] = sec
		}
	}
	type rawSym struct {
		addr uint64
		end  uint64
		name string
	}
	raw := make([]rawSym, 0, len(mf.Symtab.Syms))
	for _, s := range mf.Symtab.Syms {
		if s.Type&0xE0 != 0 || s.Sect == 0 || s.Value < linkBase {
			continue
		}
		sec := textSects[s.Sect]
		if sec == nil {
			continue
		}
		name := strings.TrimPrefix(s.Name, "_")
		if name == "" || strings.HasPrefix(name, "ltmp") || strings.HasPrefix(name, "L") {
			continue
		}
		raw = append(raw, rawSym{
			addr: s.Value,
			end:  sec.Addr + sec.Size,
			name: name,
		})
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].addr != raw[j].addr {
			return raw[i].addr < raw[j].addr
		}
		return raw[i].name < raw[j].name
	})
	out := make([]extSymInfo, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if i > 0 && raw[i].addr == raw[i-1].addr {
			continue
		}
		end := raw[i].end
		for j := i + 1; j < len(raw); j++ {
			if raw[j].addr > raw[i].addr {
				if raw[j].addr < end {
					end = raw[j].addr
				}
				break
			}
		}
		if end <= raw[i].addr {
			continue
		}
		out = append(out, extSymInfo{
			rva:  raw[i].addr - linkBase,
			size: uint32(end - raw[i].addr),
			name: raw[i].name,
		})
	}
	return out, nil
}

func readLinkedELFSyms(binPath string) ([]extSymInfo, uint32, error) {
	ef, err := elf.Open(binPath)
	if err != nil {
		return nil, 0, fmt.Errorf("open ELF %q: %w", binPath, err)
	}
	defer ef.Close()
	var flags uint32
	if ef.Type == elf.ET_DYN {
		flags |= extPCLNFlagELFPIE
	}
	allSyms, err := ef.Symbols()
	if err != nil || len(allSyms) == 0 {
		allSyms, _ = ef.DynamicSymbols()
	}
	type rawSym struct {
		addr uint64
		size uint64
		name string
	}
	raw := make([]rawSym, 0, len(allSyms))
	for _, s := range allSyms {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Section == elf.SHN_UNDEF || s.Value == 0 || s.Name == "" {
			continue
		}
		raw = append(raw, rawSym{addr: s.Value, size: s.Size, name: s.Name})
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].addr != raw[j].addr {
			return raw[i].addr < raw[j].addr
		}
		return raw[i].size > raw[j].size
	})
	out := make([]extSymInfo, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if i > 0 && raw[i].addr == raw[i-1].addr {
			continue
		}
		sz := raw[i].size
		if sz == 0 {
			for j := i + 1; j < len(raw); j++ {
				if raw[j].addr > raw[i].addr {
					sz = raw[j].addr - raw[i].addr
					break
				}
			}
		}
		if sz == 0 {
			continue
		}
		out = append(out, extSymInfo{
			rva:  raw[i].addr,
			size: uint32(sz),
			name: raw[i].name,
		})
	}
	return out, flags, nil
}
