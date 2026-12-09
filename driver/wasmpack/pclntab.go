package wasmpack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// PclntabSidecarMagic identifies an external LLGo2 Wasm `.pclntab` sidecar file.
var PclntabSidecarMagic = [8]byte{'L', 'L', 'G', 'O', '2', 'P', 'C', 'L'}

// PclntabEntry maps a WebAssembly code offset or function index to Go symbol & source location.
type PclntabEntry struct {
	PC       uint64
	FuncName string
	File     string
	Line     uint32
}

// PclntabSidecar is a compact, read-only external PC-line symbol table for Wasm targets.
type PclntabSidecar struct {
	Version uint32
	Load    string // "eager" or "lazy"
	Entries []PclntabEntry
}

// ExtractWasmFuncNames parses the WebAssembly `name` custom section (subsection 1: function names).
func ExtractWasmFuncNames(module []byte) map[uint32]string {
	secs, err := parseWasmSections(module)
	if err != nil {
		return nil
	}
	names := make(map[uint32]string)
	for _, s := range secs {
		if s.id != sectionIDCustom || s.name != "name" {
			continue
		}
		off := 0
		for off < len(s.content) {
			subID := s.content[off]
			off++
			subLen, err := readULEB32(s.content, &off)
			if err != nil || int(subLen) > len(s.content)-off {
				break
			}
			subEnd := off + int(subLen)
			if subID == 1 { // function names subsection
				count, err := readULEB32(s.content, &off)
				if err == nil {
					for i := uint32(0); i < count && off < subEnd; i++ {
						idx, err := readULEB32(s.content, &off)
						if err != nil {
							break
						}
						fnName, err := readWasmName(s.content[:subEnd], &off)
						if err != nil {
							break
						}
						names[idx] = fnName
					}
				}
			}
			off = subEnd
		}
	}
	return names
}

// BuildPclntabSidecar extracts PC->file:line entries (from DWARF `.debug_line`) and
// Wasm `name` section function symbols into a compact external `.pclntab` sidecar.
func BuildPclntabSidecar(module []byte, loadMode string) (*PclntabSidecar, error) {
	switch loadMode {
	case "lazy", "required", "background", "none":
	default:
		loadMode = "lazy"
	}
	sc := &PclntabSidecar{
		Version: 1,
		Load:    loadMode,
	}
	if lines, err := ExtractLineMappings(module); err == nil && len(lines) > 0 {
		sc.Entries = make([]PclntabEntry, 0, len(lines))
		for _, lm := range lines {
			sc.Entries = append(sc.Entries, PclntabEntry{
				PC:   lm.WasmOffset,
				File: lm.File,
				Line: uint32(lm.Line),
			})
		}
	}
	// Supplement with Wasm `name` section function table entries if DWARF lines are absent.
	if len(sc.Entries) == 0 {
		funcNames := ExtractWasmFuncNames(module)
		if len(funcNames) > 0 {
			idxs := make([]uint32, 0, len(funcNames))
			for idx := range funcNames {
				idxs = append(idxs, idx)
			}
			sort.Slice(idxs, func(i, j int) bool { return idxs[i] < idxs[j] })
			for _, idx := range idxs {
				sc.Entries = append(sc.Entries, PclntabEntry{
					PC:       uint64(idx),
					FuncName: funcNames[idx],
				})
			}
		}
	}
	return sc, nil
}

// Encode serializes a PclntabSidecar to a compact deduplicated binary format:
//   [8B magic "LLGO2PCL"][4B version][4B flags (bit0=eager)][4B strtab_len][4B entry_count]
//   [strtab UTF-8 NUL-less strings][entries: 8B pc, 4B fnOff, 4B fnLen, 4B fileOff, 4B fileLen, 4B line]
func (s *PclntabSidecar) Encode() []byte {
	strOff := make(map[string]uint32)
	var strTab bytes.Buffer
	intern := func(v string) (uint32, uint32) {
		if v == "" {
			return 0, 0
		}
		if off, ok := strOff[v]; ok {
			return off, uint32(len(v))
		}
		off := uint32(strTab.Len())
		strOff[v] = off
		strTab.WriteString(v)
		return off, uint32(len(v))
	}

	type rawRec struct {
		pc      uint64
		fnOff   uint32
		fnLen   uint32
		fileOff uint32
		fileLen uint32
		line    uint32
	}
	recs := make([]rawRec, len(s.Entries))
	for i, e := range s.Entries {
		fnOff, fnLen := intern(e.FuncName)
		fileOff, fileLen := intern(e.File)
		recs[i] = rawRec{
			pc:      e.PC,
			fnOff:   fnOff,
			fnLen:   fnLen,
			fileOff: fileOff,
			fileLen: fileLen,
			line:    e.Line,
		}
	}

	var buf bytes.Buffer
	buf.Write(PclntabSidecarMagic[:])
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], s.Version)
	var flags uint32
	switch s.Load {
	case "required":
		flags = 1
	case "background":
		flags = 2
	case "none":
		flags = 3
	default:
		flags = 0 // lazy
	}
	binary.LittleEndian.PutUint32(hdr[4:8], flags)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(strTab.Len()))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(recs)))
	buf.Write(hdr[:])
	buf.Write(strTab.Bytes())

	var eb [28]byte
	for _, r := range recs {
		binary.LittleEndian.PutUint64(eb[0:8], r.pc)
		binary.LittleEndian.PutUint32(eb[8:12], r.fnOff)
		binary.LittleEndian.PutUint32(eb[12:16], r.fnLen)
		binary.LittleEndian.PutUint32(eb[16:20], r.fileOff)
		binary.LittleEndian.PutUint32(eb[20:24], r.fileLen)
		binary.LittleEndian.PutUint32(eb[24:28], r.line)
		buf.Write(eb[:])
	}
	return buf.Bytes()
}

// DecodePclntabSidecar parses a binary `.pclntab` sidecar produced by Encode.
func DecodePclntabSidecar(data []byte) (*PclntabSidecar, error) {
	if len(data) < 24 || !bytes.Equal(data[:8], PclntabSidecarMagic[:]) {
		return nil, errors.New("wasmpack: invalid .pclntab sidecar magic")
	}
	ver := binary.LittleEndian.Uint32(data[8:12])
	flags := binary.LittleEndian.Uint32(data[12:16])
	strLen := binary.LittleEndian.Uint32(data[16:20])
	count := binary.LittleEndian.Uint32(data[20:24])
	if uint64(24)+uint64(strLen)+uint64(count)*28 > uint64(len(data)) {
		return nil, errors.New("wasmpack: truncated .pclntab sidecar")
	}
	strTab := data[24 : 24+strLen]
	off := 24 + int(strLen)
	load := "lazy"
	switch flags & 3 {
	case 1:
		load = "required"
	case 2:
		load = "background"
	case 3:
		load = "none"
	}
	sc := &PclntabSidecar{
		Version: ver,
		Load:    load,
		Entries: make([]PclntabEntry, 0, count),
	}
	readStr := func(sOff, sLen uint32) string {
		if sLen == 0 || uint64(sOff)+uint64(sLen) > uint64(len(strTab)) {
			return ""
		}
		return string(strTab[sOff : sOff+sLen])
	}
	for i := uint32(0); i < count; i++ {
		pc := binary.LittleEndian.Uint64(data[off : off+8])
		fnOff := binary.LittleEndian.Uint32(data[off+8 : off+12])
		fnLen := binary.LittleEndian.Uint32(data[off+12 : off+16])
		fileOff := binary.LittleEndian.Uint32(data[off+16 : off+20])
		fileLen := binary.LittleEndian.Uint32(data[off+20 : off+24])
		line := binary.LittleEndian.Uint32(data[off+24 : off+28])
		off += 28
		sc.Entries = append(sc.Entries, PclntabEntry{
			PC:       pc,
			FuncName: readStr(fnOff, fnLen),
			File:     readStr(fileOff, fileLen),
			Line:     line,
		})
	}
	return sc, nil
}

// LookupPC finds the closest entry at or preceding pc (binary search).
func (s *PclntabSidecar) LookupPC(pc uint64) (PclntabEntry, bool) {
	if s == nil || len(s.Entries) == 0 {
		return PclntabEntry{}, false
	}
	i := sort.Search(len(s.Entries), func(i int) bool {
		return s.Entries[i].PC > pc
	})
	if i == 0 {
		return PclntabEntry{}, false
	}
	return s.Entries[i-1], true
}

// RenderPclntabJSLoader returns a lightweight JS helper that loads the external `.pclntab`
// sidecar according to -pclntab-load (lazy, required, background, or none).
func RenderPclntabJSLoader(sidecarURL, loadMode string) string {
	switch loadMode {
	case "lazy", "required", "background", "none":
	default:
		loadMode = "lazy"
	}
	prefetch := loadMode == "required" || loadMode == "background"
	return fmt.Sprintf(`// Generated by llgo2 (-pclntab=external -pclntab-load=%s)
export const LLGO2_PCLNTAB_URL = %q;
export const LLGO2_PCLNTAB_LOAD = %q;
let _pclntabPromise = null;
export function loadLLGo2Pclntab(url = LLGO2_PCLNTAB_URL) {
  if (LLGO2_PCLNTAB_LOAD === "none") return Promise.resolve(null);
  if (!_pclntabPromise) {
    _pclntabPromise = fetch(url).then(r => {
      if (!r.ok) throw new Error("fetch pclntab failed: " + r.status);
      return r.arrayBuffer();
    });
  }
  return _pclntabPromise;
}
if (%v && typeof fetch === "function") {
  void loadLLGo2Pclntab();
}
`, loadMode, sidecarURL, loadMode, prefetch)
}
