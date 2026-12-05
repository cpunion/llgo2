package driver

import (
	"bufio"
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
)

type pclnRow struct {
	relPC   uint32
	fileIdx uint32
	line    uint32
}

type pclnFunc struct {
	sym  string
	size uint32
	rows []pclnRow
}

type objPCLN struct {
	files []string
	funcs []pclnFunc
}

const pclnCacheMagic = "LPCLN1\x00\x03"

func loadOrExtractObjPCLN(objPath, goos string) (*objPCLN, error) {
	cachePath := objPath + ".pcln"
	if data, err := os.ReadFile(cachePath); err == nil {
		if parsed, ok := decodeObjPCLN(data); ok {
			return parsed, nil
		}
	}
	var parsed *objPCLN
	var err error
	switch goos {
	case "darwin":
		parsed, err = extractMachoObjPCLN(objPath)
	case "linux":
		parsed, err = extractELFObjPCLN(objPath)
	default:
		return nil, nil
	}
	if err != nil || parsed == nil {
		return nil, err
	}
	if encoded := encodeObjPCLN(parsed); len(encoded) > 0 {
		tmp := cachePath + ".tmp"
		if werr := os.WriteFile(tmp, encoded, 0o644); werr == nil {
			_ = os.Rename(tmp, cachePath)
		}
	}
	return parsed, nil
}

func encodeObjPCLN(p *objPCLN) []byte {
	var b bytes.Buffer
	b.WriteString(pclnCacheMagic)
	var u4 [4]byte
	putU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(u4[:], v)
		b.Write(u4[:])
	}
	putStr := func(s string) {
		putU32(uint32(len(s)))
		b.WriteString(s)
	}
	putU32(uint32(len(p.files)))
	for _, f := range p.files {
		putStr(f)
	}
	putU32(uint32(len(p.funcs)))
	for _, fn := range p.funcs {
		putStr(fn.sym)
		putU32(fn.size)
		putU32(uint32(len(fn.rows)))
		for _, r := range fn.rows {
			putU32(r.relPC)
			putU32(r.fileIdx)
			putU32(r.line)
		}
	}
	return b.Bytes()
}

func decodeObjPCLN(data []byte) (*objPCLN, bool) {
	if len(data) < len(pclnCacheMagic)+8 || string(data[:len(pclnCacheMagic)]) != pclnCacheMagic {
		return nil, false
	}
	pos := len(pclnCacheMagic)
	getU32 := func() (uint32, bool) {
		if pos+4 > len(data) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(data[pos : pos+4])
		pos += 4
		return v, true
	}
	getStr := func() (string, bool) {
		n, ok := getU32()
		if !ok || pos+int(n) > len(data) {
			return "", false
		}
		s := string(data[pos : pos+int(n)])
		pos += int(n)
		return s, true
	}
	nf, ok := getU32()
	if !ok {
		return nil, false
	}
	out := &objPCLN{files: make([]string, nf)}
	for i := uint32(0); i < nf; i++ {
		s, ok := getStr()
		if !ok {
			return nil, false
		}
		out.files[i] = s
	}
	nfn, ok := getU32()
	if !ok {
		return nil, false
	}
	out.funcs = make([]pclnFunc, nfn)
	for i := uint32(0); i < nfn; i++ {
		sym, ok := getStr()
		if !ok {
			return nil, false
		}
		sz, ok := getU32()
		if !ok {
			return nil, false
		}
		nr, ok := getU32()
		if !ok {
			return nil, false
		}
		rows := make([]pclnRow, nr)
		for j := uint32(0); j < nr; j++ {
			rpc, ok1 := getU32()
			fi, ok2 := getU32()
			ln, ok3 := getU32()
			if !ok1 || !ok2 || !ok3 {
				return nil, false
			}
			rows[j] = pclnRow{relPC: rpc, fileIdx: fi, line: ln}
		}
		out.funcs[i] = pclnFunc{sym: sym, size: sz, rows: rows}
	}
	return out, true
}

func isGoPCLNSym(name string, isDarwin bool) bool {
	if name == "" {
		return false
	}
	if isDarwin && strings.HasPrefix(name, "_") {
		name = name[1:]
	}
	if name == "main" || strings.HasPrefix(name, "__llgo2_") || strings.HasPrefix(name, "_llgo2_") ||
		strings.HasPrefix(name, "llgo2_") || strings.HasPrefix(name, "ltmp") ||
		strings.HasPrefix(name, "l_") || strings.HasPrefix(name, "L") {
		return false
	}
	// Go symbols always contain a package separator '.'
	return strings.Contains(name, ".")
}

func extractMachoObjPCLN(objPath string) (*objPCLN, error) {
	mf, err := macho.Open(objPath)
	if err != nil {
		return nil, nil
	}
	defer mf.Close()
	if mf.Symtab == nil {
		return &objPCLN{}, nil
	}
	dw, err := mf.DWARF()
	if err != nil || dw == nil {
		return &objPCLN{}, nil
	}

	// Collect all executable __TEXT sections (usually section 1 = __text).
	textSects := make(map[uint8]*macho.Section)
	for i, sec := range mf.Sections {
		if sec.Seg == "__TEXT" && (sec.Name == "__text" || sec.Name == "__textcoal_nt") {
			textSects[uint8(i+1)] = sec
		}
	}
	if len(textSects) == 0 {
		return &objPCLN{}, nil
	}

	type textSym struct {
		name  string
		sect  uint8
		addr  uint64
		size  uint64
		keep  bool
		rows  []pclnRow
	}
	var syms []textSym
	for _, s := range mf.Symtab.Syms {
		if _, ok := textSects[s.Sect]; !ok {
			continue
		}
		// N_TYPE == N_SECT (0x0e); ignore stab entries (N_STAB = 0xe0).
		if (s.Type&0xe0) != 0 || (s.Type&0x0e) != 0x0e {
			continue
		}
		isExt := (s.Type & 0x01) != 0
		if !isExt {
			// Skip local labels like ltmp0 so they don't split external functions.
			continue
		}
		syms = append(syms, textSym{
			name: s.Name,
			sect: s.Sect,
			addr: s.Value,
			keep: isGoPCLNSym(s.Name, true),
		})
	}
	if len(syms) == 0 {
		return &objPCLN{}, nil
	}
	sort.Slice(syms, func(i, j int) bool {
		if syms[i].addr != syms[j].addr {
			return syms[i].addr < syms[j].addr
		}
		return syms[i].name < syms[j].name
	})
	for i := range syms {
		sec := textSects[syms[i].sect]
		secEnd := sec.Addr + sec.Size
		end := secEnd
		for j := i + 1; j < len(syms); j++ {
			if syms[j].sect == syms[i].sect && syms[j].addr > syms[i].addr {
				end = syms[j].addr
				break
			}
		}
		if end > syms[i].addr {
			syms[i].size = end - syms[i].addr
		}
	}

	out := &objPCLN{}
	fileMap := make(map[string]uint32)
	internFile := func(f string) uint32 {
		if idx, ok := fileMap[f]; ok {
			return idx
		}
		idx := uint32(len(out.files))
		out.files = append(out.files, f)
		fileMap[f] = idx
		return idx
	}

	r := dw.Reader()
	for {
		ent, err := r.Next()
		if err != nil || ent == nil {
			break
		}
		if ent.Tag != dwarf.TagCompileUnit {
			r.SkipChildren()
			continue
		}
		lr, err := dw.LineReader(ent)
		if err != nil || lr == nil {
			continue
		}
		var le dwarf.LineEntry
		for {
			err := lr.Next(&le)
			if err == io.EOF || err != nil {
				break
			}
			if le.EndSequence || le.File == nil || le.Line <= 0 {
				continue
			}
			// Binary search owning symbol.
			idx := sort.Search(len(syms), func(k int) bool { return syms[k].addr > le.Address }) - 1
			if idx < 0 || !syms[idx].keep {
				continue
			}
			s := &syms[idx]
			if le.Address < s.addr || le.Address >= s.addr+s.size {
				continue
			}
			relPC := uint32(le.Address - s.addr)
			fidx := internFile(le.File.Name)
			ln := uint32(le.Line)
			if n := len(s.rows); n > 0 {
				last := &s.rows[n-1]
				if last.relPC == relPC {
					last.fileIdx = fidx
					last.line = ln
					continue
				}
				if last.fileIdx == fidx && last.line == ln {
					continue
				}
			}
			s.rows = append(s.rows, pclnRow{relPC: relPC, fileIdx: fidx, line: ln})
		}
	}

	for i := range syms {
		if !syms[i].keep || syms[i].size == 0 || len(syms[i].rows) == 0 {
			continue
		}
		out.funcs = append(out.funcs, pclnFunc{
			sym:  syms[i].name,
			size: uint32(syms[i].size),
			rows: syms[i].rows,
		})
	}
	return out, nil
}

func extractELFObjPCLN(objPath string) (*objPCLN, error) {
	ef, err := elf.Open(objPath)
	if err != nil {
		return nil, nil
	}
	defer ef.Close()
	dw, err := ef.DWARF()
	if err != nil || dw == nil {
		return &objPCLN{}, nil
	}
	esyms, err := ef.Symbols()
	if err != nil {
		return &objPCLN{}, nil
	}
	type textSym struct {
		name string
		sect elf.SectionIndex
		addr uint64
		size uint64
		rows []pclnRow
	}
	var syms []textSym
	for _, s := range esyms {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Section == elf.SHN_UNDEF || s.Size == 0 {
			continue
		}
		bind := elf.ST_BIND(s.Info)
		if bind != elf.STB_GLOBAL && bind != elf.STB_WEAK {
			continue
		}
		if !isGoPCLNSym(s.Name, false) {
			continue
		}
		syms = append(syms, textSym{
			name: s.Name,
			sect: s.Section,
			addr: s.Value,
			size: s.Size,
		})
	}
	if len(syms) == 0 {
		return &objPCLN{}, nil
	}
	sort.Slice(syms, func(i, j int) bool { return syms[i].addr < syms[j].addr })

	out := &objPCLN{}
	fileMap := make(map[string]uint32)
	internFile := func(f string) uint32 {
		if idx, ok := fileMap[f]; ok {
			return idx
		}
		idx := uint32(len(out.files))
		out.files = append(out.files, f)
		fileMap[f] = idx
		return idx
	}
	r := dw.Reader()
	for {
		ent, err := r.Next()
		if err != nil || ent == nil {
			break
		}
		if ent.Tag != dwarf.TagCompileUnit {
			r.SkipChildren()
			continue
		}
		lr, err := dw.LineReader(ent)
		if err != nil || lr == nil {
			continue
		}
		var le dwarf.LineEntry
		for {
			err := lr.Next(&le)
			if err == io.EOF || err != nil {
				break
			}
			if le.EndSequence || le.File == nil || le.Line <= 0 {
				continue
			}
			idx := sort.Search(len(syms), func(k int) bool { return syms[k].addr > le.Address }) - 1
			if idx < 0 {
				continue
			}
			s := &syms[idx]
			if le.Address < s.addr || le.Address >= s.addr+s.size {
				continue
			}
			relPC := uint32(le.Address - s.addr)
			fidx := internFile(le.File.Name)
			ln := uint32(le.Line)
			if n := len(s.rows); n > 0 {
				last := &s.rows[n-1]
				if last.relPC == relPC {
					last.fileIdx = fidx
					last.line = ln
					continue
				}
				if last.fileIdx == fidx && last.line == ln {
					continue
				}
			}
			s.rows = append(s.rows, pclnRow{relPC: relPC, fileIdx: fidx, line: ln})
		}
	}
	for i := range syms {
		if len(syms[i].rows) == 0 {
			continue
		}
		out.funcs = append(out.funcs, pclnFunc{
			sym:  syms[i].name,
			size: uint32(syms[i].size),
			rows: syms[i].rows,
		})
	}
	return out, nil
}

func appendUleb128(dst []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if v == 0 {
			break
		}
	}
	return dst
}

func appendSleb128(dst []byte, v int64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		done := (v == 0 && (b&0x40) == 0) || (v == -1 && (b&0x40) != 0)
		if !done {
			b |= 0x80
		}
		dst = append(dst, b)
		if done {
			break
		}
	}
	return dst
}

func encodePCLNStream(rows []pclnRow, globalFileIdxs []uint32, pcShift uint) []byte {
	if len(rows) == 0 {
		return []byte{0}
	}
	var buf []byte
	curFile := globalFileIdxs[rows[0].fileIdx]
	curLine := int64(rows[0].line)
	curPC := uint32(0)
	buf = appendUleb128(buf, uint64(curFile))
	buf = appendUleb128(buf, uint64(rows[0].line))
	for i := 1; i < len(rows); i++ {
		r := rows[i]
		if r.relPC <= curPC {
			continue
		}
		pcSteps := uint64((r.relPC - curPC) >> pcShift)
		if pcSteps == 0 {
			continue
		}
		fIdx := globalFileIdxs[r.fileIdx]
		if fIdx != curFile {
			buf = append(buf, 0x01)
			buf = appendUleb128(buf, uint64(fIdx))
			curFile = fIdx
		}
		lineDelta := int64(r.line) - curLine
		if pcSteps >= 1 && pcSteps <= 14 && lineDelta >= -4 && lineDelta <= 11 {
			op := byte(0x20 + ((pcSteps - 1) << 4) + uint64(lineDelta+4))
			buf = append(buf, op)
		} else if pcSteps >= 1 && pcSteps <= 29 {
			buf = append(buf, byte(pcSteps+1))
			buf = appendSleb128(buf, lineDelta)
		} else {
			buf = append(buf, 0x1F)
			buf = appendUleb128(buf, pcSteps)
			buf = appendSleb128(buf, lineDelta)
		}
		curPC += uint32(pcSteps << pcShift)
		curLine = int64(r.line)
	}
	buf = append(buf, 0x00)
	return buf
}

func asmQuoteSym(sym string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(sym); i++ {
		c := sym[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

func splitFileDirBase(path string) (string, string) {
	if idx := strings.LastIndexByte(path, '/'); idx >= 0 {
		if idx == 0 {
			return "/", path[1:]
		}
		return path[:idx], path[idx+1:]
	}
	return "", path
}

func encodePCLNFilePool(files []string) []byte {
	// Deduplicate directories and find longest common prefix across non-empty dirs.
	dirs := []string{""} // dirIdx 0 = empty dir
	dirMap := map[string]uint32{"": 0}
	type fileEnt struct {
		dirIdx uint32
		base   string
	}
	fents := make([]fileEnt, len(files))
	for i, p := range files {
		d, b := splitFileDirBase(p)
		dIdx, ok := dirMap[d]
		if !ok {
			dIdx = uint32(len(dirs))
			dirs = append(dirs, d)
			dirMap[d] = dIdx
		}
		fents[i] = fileEnt{dirIdx: dIdx, base: b}
	}

	// Pick the most frequent path prefix ending at "/src/" (e.g. GOROOT/src) or "/llgo2/".
	prefixCount := make(map[string]int)
	for _, d := range dirs[1:] {
		if idx := strings.Index(d, "/src/"); idx > 0 {
			prefixCount[d[:idx+4]]++
		} else if strings.HasSuffix(d, "/src") {
			prefixCount[d]++
		}
	}
	commonPrefix := ""
	bestScore := 0
	for pfx, cnt := range prefixCount {
		score := cnt * len(pfx)
		if cnt >= 2 && score > bestScore {
			bestScore = score
			commonPrefix = pfx
		}
	}

	var buf bytes.Buffer
	var u4 [4]byte
	putU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(u4[:], v)
		buf.Write(u4[:])
	}
	putU32(uint32(len(commonPrefix)))
	buf.WriteString(commonPrefix)
	putU32(uint32(len(dirs)))
	for _, d := range dirs {
		if commonPrefix != "" && strings.HasPrefix(d, commonPrefix) {
			buf.WriteByte(1)
			buf.WriteString(d[len(commonPrefix):])
		} else {
			buf.WriteByte(0)
			buf.WriteString(d)
		}
		buf.WriteByte(0)
	}
	putU32(uint32(len(fents)))
	for _, fe := range fents {
		buf.Write(appendUleb128(nil, uint64(fe.dirIdx)))
		buf.WriteString(fe.base)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func isWrapperPCLNSym(name string, hasResume map[string]bool) bool {
	if strings.HasSuffix(name, "$iface") ||
		strings.HasSuffix(name, "$tfn") ||
		strings.HasSuffix(name, "$bound") ||
		strings.HasSuffix(name, "$thunk") ||
		strings.Contains(name, ".defer$") {
		return true
	}
	if hasResume[name] {
		return true
	}
	return false
}

type pclnEncodedFunc struct {
	sym       string
	size      uint32
	inlineVal uint32 // non-zero when isInline=true: (fileIdx<<19)|line
	isInline  bool
	stream    []byte
}

func encodeObjPCLNFuncs(p *objPCLN, goarch string) ([]byte, []pclnEncodedFunc) {
	if p == nil || len(p.funcs) == 0 {
		return nil, nil
	}
	pcShift := uint(0)
	if goarch == "arm64" {
		pcShift = 2
	}
	files := []string{""}
	fileIdxMap := map[string]uint32{"": 0}
	gIdxs := make([]uint32, len(p.files))
	for i, f := range p.files {
		if idx, ok := fileIdxMap[f]; ok {
			gIdxs[i] = idx
		} else {
			idx := uint32(len(files))
			files = append(files, f)
			fileIdxMap[f] = idx
			gIdxs[i] = idx
		}
	}
	hasResume := make(map[string]bool)
	for _, fn := range p.funcs {
		if strings.HasSuffix(fn.sym, "$resume") {
			hasResume[strings.TrimSuffix(fn.sym, "$resume")] = true
		}
	}
	seenSym := make(map[string]bool, len(p.funcs))
	funcs := make([]pclnEncodedFunc, 0, len(p.funcs))
	for _, fn := range p.funcs {
		if seenSym[fn.sym] {
			continue
		}
		seenSym[fn.sym] = true
		var wrapBit uint32
		if isWrapperPCLNSym(fn.sym, hasResume) {
			wrapBit = 0x40000000
		}
		if len(fn.rows) == 1 && fn.size < 0x40000000 {
			fi := gIdxs[fn.rows[0].fileIdx]
			ln := fn.rows[0].line
			if fi < 4096 && ln < 0x80000 {
				funcs = append(funcs, pclnEncodedFunc{
					sym:       fn.sym,
					size:      fn.size | 0x80000000 | wrapBit,
					inlineVal: (fi << 19) | (ln & 0x7FFFF),
					isInline:  true,
				})
				continue
			}
		}
		funcs = append(funcs, pclnEncodedFunc{
			sym:    fn.sym,
			size:   (fn.size & 0x3FFFFFFF) | wrapBit,
			stream: encodePCLNStream(fn.rows, gIdxs, pcShift),
		})
	}
	if len(funcs) == 0 {
		return nil, nil
	}
	return encodePCLNFilePool(files), funcs
}

// writeDarwinPCLNObj emits a self-contained Mach-O 64-bit relocatable object
// directly in pure Go (zero clang subprocesses, ~0.05 ms per package, full
// MH_SUBSECTIONS_VIA_SYMBOLS + LIVE_SUPPORT dead-strip compatibility).
func writeDarwinPCLNObj(goarch string, filePoolBytes []byte, funcs []pclnEncodedFunc) ([]byte, error) {
	var cpuType, cpuSubType uint32
	var relocSub, relocUnsigned uint32
	switch goarch {
	case "arm64":
		cpuType = 0x0100000c // CPU_TYPE_ARM64
		cpuSubType = 0
		relocSub = 1      // ARM64_RELOC_SUBTRACTOR
		relocUnsigned = 0 // ARM64_RELOC_UNSIGNED
	case "amd64":
		cpuType = 0x01000007 // CPU_TYPE_X86_64
		cpuSubType = 3       // CPU_SUBTYPE_X86_64_ALL
		relocSub = 5         // X86_64_RELOC_SUBTRACTOR
		relocUnsigned = 0    // X86_64_RELOC_UNSIGNED
	default:
		return nil, fmt.Errorf("unsupported darwin arch %q for pcln object", goarch)
	}

	// Build section 2 (__llgo2_pclnd, S_REGULAR) contents: each function gets its
	// own private 4-byte-aligned atom l_pclnd_i = [pool_rel(4B), inlineVal(4B)|stream].
	// Putting pool_rel in regular section __llgo2_pclnd (NOT LIVE_SUPPORT __llgo2_pcln)
	// guarantees that l_pcln_i has NO shared relocation target across functions, so
	// ld64 -dead_strip cleanly strips every dead function and its pcln metadata!
	var pclndBuf bytes.Buffer
	streamOff := make([]uint64, len(funcs))
	for i, fn := range funcs {
		for pclndBuf.Len()%4 != 0 {
			pclndBuf.WriteByte(0)
		}
		streamOff[i] = uint64(pclndBuf.Len())
		pclndBuf.Write([]byte{0, 0, 0, 0}) // pool_rel placeholder (relocated below)
		if fn.isInline {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], fn.inlineVal)
			pclndBuf.Write(b[:])
		} else {
			pclndBuf.Write(fn.stream)
		}
	}
	pclndBytes := pclndBuf.Bytes()

	// Section virtual addresses within the single LC_SEGMENT_64:
	//   sec 1: __llgo2_pclnf at addr 0 (4-byte aligned)
	//   sec 2: __llgo2_pclnd at addr pclndAddr (4-byte aligned)
	//   sec 3: __llgo2_pcln  at addr pclnAddr (4-byte aligned)
	pclnfSize := uint64(len(filePoolBytes))
	pclndAddr := (pclnfSize + 3) &^ 3
	pclndPad := int(pclndAddr - pclnfSize)
	pclndSize := uint64(len(pclndBytes))
	pclnAddr := (pclndAddr + pclndSize + 3) &^ 3
	pclnPad := int(pclnAddr - (pclndAddr + pclndSize))
	pclnSize := uint64(len(funcs)) * 12
	segSize := pclnAddr + pclnSize

	// Build string table and symbol table (locals first, then undefined externs).
	var strTab bytes.Buffer
	strTab.WriteByte(0) // Mach-O strtab starts with NUL
	addStr := func(s string) uint32 {
		off := uint32(strTab.Len())
		strTab.WriteString(s)
		strTab.WriteByte(0)
		return off
	}

	type machoSym struct {
		strx  uint32
		ntype uint8
		sect  uint8
		desc  uint16
		value uint64
	}
	nLocal := 1 + len(funcs) + len(funcs)
	nUndef := len(funcs)
	syms := make([]machoSym, 0, nLocal+nUndef)

	// Local symbol 0: l_pclnf_0 in section 1 (__llgo2_pclnf).
	symPoolIdx := uint32(len(syms))
	syms = append(syms, machoSym{
		strx:  addStr("l_pclnf_0"),
		ntype: 0x0e, // N_SECT
		sect:  1,
		value: 0,
	})

	// Local symbols for each per-function payload: l_pclnd_<i> in section 2 (__llgo2_pclnd).
	symStreamIdx := make([]uint32, len(funcs))
	for i := range funcs {
		symStreamIdx[i] = uint32(len(syms))
		syms = append(syms, machoSym{
			strx:  addStr(fmt.Sprintf("l_pclnd_%d", i)),
			ntype: 0x0e,
			sect:  2,
			value: pclndAddr + streamOff[i],
		})
	}

	// Local symbols for each entry: l_pcln_<i> in section 3 (__llgo2_pcln).
	symEntryIdx := make([]uint32, len(funcs))
	for i := range funcs {
		symEntryIdx[i] = uint32(len(syms))
		syms = append(syms, machoSym{
			strx:  addStr(fmt.Sprintf("l_pcln_%d", i)),
			ntype: 0x0e,
			sect:  3,
			value: pclnAddr + uint64(i)*12,
		})
	}

	// Undefined external symbols for each target function.
	symExternIdx := make([]uint32, len(funcs))
	for i, fn := range funcs {
		asym := fn.sym
		if !strings.HasPrefix(asym, "_") {
			asym = "_" + asym
		}
		symExternIdx[i] = uint32(len(syms))
		syms = append(syms, machoSym{
			strx:  addStr(asym),
			ntype: 0x01, // N_UNDF | N_EXT
			sect:  0,
			value: 0,
		})
	}

	// Build section 2 (__llgo2_pclnd) relocations (pool_rel = l_pclnf_0 - l_pclnd_i)
	// and section 3 (__llgo2_pcln) bytes + relocations (12B entries).
	type machoReloc struct {
		addr int32
		info uint32
	}
	makeRelocInfo := func(symIdx, rtype uint32) uint32 {
		// r_symbolnum(24) | r_pcrel(0)<<24 | r_length(2=4B)<<25 | r_extern(1)<<27 | r_type(4)<<28
		return (symIdx & 0x00FFFFFF) | (2 << 25) | (1 << 27) | ((rtype & 0xF) << 28)
	}

	pclndRelocs := make([]machoReloc, 0, len(funcs)*2)
	for i := range funcs {
		off := int32(streamOff[i])
		pclndRelocs = append(pclndRelocs,
			machoReloc{addr: off, info: makeRelocInfo(symStreamIdx[i], relocSub)},
			machoReloc{addr: off, info: makeRelocInfo(symPoolIdx, relocUnsigned)},
		)
	}

	pclnBytes := make([]byte, len(funcs)*12)
	pclnRelocs := make([]machoReloc, 0, len(funcs)*4)
	for i, fn := range funcs {
		base := i * 12
		entrySym := symEntryIdx[i]
		// +0: fn_rel = _fn - (l_pcln_i + 0)
		binary.LittleEndian.PutUint32(pclnBytes[base+0:], 0)
		pclnRelocs = append(pclnRelocs,
			machoReloc{addr: int32(base + 0), info: makeRelocInfo(entrySym, relocSub)},
			machoReloc{addr: int32(base + 0), info: makeRelocInfo(symExternIdx[i], relocUnsigned)},
		)
		// +4: fn_size (with bit31=isInline, bit30=isWrapper)
		binary.LittleEndian.PutUint32(pclnBytes[base+4:], fn.size)
		// +8: data_rel = l_pclnd_i - (l_pcln_i + 8)
		neg8 := int32(-8)
		binary.LittleEndian.PutUint32(pclnBytes[base+8:], uint32(neg8))
		pclnRelocs = append(pclnRelocs,
			machoReloc{addr: int32(base + 8), info: makeRelocInfo(entrySym, relocSub)},
			machoReloc{addr: int32(base + 8), info: makeRelocInfo(symStreamIdx[i], relocUnsigned)},
		)
	}

	// Pad string table to 8-byte alignment.
	for strTab.Len()%8 != 0 {
		strTab.WriteByte(0)
	}
	strBytes := strTab.Bytes()

	// File layout offsets.
	const (
		headerSize = 32
		segCmdSize = 72 + 3*80 // 312
		buildCmdSz = 24
		symCmdSize = 24
		dysymCmdSz = 80
		sizeofCmds = segCmdSize + buildCmdSz + symCmdSize + dysymCmdSz // 440
		dataStart  = headerSize + sizeofCmds                           // 472 (8-byte aligned)
	)
	pclndRelocOff := (uint64(dataStart) + segSize + 3) &^ 3
	relocPad := int(pclndRelocOff - (uint64(dataStart) + segSize))
	pclndRelocBytesLen := uint64(len(pclndRelocs)) * 8
	pclnRelocOff := pclndRelocOff + pclndRelocBytesLen
	pclnRelocBytesLen := uint64(len(pclnRelocs)) * 8
	symOff := (pclnRelocOff + pclnRelocBytesLen + 7) &^ 7
	symPad := int(symOff - (pclnRelocOff + pclnRelocBytesLen))
	symBytesLen := uint64(len(syms)) * 16
	strOff := symOff + symBytesLen
	totalSize := int(strOff) + len(strBytes)

	out := make([]byte, 0, totalSize)
	appendU32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		out = append(out, b[:]...)
	}
	appendU64 := func(v uint64) {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		out = append(out, b[:]...)
	}
	appendName16 := func(s string) {
		var b [16]byte
		copy(b[:], s)
		out = append(out, b[:]...)
	}

	// 1. mach_header_64 (32B)
	appendU32(0xfeedfacf) // MH_MAGIC_64
	appendU32(cpuType)
	appendU32(cpuSubType)
	appendU32(1)          // MH_OBJECT
	appendU32(4)          // ncmds
	appendU32(sizeofCmds) // sizeofcmds
	appendU32(0x00002000) // MH_SUBSECTIONS_VIA_SYMBOLS
	appendU32(0)          // reserved

	// 2. LC_SEGMENT_64 (72B) + 3 section_64 (240B)
	appendU32(0x19) // LC_SEGMENT_64
	appendU32(segCmdSize)
	appendName16("") // segname
	appendU64(0)     // vmaddr
	appendU64(segSize)
	appendU64(dataStart)
	appendU64(segSize)
	appendU32(7) // maxprot rwx
	appendU32(7) // initprot rwx
	appendU32(3) // nsects
	appendU32(0) // flags

	// Section 1: __TEXT,__llgo2_pclnf
	appendName16("__llgo2_pclnf")
	appendName16("__TEXT")
	appendU64(0)
	appendU64(pclnfSize)
	appendU32(uint32(dataStart))
	appendU32(2) // align 2^2 = 4
	appendU32(0) // reloff
	appendU32(0) // nreloc
	appendU32(0) // S_REGULAR
	appendU32(0)
	appendU32(0)
	appendU32(0)

	// Section 2: __TEXT,__llgo2_pclnd
	appendName16("__llgo2_pclnd")
	appendName16("__TEXT")
	appendU64(pclndAddr)
	appendU64(pclndSize)
	appendU32(uint32(uint64(dataStart) + pclndAddr))
	appendU32(2) // align 2^2 = 4
	appendU32(uint32(pclndRelocOff))
	appendU32(uint32(len(pclndRelocs)))
	appendU32(0) // S_REGULAR
	appendU32(0)
	appendU32(0)
	appendU32(0)

	// Section 3: __TEXT,__llgo2_pcln (LIVE_SUPPORT)
	appendName16("__llgo2_pcln")
	appendName16("__TEXT")
	appendU64(pclnAddr)
	appendU64(pclnSize)
	appendU32(uint32(uint64(dataStart) + pclnAddr))
	appendU32(2) // align 2^2 = 4
	appendU32(uint32(pclnRelocOff))
	appendU32(uint32(len(pclnRelocs)))
	appendU32(0x08000000) // S_REGULAR | S_ATTR_LIVE_SUPPORT
	appendU32(0)
	appendU32(0)
	appendU32(0)

	// 3. LC_BUILD_VERSION (24B)
	appendU32(0x32)       // LC_BUILD_VERSION
	appendU32(buildCmdSz) // 24
	appendU32(1)          // PLATFORM_MACOS
	appendU32(0x000e0000) // macOS 14.0.0
	appendU32(0)          // sdk n/a
	appendU32(0)          // ntools

	// 4. LC_SYMTAB (24B)
	appendU32(0x02) // LC_SYMTAB
	appendU32(symCmdSize)
	appendU32(uint32(symOff))
	appendU32(uint32(len(syms)))
	appendU32(uint32(strOff))
	appendU32(uint32(len(strBytes)))

	// 5. LC_DYSYMTAB (80B)
	appendU32(0x0b) // LC_DYSYMTAB
	appendU32(dysymCmdSz)
	appendU32(0)              // ilocalsym
	appendU32(uint32(nLocal)) // nlocalsym
	appendU32(uint32(nLocal)) // iextdefsym
	appendU32(0)              // nextdefsym
	appendU32(uint32(nLocal)) // iundefsym
	appendU32(uint32(nUndef)) // nundefsym
	for i := 0; i < 12; i++ {
		appendU32(0)
	}

	// 6. Section data
	out = append(out, filePoolBytes...)
	for i := 0; i < pclndPad; i++ {
		out = append(out, 0)
	}
	out = append(out, pclndBytes...)
	for i := 0; i < pclnPad; i++ {
		out = append(out, 0)
	}
	out = append(out, pclnBytes...)

	// 7. Relocations (section 2 then section 3)
	for i := 0; i < relocPad; i++ {
		out = append(out, 0)
	}
	for _, r := range pclndRelocs {
		appendU32(uint32(r.addr))
		appendU32(r.info)
	}
	for _, r := range pclnRelocs {
		appendU32(uint32(r.addr))
		appendU32(r.info)
	}

	// 8. Symbol table (nlist_64: 16B each)
	for i := 0; i < symPad; i++ {
		out = append(out, 0)
	}
	for _, s := range syms {
		appendU32(s.strx)
		out = append(out, s.ntype, s.sect, byte(s.desc), byte(s.desc>>8))
		appendU64(s.value)
	}

	// 9. String table
	out = append(out, strBytes...)
	return out, nil
}

// ensureObjPCLNObj builds or returns the cached self-contained .pcln2.o sidecar
// for a single compiled Go object file. On warm builds this is a single os.Stat
// hit; on Darwin cache misses it writes Mach-O bytes directly in pure Go (~0.05ms,
// zero clang subprocesses).
func ensureObjPCLNObj(objPath, goos, goarch, triple, tmpDir string) (string, error) {
	if (goos != "darwin" && goos != "linux") || !strings.HasSuffix(objPath, ".o") {
		return "", nil
	}
	pclnObjPath := objPath + ".pcln4.o"
	if _, err := os.Stat(pclnObjPath); err == nil {
		return pclnObjPath, nil
	}
	emptySentinel := objPath + ".pcln4.empty"
	if _, err := os.Stat(emptySentinel); err == nil {
		return "", nil
	}

	var parsed *objPCLN
	var err error
	switch goos {
	case "darwin":
		parsed, err = extractMachoObjPCLN(objPath)
	case "linux":
		parsed, err = extractELFObjPCLN(objPath)
	}
	if err != nil || parsed == nil || len(parsed.funcs) == 0 {
		_ = writeAtomic(emptySentinel, nil)
		return "", nil
	}
	filePoolBytes, funcs := encodeObjPCLNFuncs(parsed, goarch)
	if len(funcs) == 0 {
		_ = writeAtomic(emptySentinel, nil)
		return "", nil
	}

	if goos == "darwin" {
		objBytes, werr := writeDarwinPCLNObj(goarch, filePoolBytes, funcs)
		if werr != nil {
			return "", werr
		}
		if err := writeAtomic(pclnObjPath, objBytes); err != nil {
			return "", err
		}
		return pclnObjPath, nil
	}

	// Linux ELF: emit per-object self-contained assembly once and cache .pcln2.o.
	asmFile := filepath.Join(tmpDir, fmt.Sprintf("pcln_%d_%d.s", os.Getpid(), atomic.AddUint64(&atomicTmpSeq, 1)))
	var sb strings.Builder
	writeBytes := func(data []byte) {
		for i := 0; i < len(data); i += 16 {
			end := i + 16
			if end > len(data) {
				end = len(data)
			}
			sb.WriteString("\t.byte ")
			for j := i; j < end; j++ {
				if j > i {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, "%d", data[j])
			}
			sb.WriteByte('\n')
		}
	}
	sb.WriteString(".section .rodata.llgo2_pclnf,\"a\",@progbits\n.p2align 2\n.L_pclnf_0:\n")
	writeBytes(filePoolBytes)
	sb.WriteString(".section .rodata.llgo2_pclnd,\"a\",@progbits\n")
	for i, fn := range funcs {
		fmt.Fprintf(&sb, ".p2align 2\n.L_pclnd_%d:\n\t.long .L_pclnf_0 - .\n", i)
		if fn.isInline {
			fmt.Fprintf(&sb, "\t.long %d\n", fn.inlineVal)
		} else {
			writeBytes(fn.stream)
		}
	}
	sb.WriteString(".section .llgo2_pcln,\"a\",@progbits\n.p2align 2\n")
	for i, fn := range funcs {
		qsym := asmQuoteSym(fn.sym)
		fmt.Fprintf(&sb, "\t.long %s - .\n", qsym)
		fmt.Fprintf(&sb, "\t.long %d\n", fn.size)
		fmt.Fprintf(&sb, "\t.long .L_pclnd_%d - .\n", i)
	}
	if err := os.WriteFile(asmFile, []byte(sb.String()), 0o644); err != nil {
		return "", err
	}
	defer os.Remove(asmFile)
	tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", pclnObjPath, os.Getpid(), atomic.AddUint64(&atomicTmpSeq, 1))
	asmCmd := exec.Command("clang", "-c", "-x", "assembler", asmFile, "-o", tmpObj)
	if triple != "" {
		asmCmd = exec.Command("clang", "-target", triple, "-c", "-x", "assembler", asmFile, "-o", tmpObj)
	}
	if aout, aerr := asmCmd.CombinedOutput(); aerr != nil {
		_ = os.Remove(tmpObj)
		return "", fmt.Errorf("assemble per-obj pclntab failed: %v\n%s", aerr, string(aout))
	}
	if err := os.Rename(tmpObj, pclnObjPath); err != nil {
		_ = os.Remove(tmpObj)
		return "", err
	}
	return pclnObjPath, nil
}

// emitPCLNTabAsm extracts DWARF line info from all compiled Go .o files (using
// per-.o .pcln caches) and emits a single compact, dead-strip-friendly assembly
// table for __llgo2_pc_file_line.
func emitPCLNTabAsm(objPaths []string, goos, goarch, outAsmPath string) (bool, error) {
	if goos != "darwin" && goos != "linux" {
		return false, nil
	}
	pcShift := uint(0)
	if goarch == "arm64" {
		pcShift = 2
	}
	files := []string{""} // fileIdx 0 = empty
	fileIdxMap := map[string]uint32{"": 0}
	internGlobalFile := func(path string) uint32 {
		if idx, ok := fileIdxMap[path]; ok {
			return idx
		}
		idx := uint32(len(files))
		files = append(files, path)
		fileIdxMap[path] = idx
		return idx
	}

	type mergedFunc struct {
		sym       string
		size      uint32
		inlineVal uint32 // non-zero when isInline=true: (fileIdx<<19)|line
		isInline  bool
		stream    []byte
	}
	type rawObjFunc struct {
		fn    pclnFunc
		gIdxs []uint32
	}
	seenSym := make(map[string]bool)
	hasResume := make(map[string]bool)
	var rawFuncs []rawObjFunc

	for _, op := range objPaths {
		if !strings.HasSuffix(op, ".o") {
			continue
		}
		p, err := loadOrExtractObjPCLN(op, goos)
		if err != nil || p == nil || len(p.funcs) == 0 {
			continue
		}
		gIdxs := make([]uint32, len(p.files))
		for i, f := range p.files {
			gIdxs[i] = internGlobalFile(f)
		}
		for _, fn := range p.funcs {
			if seenSym[fn.sym] {
				continue
			}
			seenSym[fn.sym] = true
			if strings.HasSuffix(fn.sym, "$resume") {
				hasResume[strings.TrimSuffix(fn.sym, "$resume")] = true
			}
			rawFuncs = append(rawFuncs, rawObjFunc{fn: fn, gIdxs: gIdxs})
		}
	}
	var funcs []mergedFunc
	for _, rf := range rawFuncs {
		fn := rf.fn
		gIdxs := rf.gIdxs
		var wrapBit uint32
		if isWrapperPCLNSym(fn.sym, hasResume) {
			wrapBit = 0x40000000
		}
		if len(fn.rows) == 1 && fn.size < 0x40000000 {
			fi := gIdxs[fn.rows[0].fileIdx]
			ln := fn.rows[0].line
			if fi < 4096 && ln < 0x80000 {
				funcs = append(funcs, mergedFunc{
					sym:       fn.sym,
					size:      fn.size | 0x80000000 | wrapBit,
					inlineVal: (fi << 19) | (ln & 0x7FFFF),
					isInline:  true,
				})
				continue
			}
		}
		funcs = append(funcs, mergedFunc{
			sym:    fn.sym,
			size:   (fn.size & 0x3FFFFFFF) | wrapBit,
			stream: encodePCLNStream(fn.rows, gIdxs, pcShift),
		})
	}
	if len(funcs) == 0 {
		return false, nil
	}

	filePoolBytes := encodePCLNFilePool(files)

	f, err := os.Create(outAsmPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 64*1024)

	writeBytes := func(data []byte) {
		for i := 0; i < len(data); i += 16 {
			end := i + 16
			if end > len(data) {
				end = len(data)
			}
			w.WriteString("\t.byte ")
			for j := i; j < end; j++ {
				if j > i {
					w.WriteByte(',')
				}
				fmt.Fprintf(w, "%d", data[j])
			}
			w.WriteByte('\n')
		}
	}

	if goos == "darwin" {
		w.WriteString(".subsections_via_symbols\n")
		w.WriteString(".section __TEXT,__llgo2_pclnf,regular\n")
		w.WriteString(".p2align 2\n")
		w.WriteString(".globl ___llgo2_pclnf_base\n")
		w.WriteString("___llgo2_pclnf_base:\n")
		writeBytes(filePoolBytes)

		w.WriteString(".section __TEXT,__llgo2_pclnd,regular\n")
		for i, fn := range funcs {
			if fn.isInline {
				continue
			}
			fmt.Fprintf(w, "l_pclnd_%d:\n", i)
			writeBytes(fn.stream)
		}

		w.WriteString(".section __TEXT,__llgo2_pcln,regular,live_support\n")
		w.WriteString(".p2align 2\n")
		for i, fn := range funcs {
			asmSym := fn.sym
			if !strings.HasPrefix(asmSym, "_") {
				asmSym = "_" + asmSym
			}
			fmt.Fprintf(w, "l_pcln_%d:\n", i)
			fmt.Fprintf(w, "\t.long %s - .\n", asmQuoteSym(asmSym))
			fmt.Fprintf(w, "\t.long %d\n", fn.size)
			if fn.isInline {
				fmt.Fprintf(w, "\t.long %d\n", fn.inlineVal)
			} else {
				fmt.Fprintf(w, "\t.long l_pclnd_%d - .\n", i)
			}
		}
	} else {
		w.WriteString(".section .rodata.llgo2_pclnf,\"a\",@progbits\n")
		w.WriteString(".p2align 2\n")
		w.WriteString(".globl __llgo2_pclnf_base\n")
		w.WriteString("__llgo2_pclnf_base:\n")
		writeBytes(filePoolBytes)

		w.WriteString(".section .rodata.llgo2_pclnd,\"a\",@progbits\n")
		for i, fn := range funcs {
			if fn.isInline {
				continue
			}
			fmt.Fprintf(w, ".L_pclnd_%d:\n", i)
			writeBytes(fn.stream)
		}

		w.WriteString(".section .llgo2_pcln,\"a\",@progbits\n")
		w.WriteString(".p2align 2\n")
		for i, fn := range funcs {
			qsym := asmQuoteSym(fn.sym)
			fmt.Fprintf(w, "\t.long %s - .\n", qsym)
			fmt.Fprintf(w, "\t.long %d\n", fn.size)
			if fn.isInline {
				fmt.Fprintf(w, "\t.long %d\n", fn.inlineVal)
			} else {
				fmt.Fprintf(w, "\t.long .L_pclnd_%d - .\n", i)
			}
		}
	}

	if err := w.Flush(); err != nil {
		return false, err
	}
	return true, nil
}
