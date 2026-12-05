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
	"sort"
	"strings"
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
