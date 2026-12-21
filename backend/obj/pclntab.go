package obj

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/internal/fsutil"
)

type pclnRow struct {
	relPC   uint32
	fileIdx uint32
	line    uint32
}

// PCLNRow is an exported PC-to-(file, line) entry for precomputed backend PCLN tables.
type PCLNRow struct {
	RelPC   uint32
	FileIdx uint32
	Line    uint32
}

// PCLNFunc is an exported per-function PC-line descriptor for precomputed backend PCLN tables.
type PCLNFunc struct {
	Sym  string
	Size uint32
	Rows []PCLNRow
}

// EncodePCLN serializes precomputed files and function PC-line rows into
// llgo2's LPCLN1 binary format (written next to .o as <obj>.pcln).
func EncodePCLN(files []string, funcs []PCLNFunc) []byte {
	if len(funcs) == 0 {
		return nil
	}
	p := &objPCLN{
		files: files,
		funcs: make([]pclnFunc, len(funcs)),
	}
	for i, fn := range funcs {
		rows := make([]pclnRow, len(fn.Rows))
		for j, r := range fn.Rows {
			rows[j] = pclnRow{relPC: r.RelPC, fileIdx: r.FileIdx, line: r.Line}
		}
		p.funcs[i] = pclnFunc{sym: fn.Sym, size: fn.Size, rows: rows}
	}
	return encodeObjPCLN(p)
}

type pclnInlNode struct {
	parent   int32  // -1 => physical function; >= 0 => index into pclnFunc.inlNodes
	funcIdx  uint32 // index into objPCLN.inlSyms
	fileIdx  uint32 // index into objPCLN.files
	callLine uint32
}

type pclnInlRange struct {
	loRelPC uint32
	hiRelPC uint32
	nodeIdx uint32 // innermost pclnInlNode index
}

type pclnFunc struct {
	sym       string
	size      uint32
	rows      []pclnRow
	inlNodes  []pclnInlNode
	inlRanges []pclnInlRange
	sect      elf.SectionIndex
	symIdx    uint32
}

type objPCLN struct {
	files   []string
	inlSyms []string
	funcs   []pclnFunc
}

const pclnCacheMagic = "LPCLN1\x00\x05"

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
	case "windows":
		parsed, err = extractPEObjPCLN(objPath)
	default:
		return nil, nil
	}
	if err != nil || parsed == nil {
		return nil, err
	}
	if encoded := encodeObjPCLN(parsed); len(encoded) > 0 {
		_ = fsutil.WriteAtomic(cachePath, encoded)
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
	putU32(uint32(len(p.inlSyms)))
	for _, s := range p.inlSyms {
		putStr(s)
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
		putU32(uint32(len(fn.inlNodes)))
		for _, nd := range fn.inlNodes {
			putU32(uint32(nd.parent + 1))
			putU32(nd.funcIdx)
			putU32(nd.fileIdx)
			putU32(nd.callLine)
		}
		putU32(uint32(len(fn.inlRanges)))
		for _, rg := range fn.inlRanges {
			putU32(rg.loRelPC)
			putU32(rg.hiRelPC)
			putU32(rg.nodeIdx)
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
	nis, ok := getU32()
	if !ok {
		return nil, false
	}
	out.inlSyms = make([]string, nis)
	for i := uint32(0); i < nis; i++ {
		s, ok := getStr()
		if !ok {
			return nil, false
		}
		out.inlSyms[i] = s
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
		nn, ok := getU32()
		if !ok {
			return nil, false
		}
		var inlNodes []pclnInlNode
		if nn > 0 {
			inlNodes = make([]pclnInlNode, nn)
			for j := uint32(0); j < nn; j++ {
				p1, ok1 := getU32()
				fnIdx, ok2 := getU32()
				flIdx, ok3 := getU32()
				cln, ok4 := getU32()
				if !ok1 || !ok2 || !ok3 || !ok4 {
					return nil, false
				}
				inlNodes[j] = pclnInlNode{parent: int32(p1) - 1, funcIdx: fnIdx, fileIdx: flIdx, callLine: cln}
			}
		}
		nrg, ok := getU32()
		if !ok {
			return nil, false
		}
		var inlRanges []pclnInlRange
		if nrg > 0 {
			inlRanges = make([]pclnInlRange, nrg)
			for j := uint32(0); j < nrg; j++ {
				lo, ok1 := getU32()
				hi, ok2 := getU32()
				ni, ok3 := getU32()
				if !ok1 || !ok2 || !ok3 {
					return nil, false
				}
				inlRanges[j] = pclnInlRange{loRelPC: lo, hiRelPC: hi, nodeIdx: ni}
			}
		}
		out.funcs[i] = pclnFunc{sym: sym, size: sz, rows: rows, inlNodes: inlNodes, inlRanges: inlRanges}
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
	if name == "__llgo2_coro_call_resume" || name == "__llgo2_coro_call_resume2" ||
		strings.HasPrefix(name, "_cgoexp_") {
		return true
	}
	if name == "main" || strings.HasPrefix(name, "__llgo2_") || strings.HasPrefix(name, "_llgo2_") ||
		(strings.HasPrefix(name, "llgo2_") && !strings.HasPrefix(name, "llgo2_testmain")) ||
		strings.HasPrefix(name, "ltmp") ||
		strings.HasPrefix(name, "l_") || strings.HasPrefix(name, "L") {
		return false
	}
	// Go symbols always contain a package separator '.'
	return strings.Contains(name, ".")
}

type objTextSym struct {
	name      string
	sect      int
	elfSec    elf.SectionIndex
	symIdx    uint32
	addr      uint64
	size      uint64
	keep      bool
	rows      []pclnRow
	inlNodes  []pclnInlNode
	inlRanges []pclnInlRange
}

type rawInlSpan struct {
	lo      uint32
	hi      uint32
	nodeIdx uint32
	depth   int
}

func flattenInlSpans(spans []rawInlSpan) []pclnInlRange {
	if len(spans) == 0 {
		return nil
	}
	pts := make([]uint32, 0, len(spans)*2)
	for _, sp := range spans {
		if sp.hi > sp.lo {
			pts = append(pts, sp.lo, sp.hi)
		}
	}
	if len(pts) < 2 {
		return nil
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i] < pts[j] })
	uniq := pts[:0]
	for _, p := range pts {
		if len(uniq) == 0 || uniq[len(uniq)-1] != p {
			uniq = append(uniq, p)
		}
	}
	var out []pclnInlRange
	for k := 0; k+1 < len(uniq); k++ {
		lo, hi := uniq[k], uniq[k+1]
		bestDepth := -1
		var bestNode uint32
		for _, sp := range spans {
			if sp.lo <= lo && hi <= sp.hi && sp.depth > bestDepth {
				bestDepth = sp.depth
				bestNode = sp.nodeIdx
			}
		}
		if bestDepth < 0 {
			continue
		}
		if n := len(out); n > 0 && out[n-1].hiRelPC == lo && out[n-1].nodeIdx == bestNode {
			out[n-1].hiRelPC = hi
		} else {
			out = append(out, pclnInlRange{loRelPC: lo, hiRelPC: hi, nodeIdx: bestNode})
		}
	}
	return out
}

// populateObjPCLNFromDWARF walks all DWARF compile-unit line tables and
// DW_TAG_inlined_subroutine trees in dw, maps each line entry and inlined
// call site to its owning symbol in addr-sorted syms, deduplicates adjacent
// rows, and packs the kept functions into an objPCLN.
func populateObjPCLNFromDWARF(dw *dwarf.Data, syms []objTextSym, normalizeSlash bool) *objPCLN {
	out := &objPCLN{}
	fileMap := make(map[string]uint32)
	internFile := func(f string) uint32 {
		if normalizeSlash {
			f = strings.ReplaceAll(f, "\\", "/")
		}
		if idx, ok := fileMap[f]; ok {
			return idx
		}
		idx := uint32(len(out.files))
		out.files = append(out.files, f)
		fileMap[f] = idx
		return idx
	}
	inlSymMap := make(map[string]uint32)
	internInlSym := func(s string) uint32 {
		if idx, ok := inlSymMap[s]; ok {
			return idx
		}
		idx := uint32(len(out.inlSyms))
		out.inlSyms = append(out.inlSyms, s)
		inlSymMap[s] = idx
		return idx
	}

	dieName := func(e *dwarf.Entry) string {
		if s, ok := e.Val(dwarf.AttrLinkageName).(string); ok && s != "" {
			return s
		}
		if s, ok := e.Val(dwarf.AttrName).(string); ok && s != "" {
			return s
		}
		return ""
	}
	cuOffs := make([]dwarf.Offset, 0, 4)
	cuLineFiles := make(map[dwarf.Offset][]*dwarf.LineFile)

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
		cuOffs = append(cuOffs, ent.Offset)
		lr, err := dw.LineReader(ent)
		if err != nil || lr == nil {
			r.SkipChildren()
			continue
		}
		cuLineFiles[ent.Offset] = lr.Files()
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
		r.SkipChildren()
	}

	// Pass 2: Extract DW_TAG_inlined_subroutine trees per CU for kept functions.
	subprogNames := make(map[dwarf.Offset]string, 128)
	rNames := dw.Reader()
	for {
		ent, err := rNames.Next()
		if err != nil || ent == nil {
			break
		}
		if ent.Tag == dwarf.TagSubprogram {
			if nm := dieName(ent); nm != "" {
				subprogNames[ent.Offset] = nm
			}
		}
	}

	for _, cuOff := range cuOffs {
		cuFiles := cuLineFiles[cuOff]
		if len(cuFiles) == 0 {
			continue
		}
		cr := dw.Reader()
		cr.Seek(cuOff)
		cuEnt, err := cr.Next()
		if err != nil || cuEnt == nil || !cuEnt.Children {
			continue
		}
		type stackEnt struct {
			tag      dwarf.Tag
			inlIdx   int32
			inlDepth int
		}
		var stack []stackEnt
		var curSym *objTextSym
		var curSpans []rawInlSpan
		flushSym := func() {
			if curSym != nil && len(curSpans) > 0 {
				curSym.inlRanges = flattenInlSpans(curSpans)
			}
			curSym = nil
			curSpans = nil
		}
		for {
			ent, err := cr.Next()
			if err != nil || ent == nil {
				break
			}
			if ent.Tag == 0 {
				if len(stack) == 0 {
					break // End of CU children
				}
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if top.tag == dwarf.TagSubprogram {
					flushSym()
				}
				continue
			}
			curInlIdx := int32(-1)
			curInlDepth := 0
			if len(stack) > 0 {
				curInlIdx = stack[len(stack)-1].inlIdx
				curInlDepth = stack[len(stack)-1].inlDepth
			}

			switch ent.Tag {
			case dwarf.TagSubprogram:
				if curSym == nil {
					if rgs, rerr := dw.Ranges(ent); rerr == nil && len(rgs) > 0 {
						lo := rgs[0][0]
						idx := sort.Search(len(syms), func(k int) bool { return syms[k].addr > lo }) - 1
						if idx >= 0 && syms[idx].keep && lo >= syms[idx].addr && lo < syms[idx].addr+syms[idx].size {
							curSym = &syms[idx]
							curSpans = curSpans[:0]
						}
					}
				}
				if ent.Children {
					stack = append(stack, stackEnt{tag: ent.Tag, inlIdx: -1, inlDepth: 0})
				} else {
					flushSym()
				}
			case dwarf.TagInlinedSubroutine:
				nextIdx := curInlIdx
				nextDepth := curInlDepth
				if curSym != nil {
					fnName := dieName(ent)
					if fnName == "" {
						if ao, ok := ent.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset); ok {
							fnName = subprogNames[ao]
						}
					}
					var callFileIdx uint32
					if cf, ok := ent.Val(dwarf.AttrCallFile).(int64); ok && cf > 0 && int(cf) < len(cuFiles) && cuFiles[cf] != nil {
						callFileIdx = internFile(cuFiles[cf].Name)
					}
					var callLine uint32
					if cl, ok := ent.Val(dwarf.AttrCallLine).(int64); ok && cl > 0 {
						callLine = uint32(cl)
					}
					if fnName != "" {
						nodeIdx := uint32(len(curSym.inlNodes))
						curSym.inlNodes = append(curSym.inlNodes, pclnInlNode{
							parent:   curInlIdx,
							funcIdx:  internInlSym(fnName),
							fileIdx:  callFileIdx,
							callLine: callLine,
						})
						nextIdx = int32(nodeIdx)
						nextDepth = curInlDepth + 1
						if rgs, rerr := dw.Ranges(ent); rerr == nil {
							sEnd := curSym.addr + curSym.size
							for _, rg := range rgs {
								lo, hi := rg[0], rg[1]
								if lo < curSym.addr {
									lo = curSym.addr
								}
								if hi > sEnd {
									hi = sEnd
								}
								if hi > lo {
									curSpans = append(curSpans, rawInlSpan{
										lo:      uint32(lo - curSym.addr),
										hi:      uint32(hi - curSym.addr),
										nodeIdx: nodeIdx,
										depth:   nextDepth,
									})
								}
							}
						}
					}
				}
				if ent.Children {
					stack = append(stack, stackEnt{tag: ent.Tag, inlIdx: nextIdx, inlDepth: nextDepth})
				}
			default:
				if ent.Children {
					stack = append(stack, stackEnt{tag: ent.Tag, inlIdx: curInlIdx, inlDepth: curInlDepth})
				}
			}
		}
		flushSym()
	}

	for i := range syms {
		if !syms[i].keep || syms[i].size == 0 || len(syms[i].rows) == 0 {
			continue
		}
		out.funcs = append(out.funcs, pclnFunc{
			sym:       syms[i].name,
			size:      uint32(syms[i].size),
			rows:      syms[i].rows,
			inlNodes:  syms[i].inlNodes,
			inlRanges: syms[i].inlRanges,
			sect:      syms[i].elfSec,
			symIdx:    syms[i].symIdx,
		})
	}
	return out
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
	textSects := make(map[int]*macho.Section)
	for i, sec := range mf.Sections {
		if sec.Seg == "__TEXT" && (sec.Name == "__text" || sec.Name == "__textcoal_nt" || sec.Name == "__text_startup") {
			textSects[i+1] = sec
		}
	}
	if len(textSects) == 0 {
		return &objPCLN{}, nil
	}

	var syms []objTextSym
	for _, s := range mf.Symtab.Syms {
		if _, ok := textSects[int(s.Sect)]; !ok {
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
		syms = append(syms, objTextSym{
			name: s.Name,
			sect: int(s.Sect),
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
	return populateObjPCLNFromDWARF(dw, syms, false), nil
}

func elfDWARFWithFuncSections(ef *elf.File, esyms []elf.Symbol, sectBase map[elf.SectionIndex]uint64) (*dwarf.Data, error) {
	if ef.Class != elf.ELFCLASS64 || ef.Data != elf.ELFDATA2LSB {
		return ef.DWARF()
	}
	readAndReloc := func(name string) []byte {
		sec := ef.Section(name)
		if sec == nil {
			return nil
		}
		raw, err := sec.Data()
		if err != nil {
			return nil
		}
		data := append([]byte(nil), raw...)
		relaSec := ef.Section(".rela" + name)
		if relaSec == nil {
			return data
		}
		rdata, err := relaSec.Data()
		if err != nil {
			return data
		}
		for off := 0; off+24 <= len(rdata); off += 24 {
			rOff := binary.LittleEndian.Uint64(rdata[off : off+8])
			rInfo := binary.LittleEndian.Uint64(rdata[off+8 : off+16])
			rAddend := int64(binary.LittleEndian.Uint64(rdata[off+16 : off+24]))
			symIdx := int(elf.R_SYM64(rInfo))
			if symIdx <= 0 || symIdx-1 >= len(esyms) {
				continue
			}
			sym := esyms[symIdx-1]
			val := sectBase[sym.Section] + sym.Value + uint64(rAddend)
			rType := elf.R_TYPE64(rInfo)
			switch ef.Machine {
			case elf.EM_X86_64:
				switch elf.R_X86_64(rType) {
				case elf.R_X86_64_64:
					if rOff+8 <= uint64(len(data)) {
						binary.LittleEndian.PutUint64(data[rOff:rOff+8], val)
					}
				case elf.R_X86_64_32, elf.R_X86_64_32S:
					if rOff+4 <= uint64(len(data)) {
						binary.LittleEndian.PutUint32(data[rOff:rOff+4], uint32(val))
					}
				}
			case elf.EM_AARCH64:
				switch elf.R_AARCH64(rType) {
				case elf.R_AARCH64_ABS64:
					if rOff+8 <= uint64(len(data)) {
						binary.LittleEndian.PutUint64(data[rOff:rOff+8], val)
					}
				case elf.R_AARCH64_ABS32:
					if rOff+4 <= uint64(len(data)) {
						binary.LittleEndian.PutUint32(data[rOff:rOff+4], uint32(val))
					}
				}
			}
		}
		return data
	}
	abbrev := readAndReloc(".debug_abbrev")
	info := readAndReloc(".debug_info")
	line := readAndReloc(".debug_line")
	str := readAndReloc(".debug_str")
	ranges := readAndReloc(".debug_ranges")
	if len(info) == 0 || len(line) == 0 {
		return nil, nil
	}
	dw, err := dwarf.New(abbrev, nil, nil, info, line, nil, ranges, str)
	if err != nil {
		return nil, err
	}
	for _, extra := range []string{".debug_line_str", ".debug_addr", ".debug_str_offsets", ".debug_rnglists"} {
		if b := readAndReloc(extra); len(b) > 0 {
			_ = dw.AddSection(extra, b)
		}
	}
	return dw, nil
}

func extractELFObjPCLN(objPath string) (*objPCLN, error) {
	ef, err := elf.Open(objPath)
	if err != nil {
		return nil, nil
	}
	defer ef.Close()
	esyms, err := ef.Symbols()
	if err != nil {
		return &objPCLN{}, nil
	}

	// With -ffunction-sections, each ELF function lives in its own .text.<fn>
	// section with sh_addr=0 and s.Value=0. Assign synthetic non-overlapping
	// virtual bases to executable sections and relocate .debug_line/.debug_info
	// against those bases so dwarf.LineReader maps every entry to its exact func.
	sectBase := make(map[elf.SectionIndex]uint64)
	execCount := 0
	var nextBase uint64 = 0x10000
	for si, sec := range ef.Sections {
		if sec != nil && (sec.Flags&elf.SHF_EXECINSTR) != 0 && sec.Size > 0 {
			execCount++
			sectBase[elf.SectionIndex(si)] = nextBase
			nextBase += (sec.Size + 15) &^ uint64(15)
		}
	}

	var dw *dwarf.Data
	if execCount > 1 {
		dw, err = elfDWARFWithFuncSections(ef, esyms, sectBase)
	} else {
		dw, err = ef.DWARF()
	}
	if err != nil || dw == nil {
		return &objPCLN{}, nil
	}
	var syms []objTextSym
	for k, s := range esyms {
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
		addr := s.Value
		if execCount > 1 {
			addr += sectBase[s.Section]
		}
		syms = append(syms, objTextSym{
			name:   s.Name,
			elfSec: s.Section,
			symIdx: uint32(k + 1), // ef.Symbols() skips ELF symbol index 0
			addr:   addr,
			size:   s.Size,
			keep:   true,
		})
	}
	if len(syms) == 0 {
		return &objPCLN{}, nil
	}
	sort.Slice(syms, func(i, j int) bool { return syms[i].addr < syms[j].addr })
	return populateObjPCLNFromDWARF(dw, syms, false), nil
}

func extractPEObjPCLN(objPath string) (*objPCLN, error) {
	pf, err := pe.Open(objPath)
	if err != nil {
		return nil, nil
	}
	defer pf.Close()
	if len(pf.Symbols) == 0 || len(pf.COFFSymbols) == 0 {
		return &objPCLN{}, nil
	}

	// Assign synthetic non-overlapping virtual bases to every COFF code section
	// (including -ffunction-sections COMDAT .text$fn sections whose Size holds
	// raw byte length and VirtualSize/VirtualAddress are 0 in relocatable .o).
	sectBase := make(map[int]uint64)
	sectSize := make(map[int]uint64)
	var nextBase uint64 = 0x10000
	for si, sec := range pf.Sections {
		if sec == nil || (sec.Characteristics&pe.IMAGE_SCN_CNT_CODE) == 0 || sec.Size == 0 {
			continue
		}
		secNum := si + 1 // COFF SectionNumber is 1-based
		sectBase[secNum] = nextBase
		sectSize[secNum] = uint64(sec.Size)
		nextBase += (uint64(sec.Size) + 15) &^ uint64(15)
	}
	if len(sectBase) == 0 {
		return &objPCLN{}, nil
	}

	le := binary.LittleEndian
	readAndReloc := func(name string) []byte {
		sec := pf.Section(name)
		if sec == nil {
			return nil
		}
		raw, rerr := sec.Data()
		if rerr != nil {
			return nil
		}
		data := append([]byte(nil), raw...)
		for _, rel := range sec.Relocs {
			if int(rel.SymbolTableIndex) >= len(pf.COFFSymbols) {
				continue
			}
			cs := pf.COFFSymbols[rel.SymbolTableIndex]
			if cs.SectionNumber <= 0 {
				continue
			}
			secBase := sectBase[int(cs.SectionNumber)]
			off := uint64(rel.VirtualAddress)
			switch pf.Machine {
			case pe.IMAGE_FILE_MACHINE_ARM64:
				switch rel.Type {
				case 0x000E: // IMAGE_REL_ARM64_ADDR64
					if off+8 <= uint64(len(data)) {
						cur := le.Uint64(data[off : off+8])
						le.PutUint64(data[off:off+8], cur+secBase+uint64(cs.Value))
					}
				case 0x0001: // IMAGE_REL_ARM64_ADDR32
					if off+4 <= uint64(len(data)) {
						cur := le.Uint32(data[off : off+4])
						le.PutUint32(data[off:off+4], cur+uint32(secBase+uint64(cs.Value)))
					}
				case 0x000F: // IMAGE_REL_ARM64_SECREL
					if off+4 <= uint64(len(data)) {
						cur := le.Uint32(data[off : off+4])
						le.PutUint32(data[off:off+4], cur+cs.Value)
					}
				}
			case pe.IMAGE_FILE_MACHINE_AMD64:
				switch rel.Type {
				case 0x0001: // IMAGE_REL_AMD64_ADDR64
					if off+8 <= uint64(len(data)) {
						cur := le.Uint64(data[off : off+8])
						le.PutUint64(data[off:off+8], cur+secBase+uint64(cs.Value))
					}
				case 0x0002: // IMAGE_REL_AMD64_ADDR32
					if off+4 <= uint64(len(data)) {
						cur := le.Uint32(data[off : off+4])
						le.PutUint32(data[off:off+4], cur+uint32(secBase+uint64(cs.Value)))
					}
				case 0x000B: // IMAGE_REL_AMD64_SECREL
					if off+4 <= uint64(len(data)) {
						cur := le.Uint32(data[off : off+4])
						le.PutUint32(data[off:off+4], cur+cs.Value)
					}
				}
			}
		}
		return data
	}

	abbrev := readAndReloc(".debug_abbrev")
	info := readAndReloc(".debug_info")
	line := readAndReloc(".debug_line")
	str := readAndReloc(".debug_str")
	ranges := readAndReloc(".debug_ranges")
	if len(info) == 0 || len(line) == 0 {
		return &objPCLN{}, nil
	}
	dw, err := dwarf.New(abbrev, nil, nil, info, line, nil, ranges, str)
	if err != nil || dw == nil {
		return &objPCLN{}, nil
	}
	for _, extra := range []string{".debug_line_str", ".debug_addr", ".debug_str_offsets", ".debug_rnglists"} {
		if b := readAndReloc(extra); len(b) > 0 {
			_ = dw.AddSection(extra, b)
		}
	}

	var syms []objTextSym
	for _, s := range pf.Symbols {
		if s.SectionNumber <= 0 {
			continue
		}
		secNum := int(s.SectionNumber)
		base, ok := sectBase[secNum]
		if !ok {
			continue
		}
		// IMAGE_SYM_CLASS_EXTERNAL = 2, IMAGE_SYM_CLASS_STATIC = 3
		if s.StorageClass != 2 && (s.StorageClass != 3 || strings.HasPrefix(s.Name, ".") || !isGoPCLNSym(s.Name, false)) {
			continue
		}
		syms = append(syms, objTextSym{
			name: s.Name,
			sect: secNum,
			addr: base + uint64(s.Value),
			// Only external symbols can be referenced from the separate .pcln5.o
			// object file; static symbols (e.g. LLVM FunctionSpecialization clones)
			// remain in syms purely to bound adjacent external symbol sizes.
			keep: s.StorageClass == 2 && isGoPCLNSym(s.Name, false),
		})
	}
	if len(syms) == 0 {
		return &objPCLN{}, nil
	}
	sort.Slice(syms, func(i, j int) bool {
		if syms[i].sect != syms[j].sect {
			return syms[i].sect < syms[j].sect
		}
		if syms[i].addr != syms[j].addr {
			return syms[i].addr < syms[j].addr
		}
		return syms[i].name < syms[j].name
	})
	for i := range syms {
		secEnd := sectBase[syms[i].sect] + sectSize[syms[i].sect]
		end := secEnd
		if i+1 < len(syms) && syms[i+1].sect == syms[i].sect && syms[i+1].addr > syms[i].addr {
			end = syms[i+1].addr
		}
		if end > syms[i].addr {
			syms[i].size = end - syms[i].addr
		}
	}
	// Re-sort strictly by virtual address for binary search.
	sort.Slice(syms, func(i, j int) bool { return syms[i].addr < syms[j].addr })
	return populateObjPCLNFromDWARF(dw, syms, true), nil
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

func encodePCLNStream(rows []pclnRow, inlNodes []pclnInlNode, inlRanges []pclnInlRange, globalFileIdxs []uint32, pcShift uint) []byte {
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
	if len(inlNodes) == 0 || len(inlRanges) == 0 {
		buf = append(buf, 0x00)
		return buf
	}
	// Marker [0x01, 0x00] ends the line stream and introduces the compact InlTree.
	buf = append(buf, 0x01, 0x00)
	buf = appendUleb128(buf, uint64(len(inlNodes)))
	for _, nd := range inlNodes {
		var fIdx uint32
		if int(nd.fileIdx) < len(globalFileIdxs) {
			fIdx = globalFileIdxs[nd.fileIdx]
		}
		buf = appendUleb128(buf, uint64(nd.parent+1))
		buf = appendUleb128(buf, uint64(nd.funcIdx))
		buf = appendUleb128(buf, uint64(fIdx))
		buf = appendUleb128(buf, uint64(nd.callLine))
	}
	buf = appendUleb128(buf, uint64(len(inlRanges)))
	var prevLo uint32
	alignMask := uint32((1 << pcShift) - 1)
	for _, rg := range inlRanges {
		lo := rg.loRelPC &^ alignMask
		if lo < prevLo {
			lo = prevLo
		}
		hi := (rg.hiRelPC + alignMask) &^ alignMask
		if hi < lo {
			hi = lo
		}
		buf = appendUleb128(buf, uint64((lo-prevLo)>>pcShift))
		buf = appendUleb128(buf, uint64((hi-lo)>>pcShift))
		buf = appendUleb128(buf, uint64(rg.nodeIdx))
		prevLo = lo
	}
	return buf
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

func encodePCLNFilePool(files []string, inlSyms []string) []byte {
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
	// Prefix-compress inlined symbol names by Go package path (everything before
	// the first '.' after the last '/'), matching the directory-table design used
	// for source filenames above.
	symPkgs := []string{""} // pkgIdx 0 = no package prefix
	symPkgMap := map[string]uint32{"": 0}
	type symEnt struct {
		pkgIdx uint32
		rest   string
	}
	sents := make([]symEnt, len(inlSyms))
	for i, sym := range inlSyms {
		scanEnd := strings.IndexByte(sym, '[')
		if scanEnd < 0 {
			scanEnd = len(sym)
		}
		head := sym[:scanEnd]
		slash := strings.LastIndexByte(head, '/')
		dot := -1
		if slash >= 0 {
			if d := strings.IndexByte(head[slash+1:], '.'); d > 0 {
				dot = slash + 1 + d
			}
		} else if d := strings.IndexByte(head, '.'); d > 0 {
			dot = d
		}
		if dot > 0 && dot+1 < len(sym) {
			pkg := sym[:dot]
			pIdx, ok := symPkgMap[pkg]
			if !ok {
				pIdx = uint32(len(symPkgs))
				symPkgs = append(symPkgs, pkg)
				symPkgMap[pkg] = pIdx
			}
			sents[i] = symEnt{pkgIdx: pIdx, rest: sym[dot+1:]}
		} else {
			sents[i] = symEnt{pkgIdx: 0, rest: sym}
		}
	}
	putU32(uint32(len(symPkgs)))
	for _, p := range symPkgs {
		buf.WriteString(p)
		buf.WriteByte(0)
	}
	putU32(uint32(len(sents)))
	for _, se := range sents {
		buf.Write(appendUleb128(nil, uint64(se.pkgIdx)))
		buf.WriteString(se.rest)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func isWrapperPCLNSym(name string, hasResume map[string]bool) bool {
	clean := strings.TrimPrefix(name, "_")
	if clean == "__llgo2_coro_call_resume" || clean == "__llgo2_coro_call_resume2" ||
		clean == "__llgo2_coro_resume_child" || clean == "runtime.rtCgoCallbackTramp" {
		return true
	}
	if strings.HasPrefix(clean, "_cgoexp_") || strings.HasPrefix(clean, "cgoexp_") {
		return true
	}
	if strings.HasSuffix(name, "$iface") ||
		strings.HasSuffix(name, "$tfn") ||
		strings.HasSuffix(name, "$bound") ||
		strings.HasSuffix(name, "$thunk") ||
		strings.HasSuffix(name, "$cfence") ||
		strings.HasSuffix(name, "$cfence_tramp") ||
		strings.HasSuffix(name, "$ccb") ||
		strings.HasSuffix(name, "$gspawn") ||
		strings.HasSuffix(name, "$gentry") ||
		strings.Contains(name, ".defer$") {
		return true
	}
	if strings.HasSuffix(name, "$resume") && hasResume[strings.TrimSuffix(name, "$resume")] {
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
	sect      elf.SectionIndex
	symIdx    uint32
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
	var keptInlSyms []string
	inlSymMap := make(map[string]uint32)
	internKeptInlSym := func(oldIdx uint32) uint32 {
		var s string
		if int(oldIdx) < len(p.inlSyms) {
			s = p.inlSyms[oldIdx]
		}
		if idx, ok := inlSymMap[s]; ok {
			return idx
		}
		idx := uint32(len(keptInlSyms))
		keptInlSyms = append(keptInlSyms, s)
		inlSymMap[s] = idx
		return idx
	}
	compactInl := func(nodes []pclnInlNode, ranges []pclnInlRange) ([]pclnInlNode, []pclnInlRange) {
		if len(nodes) == 0 || len(ranges) == 0 {
			return nil, nil
		}
		used := make([]bool, len(nodes))
		for _, rg := range ranges {
			for idx := int(rg.nodeIdx); idx >= 0 && idx < len(nodes) && !used[idx]; idx = int(nodes[idx].parent) {
				used[idx] = true
			}
		}
		remap := make([]int32, len(nodes))
		var outNodes []pclnInlNode
		for i, nd := range nodes {
			if !used[i] {
				remap[i] = -1
				continue
			}
			newParent := int32(-1)
			if nd.parent >= 0 && int(nd.parent) < len(remap) {
				newParent = remap[nd.parent]
			}
			remap[i] = int32(len(outNodes))
			outNodes = append(outNodes, pclnInlNode{
				parent:   newParent,
				funcIdx:  internKeptInlSym(nd.funcIdx),
				fileIdx:  nd.fileIdx,
				callLine: nd.callLine,
			})
		}
		outRanges := make([]pclnInlRange, 0, len(ranges))
		for _, rg := range ranges {
			if int(rg.nodeIdx) < len(remap) && remap[rg.nodeIdx] >= 0 {
				outRanges = append(outRanges, pclnInlRange{
					loRelPC: rg.loRelPC,
					hiRelPC: rg.hiRelPC,
					nodeIdx: uint32(remap[rg.nodeIdx]),
				})
			}
		}
		if len(outNodes) == 0 || len(outRanges) == 0 {
			return nil, nil
		}
		return outNodes, outRanges
	}

	seenSym := make(map[string]bool, len(p.funcs))
	funcs := make([]pclnEncodedFunc, 0, len(p.funcs))
	for _, fn := range p.funcs {
		if seenSym[fn.sym] || strings.HasSuffix(fn.sym, "$resume") {
			continue
		}
		seenSym[fn.sym] = true
		var wrapBit uint32
		if isWrapperPCLNSym(fn.sym, hasResume) {
			wrapBit = 0x40000000
		}
		cNodes, cRanges := compactInl(fn.inlNodes, fn.inlRanges)
		if len(fn.rows) == 1 && len(cRanges) == 0 && fn.size < 0x40000000 {
			fi := gIdxs[fn.rows[0].fileIdx]
			ln := fn.rows[0].line
			if fi < 4096 && ln < 0x80000 {
				funcs = append(funcs, pclnEncodedFunc{
					sym:       fn.sym,
					size:      fn.size | 0x80000000 | wrapBit,
					inlineVal: (fi << 19) | (ln & 0x7FFFF),
					isInline:  true,
					sect:      fn.sect,
					symIdx:    fn.symIdx,
				})
				continue
			}
		}
		funcs = append(funcs, pclnEncodedFunc{
			sym:    fn.sym,
			size:   (fn.size & 0x3FFFFFFF) | wrapBit,
			stream: encodePCLNStream(fn.rows, cNodes, cRanges, gIdxs, pcShift),
			sect:   fn.sect,
			symIdx: fn.symIdx,
		})
	}
	if len(funcs) == 0 {
		return nil, nil
	}
	return encodePCLNFilePool(files, keptInlSyms), funcs
}

// writeDarwinPCLNObj emits a self-contained Mach-O 64-bit relocatable object
// directly in pure Go (zero clang subprocesses, ~0.05 ms per package, full
// MH_SUBSECTIONS_VIA_SYMBOLS + LIVE_SUPPORT dead-strip compatibility).
