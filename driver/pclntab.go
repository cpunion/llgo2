package driver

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
)

type pclnRow struct {
	relPC   uint32
	fileIdx uint32
	line    uint32
}

type pclnFunc struct {
	sym    string
	size   uint32
	rows   []pclnRow
	sect   elf.SectionIndex
	symIdx uint32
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
	case "windows":
		parsed, err = extractPEObjPCLN(objPath)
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
		if sec.Seg == "__TEXT" && (sec.Name == "__text" || sec.Name == "__textcoal_nt" || sec.Name == "__text_startup") {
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
	if len(info) == 0 || len(line) == 0 {
		return nil, nil
	}
	dw, err := dwarf.New(abbrev, nil, nil, info, line, nil, nil, str)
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
	type textSym struct {
		name   string
		sect   elf.SectionIndex
		symIdx uint32
		addr   uint64
		size   uint64
		rows   []pclnRow
	}
	var syms []textSym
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
		syms = append(syms, textSym{
			name:   s.Name,
			sect:   s.Section,
			symIdx: uint32(k + 1), // ef.Symbols() skips ELF symbol index 0
			addr:   addr,
			size:   s.Size,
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
			sym:    syms[i].name,
			size:   uint32(syms[i].size),
			rows:   syms[i].rows,
			sect:   syms[i].sect,
			symIdx: syms[i].symIdx,
		})
	}
	return out, nil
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

	type textSym struct {
		name string
		sect int
		addr uint64
		size uint64
		keep bool
		rows []pclnRow
	}
	var syms []textSym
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
		syms = append(syms, textSym{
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

	out := &objPCLN{}
	fileMap := make(map[string]uint32)
	internFile := func(f string) uint32 {
		f = strings.ReplaceAll(f, "\\", "/")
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
		ent, rerr := r.Next()
		if rerr != nil || ent == nil {
			break
		}
		if ent.Tag != dwarf.TagCompileUnit {
			r.SkipChildren()
			continue
		}
		lr, lerr := dw.LineReader(ent)
		if lerr != nil || lr == nil {
			continue
		}
		var leEntry dwarf.LineEntry
		for {
			lerr := lr.Next(&leEntry)
			if lerr == io.EOF || lerr != nil {
				break
			}
			if leEntry.EndSequence || leEntry.File == nil || leEntry.Line <= 0 {
				continue
			}
			idx := sort.Search(len(syms), func(k int) bool { return syms[k].addr > leEntry.Address }) - 1
			if idx < 0 || !syms[idx].keep {
				continue
			}
			s := &syms[idx]
			if leEntry.Address < s.addr || leEntry.Address >= s.addr+s.size {
				continue
			}
			relPC := uint32(leEntry.Address - s.addr)
			fidx := internFile(leEntry.File.Name)
			ln := uint32(leEntry.Line)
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
		if len(fn.rows) == 1 && fn.size < 0x40000000 {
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
			stream: encodePCLNStream(fn.rows, gIdxs, pcShift),
			sect:   fn.sect,
			symIdx: fn.symIdx,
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
