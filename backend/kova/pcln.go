package kova

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend/obj"
	"github.com/xgo-dev/llgo2/target"
)

type kovaCallSite struct {
	callee string // Go/C symbol name without leading Darwin '_'; "" for indirect call
	pos    uint32 // Packed (fileIdx<<20)|relLine (fileIdx is 1-based into unit.Files)
}

type kovaFnDebug struct {
	declPos   uint32
	callSites []kovaCallSite
}

type kovaObjSym struct {
	rawName string // Symbol name as stored in object file (leading '_' on Darwin)
	goName  string // Stripped of leading '_' on Darwin
	addr    uint64
	size    uint64
}

type kovaBinCall struct {
	relPC  uint32 // Offset from function start
	callee string // Stripped callee symbol name, or "" for indirect call
}

func isKovaPCLNSym(goName string) bool {
	if goName == "" {
		return false
	}
	if goName == "__llgo2_coro_call_resume" || goName == "__llgo2_coro_call_resume2" ||
		strings.HasPrefix(goName, "_cgoexp_") {
		return true
	}
	if goName == "main" || strings.HasPrefix(goName, "__llgo2_") || strings.HasPrefix(goName, "_llgo2_") ||
		(strings.HasPrefix(goName, "llgo2_") && !strings.HasPrefix(goName, "llgo2_testmain")) ||
		strings.HasPrefix(goName, "ltmp") || strings.HasPrefix(goName, "l_") || strings.HasPrefix(goName, "L") {
		return false
	}
	return strings.Contains(goName, ".")
}

// buildKovaPCLN reconstructs compact LPCLN1 PC-to-file:line metadata from a
// Kova-emitted Mach-O or ELF object file and the emitter's recorded function
// declaration and call-site source locations.
func buildKovaPCLN(objBytes []byte, spec *target.Spec, unitFiles []string, fnDebug map[string]*kovaFnDebug) []byte {
	if len(objBytes) == 0 || spec == nil || len(fnDebug) == 0 {
		return nil
	}
	switch spec.GOOS {
	case "darwin":
		return buildKovaMachoPCLN(objBytes, spec.GOARCH, unitFiles, fnDebug)
	case "linux":
		return buildKovaELFPCLN(objBytes, spec.GOARCH, unitFiles, fnDebug)
	default:
		return nil
	}
}

func decodePackedPos(pos uint32, unitFiles []string) (file string, line uint32) {
	if pos == 0 {
		return "", 0
	}
	fidx := pos >> 20
	line = pos & 0xFFFFF
	if fidx > 0 && int(fidx-1) < len(unitFiles) {
		file = unitFiles[fidx-1]
	}
	return file, line
}

func buildPCLNRowsForFunc(fn *kovaFnDebug, binCalls []kovaBinCall, unitFiles []string, internFile func(string) uint32) []obj.PCLNRow {
	var declFile string
	var declLine uint32
	if fn != nil {
		declFile, declLine = decodePackedPos(fn.declPos, unitFiles)
	}
	if declLine == 0 && fn != nil {
		for _, cs := range fn.callSites {
			f, l := decodePackedPos(cs.pos, unitFiles)
			if l > 0 {
				declFile, declLine = f, l
				break
			}
		}
	}
	if declLine == 0 {
		declLine = 1
	}
	declFidx := internFile(declFile)
	rows := []obj.PCLNRow{{RelPC: 0, FileIdx: declFidx, Line: declLine}}
	if fn == nil || len(fn.callSites) == 0 || len(binCalls) == 0 {
		return rows
	}

	// Match binary call instructions in PC order against recorded call sites.
	// Use a small forward window first to preserve exact source order for
	// repeated calls to the same callee, then fall back to searching all
	// remaining/unmatched sites when Kova reorders basic blocks.
	used := make([]bool, len(fn.callSites))
	cursor := 0
	const lookahead = 24
	for _, bc := range binCalls {
		matchIdx := -1
		// 1. Greedy forward window match.
		lim := cursor + lookahead
		if lim > len(fn.callSites) {
			lim = len(fn.callSites)
		}
		for i := cursor; i < lim; i++ {
			if !used[i] && fn.callSites[i].callee == bc.callee {
				matchIdx = i
				break
			}
		}
		// 2. Full search over unused sites for reordered blocks.
		if matchIdx < 0 {
			for i := 0; i < len(fn.callSites); i++ {
				if !used[i] && fn.callSites[i].callee == bc.callee {
					matchIdx = i
					break
				}
			}
		}
		// 3. Duplicate call (e.g. tail/block duplication in Kova): reuse any site with same callee.
		if matchIdx < 0 {
			for i := 0; i < len(fn.callSites); i++ {
				if fn.callSites[i].callee == bc.callee {
					matchIdx = i
					break
				}
			}
		}
		if matchIdx < 0 {
			continue
		}
		used[matchIdx] = true
		if matchIdx >= cursor && matchIdx < cursor+lookahead {
			cursor = matchIdx + 1
		}
		f, l := decodePackedPos(fn.callSites[matchIdx].pos, unitFiles)
		if l == 0 {
			continue
		}
		fidx := internFile(f)
		last := &rows[len(rows)-1]
		if last.RelPC == bc.relPC {
			last.FileIdx = fidx
			last.Line = l
			continue
		}
		if last.FileIdx == fidx && last.Line == l {
			continue
		}
		rows = append(rows, obj.PCLNRow{RelPC: bc.relPC, FileIdx: fidx, Line: l})
	}
	return rows
}

func scanArm64Calls(code []byte, fnAddr, fnSize uint64, relocByAddr map[uint64]string, allSyms []kovaObjSym) []kovaBinCall {
	var calls []kovaBinCall
	if fnAddr+fnSize > uint64(len(code)) {
		return nil
	}
	for off := uint64(0); off+4 <= fnSize; off += 4 {
		pc := fnAddr + off
		insn := binary.LittleEndian.Uint32(code[pc : pc+4])
		if (insn & 0xFC000000) == 0x94000000 {
			// Direct BL instruction.
			callee := relocByAddr[pc]
			if callee == "" {
				// Decode intra-section PC-relative BL target.
				imm26 := int32(insn & 0x03FFFFFF)
				if (imm26 & (1 << 25)) != 0 {
					imm26 |= ^int32(0x03FFFFFF)
				}
				targetAddr := uint64(int64(pc) + int64(imm26)*4)
				idx := sort.Search(len(allSyms), func(k int) bool { return allSyms[k].addr >= targetAddr })
				if idx < len(allSyms) && allSyms[idx].addr == targetAddr {
					callee = allSyms[idx].goName
				}
			}
			calls = append(calls, kovaBinCall{relPC: uint32(off), callee: callee})
		} else if (insn & 0xFFFFFC1F) == 0xD63F0000 {
			// Indirect BLR Xn instruction.
			calls = append(calls, kovaBinCall{relPC: uint32(off), callee: ""})
		}
	}
	return calls
}

func scanAmd64RelocCalls(code []byte, fnAddr, fnSize uint64, relocs []struct {
	addr   uint64
	callee string
}) []kovaBinCall {
	var calls []kovaBinCall
	startIdx := sort.Search(len(relocs), func(k int) bool { return relocs[k].addr >= fnAddr })
	for i := startIdx; i < len(relocs) && relocs[i].addr < fnAddr+fnSize; i++ {
		r := relocs[i]
		// x86-64 `call rel32` has 0xE8 opcode 1 byte before the relocation address.
		callPC := r.addr
		if r.addr > fnAddr && r.addr-1 < uint64(len(code)) && code[r.addr-1] == 0xE8 {
			callPC = r.addr - 1
		}
		calls = append(calls, kovaBinCall{
			relPC:  uint32(callPC - fnAddr),
			callee: r.callee,
		})
	}
	return calls
}

func buildKovaMachoPCLN(objBytes []byte, goarch string, unitFiles []string, fnDebug map[string]*kovaFnDebug) []byte {
	mf, err := macho.NewFile(bytes.NewReader(objBytes))
	if err != nil || mf == nil || mf.Symtab == nil {
		return nil
	}
	defer mf.Close()

	var textSec *macho.Section
	textSecIdx := 0
	for i, sec := range mf.Sections {
		if sec.Seg == "__TEXT" && sec.Name == "__text" {
			textSec = sec
			textSecIdx = i + 1
			break
		}
	}
	if textSec == nil || textSec.Size == 0 {
		return nil
	}
	code, err := textSec.Data()
	if err != nil || len(code) == 0 {
		return nil
	}

	var syms []kovaObjSym
	for _, s := range mf.Symtab.Syms {
		if int(s.Sect) != textSecIdx {
			continue
		}
		if (s.Type&0xe0) != 0 || (s.Type&0x0e) != 0x0e || (s.Type&0x01) == 0 {
			continue
		}
		goName := strings.TrimPrefix(s.Name, "_")
		syms = append(syms, kovaObjSym{
			rawName: s.Name,
			goName:  goName,
			addr:    s.Value,
		})
	}
	if len(syms) == 0 {
		return nil
	}
	sort.Slice(syms, func(i, j int) bool {
		if syms[i].addr != syms[j].addr {
			return syms[i].addr < syms[j].addr
		}
		return syms[i].rawName < syms[j].rawName
	})
	secEnd := textSec.Addr + textSec.Size
	for i := range syms {
		end := secEnd
		for j := i + 1; j < len(syms); j++ {
			if syms[j].addr > syms[i].addr {
				end = syms[j].addr
				break
			}
		}
		if end > syms[i].addr {
			syms[i].size = end - syms[i].addr
		}
	}

	// Build relocation map for direct call targets.
	relocByAddr := make(map[uint64]string, len(textSec.Relocs))
	var amd64Relocs []struct {
		addr   uint64
		callee string
	}
	for _, rel := range textSec.Relocs {
		if !rel.Extern || int(rel.Value) >= len(mf.Symtab.Syms) {
			continue
		}
		// ARM64_RELOC_BRANCH26 == 2; X86_64_RELOC_BRANCH == 2.
		if rel.Type != 2 {
			continue
		}
		callee := strings.TrimPrefix(mf.Symtab.Syms[rel.Value].Name, "_")
		addr := textSec.Addr + uint64(rel.Addr)
		relocByAddr[addr] = callee
		if goarch == "amd64" {
			amd64Relocs = append(amd64Relocs, struct {
				addr   uint64
				callee string
			}{addr: addr, callee: callee})
		}
	}
	if len(amd64Relocs) > 1 {
		sort.Slice(amd64Relocs, func(i, j int) bool { return amd64Relocs[i].addr < amd64Relocs[j].addr })
	}

	var outFiles []string
	fileMap := make(map[string]uint32)
	internFile := func(f string) uint32 {
		if idx, ok := fileMap[f]; ok {
			return idx
		}
		idx := uint32(len(outFiles))
		outFiles = append(outFiles, f)
		fileMap[f] = idx
		return idx
	}

	outFuncs := make([]obj.PCLNFunc, 0, len(syms))
	for _, s := range syms {
		if s.size == 0 || !isKovaPCLNSym(s.goName) {
			continue
		}
		fn := fnDebug[s.goName]
		var binCalls []kovaBinCall
		if fn != nil && len(fn.callSites) > 0 {
			switch goarch {
			case "arm64":
				binCalls = scanArm64Calls(code, s.addr-textSec.Addr, s.size, relocByAddr, syms)
			case "amd64":
				binCalls = scanAmd64RelocCalls(code, s.addr-textSec.Addr, s.size, amd64Relocs)
			}
		}
		rows := buildPCLNRowsForFunc(fn, binCalls, unitFiles, internFile)
		outFuncs = append(outFuncs, obj.PCLNFunc{
			Sym:  s.rawName,
			Size: uint32(s.size),
			Rows: rows,
		})
	}
	return obj.EncodePCLN(outFiles, outFuncs)
}

func buildKovaELFPCLN(objBytes []byte, goarch string, unitFiles []string, fnDebug map[string]*kovaFnDebug) []byte {
	ef, err := elf.NewFile(bytes.NewReader(objBytes))
	if err != nil || ef == nil {
		return nil
	}
	defer ef.Close()
	esyms, err := ef.Symbols()
	if err != nil || len(esyms) == 0 {
		return nil
	}

	// Group symbols per executable section (.text or .text.*).
	type secData struct {
		sec  *elf.Section
		code []byte
		syms []kovaObjSym
	}
	secs := make(map[elf.SectionIndex]*secData)
	for _, s := range esyms {
		if elf.ST_BIND(s.Info) == elf.STB_LOCAL || s.Section == elf.SHN_UNDEF || s.Section >= elf.SHN_LORESERVE {
			continue
		}
		if int(s.Section) >= len(ef.Sections) {
			continue
		}
		sec := ef.Sections[s.Section]
		if (sec.Flags & elf.SHF_EXECINSTR) == 0 {
			continue
		}
		sd := secs[s.Section]
		if sd == nil {
			code, _ := sec.Data()
			sd = &secData{sec: sec, code: code}
			secs[s.Section] = sd
		}
		sd.syms = append(sd.syms, kovaObjSym{
			rawName: s.Name,
			goName:  s.Name,
			addr:    s.Value,
			size:    s.Size,
		})
	}
	if len(secs) == 0 {
		return nil
	}

	// Parse RELA relocations for executable sections.
	relocsBySec := make(map[elf.SectionIndex]map[uint64]string)
	for _, rsec := range ef.Sections {
		if rsec.Type != elf.SHT_RELA {
			continue
		}
		targetIdx := elf.SectionIndex(rsec.Info)
		if secs[targetIdx] == nil {
			continue
		}
		rdata, rerr := rsec.Data()
		if rerr != nil {
			continue
		}
		rmap := relocsBySec[targetIdx]
		if rmap == nil {
			rmap = make(map[uint64]string)
			relocsBySec[targetIdx] = rmap
		}
		for off := 0; off+24 <= len(rdata); off += 24 {
			rOff := binary.LittleEndian.Uint64(rdata[off : off+8])
			rInfo := binary.LittleEndian.Uint64(rdata[off+8 : off+16])
			symIdx := uint32(rInfo >> 32)
			rType := uint32(rInfo & 0xFFFFFFFF)
			if symIdx == 0 || int(symIdx-1) >= len(esyms) {
				continue
			}
			isCallRel := (goarch == "arm64" && (rType == uint32(elf.R_AARCH64_CALL26) || rType == uint32(elf.R_AARCH64_JUMP26))) ||
				(goarch == "amd64" && (rType == uint32(elf.R_X86_64_PLT32) || rType == uint32(elf.R_X86_64_PC32)))
			if !isCallRel {
				continue
			}
			rmap[rOff] = esyms[symIdx-1].Name
		}
	}

	var outFiles []string
	fileMap := make(map[string]uint32)
	internFile := func(f string) uint32 {
		if idx, ok := fileMap[f]; ok {
			return idx
		}
		idx := uint32(len(outFiles))
		outFiles = append(outFiles, f)
		fileMap[f] = idx
		return idx
	}

	var outFuncs []obj.PCLNFunc
	for secIdx, sd := range secs {
		sort.Slice(sd.syms, func(i, j int) bool {
			if sd.syms[i].addr != sd.syms[j].addr {
				return sd.syms[i].addr < sd.syms[j].addr
			}
			return sd.syms[i].rawName < sd.syms[j].rawName
		})
		for i := range sd.syms {
			if sd.syms[i].size == 0 {
				end := sd.sec.Size
				for j := i + 1; j < len(sd.syms); j++ {
					if sd.syms[j].addr > sd.syms[i].addr {
						end = sd.syms[j].addr
						break
					}
				}
				if end > sd.syms[i].addr {
					sd.syms[i].size = end - sd.syms[i].addr
				}
			}
		}
		rmap := relocsBySec[secIdx]
		var amd64Relocs []struct {
			addr   uint64
			callee string
		}
		if goarch == "amd64" && len(rmap) > 0 {
			for a, c := range rmap {
				amd64Relocs = append(amd64Relocs, struct {
					addr   uint64
					callee string
				}{addr: a, callee: c})
			}
			sort.Slice(amd64Relocs, func(i, j int) bool { return amd64Relocs[i].addr < amd64Relocs[j].addr })
		}
		for _, s := range sd.syms {
			if s.size == 0 || !isKovaPCLNSym(s.goName) {
				continue
			}
			fn := fnDebug[s.goName]
			var binCalls []kovaBinCall
			if fn != nil && len(fn.callSites) > 0 && len(sd.code) > 0 {
				switch goarch {
				case "arm64":
					binCalls = scanArm64Calls(sd.code, s.addr, s.size, rmap, sd.syms)
				case "amd64":
					binCalls = scanAmd64RelocCalls(sd.code, s.addr, s.size, amd64Relocs)
				}
			}
			rows := buildPCLNRowsForFunc(fn, binCalls, unitFiles, internFile)
			outFuncs = append(outFuncs, obj.PCLNFunc{
				Sym:  s.rawName,
				Size: uint32(s.size),
				Rows: rows,
			})
		}
	}
	return obj.EncodePCLN(outFiles, outFuncs)
}

const kovaFnDebugMagic uint32 = 0x4742444B // "KDBG" LE

// encodeKovaFnDebug serializes unitFiles and fnDebug into a compact binary
// blob so Kova Thin-LTO can reconstruct exact LPCLN1 sidecars after emitting
// native objects in Phase 4.
func encodeKovaFnDebug(unitFiles []string, fnDebug map[string]*kovaFnDebug) []byte {
	if len(fnDebug) == 0 {
		return nil
	}
	var buf bytes.Buffer
	var u32 [4]byte
	writeU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(u32[:], v)
		buf.Write(u32[:])
	}
	writeStr := func(s string) {
		writeU32(uint32(len(s)))
		buf.WriteString(s)
	}
	writeU32(kovaFnDebugMagic)
	writeU32(1)
	writeU32(uint32(len(unitFiles)))
	for _, f := range unitFiles {
		writeStr(f)
	}
	names := make([]string, 0, len(fnDebug))
	for name := range fnDebug {
		names = append(names, name)
	}
	sort.Strings(names)
	writeU32(uint32(len(names)))
	for _, name := range names {
		fd := fnDebug[name]
		writeStr(name)
		if fd == nil {
			writeU32(0)
			writeU32(0)
			continue
		}
		writeU32(fd.declPos)
		writeU32(uint32(len(fd.callSites)))
		for _, cs := range fd.callSites {
			writeStr(cs.callee)
			writeU32(cs.pos)
		}
	}
	return buf.Bytes()
}

func decodeKovaFnDebug(raw []byte) ([]string, map[string]*kovaFnDebug, bool) {
	pos := 0
	readU32 := func() (uint32, bool) {
		if pos+4 > len(raw) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(raw[pos : pos+4])
		pos += 4
		return v, true
	}
	readStr := func() (string, bool) {
		n, ok := readU32()
		if !ok || int(n) > len(raw)-pos {
			return "", false
		}
		s := string(raw[pos : pos+int(n)])
		pos += int(n)
		return s, true
	}
	magic, ok := readU32()
	if !ok || magic != kovaFnDebugMagic {
		return nil, nil, false
	}
	ver, ok := readU32()
	if !ok || ver != 1 {
		return nil, nil, false
	}
	nFiles, ok := readU32()
	if !ok || nFiles > 1<<20 {
		return nil, nil, false
	}
	unitFiles := make([]string, nFiles)
	for i := uint32(0); i < nFiles; i++ {
		s, sok := readStr()
		if !sok {
			return nil, nil, false
		}
		unitFiles[i] = s
	}
	nFuncs, ok := readU32()
	if !ok || nFuncs > 1<<20 {
		return nil, nil, false
	}
	fnDebug := make(map[string]*kovaFnDebug, nFuncs)
	for i := uint32(0); i < nFuncs; i++ {
		name, nok := readStr()
		if !nok {
			return nil, nil, false
		}
		declPos, dok := readU32()
		if !dok {
			return nil, nil, false
		}
		nSites, sok := readU32()
		if !sok || nSites > 1<<20 {
			return nil, nil, false
		}
		fd := &kovaFnDebug{declPos: declPos}
		if nSites > 0 {
			fd.callSites = make([]kovaCallSite, nSites)
			for j := uint32(0); j < nSites; j++ {
				callee, cok := readStr()
				if !cok {
					return nil, nil, false
				}
				cpos, pok := readU32()
				if !pok {
					return nil, nil, false
				}
				fd.callSites[j] = kovaCallSite{callee: callee, pos: cpos}
			}
		}
		fnDebug[name] = fd
	}
	return unitFiles, fnDebug, pos == len(raw)
}
