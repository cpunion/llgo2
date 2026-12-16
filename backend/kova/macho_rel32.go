package kova

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// pendingRel32 records a Mach-O 32-bit relative data relocation
// int32((&TargetSym + TargetAddend) - (&BaseSym + BaseAddend)) to be patched
// into the emitted Mach-O 64 relocatable object as a (SUBTRACTOR, UNSIGNED)
// 4-byte relocation pair.
type pendingRel32 struct {
	BlobSym      string
	Offset       uint32
	TargetSym    string
	BaseSym      string
	TargetAddend int64
	BaseAddend   int64
}

// machoPatchMeta collects Mach-O-specific post-link object patches emitted by
// moduleEmitter alongside the .kbc module:
//   - Rel32: 4-byte SUBTRACTOR + UNSIGNED data relocations (enabling
//     DisableRel32=false on Darwin Mach-O for zero-dyld-fixup RTTI & tables).
//   - GotTargets: synthetic __kova_got_<N> slot name -> external target symbol,
//     rewritten to native ARM64 GOT_LOAD_PAGE21/GOT_LOAD_PAGEOFF12 whenever
//     proven register-dead.
type machoPatchMeta struct {
	Rel32      []pendingRel32
	GotTargets map[string]string
	IndTramps  map[string]bool
}

const (
	mhMagic64   uint32 = 0xfeedfacf
	mhObject    uint32 = 1
	cpuArm64    uint32 = 0x0100000c
	cpuX86_64   uint32 = 0x01000007
	lcSegment64 uint32 = 0x19
	lcSymtab    uint32 = 0x02

	arm64RelocUnsigned       uint32 = 0
	arm64RelocSubtractor     uint32 = 1
	arm64RelocBranch26       uint32 = 2
	arm64RelocPage21         uint32 = 3
	arm64RelocPageOff12      uint32 = 4
	arm64RelocGotLoadPage21  uint32 = 5
	arm64RelocGotLoadPageOff uint32 = 6

	aarch64BrX21Word  uint32 = 0xd61f02a0
	aarch64BlrX21Word uint32 = 0xd63f02a0

	x8664RelocUnsigned   uint32 = 0
	x8664RelocSubtractor uint32 = 5
)

type machoSecInfo struct {
	sectName   string
	segName    string
	hdrFileOff int
	addr       uint64
	size       uint64
	fileOff    uint32
	reloff     uint32
	nreloc     uint32
	flags      uint32
}

type machoSymInfo struct {
	name   string
	nType  uint8
	nSect  uint8
	nDesc  uint16
	nValue uint64
}

type machoReloc struct {
	addr uint32
	word uint32
}

func (r machoReloc) symIdx() int   { return int(r.word & 0x00ffffff) }
func (r machoReloc) pcrel() bool   { return ((r.word >> 24) & 1) != 0 }
func (r machoReloc) length() uint32 { return (r.word >> 25) & 3 }
func (r machoReloc) extern() bool  { return ((r.word >> 27) & 1) != 0 }
func (r machoReloc) rtype() uint32 { return (r.word >> 28) & 0xf }

func makeMachoRelocWord(symIdx int, pcrel bool, length, rtype uint32) uint32 {
	w := uint32(symIdx) & 0x00ffffff
	if pcrel {
		w |= 1 << 24
	}
	w |= (length & 3) << 25
	w |= 1 << 27 // r_extern = 1
	w |= (rtype & 0xf) << 28
	return w
}

// patchMachOObject applies RelocRel32 (SUBTRACTOR + UNSIGNED) patches and
// fail-closed ARM64 synthetic-GOT -> GOT_LOAD_PAGE21/GOT_LOAD_PAGEOFF12
// rewrites to a Mach-O 64 MH_OBJECT emitted by Kova.
func patchMachOObject(obj []byte, meta machoPatchMeta) ([]byte, error) {
	if len(meta.Rel32) == 0 && len(meta.GotTargets) == 0 && len(meta.IndTramps) == 0 {
		return obj, nil
	}
	if len(obj) < 32 {
		return nil, fmt.Errorf("kova macho patch: object too small (%d bytes)", len(obj))
	}
	magic := binary.LittleEndian.Uint32(obj[0:4])
	cputype := binary.LittleEndian.Uint32(obj[4:8])
	filetype := binary.LittleEndian.Uint32(obj[12:16])
	ncmds := binary.LittleEndian.Uint32(obj[16:20])
	if magic != mhMagic64 || filetype != mhObject {
		return nil, fmt.Errorf("kova macho patch: unexpected header magic=0x%x filetype=%d", magic, filetype)
	}
	isARM64 := cputype == cpuArm64
	isX64 := cputype == cpuX86_64
	if !isARM64 && !isX64 {
		return nil, fmt.Errorf("kova macho patch: unsupported cputype=0x%x", cputype)
	}

	var secs []machoSecInfo
	var symtabCmdOff int = -1
	var symoff, nsyms, stroff, strsize uint32
	var segEndData uint64

	off := 32
	for c := uint32(0); c < ncmds; c++ {
		if off+8 > len(obj) {
			return nil, fmt.Errorf("kova macho patch: truncated load command %d", c)
		}
		cmd := binary.LittleEndian.Uint32(obj[off : off+4])
		cmdsize := int(binary.LittleEndian.Uint32(obj[off+4 : off+8]))
		if cmdsize < 8 || off+cmdsize > len(obj) {
			return nil, fmt.Errorf("kova macho patch: invalid load command %d size %d", c, cmdsize)
		}
		switch cmd {
		case lcSegment64:
			if cmdsize < 72 {
				return nil, fmt.Errorf("kova macho patch: truncated LC_SEGMENT_64")
			}
			segFileOff := binary.LittleEndian.Uint64(obj[off+40 : off+48])
			segFileSize := binary.LittleEndian.Uint64(obj[off+48 : off+56])
			if segFileOff+segFileSize > segEndData {
				segEndData = segFileOff + segFileSize
			}
			nsects := int(binary.LittleEndian.Uint32(obj[off+64 : off+68]))
			soff := off + 72
			for s := 0; s < nsects; s++ {
				if soff+80 > off+cmdsize {
					return nil, fmt.Errorf("kova macho patch: truncated section_64 %d", s)
				}
				sectName := cstrFixed16(obj[soff : soff+16])
				segName := cstrFixed16(obj[soff+16 : soff+32])
				addr := binary.LittleEndian.Uint64(obj[soff+32 : soff+40])
				size := binary.LittleEndian.Uint64(obj[soff+40 : soff+48])
				fileOff := binary.LittleEndian.Uint32(obj[soff+48 : soff+52])
				reloff := binary.LittleEndian.Uint32(obj[soff+56 : soff+60])
				nreloc := binary.LittleEndian.Uint32(obj[soff+60 : soff+64])
				flags := binary.LittleEndian.Uint32(obj[soff+64 : soff+68])
				secs = append(secs, machoSecInfo{
					sectName:   sectName,
					segName:    segName,
					hdrFileOff: soff,
					addr:       addr,
					size:       size,
					fileOff:    fileOff,
					reloff:     reloff,
					nreloc:     nreloc,
					flags:      flags,
				})
				if fileOff > 0 && uint64(fileOff)+size > segEndData {
					segEndData = uint64(fileOff) + size
				}
				soff += 80
			}
		case lcSymtab:
			if cmdsize < 24 {
				return nil, fmt.Errorf("kova macho patch: truncated LC_SYMTAB")
			}
			symtabCmdOff = off
			symoff = binary.LittleEndian.Uint32(obj[off+8 : off+12])
			nsyms = binary.LittleEndian.Uint32(obj[off+12 : off+16])
			stroff = binary.LittleEndian.Uint32(obj[off+16 : off+20])
			strsize = binary.LittleEndian.Uint32(obj[off+20 : off+24])
		}
		off += cmdsize
	}
	if symtabCmdOff < 0 {
		return nil, fmt.Errorf("kova macho patch: missing LC_SYMTAB")
	}
	if uint64(symoff)+uint64(nsyms)*16 > uint64(len(obj)) || uint64(stroff)+uint64(strsize) > uint64(len(obj)) {
		return nil, fmt.Errorf("kova macho patch: symtab/strtab out of bounds")
	}

	// Parse symbol table.
	syms := make([]machoSymInfo, nsyms)
	symByRaw := make(map[string]int, nsyms)
	strBytes := obj[stroff : stroff+strsize]
	for i := uint32(0); i < nsyms; i++ {
		so := int(symoff) + int(i)*16
		strx := binary.LittleEndian.Uint32(obj[so : so+4])
		name := ""
		if int(strx) < len(strBytes) {
			end := int(strx)
			for end < len(strBytes) && strBytes[end] != 0 {
				end++
			}
			name = string(strBytes[strx:end])
		}
		syms[i] = machoSymInfo{
			name:   name,
			nType:  obj[so+4],
			nSect:  obj[so+5],
			nDesc:  binary.LittleEndian.Uint16(obj[so+6 : so+8]),
			nValue: binary.LittleEndian.Uint64(obj[so+8 : so+16]),
		}
		if name != "" {
			if prev, exists := symByRaw[name]; !exists || (syms[prev].nSect == 0 && syms[i].nSect != 0) {
				symByRaw[name] = int(i)
			}
		}
	}

	resolveSym := func(logical string) (int, bool) {
		if idx, ok := symByRaw["_"+logical]; ok {
			return idx, true
		}
		if idx, ok := symByRaw["l_ro_"+logical]; ok {
			return idx, true
		}
		return -1, false
	}

	// Load existing per-section relocation tables.
	secRelocs := make([][]machoReloc, len(secs))
	for si, s := range secs {
		if s.nreloc == 0 {
			continue
		}
		if uint64(s.reloff)+uint64(s.nreloc)*8 > uint64(len(obj)) {
			return nil, fmt.Errorf("kova macho patch: section %s,%s relocs out of bounds", s.segName, s.sectName)
		}
		list := make([]machoReloc, s.nreloc)
		for ri := uint32(0); ri < s.nreloc; ri++ {
			ro := int(s.reloff) + int(ri)*8
			list[ri] = machoReloc{
				addr: binary.LittleEndian.Uint32(obj[ro : ro+4]),
				word: binary.LittleEndian.Uint32(obj[ro+4 : ro+8]),
			}
		}
		secRelocs[si] = list
	}

	// Copy the prefix [0, segEndData) so we can patch instruction/data bytes in-place.
	if segEndData > uint64(symoff) {
		return nil, fmt.Errorf("kova macho patch: unexpected layout segEndData=%d > symoff=%d", segEndData, symoff)
	}
	relBase := int((segEndData + 7) &^ 7)
	if relBase > int(symoff) {
		relBase = int(segEndData)
	}
	prefix := make([]byte, relBase)
	copy(prefix, obj[:relBase])

	changed := false

	// 1. Apply RelocRel32 (SUBTRACTOR + UNSIGNED) patches.
	if len(meta.Rel32) > 0 {
		subType := arm64RelocSubtractor
		unsType := arm64RelocUnsigned
		if isX64 {
			subType = x8664RelocSubtractor
			unsType = x8664RelocUnsigned
		}
		for _, p := range meta.Rel32 {
			blobIdx, ok := resolveSym(p.BlobSym)
			if !ok {
				return nil, fmt.Errorf("kova macho rel32: blob symbol %q not found in Mach-O symtab", p.BlobSym)
			}
			baseIdx, ok := resolveSym(p.BaseSym)
			if !ok {
				return nil, fmt.Errorf("kova macho rel32: base symbol %q not found in Mach-O symtab", p.BaseSym)
			}
			targetIdx, ok := resolveSym(p.TargetSym)
			if !ok {
				return nil, fmt.Errorf("kova macho rel32: target symbol %q not found in Mach-O symtab", p.TargetSym)
			}
			bSym := syms[blobIdx]
			if bSym.nSect == 0 || int(bSym.nSect) > len(secs) {
				return nil, fmt.Errorf("kova macho rel32: blob symbol %q has invalid n_sect=%d", p.BlobSym, bSym.nSect)
			}
			secIdx := int(bSym.nSect) - 1
			sec := secs[secIdx]
			if sec.fileOff == 0 {
				return nil, fmt.Errorf("kova macho rel32: blob symbol %q resides in zerofill section %s,%s", p.BlobSym, sec.segName, sec.sectName)
			}
			if bSym.nValue < sec.addr {
				return nil, fmt.Errorf("kova macho rel32: blob symbol %q n_value=0x%x < sec.addr=0x%x", p.BlobSym, bSym.nValue, sec.addr)
			}
			rAddr64 := (bSym.nValue - sec.addr) + uint64(p.Offset)
			if rAddr64+4 > sec.size || uint64(sec.fileOff)+rAddr64+4 > uint64(len(prefix)) {
				return nil, fmt.Errorf("kova macho rel32: offset %d out of bounds in %s,%s for %q", rAddr64, sec.segName, sec.sectName, p.BlobSym)
			}
			filePos := int(sec.fileOff) + int(rAddr64)
			delta := int32(p.TargetAddend - p.BaseAddend)
			binary.LittleEndian.PutUint32(prefix[filePos:filePos+4], uint32(delta))
			if targetIdx != baseIdx {
				rAddr := uint32(rAddr64)
				secRelocs[secIdx] = append(secRelocs[secIdx],
					machoReloc{addr: rAddr, word: makeMachoRelocWord(baseIdx, false, 2, subType)},
					machoReloc{addr: rAddr, word: makeMachoRelocWord(targetIdx, false, 2, unsType)},
				)
			}
			changed = true
		}
	}

	// 2. Rewrite ARM64 synthetic __kova_got_* loads to native GOT_LOAD_PAGE21 / GOT_LOAD_PAGEOFF12.
	if isARM64 && len(meta.GotTargets) > 0 {
		if rewriteArm64SyntheticGOT(prefix, secs, syms, symByRaw, secRelocs, meta.GotTargets) {
			changed = true
		}
	}

	// 3. Rewrite ARM64 `bl ___kova_ind_K` / `b ___kova_ind_K` calls targeting
	//    1-instruction naked `br x21` trampolines directly into `blr x21` / `br x21`,
	//    deleting their BRANCH26 relocations so ld64 -dead_strip removes the trampolines.
	if isARM64 && len(meta.IndTramps) > 0 {
		if rewriteArm64IndirectTrampolines(prefix, secs, syms, symByRaw, secRelocs, meta.IndTramps) {
			changed = true
		}
	}

	if !changed {
		return obj, nil
	}

	// Compute total relocations and rebuild Mach-O object cleanly:
	//   [prefix (headers + section data)] [all relocations] [symtab] [strtab]
	totalRelocs := 0
	for _, list := range secRelocs {
		totalRelocs += len(list)
	}
	symBytesLen := int(nsyms) * 16
	strBytesLen := int(strsize)
	newSymOff := relBase + totalRelocs*8
	newStrOff := newSymOff + symBytesLen
	out := make([]byte, newStrOff+strBytesLen)
	copy(out, prefix)

	// Update per-section reloff / nreloc in LC_SEGMENT_64 and write relocations.
	curRelOff := relBase
	for si, list := range secRelocs {
		hOff := secs[si].hdrFileOff
		if len(list) == 0 {
			binary.LittleEndian.PutUint32(out[hOff+56:hOff+60], 0)
			binary.LittleEndian.PutUint32(out[hOff+60:hOff+64], 0)
			continue
		}
		binary.LittleEndian.PutUint32(out[hOff+56:hOff+60], uint32(curRelOff))
		binary.LittleEndian.PutUint32(out[hOff+60:hOff+64], uint32(len(list)))
		for _, r := range list {
			binary.LittleEndian.PutUint32(out[curRelOff:curRelOff+4], r.addr)
			binary.LittleEndian.PutUint32(out[curRelOff+4:curRelOff+8], r.word)
			curRelOff += 8
		}
	}

	// Update LC_SYMTAB offsets and copy symbol table + string table verbatim.
	binary.LittleEndian.PutUint32(out[symtabCmdOff+8:symtabCmdOff+12], uint32(newSymOff))
	binary.LittleEndian.PutUint32(out[symtabCmdOff+16:symtabCmdOff+20], uint32(newStrOff))
	copy(out[newSymOff:newSymOff+symBytesLen], obj[symoff:int(symoff)+symBytesLen])
	copy(out[newStrOff:newStrOff+strBytesLen], obj[stroff:int(stroff)+strBytesLen])

	return out, nil
}

func cstrFixed16(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}

// rewriteArm64SyntheticGOT rewrites provably-safe AArch64 sequences:
//
//	adrp xR, ___kova_got_K@PAGE          (ARM64_RELOC_PAGE21)
//	add  xR, xR, ___kova_got_K@PAGEOFF   (ARM64_RELOC_PAGEOFF12)
//	ldr  xD, [xR]
//
// into native Darwin ARM64 GOT loads (which ld64 relaxes to `adrp+add` with 0
// GOT slots & 0 dyld fixups for intra-binary symbols, and uses __DATA_CONST,__got
// for cross-dylib symbols):
//
//	adrp xD, _targetSym@GOTPAGE          (ARM64_RELOC_GOT_LOAD_PAGE21)
//	ldr  xD, [xD, _targetSym@GOTPAGEOFF] (ARM64_RELOC_GOT_LOAD_PAGEOFF12)
//	nop
//
// Soundness guarantee (fail-closed):
//   - Only rewrites when `xD == xR` OR a whole-function conservative AArch64
//     dataflow check proves `xR` is killed on EVERY control-flow path after
//     `off+8` before any read (protecting against A64SymCache / GVN reuse of xR).
//   - Never rewrites across a branch target at `off+4` or `off+8`.
//   - Any unreferenced ___kova_got_K atom (emitted with SymLinkLocal|SymVisHidden
//     so it is its own independent local Mach-O atom) is then dead-stripped by ld64.
func rewriteArm64SyntheticGOT(
	prefix []byte,
	secs []machoSecInfo,
	syms []machoSymInfo,
	symByRaw map[string]int,
	secRelocs [][]machoReloc,
	gotTargets map[string]string,
) bool {
	// Resolve gotSymIdx -> targetSymIdx.
	gotToTarget := make(map[int]int, len(gotTargets))
	for gotName, targetName := range gotTargets {
		gotIdx, ok1 := symByRaw["_"+gotName]
		if !ok1 {
			gotIdx, ok1 = symByRaw["l_ro_"+gotName]
		}
		if !ok1 {
			continue
		}
		tgtIdx, ok2 := symByRaw["_"+targetName]
		if !ok2 {
			tgtIdx, ok2 = symByRaw["l_ro_"+targetName]
		}
		if !ok2 {
			continue
		}
		gotToTarget[gotIdx] = tgtIdx
	}
	if len(gotToTarget) == 0 {
		return false
	}

	textIdx := -1
	for i, s := range secs {
		if s.segName == "__TEXT" && s.sectName == "__text" {
			textIdx = i
			break
		}
	}
	if textIdx < 0 || len(secRelocs[textIdx]) < 2 {
		return false
	}
	textSec := secs[textIdx]
	textStart := int(textSec.fileOff)
	textSize := int(textSec.size)
	if textStart+textSize > len(prefix) {
		return false
	}
	code := prefix[textStart : textStart+textSize]

	// Collect sorted function boundaries in __TEXT,__text.
	var fnBounds []int
	for _, sym := range syms {
		if int(sym.nSect) == textIdx+1 && sym.nValue >= textSec.addr {
			off := int(sym.nValue - textSec.addr)
			if off >= 0 && off <= textSize {
				fnBounds = append(fnBounds, off)
			}
		}
	}
	sort.Ints(fnBounds)
	// Deduplicate fnBounds.
	uniqBounds := fnBounds[:0]
	for _, b := range fnBounds {
		if len(uniqBounds) == 0 || uniqBounds[len(uniqBounds)-1] != b {
			uniqBounds = append(uniqBounds, b)
		}
	}
	fnBounds = uniqBounds
	if len(fnBounds) == 0 {
		fnBounds = []int{0}
	}

	funcRangeOf := func(pc int) (int, int) {
		i := sort.SearchInts(fnBounds, pc+1) - 1
		if i < 0 {
			return 0, textSize
		}
		start := fnBounds[i]
		end := textSize
		if i+1 < len(fnBounds) {
			end = fnBounds[i+1]
		}
		return start, end
	}

	// Cache per-function branch targets lazily.
	brTargetsCache := make(map[int]map[int]bool)
	getBrTargets := func(fnStart, fnEnd int) map[int]bool {
		if m, ok := brTargetsCache[fnStart]; ok {
			return m
		}
		m := make(map[int]bool)
		for pc := fnStart; pc+4 <= fnEnd; pc += 4 {
			w := binary.LittleEndian.Uint32(code[pc : pc+4])
			if tgt, hasTgt := a64BranchTarget(pc, w); hasTgt && tgt >= fnStart && tgt < fnEnd {
				m[tgt] = true
			}
		}
		brTargetsCache[fnStart] = m
		return m
	}

	rels := secRelocs[textIdx]
	// Map BL instruction offset -> callee logical name (without leading '_')
	// so a64RegDeadAfter knows standard AAPCS64 calls clobber x0..x17 while
	// preserve_all/preserve_most runtime helpers are conservatively scanned past.
	blCallee := make(map[int]string)
	for _, r := range rels {
		if r.extern() && r.rtype() == 2 { // ARM64_RELOC_BRANCH26
			sidx := r.symIdx()
			if sidx >= 0 && sidx < len(syms) {
				nm := syms[sidx].name
				if len(nm) > 0 && nm[0] == '_' {
					nm = nm[1:]
				}
				blCallee[int(r.addr)] = nm
			}
		}
	}
	rewroteAny := false

	for i := 0; i+1 < len(rels); i++ {
		r0 := rels[i]
		r1 := rels[i+1]
		if !r0.extern() || !r1.extern() || r0.rtype() != arm64RelocPage21 || r1.rtype() != arm64RelocPageOff12 {
			continue
		}
		if r1.addr != r0.addr+4 || r0.symIdx() != r1.symIdx() {
			continue
		}
		tgtIdx, isGot := gotToTarget[r0.symIdx()]
		if !isGot {
			continue
		}
		pc := int(r0.addr)
		if pc < 0 || pc+12 > textSize {
			continue
		}
		w0 := binary.LittleEndian.Uint32(code[pc : pc+4])
		w1 := binary.LittleEndian.Uint32(code[pc+4 : pc+8])
		w2 := binary.LittleEndian.Uint32(code[pc+8 : pc+12])

		// Match exact canonical sequence:
		//   w0: adrp xR, #0
		//   w1: add  xR, xR, #0
		//   w2: ldr  xD, [xR, #0]
		if (w0&0x9f000000) != 0x90000000 || (w1&0xffc00000) != 0x91000000 || (w2&0xfffffc00) != 0xf9400000 {
			continue
		}
		xR := w0 & 31
		if xR == 31 || (w1&31) != xR || ((w1>>5)&31) != xR || ((w2>>5)&31) != xR {
			continue
		}
		xD := w2 & 31
		if xD == 31 {
			continue
		}

		fnStart, fnEnd := funcRangeOf(pc)
		if pc+12 > fnEnd {
			continue
		}
		brTgts := getBrTargets(fnStart, fnEnd)
		if brTgts[pc+4] || brTgts[pc+8] {
			continue
		}

		// Soundness check: prove xR is dead after pc+8.
		if xD != xR && !a64RegDeadAfter(code, pc+12, fnStart, fnEnd, xR, blCallee) {
			continue
		}

		// Rewrite in-place:
		//   pc+0: adrp xD, _targetSym@GOTPAGE
		//   pc+4: ldr  xD, [xD, _targetSym@GOTPAGEOFF]
		//   pc+8: nop
		newW0 := uint32(0x90000000) | xD
		newW1 := uint32(0xf9400000) | (xD << 5) | xD
		newW2 := uint32(0xd503201f) // nop
		binary.LittleEndian.PutUint32(code[pc:pc+4], newW0)
		binary.LittleEndian.PutUint32(code[pc+4:pc+8], newW1)
		binary.LittleEndian.PutUint32(code[pc+8:pc+12], newW2)

		rels[i].word = makeMachoRelocWord(tgtIdx, true, 2, arm64RelocGotLoadPage21)
		rels[i+1].word = makeMachoRelocWord(tgtIdx, false, 2, arm64RelocGotLoadPageOff)
		rewroteAny = true
		i++ // advance past r1
	}

	return rewroteAny
}

// rewriteArm64IndirectTrampolines replaces every ARM64_RELOC_BRANCH26 call/tail-jump
// to a provably 1-instruction `br x21` trampoline (`__kova_ind_*`) with a direct
// `blr x21` (`0xd63f02a0`) / `br x21` (`0xd61f02a0`) instruction and removes the
// relocation entry.
//
// Soundness proof (fail-closed):
//   - Verifies each trampoline symbol lives in __TEXT,__text and its VERY FIRST
//     machine word is literally `br x21` (`0xd61f02a0`, zero prologue/stack setup).
//   - Only rewrites `BL` (`(w & 0xfc000000) == 0x94000000`) -> `blr x21` and
//     `B` (`(w & 0xfc000000) == 0x14000000`) -> `br x21`.
//   - Preserves exact 4-byte instruction length, x30 return address (`pc + 4`),
//     DWARF EH LSDA call-site ranges, AAPCS64 register/stack argument layout,
//     and closure env in x20.
func rewriteArm64IndirectTrampolines(
	prefix []byte,
	secs []machoSecInfo,
	syms []machoSymInfo,
	symByRaw map[string]int,
	secRelocs [][]machoReloc,
	indTramps map[string]bool,
) bool {
	textIdx := -1
	for i, s := range secs {
		if s.segName == "__TEXT" && s.sectName == "__text" {
			textIdx = i
			break
		}
	}
	if textIdx < 0 || len(secRelocs[textIdx]) == 0 {
		return false
	}
	textSec := secs[textIdx]
	textStart := int(textSec.fileOff)
	textSize := int(textSec.size)
	if textStart+textSize > len(prefix) {
		return false
	}
	code := prefix[textStart : textStart+textSize]

	trampSyms := make(map[int]bool, len(indTramps))
	for name := range indTramps {
		idx, ok := symByRaw["_"+name]
		if !ok {
			continue
		}
		sym := syms[idx]
		if int(sym.nSect) != textIdx+1 || sym.nValue < textSec.addr {
			continue
		}
		off := int(sym.nValue - textSec.addr)
		if off < 0 || off+4 > textSize {
			continue
		}
		// Formal binary verification: trampoline entry instruction MUST be `br x21`.
		if binary.LittleEndian.Uint32(code[off:off+4]) != aarch64BrX21Word {
			continue
		}
		trampSyms[idx] = true
	}
	if len(trampSyms) == 0 {
		return false
	}

	rels := secRelocs[textIdx]
	out := make([]machoReloc, 0, len(rels))
	rewroteAny := false
	for _, r := range rels {
		if r.extern() && r.pcrel() && r.length() == 2 && r.rtype() == arm64RelocBranch26 && trampSyms[r.symIdx()] {
			pc := int(r.addr)
			if pc >= 0 && pc+4 <= textSize {
				w := binary.LittleEndian.Uint32(code[pc : pc+4])
				if (w & 0xfc000000) == 0x94000000 { // BL imm26
					binary.LittleEndian.PutUint32(code[pc:pc+4], aarch64BlrX21Word)
					rewroteAny = true
					continue
				}
				if (w & 0xfc000000) == 0x14000000 { // B imm26 (tail call)
					binary.LittleEndian.PutUint32(code[pc:pc+4], aarch64BrX21Word)
					rewroteAny = true
					continue
				}
			}
		}
		out = append(out, r)
	}
	if rewroteAny {
		secRelocs[textIdx] = out
	}
	return rewroteAny
}

func signExtend(val uint32, bits uint) int {
	shift := 32 - bits
	return int(int32(val<<shift) >> shift)
}

func a64BranchTarget(pc int, w uint32) (int, bool) {
	switch {
	case (w & 0xfc000000) == 0x14000000: // B imm26
		return pc + signExtend(w&0x03ffffff, 26)*4, true
	case (w & 0xff000010) == 0x54000000: // B.cond imm19
		return pc + signExtend((w>>5)&0x7ffff, 19)*4, true
	case (w & 0x7e000000) == 0x34000000: // CBZ / CBNZ imm19
		return pc + signExtend((w>>5)&0x7ffff, 19)*4, true
	case (w & 0x7e000000) == 0x36000000: // TBZ / TBNZ imm14
		return pc + signExtend((w>>5)&0x3fff, 14)*4, true
	}
	return 0, false
}

// a64RegDeadAfter conservatively proves that GPR `reg` (0..30) is NEVER read
// along any reachable control-flow path starting at `startPC` within [fnStart, fnEnd)
// before being unconditionally overwritten (or killed by an AAPCS64 call/return).
// Any unrecognized instruction or indirect jump fails closed (returns false).
func a64RegDeadAfter(code []byte, startPC, fnStart, fnEnd int, reg uint32, blCallee map[int]string) bool {
	if reg >= 31 {
		return false
	}
	const maxSteps = 512
	visited := make(map[int]bool, 32)
	wl := []int{startPC}
	steps := 0

	for len(wl) > 0 {
		pc := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		for {
			if pc < fnStart || pc+4 > fnEnd {
				return false // Fell out of function -> fail closed
			}
			if visited[pc] {
				break
			}
			visited[pc] = true
			steps++
			if steps > maxSteps {
				return false // Bounded budget exceeded -> fail closed
			}

			w := binary.LittleEndian.Uint32(code[pc : pc+4])
			rd := w & 31
			rn := (w >> 5) & 31
			rm := (w >> 16) & 31
			rt2 := (w >> 10) & 31

			// 1. Control flow instructions
			if w == 0xd503201f { // NOP
				pc += 4
				continue
			}
			if w == 0xd65f03c0 { // RET (x30): private &got_slot is never a Go return value
				break
			}
			if (w & 0xfc000000) == 0x14000000 { // B imm26
				tgt := pc + signExtend(w&0x03ffffff, 26)*4
				if tgt < fnStart || tgt >= fnEnd {
					// Tailcall to another function: private &got_slot is never passed as arg.
					break
				}
				pc = tgt
				continue
			}
			if (w & 0xfc000000) == 0x94000000 { // BL imm26
				// Private &got_slot is never passed as a call argument.
				// Standard AAPCS64 calls clobber x0..x17; preserve_all/preserve_most
				// helpers preserve them so keep scanning past those calls.
				if reg <= 17 {
					if sym, ok := blCallee[pc]; ok {
						spec, isRT := runtimeSigTable[sym]
						if !isRT || (!spec.preserveAll && !spec.preserveMost) {
							break
						}
					} else if (w & 0x03ffffff) != 0 {
						// Intra-object direct BL to a local Go function (standard AAPCS64).
						break
					}
				}
				pc += 4
				continue
			}
			if (w & 0xffff0000) == 0x00000000 || (w & 0xffe0001f) == 0xd4200000 { // UDF / BRK (trap/unreachable)
				break
			}
			if (w & 0xff000010) == 0x54000000 { // B.cond imm19
				tgt := pc + signExtend((w>>5)&0x7ffff, 19)*4
				if tgt < fnStart || tgt >= fnEnd {
					return false
				}
				wl = append(wl, tgt)
				pc += 4
				continue
			}
			if (w & 0x7e000000) == 0x34000000 { // CBZ / CBNZ Rt, imm19
				if rd == reg {
					return false
				}
				tgt := pc + signExtend((w>>5)&0x7ffff, 19)*4
				if tgt < fnStart || tgt >= fnEnd {
					return false
				}
				wl = append(wl, tgt)
				pc += 4
				continue
			}
			if (w & 0x7e000000) == 0x36000000 { // TBZ / TBNZ Rt, #bit, imm14
				if rd == reg {
					return false
				}
				tgt := pc + signExtend((w>>5)&0x3fff, 14)*4
				if tgt < fnStart || tgt >= fnEnd {
					return false
				}
				wl = append(wl, tgt)
				pc += 4
				continue
			}
			if (w & 0xfffffc1f) == 0xd61f0000 || (w & 0xfffffc1f) == 0xd63f0000 { // BR / BLR
				return false
			}

			// 2. Pure GPR instructions (fail-closed on any unrecognized opcode!)
			switch {
			case (w & 0x1f000000) == 0x10000000: // ADR / ADRP
				if rd == reg {
					goto killed
				}
			case (w & 0x1f800000) == 0x12800000: // MOVN / MOVZ / MOVK
				opc := (w >> 29) & 3
				if opc == 3 { // MOVK reads and writes Rd
					if rd == reg {
						return false
					}
				} else { // MOVN (0) / MOVZ (2) overwrites Rd
					if rd == reg {
						goto killed
					}
				}
			case (w & 0x1f800000) == 0x11000000: // ADD/ADDS/SUB/SUBS (immediate)
				if rn == reg {
					return false
				}
				isFlags := ((w >> 29) & 1) != 0
				if rd == reg && (!isFlags || rd != 31) {
					goto killed
				}
			case (w & 0x1f200000) == 0x0b000000 || (w & 0x1f200000) == 0x0b200000: // ADD/ADDS/SUB/SUBS (shifted or extended reg)
				if rn == reg || rm == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0x1f000000) == 0x0a000000: // AND/ORR/EOR/ANDS (shifted reg, incl. MOV)
				if rn == reg || rm == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0x1f800000) == 0x12000000: // AND/ORR/EOR/ANDS (immediate)
				if rn == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0x1f800000) == 0x13000000: // SBFM / BFM / UBFM (shifts, uxt*, sxt*)
				opc := (w >> 29) & 3
				if rn == reg || (opc == 1 && rd == reg) { // BFM also reads Rd
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0x1fe00800) == 0x1a800000: // CSEL / CSINC / CSINV / CSNEG (incl. CSET, CSETM, CINC, CNEG)
				if rn == reg || rm == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0xfff00000) == 0xd5300000: // MRS Xt, sysreg (reads sysreg, writes Xt)
				if rd == reg {
					goto killed
				}
			case (w & 0x3b000000) == 0x39000000: // LDR/STR unsigned imm (8/16/32/64-bit, GPR & FP)
				isFP := ((w >> 26) & 1) != 0
				size := (w >> 30) & 3
				opc := (w >> 22) & 3
				if rn == reg {
					return false
				}
				if isFP {
					// FP/SIMD load/store: only reads GPR Rn (checked above).
				} else if opc == 0 {
					// STR / STRB / STRH: reads Rt too.
					if rd == reg {
						return false
					}
				} else if !(size == 3 && opc == 2) {
					// LDR / LDRB / LDRH / LDRS* (excluding PRFM): overwrites GPR Rt.
					if rd == reg {
						goto killed
					}
				}
			case (w & 0x3a000000) == 0x28000000: // LDP / STP (GPR & FP, offset / pre / post)
				isFP := ((w >> 26) & 1) != 0
				isLoad := ((w >> 22) & 1) != 0
				if rn == reg {
					return false
				}
				if !isFP {
					if isLoad {
						if rd == reg || rt2 == reg {
							goto killed
						}
					} else {
						if rd == reg || rt2 == reg {
							return false
						}
					}
				}
			case (w & 0x3b200c00) == 0x38200800: // LDR/STR (register offset)
				isFP := ((w >> 26) & 1) != 0
				opc := (w >> 22) & 3
				if rn == reg || rm == reg {
					return false
				}
				if !isFP {
					if opc == 0 {
						if rd == reg {
							return false
						}
					} else if rd == reg {
						goto killed
					}
				}
			case (w & 0x3b200c00) == 0x38000000: // LDUR/STUR (unscaled signed imm, GPR & FP)
				isFP := ((w >> 26) & 1) != 0
				size := (w >> 30) & 3
				opc := (w >> 22) & 3
				if rn == reg {
					return false
				}
				if !isFP {
					if opc == 0 {
						if rd == reg {
							return false
						}
					} else if !(size == 3 && opc == 2) && rd == reg {
						goto killed
					}
				}
			case (w & 0x3f7ffc00) == 0x08dffc00: // LDAR / LDARB / LDARH
				if rn == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0x3f7ffc00) == 0x089ffc00: // STLR / STLRB / STLRH
				if rn == reg || rd == reg {
					return false
				}
			case (w & 0x1fe00000) == 0x1b000000: // MADD / MSUB / SMADDL / UMADDL (incl. MUL)
				ra := (w >> 10) & 31
				if rn == reg || rm == reg || ra == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			case (w & 0x1fe0fc00) == 0x1ac00800 || (w & 0x1fe0fc00) == 0x1ac00c00 || (w & 0x1fe0f000) == 0x1ac02000: // UDIV / SDIV / LSLV / LSRV / ASRV / RORV
				if rn == reg || rm == reg {
					return false
				}
				if rd == reg {
					goto killed
				}
			default:
				// Unrecognized instruction -> fail closed!
				return false
			}

			pc += 4
			continue

		killed:
			break
		}
	}
	return true
}
