package driver

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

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
