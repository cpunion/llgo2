package obj

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
)

// writeAugmentedELFPCLNObj appends per-function SHF_LINK_ORDER `llgo2_pcln`
// sections (and per-function GC-able `.rodata.llgo2_pclnd` + `.rodata.llgo2_pclnf`)
// directly into a copy of an ELF64 little-endian relocatable `.o` file in pure Go.
//
// Because each `llgo2_pcln` section carries SHF_ALLOC|SHF_LINK_ORDER with
// sh_link pointing to its function's own `.text.<fn>` section (and NO
// SHF_GNU_RETAIN), `ld.lld --gc-sections` keeps a function's pclntab entry and
// line-table stream if and only if the function itself is live — the exact ELF
// counterpart to Mach-O S_ATTR_LIVE_SUPPORT, with zero `clang` subprocesses.
func writeAugmentedELFPCLNObj(origPath, goarch string, filePoolBytes []byte, funcs []pclnEncodedFunc) ([]byte, error) {
	if len(funcs) == 0 {
		return nil, nil
	}
	var relocPC32 uint64
	switch goarch {
	case "amd64":
		relocPC32 = uint64(elf.R_X86_64_PC32)
	case "arm64":
		relocPC32 = uint64(elf.R_AARCH64_PREL32)
	default:
		return nil, fmt.Errorf("pclntab_elf: unsupported arch %q", goarch)
	}

	orig, err := os.ReadFile(origPath)
	if err != nil {
		return nil, err
	}
	if len(orig) < 64 || string(orig[0:4]) != "\x7fELF" || orig[4] != byte(elf.ELFCLASS64) || orig[5] != byte(elf.ELFDATA2LSB) {
		return nil, fmt.Errorf("pclntab_elf: %s is not ELF64 little-endian", origPath)
	}
	le := binary.LittleEndian
	eShOff := le.Uint64(orig[40:48])
	eShEntSize := le.Uint16(orig[58:60])
	eShNum := uint64(le.Uint16(orig[60:62]))
	eShStrNdx := uint32(le.Uint16(orig[62:64]))
	if eShEntSize != 64 || eShOff == 0 || eShOff+64 > uint64(len(orig)) {
		return nil, fmt.Errorf("pclntab_elf: invalid section header table in %s", origPath)
	}
	if eShNum == 0 {
		eShNum = le.Uint64(orig[eShOff+32 : eShOff+40])
	}
	if eShStrNdx == uint32(elf.SHN_XINDEX) {
		eShStrNdx = le.Uint32(orig[eShOff+40 : eShOff+44])
	}
	if eShNum == 0 || eShOff+eShNum*64 > uint64(len(orig)) || uint64(eShStrNdx) >= eShNum {
		return nil, fmt.Errorf("pclntab_elf: truncated section headers in %s", origPath)
	}

	shdrs := make([]elf.Section64, eShNum)
	for i := uint64(0); i < eShNum; i++ {
		o := eShOff + i*64
		shdrs[i] = elf.Section64{
			Name:      le.Uint32(orig[o : o+4]),
			Type:      le.Uint32(orig[o+4 : o+8]),
			Flags:     le.Uint64(orig[o+8 : o+16]),
			Addr:      le.Uint64(orig[o+16 : o+24]),
			Off:       le.Uint64(orig[o+24 : o+32]),
			Size:      le.Uint64(orig[o+32 : o+40]),
			Link:      le.Uint32(orig[o+40 : o+44]),
			Info:      le.Uint32(orig[o+44 : o+48]),
			Addralign: le.Uint64(orig[o+48 : o+56]),
			Entsize:   le.Uint64(orig[o+56 : o+64]),
		}
	}

	// Keep new section indices below SHN_LORESERVE (0xff00) so Elf64_Sym.st_shndx
	// stays direct without requiring SHT_SYMTAB_SHNDX.
	if len(shdrs)+1+4*len(funcs) >= int(elf.SHN_LORESERVE) {
		return nil, fmt.Errorf("pclntab_elf: section count overflow (%d)", len(shdrs)+1+4*len(funcs))
	}

	shstrSec := shdrs[eShStrNdx]
	if shstrSec.Off+shstrSec.Size > uint64(len(orig)) {
		return nil, fmt.Errorf("pclntab_elf: truncated shstrtab")
	}
	shstrBytes := append([]byte(nil), orig[shstrSec.Off:shstrSec.Off+shstrSec.Size]...)
	secNameAt := func(off uint32) string {
		if uint64(off) >= uint64(len(shstrBytes)) {
			return ""
		}
		end := int(off)
		for end < len(shstrBytes) && shstrBytes[end] != 0 {
			end++
		}
		return string(shstrBytes[off:end])
	}

	symtabIdx := -1
	for i := range shdrs {
		if secNameAt(shdrs[i].Name) == "llgo2_pcln" {
			// Already augmented.
			return orig, nil
		}
		if elf.SectionType(shdrs[i].Type) == elf.SHT_SYMTAB {
			symtabIdx = i
		}
	}
	if symtabIdx < 0 {
		return nil, fmt.Errorf("pclntab_elf: missing .symtab in %s", origPath)
	}
	strtabIdx := int(shdrs[symtabIdx].Link)
	if strtabIdx <= 0 || strtabIdx >= len(shdrs) {
		return nil, fmt.Errorf("pclntab_elf: invalid .strtab link %d", strtabIdx)
	}
	symSec := shdrs[symtabIdx]
	strSec := shdrs[strtabIdx]
	if symSec.Off+symSec.Size > uint64(len(orig)) || strSec.Off+strSec.Size > uint64(len(orig)) {
		return nil, fmt.Errorf("pclntab_elf: truncated symtab/strtab")
	}
	symBytes := append([]byte(nil), orig[symSec.Off:symSec.Off+symSec.Size]...)
	sharedStrtab := (strtabIdx == int(eShStrNdx))
	var strBytes []byte
	if sharedStrtab {
		strBytes = shstrBytes
	} else {
		strBytes = append([]byte(nil), orig[strSec.Off:strSec.Off+strSec.Size]...)
	}

	addShStr := func(s string) uint32 {
		if sharedStrtab {
			off := uint32(len(strBytes))
			strBytes = append(strBytes, s...)
			strBytes = append(strBytes, 0)
			return off
		}
		off := uint32(len(shstrBytes))
		shstrBytes = append(shstrBytes, s...)
		shstrBytes = append(shstrBytes, 0)
		return off
	}
	nameF := addShStr(".rodata.llgo2_pclnf")
	nameD := addShStr(".rodata.llgo2_pclnd")
	nameRelaD := addShStr(".rela.rodata.llgo2_pclnd")
	nameE := addShStr("llgo2_pcln")
	nameRelaE := addShStr(".rela.llgo2_pcln")

	sum := sha256.Sum256([]byte(origPath))
	tag := hex.EncodeToString(sum[:4])

	out := make([]byte, len(orig), len(orig)+len(filePoolBytes)+len(funcs)*192+len(shdrs)*64)
	copy(out, orig)

	alignOut := func(a uint64) {
		if a <= 1 {
			return
		}
		rem := uint64(len(out)) % a
		if rem != 0 {
			out = append(out, make([]byte, a-rem)...)
		}
	}
	appendSection := func(nameOff uint32, typ elf.SectionType, flags elf.SectionFlag, link, info uint32, align, entsize uint64, data []byte) uint32 {
		alignOut(align)
		off := uint64(len(out))
		out = append(out, data...)
		idx := uint32(len(shdrs))
		shdrs = append(shdrs, elf.Section64{
			Name:      nameOff,
			Type:      uint32(typ),
			Flags:     uint64(flags),
			Off:       off,
			Size:      uint64(len(data)),
			Link:      link,
			Info:      info,
			Addralign: align,
			Entsize:   entsize,
		})
		return idx
	}
	appendHiddenSym := func(symName string, secIdx uint32, size uint64) uint32 {
		stName := uint32(len(strBytes))
		strBytes = append(strBytes, symName...)
		strBytes = append(strBytes, 0)
		symIdx := uint32(len(symBytes) / 24)
		var rec [24]byte
		le.PutUint32(rec[0:4], stName)
		rec[4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT)
		rec[5] = byte(elf.STV_HIDDEN)
		le.PutUint16(rec[6:8], uint16(secIdx))
		le.PutUint64(rec[8:16], 0)
		le.PutUint64(rec[16:24], size)
		symBytes = append(symBytes, rec[:]...)
		return symIdx
	}

	appendHiddenNoTypeSym := func(symName string, secIdx uint32, val uint64) uint32 {
		stName := uint32(len(strBytes))
		strBytes = append(strBytes, symName...)
		strBytes = append(strBytes, 0)
		symIdx := uint32(len(symBytes) / 24)
		var rec [24]byte
		le.PutUint32(rec[0:4], stName)
		rec[4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_NOTYPE)
		rec[5] = byte(elf.STV_HIDDEN)
		le.PutUint16(rec[6:8], uint16(secIdx))
		le.PutUint64(rec[8:16], val)
		le.PutUint64(rec[16:24], 0)
		symBytes = append(symBytes, rec[:]...)
		return symIdx
	}

	// Map each section to an existing STB_LOCAL STT_SECTION symbol so PC-relative
	// relocations in read-only llgo2_pcln never target interposable default-vis
	// global symbols (e.g. _cgoexp_* under -buildmode=c-shared).
	secLocalSym := make(map[elf.SectionIndex]uint32)
	localLimit := symSec.Info
	totalSyms := uint32(len(symBytes) / 24)
	if localLimit > totalSyms {
		localLimit = totalSyms
	}
	for si := uint32(1); si < localLimit; si++ {
		off := int(si) * 24
		stInfo := symBytes[off+4]
		if elf.ST_BIND(stInfo) == elf.STB_LOCAL && elf.ST_TYPE(stInfo) == elf.STT_SECTION {
			shndx := elf.SectionIndex(le.Uint16(symBytes[off+6 : off+8]))
			if shndx != elf.SHN_UNDEF && shndx < elf.SHN_LORESERVE {
				if _, exists := secLocalSym[shndx]; !exists {
					secLocalSym[shndx] = si
				}
			}
		}
	}

	// File pool section (referenced by each per-function pclnd stream).
	secF := appendSection(nameF, elf.SHT_PROGBITS, elf.SHF_ALLOC, 0, 0, 4, 0, filePoolBytes)
	symF := appendHiddenSym(".Lllgo2_pf_"+tag, secF, uint64(len(filePoolBytes)))

	for i, fn := range funcs {
		if fn.symIdx == 0 || uint32(fn.sect) == 0 || int(fn.sect) >= len(shdrs) {
			continue
		}
		var dBytes []byte
		if fn.isInline {
			dBytes = make([]byte, 8)
			le.PutUint32(dBytes[4:8], fn.inlineVal)
		} else {
			dBytes = make([]byte, 4+len(fn.stream))
			copy(dBytes[4:], fn.stream)
		}
		secD := appendSection(nameD, elf.SHT_PROGBITS, elf.SHF_ALLOC, 0, 0, 4, 0, dBytes)
		symD := appendHiddenSym(fmt.Sprintf(".Lllgo2_pd_%s_%d", tag, i), secD, uint64(len(dBytes)))

		var relaD [24]byte
		le.PutUint64(relaD[0:8], 0)
		le.PutUint64(relaD[8:16], (uint64(symF)<<32)|relocPC32)
		le.PutUint64(relaD[16:24], 0)
		appendSection(nameRelaD, elf.SHT_RELA, elf.SHF_INFO_LINK, uint32(symtabIdx), secD, 8, 24, relaD[:])

		var eBytes [12]byte
		le.PutUint32(eBytes[4:8], fn.size)
		secE := appendSection(nameE, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_LINK_ORDER, uint32(fn.sect), 0, 4, 0, eBytes[:])

		relSymIdx := fn.symIdx
		relAddend := uint64(0)
		if symOff := int(fn.symIdx) * 24; symOff >= 0 && symOff+24 <= len(symBytes) {
			stInfo := symBytes[symOff+4]
			stOther := symBytes[symOff+5]
			stVal := le.Uint64(symBytes[symOff+8 : symOff+16])
			bind := elf.ST_BIND(stInfo)
			vis := elf.ST_VISIBILITY(stOther)
			if bind != elf.STB_LOCAL && vis != elf.STV_HIDDEN && vis != elf.STV_INTERNAL {
				if secSym, ok := secLocalSym[fn.sect]; ok && secSym != 0 {
					relSymIdx = secSym
					relAddend = stVal
				} else {
					relSymIdx = appendHiddenNoTypeSym(fmt.Sprintf(".Lllgo2_fn_%s_%d", tag, i), uint32(fn.sect), stVal)
				}
			}
		}

		var relaE [48]byte
		// Offset 0: fn_sym - . (PIC-safe non-preemptible target)
		le.PutUint64(relaE[0:8], 0)
		le.PutUint64(relaE[8:16], (uint64(relSymIdx)<<32)|relocPC32)
		le.PutUint64(relaE[16:24], relAddend)
		// Offset 8: symD - (. + 8)
		le.PutUint64(relaE[24:32], 8)
		le.PutUint64(relaE[32:40], (uint64(symD)<<32)|relocPC32)
		le.PutUint64(relaE[40:48], 0)
		appendSection(nameRelaE, elf.SHT_RELA, elf.SHF_INFO_LINK, uint32(symtabIdx), secE, 8, 24, relaE[:])
	}

	// Relocate updated .strtab, .symtab, .shstrtab to end of file (leaving all
	// existing section data untouched so zero existing offsets/relocs shift).
	alignOut(1)
	shdrs[strtabIdx].Off = uint64(len(out))
	shdrs[strtabIdx].Size = uint64(len(strBytes))
	out = append(out, strBytes...)

	alignOut(8)
	shdrs[symtabIdx].Off = uint64(len(out))
	shdrs[symtabIdx].Size = uint64(len(symBytes))
	out = append(out, symBytes...)

	if !sharedStrtab {
		alignOut(1)
		shdrs[eShStrNdx].Off = uint64(len(out))
		shdrs[eShStrNdx].Size = uint64(len(shstrBytes))
		out = append(out, shstrBytes...)
	}

	// Append final section header table and patch ELF64 header.
	alignOut(8)
	newShOff := uint64(len(out))
	for _, sh := range shdrs {
		var buf [64]byte
		le.PutUint32(buf[0:4], sh.Name)
		le.PutUint32(buf[4:8], sh.Type)
		le.PutUint64(buf[8:16], sh.Flags)
		le.PutUint64(buf[16:24], sh.Addr)
		le.PutUint64(buf[24:32], sh.Off)
		le.PutUint64(buf[32:40], sh.Size)
		le.PutUint32(buf[40:44], sh.Link)
		le.PutUint32(buf[44:48], sh.Info)
		le.PutUint64(buf[48:56], sh.Addralign)
		le.PutUint64(buf[56:64], sh.Entsize)
		out = append(out, buf[:]...)
	}
	le.PutUint64(out[40:48], newShOff)
	le.PutUint16(out[60:62], uint16(len(shdrs)))
	le.PutUint16(out[62:64], uint16(eShStrNdx))
	return out, nil
}
