package cfence

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/target"
)

func isArchiveBytes(data []byte) bool {
	return len(data) >= 8 && string(data[:8]) == "!<arch>\n"
}

func isMachOFatBytes(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m := binary.BigEndian.Uint32(data[:4])
	return m == macho.MagicFat || m == 0xcafebabf // FAT_MAGIC or FAT_MAGIC_64
}

func unwrapMachOFatSlice(data []byte, goarch string) []byte {
	if !isMachOFatBytes(data) {
		return data
	}
	wantCPU := macho.CpuArm64
	if goarch == "amd64" {
		wantCPU = macho.CpuAmd64
	}
	ff, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil {
		// Fat archive wrapping ar members (not directly Mach-O objects): parse fat header manually.
		if len(data) < 8 || binary.BigEndian.Uint32(data[:4]) != macho.MagicFat {
			return data
		}
		nfat := binary.BigEndian.Uint32(data[4:8])
		for i := uint32(0); i < nfat; i++ {
			off := 8 + int(i)*20
			if off+20 > len(data) {
				break
			}
			cpu := macho.Cpu(binary.BigEndian.Uint32(data[off : off+4]))
			sliceOff := binary.BigEndian.Uint32(data[off+8 : off+12])
			sliceSz := binary.BigEndian.Uint32(data[off+12 : off+16])
			if cpu == wantCPU && uint64(sliceOff)+uint64(sliceSz) <= uint64(len(data)) {
				return data[sliceOff : sliceOff+sliceSz]
			}
		}
		return data
	}
	defer ff.Close()
	for _, a := range ff.Arches {
		if a.Cpu == wantCPU && uint64(a.Offset)+uint64(a.Size) <= uint64(len(data)) {
			return data[a.Offset : a.Offset+a.Size]
		}
	}
	return data
}

// extractArchiveMembers parses Unix/BSD/GNU `ar` static archives (and macOS
// universal fat archives) and returns each member's raw object bytes.
func extractArchiveMembers(data []byte, isDarwin bool, goarch string) [][]byte {
	if isDarwin && isMachOFatBytes(data) {
		data = unwrapMachOFatSlice(data, goarch)
	}
	if !isArchiveBytes(data) {
		return [][]byte{data}
	}
	var out [][]byte
	off := 8
	for off+60 <= len(data) {
		hdr := data[off : off+60]
		if hdr[58] != '`' || hdr[59] != '\n' {
			break
		}
		rawName := strings.TrimRight(string(hdr[0:16]), " ")
		sz, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		off += 60
		if err != nil || sz < 0 || off+int(sz) > len(data) {
			break
		}
		payload := data[off : off+int(sz)]
		off += int(sz)
		if off%2 != 0 {
			off++
		}

		name := rawName
		if strings.HasPrefix(rawName, "#1/") {
			nameLen, nerr := strconv.Atoi(strings.TrimPrefix(rawName, "#1/"))
			if nerr == nil && nameLen >= 0 && nameLen <= len(payload) {
				name = strings.TrimRight(string(payload[:nameLen]), "\x00")
				payload = payload[nameLen:]
			}
		}
		if name == "/" || name == "//" || name == "/SYM64/" || strings.HasPrefix(name, "__.SYMDEF") {
			continue
		}
		if len(payload) > 0 {
			out = append(out, payload)
		}
	}
	return out
}

func inspectRelocObj(isDarwin bool, goarch string, data []byte) (staticObjInfo, bool) {
	if isDarwin {
		return inspectMachORelocObj(goarch, data)
	}
	return inspectELFRelocObj(data)
}

func machoSection(f *macho.File, seg, name string) *macho.Section {
	for _, s := range f.Sections {
		if s.Seg == seg && s.Name == name {
			return s
		}
	}
	return nil
}

func inspectMachORelocObj(goarch string, data []byte) (staticObjInfo, bool) {
	if isMachOFatBytes(data) {
		data = unwrapMachOFatSlice(data, goarch)
	}
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return staticObjInfo{}, false
	}
	defer f.Close()

	const (
		nStab         = 0xe0
		nType         = 0x0e
		nUndf         = 0x00
		nSect         = 0x0e
		nExt          = 0x01
		nPext         = 0x10
		sAttrPureInsn = 0x80000000
		sAttrSomeInsn = 0x00000400
	)

	textSects := make(map[uint8]bool)
	var textSize uint64
	for i, s := range f.Sections {
		if s.Seg == "__TEXT" && (s.Name == "__text" || (s.Flags&(sAttrPureInsn|sAttrSomeInsn)) != 0) {
			textSects[uint8(i+1)] = true
			textSize += s.Size
		}
	}

	var info staticObjInfo
	if f.Symtab != nil {
		for _, sym := range f.Symtab.Syms {
			if (sym.Type & nStab) != 0 {
				continue
			}
			if (sym.Type & nExt) == 0 {
				continue
			}
			typ := sym.Type & nType
			if typ == nUndf && sym.Value == 0 {
				if sym.Name != "" {
					info.undef = append(info.undef, sym.Name)
					if isForeignPersonalitySym(sym.Name) {
						info.selfUnsafe = true
					}
				}
				continue
			}
			if typ == nSect && sym.Name != "" {
				info.defAll = append(info.defAll, sym.Name)
				if textSects[sym.Sect] && (sym.Type&nPext) == 0 {
					info.defText = append(info.defText, sym.Name)
				}
			}
		}
	}

	if textSize == 0 || info.selfUnsafe {
		return info, true
	}

	hasCU := false
	hasEH := false
	if cu := machoSection(f, "__LD", "__compact_unwind"); cu != nil && cu.Size >= 32 {
		if cuBytes, err := cu.Data(); err == nil && len(cuBytes) >= 32 {
			hasCU = true
			covered := uint64(0)
			for off := 0; off+32 <= len(cuBytes); off += 32 {
				fnLen := binary.LittleEndian.Uint32(cuBytes[off+8 : off+12])
				enc := binary.LittleEndian.Uint32(cuBytes[off+12 : off+16])
				if fnLen > 0 {
					covered += uint64(fnLen)
					if enc == 0 {
						info.selfUnsafe = true
						break
					}
				}
			}
			if covered == 0 {
				hasCU = false
			}
		}
	}
	if eh := machoSection(f, "__TEXT", "__eh_frame"); eh != nil && eh.Size > 0 {
		if ehBytes, err := eh.Data(); err == nil && countEHFrameFDEs(ehBytes) > 0 {
			hasEH = true
		}
	}
	if !hasCU && !hasEH {
		info.selfUnsafe = true
	}
	return info, true
}

func inspectELFRelocObj(data []byte) (staticObjInfo, bool) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return staticObjInfo{}, false
	}
	defer f.Close()

	execSects := make(map[elf.SectionIndex]bool)
	var textSize uint64
	for i, s := range f.Sections {
		if s.Type == elf.SHT_PROGBITS && (s.Flags&elf.SHF_EXECINSTR) != 0 && s.Size > 0 {
			execSects[elf.SectionIndex(i)] = true
			textSize += s.Size
		}
	}

	var info staticObjInfo
	type funcLoc struct {
		sect elf.SectionIndex
		val  uint64
	}
	uniqueFuncs := make(map[funcLoc]bool)

	syms, _ := f.Symbols()
	for _, s := range syms {
		if s.Name == "" {
			continue
		}
		bind := elf.ST_BIND(s.Info)
		if s.Section == elf.SHN_UNDEF {
			if bind != elf.STB_LOCAL {
				info.undef = append(info.undef, s.Name)
				if isForeignPersonalitySym(s.Name) {
					info.selfUnsafe = true
				}
			}
			continue
		}
		if bind == elf.STB_LOCAL {
			if execSects[s.Section] && elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Size > 0 {
				uniqueFuncs[funcLoc{s.Section, s.Value}] = true
			}
			continue
		}
		info.defAll = append(info.defAll, s.Name)
		if execSects[s.Section] {
			st := elf.ST_TYPE(s.Info)
			if st == elf.STT_FUNC || st == elf.STT_NOTYPE {
				info.defText = append(info.defText, s.Name)
				if st == elf.STT_FUNC || s.Size > 0 {
					uniqueFuncs[funcLoc{s.Section, s.Value}] = true
				}
			}
		}
	}

	if textSize == 0 || info.selfUnsafe {
		return info, true
	}

	eh := f.Section(".eh_frame")
	if eh == nil || eh.Size == 0 {
		info.selfUnsafe = true
		return info, true
	}
	ehBytes, err := eh.Data()
	if err != nil {
		info.selfUnsafe = true
		return info, true
	}
	fdes := countEHFrameFDEs(ehBytes)
	if fdes == 0 || (len(uniqueFuncs) > 0 && fdes < len(uniqueFuncs)) {
		info.selfUnsafe = true
	}
	return info, true
}

func isForeignPersonalitySym(name string) bool {
	return strings.Contains(name, "__gxx_personality") ||
		strings.Contains(name, "__objc_personality") ||
		strings.Contains(name, "__cxa_begin_catch") ||
		strings.Contains(name, "__cxa_throw")
}

func countEHFrameFDEs(data []byte) int {
	off := 0
	fdes := 0
	for off+4 <= len(data) {
		length := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		if length == 0 {
			break
		}
		var recLen uint64
		if length == 0xffffffff {
			if off+8 > len(data) {
				break
			}
			recLen = binary.LittleEndian.Uint64(data[off : off+8])
			off += 8
		} else {
			recLen = uint64(length)
		}
		if recLen > uint64(len(data)-off) {
			break
		}
		if recLen >= 4 {
			cieID := binary.LittleEndian.Uint32(data[off : off+4])
			if cieID != 0 {
				fdes++
			}
		}
		off += int(recLen)
	}
	return fdes
}

// collectUnsafeDSOSyms inspects user shared libraries passed in extraLibs
// (including their transitive dependencies among discovered DSOs) and returns
// the set of exported symbols belonging to unsafe shared libraries so static
// archives calling them are conservatively marked unsafe.
func collectUnsafeDSOSyms(spec *target.Spec, dsoInputs, searchDirs []string) map[string]bool {
	out := make(map[string]bool)
	if len(dsoInputs) == 0 {
		return out
	}
	type dsoMeta struct {
		base       string
		selfUnsafe bool
		deps       []string
		exports    []string
	}
	var dsos []dsoMeta
	byBase := make(map[string]int)
	seenPath := make(map[string]bool)
	queue := append([]string(nil), dsoInputs...)
	for _, p := range dsoInputs {
		seenPath[p] = true
	}

	for head := 0; head < len(queue); head++ {
		p := queue[head]
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var m dsoMeta
		var ok bool
		if spec.GOOS == "darwin" {
			m, ok = inspectMachODSO(spec.GOARCH, filepath.Base(p), data)
		} else {
			m, ok = inspectELFDSO(filepath.Base(p), data)
		}
		if !ok {
			continue
		}
		idx := len(dsos)
		dsos = append(dsos, m)
		byBase[m.base] = idx
		byBase[filepath.Base(p)] = idx

		// Discover transitive user DSOs in searchDirs or alongside the parent DSO.
		parentDir := filepath.Dir(p)
		for _, dep := range m.deps {
			depBase := filepath.Base(dep)
			if depBase == "" || depBase == "." || depBase == "/" {
				continue
			}
			if _, exists := byBase[depBase]; exists {
				continue
			}
			dirs := append([]string{parentDir}, searchDirs...)
			for _, dir := range dirs {
				cand := filepath.Join(dir, depBase)
				if abs, err := filepath.Abs(cand); err == nil {
					cand = abs
				}
				if seenPath[cand] {
					break
				}
				if st, err := os.Stat(cand); err == nil && !st.IsDir() {
					seenPath[cand] = true
					queue = append(queue, cand)
					break
				}
			}
		}
	}
	if len(dsos) == 0 {
		return out
	}

	unsafe := make([]bool, len(dsos))
	for i, d := range dsos {
		if d.selfUnsafe {
			unsafe[i] = true
			continue
		}
		for _, dep := range d.deps {
			if strings.Contains(dep, "libc++") || strings.Contains(dep, "libstdc++") {
				unsafe[i] = true
				break
			}
		}
	}
	changed := true
	for changed {
		changed = false
		for i, d := range dsos {
			if unsafe[i] {
				continue
			}
			for _, dep := range d.deps {
				if j, ok := byBase[filepath.Base(dep)]; ok && unsafe[j] {
					unsafe[i] = true
					changed = true
					break
				}
			}
		}
	}
	for i, d := range dsos {
		if !unsafe[i] {
			continue
		}
		for _, sym := range d.exports {
			out[sym] = true
		}
	}
	return out
}

func inspectMachODSO(goarch, fileBase string, data []byte) (struct {
	base       string
	selfUnsafe bool
	deps       []string
	exports    []string
}, bool) {
	type res = struct {
		base       string
		selfUnsafe bool
		deps       []string
		exports    []string
	}
	if isMachOFatBytes(data) {
		data = unwrapMachOFatSlice(data, goarch)
	}
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return res{}, false
	}
	defer f.Close()

	m := res{base: fileBase}
	if libs, err := f.ImportedLibraries(); err == nil {
		m.deps = libs
	}
	if imps, err := f.ImportedSymbols(); err == nil {
		for _, s := range imps {
			if isForeignPersonalitySym(s) {
				m.selfUnsafe = true
				break
			}
		}
	}
	if f.Symtab != nil {
		const (
			nStab = 0xe0
			nType = 0x0e
			nSect = 0x0e
			nExt  = 0x01
		)
		for _, s := range f.Symtab.Syms {
			if (s.Type&nStab) == 0 && (s.Type&nExt) != 0 && (s.Type&nType) == nSect && s.Name != "" {
				m.exports = append(m.exports, s.Name)
			}
		}
	}

	var textSz uint64
	if ts := machoSection(f, "__TEXT", "__text"); ts != nil {
		textSz = ts.Size
	}
	uiSec := machoSection(f, "__TEXT", "__unwind_info")
	ehSec := machoSection(f, "__TEXT", "__eh_frame")
	if textSz > 0 && (uiSec == nil || uiSec.Size < 28) && (ehSec == nil || ehSec.Size == 0) {
		m.selfUnsafe = true
		return m, true
	}
	if uiSec != nil && uiSec.Size >= 28 {
		if ui, err := uiSec.Data(); err == nil && darwinUnwindInfoHasUnsafe(ui) {
			m.selfUnsafe = true
		}
	}
	return m, true
}

func darwinUnwindInfoHasUnsafe(ui []byte) bool {
	if len(ui) < 28 {
		return true
	}
	version := binary.LittleEndian.Uint32(ui[0:4])
	if version != 1 {
		return true
	}
	commonOff := binary.LittleEndian.Uint32(ui[4:8])
	commonCnt := binary.LittleEndian.Uint32(ui[8:12])
	persCnt := binary.LittleEndian.Uint32(ui[16:20])
	idxOff := binary.LittleEndian.Uint32(ui[20:24])
	idxCnt := binary.LittleEndian.Uint32(ui[24:28])
	if persCnt > 0 {
		// User C++ / ObjC dylibs carry a personality entry; conservatively flag unsafe.
		return true
	}
	if idxCnt < 2 || uint64(idxOff)+uint64(idxCnt)*12 > uint64(len(ui)) {
		return false
	}
	var commonEnc []uint32
	if commonCnt > 0 && uint64(commonOff)+uint64(commonCnt)*4 <= uint64(len(ui)) {
		commonEnc = make([]uint32, commonCnt)
		for i := uint32(0); i < commonCnt; i++ {
			commonEnc[i] = binary.LittleEndian.Uint32(ui[commonOff+i*4 : commonOff+i*4+4])
		}
	}
	for ti := uint32(0); ti+1 < idxCnt; ti++ {
		pOff := binary.LittleEndian.Uint32(ui[idxOff+ti*12+4 : idxOff+ti*12+8])
		if pOff == 0 || uint64(pOff)+8 > uint64(len(ui)) {
			continue
		}
		page := ui[pOff:]
		kind := binary.LittleEndian.Uint32(page[0:4])
		switch kind {
		case 3: // compressed second-level page
			if len(page) < 12 {
				continue
			}
			entOff := uint32(binary.LittleEndian.Uint16(page[4:6]))
			entCnt := uint32(binary.LittleEndian.Uint16(page[6:8]))
			encOff := uint32(binary.LittleEndian.Uint16(page[8:10]))
			encCnt := uint32(binary.LittleEndian.Uint16(page[10:12]))
			if uint64(entOff)+uint64(entCnt)*4 > uint64(len(page)) || uint64(encOff)+uint64(encCnt)*4 > uint64(len(page)) {
				continue
			}
			for j := uint32(0); j < entCnt; j++ {
				cur := binary.LittleEndian.Uint32(page[entOff+j*4 : entOff+j*4+4])
				if j+1 < entCnt {
					nxt := binary.LittleEndian.Uint32(page[entOff+(j+1)*4 : entOff+(j+1)*4+4])
					if (nxt & 0x00ffffff) == (cur & 0x00ffffff) {
						continue
					}
				}
				eidx := (cur >> 24) & 0xff
				var enc uint32
				if eidx < uint32(len(commonEnc)) {
					enc = commonEnc[eidx]
				} else if eidx-uint32(len(commonEnc)) < encCnt {
					pe := eidx - uint32(len(commonEnc))
					enc = binary.LittleEndian.Uint32(page[encOff+pe*4 : encOff+pe*4+4])
				}
				if enc == 0 {
					return true
				}
			}
		case 2: // regular second-level page
			entOff := uint32(binary.LittleEndian.Uint16(page[4:6]))
			entCnt := uint32(binary.LittleEndian.Uint16(page[6:8]))
			if uint64(entOff)+uint64(entCnt)*8 > uint64(len(page)) {
				continue
			}
			for j := uint32(0); j < entCnt; j++ {
				fnOff := binary.LittleEndian.Uint32(page[entOff+j*8 : entOff+j*8+4])
				if j+1 < entCnt {
					nxtOff := binary.LittleEndian.Uint32(page[entOff+(j+1)*8 : entOff+(j+1)*8+4])
					if nxtOff == fnOff {
						continue
					}
				}
				enc := binary.LittleEndian.Uint32(page[entOff+j*8+4 : entOff+j*8+8])
				if enc == 0 {
					return true
				}
			}
		}
	}
	return false
}

func inspectELFDSO(fileBase string, data []byte) (struct {
	base       string
	selfUnsafe bool
	deps       []string
	exports    []string
}, bool) {
	type res = struct {
		base       string
		selfUnsafe bool
		deps       []string
		exports    []string
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return res{}, false
	}
	defer f.Close()

	m := res{base: fileBase}
	if libs, err := f.ImportedLibraries(); err == nil {
		m.deps = libs
	}
	if dsyms, err := f.DynamicSymbols(); err == nil {
		for _, s := range dsyms {
			if s.Name == "" {
				continue
			}
			if s.Section == elf.SHN_UNDEF {
				if isForeignPersonalitySym(s.Name) {
					m.selfUnsafe = true
				}
				continue
			}
			if elf.ST_BIND(s.Info) != elf.STB_LOCAL {
				m.exports = append(m.exports, s.Name)
			}
		}
	}
	eh := f.Section(".eh_frame")
	if eh == nil || eh.Size == 0 {
		m.selfUnsafe = true
	} else if ehBytes, err := eh.Data(); err != nil || countEHFrameFDEs(ehBytes) == 0 {
		m.selfUnsafe = true
	}
	return m, true
}
