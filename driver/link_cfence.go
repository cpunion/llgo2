package driver

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/target"
)

// staticObjInfo captures link-time unwind-safety and symbol-graph metadata for
// a single relocatable object (.o) or archive (.a) member.
type staticObjInfo struct {
	selfUnsafe bool
	defText    []string
	defAll     []string
	undef      []string
}

// staticCFencePlan summarizes the link-time classification of external static
// archives (.a) and objects (.o) referenced by the program's object files.
type staticCFencePlan struct {
	unsafeSyms []string
	safeSyms   []string
	hasUnsafe  bool
}

// buildStaticCFenceMetadataObj inspects external static archives (.a) and
// objects (.o) passed in extraLibs (plus any external shared libs they call)
// and emits a tiny cached object file defining __llgo2_static_{unsafe,safe}_syms
// and __llgo2_static_has_unsafe so the runtime can isolate unwind-safe static
// archive functions (0 setjmp) from no-.eh_frame / C++ noexcept / transitive
// unsafe static archives at per-call-site granularity.
//
// Fast path: returns ("", noop, nil) with zero subprocesses and zero bytes
// whenever extraLibs contains no external .a/.o files or none of their text
// symbols are referenced by objs.
func buildStaticCFenceMetadataObj(
	spec *target.Spec,
	cacheDir string,
	objs []string,
	runtimeObj string,
	extraLibs []string,
) (string, func(), error) {
	noop := func() {}
	if spec == nil || spec.IsWasm() || spec.Embedded {
		return "", noop, nil
	}
	if (spec.GOOS != "darwin" && spec.GOOS != "linux") || (spec.GOARCH != "arm64" && spec.GOARCH != "amd64") {
		return "", noop, nil
	}
	staticInputs, dsoInputs, searchDirs := discoverExternalLinkInputs(spec, runtimeObj, extraLibs)
	if len(staticInputs) == 0 {
		return "", noop, nil
	}

	plan, err := analyzeStaticCFenceInputs(spec, objs, staticInputs, dsoInputs, searchDirs)
	if err != nil || (len(plan.unsafeSyms) == 0 && len(plan.safeSyms) == 0 && !plan.hasUnsafe) {
		return "", noop, nil
	}

	cSrc := renderStaticCFenceMetadataC(plan)
	h := sha256.New()
	h.Write([]byte("cfence-meta-v2\x00"))
	h.Write([]byte(spec.Triple))
	h.Write([]byte{0})
	h.Write([]byte(cSrc))
	key := hex.EncodeToString(h.Sum(nil))[:24]

	var outObj string
	cleanup := noop
	if cacheDir != "" {
		if err := os.MkdirAll(cacheDir, 0o755); err == nil {
			outObj = filepath.Join(cacheDir, "cfence_meta_"+key+".o")
			if st, err := os.Stat(outObj); err == nil && st.Size() > 0 {
				return outObj, noop, nil
			}
		}
	}
	if outObj == "" {
		tmpDir, err := os.MkdirTemp("", "llgo2-cfence-meta-*")
		if err != nil {
			return "", noop, err
		}
		outObj = filepath.Join(tmpDir, "cfence_meta.o")
		cleanup = func() { _ = os.RemoveAll(tmpDir) }
	}

	ccBin := findClangTool()
	if ccBin == "" {
		ccBin = "clang"
	}
	tmpObj := outObj + ".tmp." + strconv.Itoa(os.Getpid())
	args := []string{"-c", "-O2", "-x", "c", "-", "-o", tmpObj}
	if spec.Triple != "" {
		args = append([]string{"--target=" + spec.Triple}, args...)
	}
	cmd := exec.Command(ccBin, args...)
	cmd.Stdin = strings.NewReader(cSrc)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(tmpObj)
		cleanup()
		return "", noop, fmt.Errorf("driver: compile cfence metadata object failed: %v\n%s", err, string(out))
	}
	if err := os.Rename(tmpObj, outObj); err != nil {
		_ = os.Remove(tmpObj)
		cleanup()
		return "", noop, err
	}
	return outObj, cleanup, nil
}

// discoverExternalLinkInputs resolves external static archives/objects (.a/.o)
// and user shared libraries (.dylib/.so) referenced by extraLibs.
func discoverExternalLinkInputs(spec *target.Spec, runtimeObj string, extraLibs []string) (staticInputs, dsoInputs, searchDirs []string) {
	rtAbs := ""
	if runtimeObj != "" {
		if a, err := filepath.Abs(runtimeObj); err == nil {
			rtAbs = a
		}
	}
	for i := 0; i < len(extraLibs); i++ {
		f := extraLibs[i]
		switch {
		case f == "-L" && i+1 < len(extraLibs):
			searchDirs = append(searchDirs, extraLibs[i+1])
			i++
		case strings.HasPrefix(f, "-L") && len(f) > 2:
			searchDirs = append(searchDirs, f[2:])
		}
	}

	seenStatic := make(map[string]bool)
	seenDSO := make(map[string]bool)
	addStatic := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if abs == rtAbs || strings.HasPrefix(filepath.Base(abs), "libllgo2_rt") {
			return
		}
		if st, err := os.Stat(abs); err != nil || st.IsDir() {
			return
		}
		if !seenStatic[abs] {
			seenStatic[abs] = true
			staticInputs = append(staticInputs, abs)
		}
	}
	addDSO := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if st, err := os.Stat(abs); err != nil || st.IsDir() {
			return
		}
		if !seenDSO[abs] {
			seenDSO[abs] = true
			dsoInputs = append(dsoInputs, abs)
		}
	}

	dsoExt := ".so"
	if spec != nil && spec.GOOS == "darwin" {
		dsoExt = ".dylib"
	}
	preferStatic := false

	for i := 0; i < len(extraLibs); i++ {
		f := extraLibs[i]
		if f == "" {
			continue
		}
		if f == "-L" || f == "-framework" || f == "-F" {
			i++
			continue
		}
		if f == "-static" || f == "-Wl,-Bstatic" || f == "-Bstatic" {
			preferStatic = true
			continue
		}
		if f == "-Wl,-Bdynamic" || f == "-Bdynamic" {
			preferStatic = false
			continue
		}
		if strings.HasPrefix(f, "-Wl,") {
			for _, part := range strings.Split(strings.TrimPrefix(f, "-Wl,"), ",") {
				if part == "-Bstatic" || part == "-dn" {
					preferStatic = true
				} else if part == "-Bdynamic" || part == "-dy" {
					preferStatic = false
				} else if strings.HasSuffix(part, ".a") || strings.HasSuffix(part, ".o") {
					addStatic(part)
				} else if strings.HasSuffix(part, dsoExt) || strings.Contains(part, ".so.") {
					addDSO(part)
				}
			}
			continue
		}
		if strings.HasPrefix(f, "-l") && len(f) > 2 {
			name := f[2:]
			if name == "System" || name == "c" || name == "m" || name == "pthread" || name == "dl" || name == "resolv" {
				continue
			}
			if strings.HasPrefix(name, ":") {
				file := name[1:]
				for _, dir := range searchDirs {
					cand := filepath.Join(dir, file)
					if st, err := os.Stat(cand); err == nil && !st.IsDir() {
						if strings.HasSuffix(cand, ".a") || strings.HasSuffix(cand, ".o") {
							addStatic(cand)
						} else {
							addDSO(cand)
						}
						break
					}
				}
				continue
			}
			for _, dir := range searchDirs {
				candDSO := filepath.Join(dir, "lib"+name+dsoExt)
				candA := filepath.Join(dir, "lib"+name+".a")
				if preferStatic {
					if st, err := os.Stat(candA); err == nil && !st.IsDir() {
						addStatic(candA)
						break
					}
					if st, err := os.Stat(candDSO); err == nil && !st.IsDir() {
						addDSO(candDSO)
						break
					}
				} else {
					if st, err := os.Stat(candDSO); err == nil && !st.IsDir() {
						addDSO(candDSO)
						break
					}
					if st, err := os.Stat(candA); err == nil && !st.IsDir() {
						addStatic(candA)
						break
					}
				}
			}
			continue
		}
		if strings.HasPrefix(f, "-") {
			continue
		}
		switch {
		case strings.HasSuffix(f, ".a") || strings.HasSuffix(f, ".o"):
			addStatic(f)
		case strings.HasSuffix(f, dsoExt) || strings.Contains(f, ".so."):
			addDSO(f)
		}
	}
	return staticInputs, dsoInputs, searchDirs
}

func analyzeStaticCFenceInputs(
	spec *target.Spec,
	objs []string,
	staticInputs []string,
	dsoInputs []string,
	searchDirs []string,
) (staticCFencePlan, error) {
	isDarwin := spec.GOOS == "darwin"

	// 1. Collect all external undefined symbols referenced by program objects.
	refByObjs := make(map[string]bool)
	for _, p := range objs {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		info, ok := inspectRelocObj(isDarwin, spec.GOARCH, data)
		if !ok {
			continue
		}
		for _, u := range info.undef {
			refByObjs[u] = true
		}
	}

	// 2. Collect symbols exported by unsafe external shared libraries (for .a -> .so/.dylib closure).
	unsafeExtSyms := collectUnsafeDSOSyms(spec, dsoInputs, searchDirs)
	// dlopen inside a static archive can invoke code whose unwind state isn't statically known.
	if isDarwin {
		unsafeExtSyms["_dlopen"] = true
		unsafeExtSyms["___gxx_personality_v0"] = true
		unsafeExtSyms["___cxa_begin_catch"] = true
		unsafeExtSyms["___cxa_throw"] = true
	} else {
		unsafeExtSyms["dlopen"] = true
		unsafeExtSyms["__gxx_personality_v0"] = true
		unsafeExtSyms["__cxa_begin_catch"] = true
		unsafeExtSyms["__cxa_throw"] = true
	}

	// 3. Parse every member of every external static .a / standalone .o.
	var members []staticObjInfo
	defToMembers := make(map[string][]int)
	for _, p := range staticInputs {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var payloads [][]byte
		if isArchiveBytes(data) || (isDarwin && isMachOFatBytes(data)) {
			payloads = extractArchiveMembers(data, isDarwin, spec.GOARCH)
		} else {
			payloads = [][]byte{data}
		}
		for _, raw := range payloads {
			info, ok := inspectRelocObj(isDarwin, spec.GOARCH, raw)
			if !ok {
				continue
			}
			idx := len(members)
			members = append(members, info)
			for _, d := range info.defAll {
				defToMembers[d] = append(defToMembers[d], idx)
			}
		}
	}
	if len(members) == 0 {
		return staticCFencePlan{}, nil
	}

	// 4. Compute reachable archive members starting from symbols referenced by objs
	//    (mirrors static archive lazy extraction so unused members neither trigger
	//    false positives nor get pulled into the final binary).
	reachable := make([]bool, len(members))
	var queue []int
	for sym := range refByObjs {
		for _, mIdx := range defToMembers[sym] {
			if !reachable[mIdx] {
				reachable[mIdx] = true
				queue = append(queue, mIdx)
			}
		}
	}
	for head := 0; head < len(queue); head++ {
		m := members[queue[head]]
		for _, u := range m.undef {
			for _, depIdx := range defToMembers[u] {
				if !reachable[depIdx] {
					reachable[depIdx] = true
					queue = append(queue, depIdx)
				}
			}
		}
	}
	if len(queue) == 0 {
		return staticCFencePlan{}, nil
	}

	// 5. Fixed-point transitive unsafety propagation across reachable members
	//    and external unsafe shared libraries.
	unsafeMember := make([]bool, len(members))
	for _, idx := range queue {
		if members[idx].selfUnsafe {
			unsafeMember[idx] = true
			continue
		}
		for _, u := range members[idx].undef {
			if unsafeExtSyms[u] {
				unsafeMember[idx] = true
				break
			}
		}
	}
	changed := true
	for changed {
		changed = false
		for _, idx := range queue {
			if unsafeMember[idx] {
				continue
			}
			for _, u := range members[idx].undef {
				for _, depIdx := range defToMembers[u] {
					if unsafeMember[depIdx] {
						unsafeMember[idx] = true
						changed = true
						break
					}
				}
				if unsafeMember[idx] {
					break
				}
			}
		}
	}

	// 6. Emit ONLY defined text symbols actually referenced by objs so zero dead
	//    archive members are ever forced into the link.
	unsafeSet := make(map[string]bool)
	safeSet := make(map[string]bool)
	hasUnsafe := false
	for _, idx := range queue {
		if unsafeMember[idx] {
			hasUnsafe = true
		}
		for _, sym := range members[idx].defText {
			if !refByObjs[sym] || !isValidAsmLabel(sym) {
				continue
			}
			if unsafeMember[idx] {
				unsafeSet[sym] = true
				delete(safeSet, sym)
			} else if !unsafeSet[sym] {
				safeSet[sym] = true
			}
		}
	}

	plan := staticCFencePlan{hasUnsafe: hasUnsafe}
	for sym := range unsafeSet {
		plan.unsafeSyms = append(plan.unsafeSyms, sym)
	}
	for sym := range safeSet {
		plan.safeSyms = append(plan.safeSyms, sym)
	}
	sort.Strings(plan.unsafeSyms)
	sort.Strings(plan.safeSyms)
	return plan, nil
}

func isValidAsmLabel(sym string) bool {
	if sym == "" {
		return false
	}
	for i := 0; i < len(sym); i++ {
		c := sym[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func renderStaticCFenceMetadataC(plan staticCFencePlan) string {
	var sb strings.Builder
	sb.WriteString("#include <stddef.h>\n#include <stdint.h>\n")
	for i, sym := range plan.unsafeSyms {
		fmt.Fprintf(&sb, "extern void __llgo2_su_%d(void) __asm__(\"%s\");\n", i, sym)
	}
	for i, sym := range plan.safeSyms {
		fmt.Fprintf(&sb, "extern void __llgo2_ss_%d(void) __asm__(\"%s\");\n", i, sym)
	}
	if len(plan.unsafeSyms) > 0 {
		sb.WriteString("static void* const _llgo2_su_tbl[] = {\n")
		for i := range plan.unsafeSyms {
			fmt.Fprintf(&sb, "\t(void*)&__llgo2_su_%d,\n", i)
		}
		sb.WriteString("};\nvoid* const* __llgo2_static_unsafe_syms_ptr = _llgo2_su_tbl;\n")
	} else {
		sb.WriteString("void* const* __llgo2_static_unsafe_syms_ptr = (void* const*)0;\n")
	}
	fmt.Fprintf(&sb, "size_t __llgo2_static_unsafe_syms_len = %d;\n", len(plan.unsafeSyms))

	if len(plan.safeSyms) > 0 {
		sb.WriteString("static void* const _llgo2_ss_tbl[] = {\n")
		for i := range plan.safeSyms {
			fmt.Fprintf(&sb, "\t(void*)&__llgo2_ss_%d,\n", i)
		}
		sb.WriteString("};\nvoid* const* __llgo2_static_safe_syms_ptr = _llgo2_ss_tbl;\n")
	} else {
		sb.WriteString("void* const* __llgo2_static_safe_syms_ptr = (void* const*)0;\n")
	}
	fmt.Fprintf(&sb, "size_t __llgo2_static_safe_syms_len = %d;\n", len(plan.safeSyms))

	if plan.hasUnsafe {
		sb.WriteString("int32_t __llgo2_static_has_unsafe = 1;\n")
	} else {
		sb.WriteString("int32_t __llgo2_static_has_unsafe = 0;\n")
	}
	return sb.String()
}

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
		nStab = 0xe0
		nType = 0x0e
		nUndf = 0x00
		nSect = 0x0e
		nExt  = 0x01
		nPext = 0x10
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
