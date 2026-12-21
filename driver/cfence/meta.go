// Package cfence performs link-time unwind-safety classification of external
// static archives (.a), standalone objects (.o), and shared libraries
// (.so/.dylib) when a program registers C->Go callbacks, emitting a compact
// metadata object so the runtime isolates unwind-safe static calls (0 setjmp)
// from no-.eh_frame / C++ noexcept / transitive unsafe archives.
package cfence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/internal/llvmtool"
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

// BuildStaticMetadataObj inspects external static archives (.a) and objects
// (.o) passed in extraLibs (plus any external shared libs they call) and emits
// a tiny cached object file defining __llgo2_static_{unsafe,safe}_syms and
// __llgo2_static_has_unsafe so the runtime can isolate unwind-safe static
// archive functions (0 setjmp) from no-.eh_frame / C++ noexcept / transitive
// unsafe static archives at per-call-site granularity.
//
// Fast path: returns ("", noop, nil) with zero subprocesses and zero bytes
// whenever extraLibs contains no external .a/.o files or none of their text
// symbols are referenced by objs.
func BuildStaticMetadataObj(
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
	h.Write([]byte("cfence-meta-v3\x00"))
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

	ccBin := llvmtool.FindClang()
	if ccBin == "" {
		ccBin = "clang"
	}
	tmpObj := outObj + ".tmp." + strconv.Itoa(os.Getpid())
	args := []string{"-c", "-O2"}
	if spec.GOOS == "linux" {
		args = append(args, "-fPIC")
	}
	args = append(args, "-x", "c", "-", "-o", tmpObj)
	if spec.Triple != "" {
		args = append([]string{"--target=" + spec.Triple}, args...)
	}
	cmd := exec.Command(ccBin, args...)
	cmd.Stdin = strings.NewReader(cSrc)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(tmpObj)
		cleanup()
		return "", noop, fmt.Errorf("cfence: compile metadata object failed: %v\n%s", err, string(out))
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
