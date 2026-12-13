package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/fsutil"
	"github.com/xgo-dev/llgo2/target"
)

// Cache manages content-addressed .llgounified (Unified HIR) and .o artifacts
// keyed by deterministic ActionID.
type Cache struct {
	Dir string
}

// NewCache opens or creates a persistent build cache at dir.
func NewCache(dir string) (*Cache, error) {
	if dir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &Cache{Dir: dir}, nil
}

const actionIDSchemaVersion = "llgo2-v2"

var (
	compilerSaltOnce sync.Once
	compilerSaltVal  string
)

// compilerBinarySalt returns a fast, deterministic fingerprint of the running
// compiler binary (stat size+mtime + VCS build info, ~20us once per process)
// so rebuilding the compiler automatically invalidates cached .llgounified/.o
// artifacts without manual version bumps.
func compilerBinarySalt() string {
	compilerSaltOnce.Do(func() {
		h := sha256.New()
		fmt.Fprintf(h, "schema=%s\n", actionIDSchemaVersion)
		if envSalt := strings.TrimSpace(os.Getenv("LLGO2_CACHE_SALT")); envSalt != "" {
			fmt.Fprintf(h, "env=%s\n", envSalt)
			compilerSaltVal = hex.EncodeToString(h.Sum(nil))[:16]
			return
		}
		if exe, err := os.Executable(); err == nil {
			if realExe, err2 := filepath.EvalSymlinks(exe); err2 == nil {
				exe = realExe
			}
			if st, err2 := os.Stat(exe); err2 == nil {
				fmt.Fprintf(h, "exe=%d:%d\n", st.Size(), st.ModTime().UnixNano())
			}
		}
		if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
			fmt.Fprintf(h, "go=%s\n", bi.GoVersion)
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision", "vcs.time", "vcs.modified":
					fmt.Fprintf(h, "%s=%s\n", s.Key, s.Value)
				}
			}
		}
		compilerSaltVal = hex.EncodeToString(h.Sum(nil))[:16]
	})
	return compilerSaltVal
}

// ComputeActionID computes a deterministic content-addressed digest for a
// package build given target fingerprint, Go version, opt level, sources,
// native companion files, and dependency ActionIDs.
func ComputeActionID(pf *PackageFiles, targetFP string, opt backend.OptLevel, depIDs map[string]string, nativeBytes map[string][]byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "v=%s:%s\npkg=%s\ntarget=%s\ngover=%s\nopt=%d\n", actionIDSchemaVersion, compilerBinarySalt(), pf.ImportPath, targetFP, pf.GoVersion, opt)
	if len(pf.Sources) == 0 && len(pf.GoDigests) > 0 {
		for _, d := range pf.GoDigests {
			fmt.Fprintf(h, "src:%s=%s\n", d.Name, d.Sha8)
		}
	} else {
		for _, sf := range pf.Sources {
			sh := sha256.Sum256([]byte(sf.Src))
			fmt.Fprintf(h, "src:%s=%x\n", filepath.Base(sf.Name), sh[:8])
		}
	}
	if len(pf.AsmFiles) == 0 && len(pf.AsmDigests) > 0 {
		for _, d := range pf.AsmDigests {
			fmt.Fprintf(h, "asm:%s=%s\n", d.Name, d.Sha8)
		}
	} else {
		for _, af := range pf.AsmFiles {
			ah := sha256.Sum256([]byte(af.Src))
			fmt.Fprintf(h, "asm:%s=%x\n", filepath.Base(af.Name), ah[:8])
		}
	}
	for _, imp := range pf.Imports {
		fmt.Fprintf(h, "dep:%s=%s\n", imp, depIDs[imp])
	}
	if len(nativeBytes) > 0 {
		names := make([]string, 0, len(nativeBytes))
		for name := range nativeBytes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			nh := sha256.Sum256(nativeBytes[name])
			fmt.Fprintf(h, "native:%s=%x\n", name, nh[:8])
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// LookupHIRBlob reads the raw cached .llgounified bytes for actionID.
func (c *Cache) LookupHIRBlob(actionID string) ([]byte, bool) {
	if c == nil || c.Dir == "" {
		return nil, false
	}
	blob, err := os.ReadFile(filepath.Join(c.Dir, actionID+".llgounified"))
	if err != nil {
		return nil, false
	}
	return blob, true
}

// LookupHIR retrieves only the cached Unified HIR Reader for actionID.
func (c *Cache) LookupHIR(actionID string) (*hir.Reader, bool) {
	blob, ok := c.LookupHIRBlob(actionID)
	if !ok {
		return nil, false
	}
	r, err := hir.Open(blob)
	if err != nil {
		return nil, false
	}
	return r, true
}

// StoreHIR atomically persists a package's .llgounified blob.
func (c *Cache) StoreHIR(actionID string, hirBlob []byte) error {
	if c == nil || c.Dir == "" {
		return nil
	}
	return writeAtomic(filepath.Join(c.Dir, actionID+".llgounified"), hirBlob)
}

// LookupObj retrieves a cached object file path for objKey.
func (c *Cache) LookupObj(objKey string) (string, bool) {
	if c == nil || c.Dir == "" {
		return "", false
	}
	objPath := filepath.Join(c.Dir, objKey+".o")
	if _, err := os.Stat(objPath); err != nil {
		return "", false
	}
	return objPath, true
}

// StoreObj atomically persists a compiled object file under objKey.
func (c *Cache) StoreObj(objKey string, objBytes []byte) (string, error) {
	if c == nil || c.Dir == "" {
		return "", nil
	}
	objPath := filepath.Join(c.Dir, objKey+".o")
	if err := writeAtomic(objPath, objBytes); err != nil {
		return "", err
	}
	return objPath, nil
}

// LookupObjs retrieves one or more cached object file paths for objKey,
// supporting both single-object (.o) and parallel CGU-sharded (.s0.o..sK.o) entries.
func (c *Cache) LookupObjs(objKey string) ([]string, bool) {
	if c == nil || c.Dir == "" {
		return nil, false
	}
	single := filepath.Join(c.Dir, objKey+".o")
	if _, err := os.Stat(single); err == nil {
		return []string{single}, true
	}
	manifest := filepath.Join(c.Dir, objKey+".shards")
	raw, err := os.ReadFile(manifest)
	if err != nil {
		return nil, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n <= 1 || n > 16 {
		return nil, false
	}
	paths := make([]string, n)
	for i := 0; i < n; i++ {
		p := filepath.Join(c.Dir, fmt.Sprintf("%s.s%d.o", objKey, i))
		if _, err := os.Stat(p); err != nil {
			return nil, false
		}
		paths[i] = p
	}
	return paths, true
}

// StoreObjs atomically persists one or more CGU-sharded object files under objKey.
func (c *Cache) StoreObjs(objKey string, blobs [][]byte) ([]string, error) {
	if c == nil || c.Dir == "" || len(blobs) == 0 {
		return nil, nil
	}
	if len(blobs) == 1 {
		p, err := c.StoreObj(objKey, blobs[0])
		if err != nil {
			return nil, err
		}
		return []string{p}, nil
	}
	paths := make([]string, len(blobs))
	for i, b := range blobs {
		p := filepath.Join(c.Dir, fmt.Sprintf("%s.s%d.o", objKey, i))
		if err := writeAtomic(p, b); err != nil {
			return nil, err
		}
		paths[i] = p
	}
	manifest := filepath.Join(c.Dir, objKey+".shards")
	if err := writeAtomic(manifest, []byte(strconv.Itoa(len(blobs)))); err != nil {
		return nil, err
	}
	return paths, nil
}

// Lookup retrieves a cached Unified HIR Reader (lazy Sec 3!) and object file
// path when actionID is present in the cache.
func (c *Cache) Lookup(actionID string) (reader *hir.Reader, objPath string, ok bool) {
	if c == nil || c.Dir == "" {
		return nil, "", false
	}
	hirPath := filepath.Join(c.Dir, actionID+".llgounified")
	objPath = filepath.Join(c.Dir, actionID+".o")
	if _, err := os.Stat(objPath); err != nil {
		return nil, "", false
	}
	blob, err := os.ReadFile(hirPath)
	if err != nil {
		return nil, "", false
	}
	r, err := hir.Open(blob)
	if err != nil {
		return nil, "", false
	}
	return r, objPath, true
}

// HasHIR reports whether a cached .llgounified HIR blob exists for actionID
// using a single os.Stat without reading or decoding the blob.
func (c *Cache) HasHIR(actionID string) bool {
	if c == nil || c.Dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(c.Dir, actionID+".llgounified"))
	return err == nil
}

// LookupReach loads a cached serialized reachability plan.
func (c *Cache) LookupReach(key string) ([]byte, bool) {
	if c == nil || c.Dir == "" || key == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(c.Dir, "reach_"+key+".bin"))
	if err != nil {
		return nil, false
	}
	return data, true
}

// StoreReach atomically persists a serialized reachability plan.
func (c *Cache) StoreReach(key string, data []byte) error {
	if c == nil || c.Dir == "" || key == "" {
		return nil
	}
	return writeAtomic(filepath.Join(c.Dir, "reach_"+key+".bin"), data)
}

// Store atomically persists a package's .llgounified blob and .o object file.
func (c *Cache) Store(actionID string, hirBlob, objBytes []byte) (objPath string, err error) {
	if c == nil || c.Dir == "" {
		return "", nil
	}
	hirPath := filepath.Join(c.Dir, actionID+".llgounified")
	objPath = filepath.Join(c.Dir, actionID+".o")
	if err := writeAtomic(hirPath, hirBlob); err != nil {
		return "", err
	}
	if err := writeAtomic(objPath, objBytes); err != nil {
		return "", err
	}
	return objPath, nil
}

// StoreAsm atomically persists compiled Plan 9 assembly object files alongside
// actionID, committing them with a trailing .asm.manifest count file so
// concurrent processes sharing LLGO2_CACHE never observe a partial object list.
func (c *Cache) StoreAsm(actionID string, asmObjs [][]byte) ([]string, error) {
	if c == nil || c.Dir == "" || len(asmObjs) == 0 {
		return nil, nil
	}
	paths := make([]string, 0, len(asmObjs))
	for i, obj := range asmObjs {
		p := filepath.Join(c.Dir, fmt.Sprintf("%s.asm%d.o", actionID, i))
		if err := writeAtomic(p, obj); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	manifest := filepath.Join(c.Dir, actionID+".asm.manifest")
	if err := writeAtomic(manifest, []byte(strconv.Itoa(len(asmObjs)))); err != nil {
		return nil, err
	}
	return paths, nil
}

// LookupAsm returns the complete cached Plan 9 assembly object list for actionID,
// or nil if the atomic .asm.manifest commit file or any member object is absent.
func (c *Cache) LookupAsm(actionID string) []string {
	if c == nil || c.Dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(c.Dir, actionID+".asm.manifest"))
	if err != nil {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n <= 0 || n > 1024 {
		return nil
	}
	paths := make([]string, n)
	for i := 0; i < n; i++ {
		p := filepath.Join(c.Dir, fmt.Sprintf("%s.asm%d.o", actionID, i))
		if _, err := os.Stat(p); err != nil {
			return nil
		}
		paths[i] = p
	}
	return paths
}

// GetOrCompileRuntime compiles runtimeC into a relocatable .o/.a with
// section-level dead-stripping flags and caches it by content hash + target + opt level.
func (c *Cache) GetOrCompileRuntime(runtimeC, goos, targetFP string, opt backend.OptLevel, tmpDir string) (string, error) {
	return c.GetOrCompileRuntimeForTarget(runtimeC, &target.Spec{GOOS: goos}, targetFP, opt, tmpDir)
}

// GetOrCompileRuntimeForTarget compiles the appropriate C runtime (native
// modular llgo2_rt.c or freestanding llgo2_wasm_rt.c for Wasm/Embedded targets)
// and caches it by content hash + target + opt level.
func (c *Cache) GetOrCompileRuntimeForTarget(runtimeC string, spec *target.Spec, targetFP string, opt backend.OptLevel, tmpDir string) (string, error) {
	return getOrCompileRuntimeForTarget(c, runtimeC, spec, targetFP, opt, "", tmpDir)
}

// GetOrCompileRuntimeForTargetWithSanitizer compiles the C runtime with optional
// sanitizer runtime annotations (e.g. -DLLGO2_TSAN=1 for -race).
func (c *Cache) GetOrCompileRuntimeForTargetWithSanitizer(runtimeC string, spec *target.Spec, targetFP string, opt backend.OptLevel, sanitizer string, tmpDir string) (string, error) {
	return getOrCompileRuntimeForTarget(c, runtimeC, spec, targetFP, opt, sanitizer, tmpDir)
}

func getOrCompileRuntimeForTarget(c *Cache, runtimeC string, spec *target.Spec, targetFP string, opt backend.OptLevel, sanitizer string, tmpDir string) (string, error) {
	if runtimeC == "" {
		return "", nil
	}
	goos := ""
	if spec != nil {
		goos = spec.GOOS
	}
	isFreestanding := spec != nil && (spec.IsWasm() || spec.Embedded)
	if isFreestanding && filepath.Base(runtimeC) == "llgo2_rt.c" {
		cand := filepath.Join(filepath.Dir(runtimeC), "llgo2_wasm_rt.c")
		if _, err := os.Stat(cand); err == nil {
			runtimeC = cand
		}
	}
	rtDir := filepath.Dir(runtimeC)
	var rtFiles []string
	var maxMtime, sumSize int64
	if isFreestanding {
		rtFiles = []string{runtimeC}
		if st, serr := os.Stat(runtimeC); serr == nil {
			maxMtime = st.ModTime().UnixNano()
			sumSize = st.Size()
		}
		if entries, err := os.ReadDir(rtDir); err == nil {
			for _, de := range entries {
				if de.IsDir() {
					continue
				}
				name := de.Name()
				if name != "rt_abi.h" &&
					!(strings.HasPrefix(name, "wasm_") && (strings.HasSuffix(name, ".c") || strings.HasSuffix(name, ".h"))) {
					continue
				}
				full := filepath.Join(rtDir, name)
				if st, serr := de.Info(); serr == nil {
					rtFiles = append(rtFiles, full)
					if mt := st.ModTime().UnixNano(); mt > maxMtime {
						maxMtime = mt
					}
					sumSize += st.Size()
				}
			}
			sort.Strings(rtFiles)
		}
	} else {
		entries, err := os.ReadDir(rtDir)
		if err == nil {
			for _, de := range entries {
				if de.IsDir() {
					continue
				}
				name := de.Name()
				if !strings.HasSuffix(name, ".c") && !strings.HasSuffix(name, ".h") {
					continue
				}
				full := filepath.Join(rtDir, name)
				if st, serr := de.Info(); serr == nil {
					rtFiles = append(rtFiles, full)
					if mt := st.ModTime().UnixNano(); mt > maxMtime {
						maxMtime = mt
					}
					sumSize += st.Size()
				}
			}
			sort.Strings(rtFiles)
		}
		if len(rtFiles) == 0 {
			rtFiles = []string{runtimeC}
			if st, serr := os.Stat(runtimeC); serr == nil {
				maxMtime = st.ModTime().UnixNano()
				sumSize = st.Size()
			}
		}
	}

	// Check if modular parallel runtime units exist (rt_core.h + rt_*.c alongside llgo2_rt.c).
	var rtUnits []string
	rtCoreH := filepath.Join(rtDir, "rt_core.h")
	if !isFreestanding && filepath.Base(runtimeC) == "llgo2_rt.c" {
		if _, serr := os.Stat(rtCoreH); serr == nil {
			for _, f := range rtFiles {
				base := filepath.Base(f)
				if strings.HasPrefix(base, "rt_") && strings.HasSuffix(base, ".c") {
					rtUnits = append(rtUnits, f)
				}
			}
		}
	}
	useParallelArchive := len(rtUnits) > 0

	optFlag := "-O2"
	switch opt {
	case backend.OptO0:
		optFlag = "-O0"
	case backend.OptO3:
		optFlag = "-O3"
	case backend.OptOz, backend.OptOs:
		optFlag = "-Oz"
	}
	var extraCCFlags []string
	if isFreestanding {
		rtOptFlag := optFlag
		// Keep Wasm GCLinear runtime hot loops at -O2 even under -Oz so wasm-gc-reclaim
		// stays at full speed while --gc-sections strips all unused functions (~1.6 KB println).
		if spec.IsWasm() && (opt == backend.OptOz || opt == backend.OptOs) {
			rtOptFlag = "-O2"
		}
		extraCCFlags = []string{"-c", rtOptFlag, "-ffreestanding", "-ffunction-sections", "-fdata-sections"}
		if spec.IsWasm() {
			extraCCFlags = append(extraCCFlags, "-mexception-handling", "-mllvm", "-wasm-enable-eh", "-mllvm", "-wasm-use-legacy-eh=false")
			isGoJS := spec.WasmProvider == "gojs"
			isWasm64 := spec.WasmProfile == target.WasmJ64 || strings.HasPrefix(spec.Triple, "wasm64")
			isEmscripten := !isGoJS && (spec.WasmProvider == "emscripten" || spec.WasmProfile == target.WasmJ32 || spec.WasmProfile == target.WasmJ64 || strings.Contains(spec.Triple, "emscripten"))
			if isWasm64 {
				extraCCFlags = append(extraCCFlags, "--target=wasm64-unknown-emscripten", "-DLLGO2_WASM_WIDE_GO=1")
			} else if isEmscripten {
				extraCCFlags = append(extraCCFlags, "--target=wasm32-unknown-emscripten")
				if spec.IsWasm32WideGo() {
					extraCCFlags = append(extraCCFlags, "-DLLGO2_WASM_WIDE_GO=1")
				}
			} else {
				extraCCFlags = append(extraCCFlags, "--target=wasm32-unknown-unknown")
				if spec.IsWasm32WideGo() {
					extraCCFlags = append(extraCCFlags, "-DLLGO2_WASM_WIDE_GO=1")
				}
			}
			if isEmscripten {
				extraCCFlags = append(extraCCFlags, "-DLLGO2_EMSCRIPTEN=1")
			} else if isGoJS {
				extraCCFlags = append(extraCCFlags, "-DLLGO2_GOJS=1")
			} else if spec.WasmProfile == target.WasmW32 || spec.GOOS == "wasip1" {
				extraCCFlags = append(extraCCFlags, "-DLLGO2_WASI=1")
			}
		} else if spec.Embedded {
			extraCCFlags = append(extraCCFlags, "-DLLGO2_BAREMETAL=1")
			switch {
			case strings.HasPrefix(spec.Triple, "thumb") || strings.HasPrefix(spec.Triple, "arm"):
				cpu := spec.CPU
				if cpu == "" {
					cpu = "cortex-m4"
				}
				extraCCFlags = append(extraCCFlags, "--target=thumbv7em-none-eabi", "-mcpu="+cpu, "-mthumb")
			case strings.HasPrefix(spec.Triple, "riscv32"):
				extraCCFlags = append(extraCCFlags, "--target=riscv32-unknown-elf", "-march=rv32imc", "-mabi=ilp32")
			case spec.IsXtensa():
				extraCCFlags = append(extraCCFlags, "--target="+spec.Triple)
				if spec.CPU != "" {
					extraCCFlags = append(extraCCFlags, "-mcpu="+spec.CPU)
				}
			default:
				extraCCFlags = append(extraCCFlags, "--target="+spec.Triple)
			}
		}
		if spec.DefaultGC == target.GCNoGC {
			extraCCFlags = append(extraCCFlags, "-DLLGO2_GC_NOGC=1")
		}
	} else if goos == "windows" {
		extraCCFlags = []string{"-c", optFlag, "-ffunction-sections", "-fdata-sections", "-fno-omit-frame-pointer"}
	} else {
		extraCCFlags = []string{"-c", optFlag, "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-funwind-tables", "-fexceptions", "-fno-omit-frame-pointer"}
		if goos == "darwin" {
			extraCCFlags = append(extraCCFlags, "-mmacosx-version-min=14.0")
		} else if goos == "linux" {
			extraCCFlags = append(extraCCFlags, "-fPIC")
		}
		if sanitizer == "thread" {
			extraCCFlags = append(extraCCFlags, "-DLLGO2_TSAN=1")
		} else if sanitizer == "address" {
			extraCCFlags = append(extraCCFlags, "-DLLGO2_ASAN=1")
		}
	}
	ccFlagsKey := strings.Join(extraCCFlags, " ")

	// Fast path: check (maxMtime, sumSize, fileCount) sidecar so warm builds skip reading & hashing.
	var metaPath string
	if c != nil && c.Dir != "" && sumSize > 0 {
		mh := sha256.Sum256([]byte(fmt.Sprintf("v5\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d", runtimeC, goos, targetFP, ccFlagsKey, opt, len(rtFiles))))
		metaPath = filepath.Join(c.Dir, "rtmeta_"+hex.EncodeToString(mh[:8])+".txt")
		if mb, err := os.ReadFile(metaPath); err == nil {
			parts := strings.Split(strings.TrimSpace(string(mb)), "\n")
			if len(parts) == 3 {
				mt, e1 := strconv.ParseInt(parts[0], 10, 64)
				sz, e2 := strconv.ParseInt(parts[1], 10, 64)
				if e1 == nil && e2 == nil && mt == maxMtime && sz == sumSize {
					cand := filepath.Join(c.Dir, parts[2])
					if _, err := os.Stat(cand); err == nil {
						return cand, nil
					}
				}
			}
		}
	}
	h := sha256.New()
	fmt.Fprintf(h, "rt=v5\ngoos=%s\ntarget=%s\ncc=%s\nopt=%d\npar=%v\n", goos, targetFP, ccFlagsKey, opt, useParallelArchive)
	for _, f := range rtFiles {
		data, rerr := os.ReadFile(f)
		if rerr != nil {
			return "", rerr
		}
		fmt.Fprintf(h, "f=%s\nlen=%d\n", filepath.Base(f), len(data))
		h.Write(data)
	}
	ext := ".o"
	if useParallelArchive {
		ext = ".a"
	}
	key := "rt_" + hex.EncodeToString(h.Sum(nil))[:20] + ext

	outPath := filepath.Join(tmpDir, key)
	if c != nil && c.Dir != "" {
		outPath = filepath.Join(c.Dir, key)
		if _, err := os.Stat(outPath); err == nil {
			if metaPath != "" && sumSize > 0 {
				_ = writeAtomic(metaPath, []byte(fmt.Sprintf("%d\n%d\n%s\n", maxMtime, sumSize, key)))
			}
			return outPath, nil
		}
	}

	seq := fsutil.NextTmpSeq()
	if useParallelArchive {
		partDir := filepath.Join(tmpDir, fmt.Sprintf("rtparts_%d_%d", os.Getpid(), seq))
		if err := os.MkdirAll(partDir, 0o755); err != nil {
			return "", err
		}
		defer os.RemoveAll(partDir)

		objs := make([]string, len(rtUnits))
		errs := make([]error, len(rtUnits))
		var wg sync.WaitGroup
		for i, unitPath := range rtUnits {
			wg.Add(1)
			go func(idx int, src string) {
				defer wg.Done()
				obj := filepath.Join(partDir, fmt.Sprintf("%02d_%s.o", idx, strings.TrimSuffix(filepath.Base(src), ".c")))
				args := append(append([]string(nil), extraCCFlags...), "-include", rtCoreH, src, "-o", obj)
				cmd := exec.Command("clang", args...)
				if out, err := cmd.CombinedOutput(); err != nil {
					errs[idx] = fmt.Errorf("driver: compile runtime %s failed: %v\n%s", filepath.Base(src), err, string(out))
					return
				}
				objs[idx] = obj
			}(i, unitPath)
		}
		wg.Wait()
		for _, e := range errs {
			if e != nil {
				return "", e
			}
		}
		tmpArc := fmt.Sprintf("%s.%d.%d.tmp.a", outPath, os.Getpid(), seq)
		arArgs := append([]string{"rcs", tmpArc}, objs...)
		if out, err := exec.Command("ar", arArgs...).CombinedOutput(); err != nil {
			_ = os.Remove(tmpArc)
			return "", fmt.Errorf("driver: archive runtime failed: %v\n%s", err, string(out))
		}
		if err := renameAtomic(tmpArc, outPath); err != nil {
			_ = os.Remove(tmpArc)
			return "", err
		}
	} else {
		ccBin := "clang"
		if spec != nil && spec.IsXtensa() {
			ccBin = findExternalXtensaClang()
			if ccBin == "" {
				return "", fmt.Errorf("driver: Xtensa target %q requires Espressif LLVM 22 (esp-clang); install esp-clang or set LLGO2_ESP_CLANG", spec.Triple)
			}
		}
		tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", outPath, os.Getpid(), seq)
		args := append(append([]string(nil), extraCCFlags...), runtimeC, "-o", tmpObj)
		cmd := exec.Command(ccBin, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmpObj)
			return "", fmt.Errorf("driver: compile runtime C failed: %v\n%s", err, string(out))
		}
		if err := renameAtomic(tmpObj, outPath); err != nil {
			_ = os.Remove(tmpObj)
			return "", err
		}
	}
	if metaPath != "" && sumSize > 0 {
		_ = writeAtomic(metaPath, []byte(fmt.Sprintf("%d\n%d\n%s\n", maxMtime, sumSize, key)))
	}
	return outPath, nil
}

// GetOrCompileRuntimeThinLTO compiles hot modular C runtime units (GC/WB, iface,
// RTTI/hash, str/slice, chan, core) to ThinLTO bitcode (.bc) so LLVM 22 ThinLTO
// inlines C runtime fast paths directly into Go callers and eliminates DYLD stubs,
// while archiving the remaining cold/signal/coro units into a native companion .a.
func (c *Cache) GetOrCompileRuntimeThinLTO(runtimeC string, spec *target.Spec, targetFP string, opt backend.OptLevel, tmpDir string) ([]string, string, error) {
	if runtimeC == "" || (spec != nil && (spec.IsWasm() || spec.Embedded)) || filepath.Base(runtimeC) != "llgo2_rt.c" {
		obj, err := c.GetOrCompileRuntimeForTarget(runtimeC, spec, targetFP, opt, tmpDir)
		return nil, obj, err
	}
	rtDir := filepath.Dir(runtimeC)
	rtCoreH := filepath.Join(rtDir, "rt_core.h")
	if _, err := os.Stat(rtCoreH); err != nil {
		obj, err := c.GetOrCompileRuntimeForTarget(runtimeC, spec, targetFP, opt, tmpDir)
		return nil, obj, err
	}
	entries, err := os.ReadDir(rtDir)
	if err != nil {
		obj, err := c.GetOrCompileRuntimeForTarget(runtimeC, spec, targetFP, opt, tmpDir)
		return nil, obj, err
	}
	var rtFiles, hotUnits, coldUnits []string
	var maxMtime, sumSize int64
	hotSet := map[string]bool{
		"rt_alloc_gc.c":  true,
		"rt_iface.c":     true,
		"rt_rtti_hash.c": true,
		"rt_str_slice.c": true,
		"rt_chan.c":      true,
		"rt_core.c":      true,
	}
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if !strings.HasSuffix(name, ".c") && !strings.HasSuffix(name, ".h") {
			continue
		}
		full := filepath.Join(rtDir, name)
		if st, serr := de.Info(); serr == nil {
			rtFiles = append(rtFiles, full)
			if mt := st.ModTime().UnixNano(); mt > maxMtime {
				maxMtime = mt
			}
			sumSize += st.Size()
		}
		if strings.HasPrefix(name, "rt_") && strings.HasSuffix(name, ".c") {
			if hotSet[name] {
				hotUnits = append(hotUnits, full)
			} else {
				coldUnits = append(coldUnits, full)
			}
		}
	}
	if len(hotUnits) == 0 {
		obj, err := c.GetOrCompileRuntimeForTarget(runtimeC, spec, targetFP, opt, tmpDir)
		return nil, obj, err
	}
	sort.Strings(rtFiles)
	sort.Strings(hotUnits)
	sort.Strings(coldUnits)

	optFlag := "-O2"
	switch opt {
	case backend.OptO0:
		optFlag = "-O0"
	case backend.OptO3:
		optFlag = "-O3"
	case backend.OptOz, backend.OptOs:
		optFlag = "-Oz"
	}
	goos := ""
	goarch := ""
	if spec != nil {
		goos = spec.GOOS
		goarch = spec.GOARCH
	}
	var baseFlags []string
	if goos == "windows" {
		baseFlags = []string{"-c", optFlag, "-ffunction-sections", "-fdata-sections"}
	} else {
		baseFlags = []string{"-c", optFlag, "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-funwind-tables", "-fexceptions"}
		if goos == "darwin" {
			baseFlags = append(baseFlags, "-mmacosx-version-min=14.0")
		}
	}
	bcFlags := append([]string(nil), baseFlags...)
	bcFlags = append(bcFlags, "-flto=thin")
	if goos == "darwin" && goarch == "arm64" {
		bcFlags = append(bcFlags, "-mcpu=apple-m1")
	}
	ccFlagsKey := strings.Join(bcFlags, " ")

	checkBundle := func(dir string) ([]string, string, bool) {
		coldArc := filepath.Join(dir, "cold.a")
		if len(coldUnits) > 0 {
			if _, err := os.Stat(coldArc); err != nil {
				return nil, "", false
			}
		} else {
			coldArc = ""
		}
		bcs := make([]string, len(hotUnits))
		for i, src := range hotUnits {
			p := filepath.Join(dir, strings.TrimSuffix(filepath.Base(src), ".c")+".bc")
			if _, err := os.Stat(p); err != nil {
				return nil, "", false
			}
			bcs[i] = p
		}
		return bcs, coldArc, true
	}

	var metaPath string
	if c != nil && c.Dir != "" && sumSize > 0 {
		mh := sha256.Sum256([]byte(fmt.Sprintf("rtlto_v1\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d", runtimeC, goos, targetFP, ccFlagsKey, opt, len(rtFiles))))
		metaPath = filepath.Join(c.Dir, "rtltometa_"+hex.EncodeToString(mh[:8])+".txt")
		if mb, err := os.ReadFile(metaPath); err == nil {
			parts := strings.Split(strings.TrimSpace(string(mb)), "\n")
			if len(parts) == 3 {
				mt, e1 := strconv.ParseInt(parts[0], 10, 64)
				sz, e2 := strconv.ParseInt(parts[1], 10, 64)
				if e1 == nil && e2 == nil && mt == maxMtime && sz == sumSize {
					if bcs, arc, ok := checkBundle(filepath.Join(c.Dir, parts[2])); ok {
						return bcs, arc, nil
					}
				}
			}
		}
	}

	h := sha256.New()
	fmt.Fprintf(h, "rt=lto_v1\ngoos=%s\ntarget=%s\ncc=%s\nopt=%d\n", goos, targetFP, ccFlagsKey, opt)
	for _, f := range rtFiles {
		data, rerr := os.ReadFile(f)
		if rerr != nil {
			return nil, "", rerr
		}
		fmt.Fprintf(h, "f=%s\nlen=%d\n", filepath.Base(f), len(data))
		h.Write(data)
	}
	key := "rt_lto_" + hex.EncodeToString(h.Sum(nil))[:20]
	bundleDir := filepath.Join(tmpDir, key)
	if c != nil && c.Dir != "" {
		bundleDir = filepath.Join(c.Dir, key)
		if bcs, arc, ok := checkBundle(bundleDir); ok {
			if metaPath != "" && sumSize > 0 {
				_ = writeAtomic(metaPath, []byte(fmt.Sprintf("%d\n%d\n%s\n", maxMtime, sumSize, key)))
			}
			return bcs, arc, nil
		}
	}

	seq := fsutil.NextTmpSeq()
	stageDir := filepath.Join(tmpDir, fmt.Sprintf("rtltostage_%d_%d", os.Getpid(), seq))
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(stageDir)
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		return nil, "", err
	}

	totalUnits := len(hotUnits) + len(coldUnits)
	coldObjs := make([]string, len(coldUnits))
	bcOut := make([]string, len(hotUnits))
	errs := make([]error, totalUnits)
	var wg sync.WaitGroup
	for i, unitPath := range hotUnits {
		wg.Add(1)
		go func(idx int, src string) {
			defer wg.Done()
			name := strings.TrimSuffix(filepath.Base(src), ".c") + ".bc"
			tmpBC := filepath.Join(stageDir, name)
			args := append(append([]string(nil), bcFlags...), "-include", rtCoreH, src, "-o", tmpBC)
			if out, err := exec.Command("clang", args...).CombinedOutput(); err != nil {
				errs[idx] = fmt.Errorf("driver: compile ThinLTO runtime %s failed: %v\n%s", filepath.Base(src), err, string(out))
				return
			}
			dstBC := filepath.Join(bundleDir, name)
			data, rerr := os.ReadFile(tmpBC)
			if rerr != nil {
				errs[idx] = rerr
				return
			}
			if werr := writeAtomic(dstBC, data); werr != nil {
				errs[idx] = werr
				return
			}
			bcOut[idx] = dstBC
		}(i, unitPath)
	}
	for i, unitPath := range coldUnits {
		wg.Add(1)
		go func(idx int, src string) {
			defer wg.Done()
			obj := filepath.Join(stageDir, fmt.Sprintf("%02d_%s.o", idx, strings.TrimSuffix(filepath.Base(src), ".c")))
			args := append(append([]string(nil), baseFlags...), "-include", rtCoreH, src, "-o", obj)
			if out, err := exec.Command("clang", args...).CombinedOutput(); err != nil {
				errs[len(hotUnits)+idx] = fmt.Errorf("driver: compile cold runtime %s failed: %v\n%s", filepath.Base(src), err, string(out))
				return
			}
			coldObjs[idx] = obj
		}(i, unitPath)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return nil, "", e
		}
	}

	coldArc := ""
	if len(coldObjs) > 0 {
		coldArc = filepath.Join(bundleDir, "cold.a")
		tmpArc := fmt.Sprintf("%s.%d.%d.tmp.a", coldArc, os.Getpid(), seq)
		arArgs := append([]string{"rcs", tmpArc}, coldObjs...)
		if out, err := exec.Command("ar", arArgs...).CombinedOutput(); err != nil {
			_ = os.Remove(tmpArc)
			return nil, "", fmt.Errorf("driver: archive cold runtime failed: %v\n%s", err, string(out))
		}
		if err := renameAtomic(tmpArc, coldArc); err != nil {
			_ = os.Remove(tmpArc)
			return nil, "", err
		}
	}
	if metaPath != "" && sumSize > 0 {
		_ = writeAtomic(metaPath, []byte(fmt.Sprintf("%d\n%d\n%s\n", maxMtime, sumSize, key)))
	}
	return bcOut, coldArc, nil
}

func renameAtomic(tmp, dst string) error {
	return fsutil.RenameAtomic(tmp, dst)
}

func writeAtomic(path string, data []byte) error {
	return fsutil.WriteAtomic(path, data)
}

// compileRuntimeForTarget compiles runtimeC into tmpDir without a persistent Cache.
func compileRuntimeForTarget(runtimeC string, spec *target.Spec, targetFP string, opt backend.OptLevel, tmpDir string) (string, error) {
	return getOrCompileRuntimeForTarget(nil, runtimeC, spec, targetFP, opt, "", tmpDir)
}
