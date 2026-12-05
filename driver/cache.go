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
	"sync/atomic"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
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
	for name, data := range nativeBytes {
		nh := sha256.Sum256(data)
		fmt.Fprintf(h, "native:%s=%x\n", name, nh[:8])
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// LookupHIR retrieves only the cached Unified HIR Reader for actionID.
func (c *Cache) LookupHIR(actionID string) (*hir.Reader, bool) {
	if c == nil || c.Dir == "" {
		return nil, false
	}
	blob, err := os.ReadFile(filepath.Join(c.Dir, actionID+".llgounified"))
	if err != nil {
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

// StoreAsm persists compiled Plan 9 assembly object files alongside actionID.
func (c *Cache) StoreAsm(actionID string, asmObjs [][]byte) ([]string, error) {
	if c == nil || c.Dir == "" {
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
	return paths, nil
}

// LookupAsm returns any cached Plan 9 assembly object files for actionID.
func (c *Cache) LookupAsm(actionID string) []string {
	if c == nil || c.Dir == "" {
		return nil
	}
	var paths []string
	for i := 0; ; i++ {
		p := filepath.Join(c.Dir, fmt.Sprintf("%s.asm%d.o", actionID, i))
		if _, err := os.Stat(p); err != nil {
			break
		}
		paths = append(paths, p)
	}
	return paths
}

// GetOrCompileRuntime compiles runtimeC into a relocatable .o with section-level
// dead-stripping flags and caches it by content hash + target + opt level.
// Because runtimeC may #include sibling .c/.h files in its directory, both the
// fast (mtime, size) sidecar check and the SHA-256 hash cover all sibling .c/.h
// files in filepath.Dir(runtimeC).
func (c *Cache) GetOrCompileRuntime(runtimeC, goos, targetFP string, opt backend.OptLevel, tmpDir string) (string, error) {
	if runtimeC == "" {
		return "", nil
	}
	rtDir := filepath.Dir(runtimeC)
	entries, err := os.ReadDir(rtDir)
	var rtFiles []string
	var maxMtime, sumSize int64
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

	// Check if modular parallel runtime units exist (rt_core.h + rt_*.c alongside llgo2_rt.c).
	var rtUnits []string
	rtCoreH := filepath.Join(rtDir, "rt_core.h")
	if filepath.Base(runtimeC) == "llgo2_rt.c" {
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

	// Fast path: check (maxMtime, sumSize, fileCount) sidecar so warm builds skip reading & hashing.
	var metaPath string
	if c != nil && c.Dir != "" && sumSize > 0 {
		mh := sha256.Sum256([]byte(fmt.Sprintf("v4\x00%s\x00%s\x00%s\x00%d\x00%d", runtimeC, goos, targetFP, opt, len(rtFiles))))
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
	fmt.Fprintf(h, "rt=v4\ngoos=%s\ntarget=%s\nopt=%d\npar=%v\n", goos, targetFP, opt, useParallelArchive)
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

	optFlag := "-O2"
	switch opt {
	case backend.OptO0:
		optFlag = "-O0"
	case backend.OptOz, backend.OptOs:
		optFlag = "-Oz"
	}
	extraCCFlags := []string{"-c", optFlag, "-ffunction-sections", "-fdata-sections", "-funwind-tables", "-fexceptions"}
	if goos == "darwin" {
		extraCCFlags = append(extraCCFlags, "-mmacosx-version-min=14.0")
	}

	seq := atomic.AddUint64(&atomicTmpSeq, 1)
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
		if err := os.Rename(tmpArc, outPath); err != nil {
			_ = os.Remove(tmpArc)
			return "", err
		}
	} else {
		tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", outPath, os.Getpid(), seq)
		args := append(append([]string(nil), extraCCFlags...), runtimeC, "-o", tmpObj)
		cmd := exec.Command("clang", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmpObj)
			return "", fmt.Errorf("driver: compile runtime C failed: %v\n%s", err, string(out))
		}
		if err := os.Rename(tmpObj, outPath); err != nil {
			_ = os.Remove(tmpObj)
			return "", err
		}
	}
	if metaPath != "" && sumSize > 0 {
		_ = writeAtomic(metaPath, []byte(fmt.Sprintf("%d\n%d\n%s\n", maxMtime, sumSize, key)))
	}
	return outPath, nil
}

var atomicTmpSeq uint64

func writeAtomic(path string, data []byte) error {
	seq := atomic.AddUint64(&atomicTmpSeq, 1)
	tmp := fmt.Sprintf("%s.%d.%d.tmp", path, os.Getpid(), seq)
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
