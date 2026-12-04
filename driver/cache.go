package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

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

// ComputeActionID computes a deterministic content-addressed digest for a
// package build given target fingerprint, Go version, opt level, sources,
// native companion files, and dependency ActionIDs.
func ComputeActionID(pf *PackageFiles, targetFP string, opt backend.OptLevel, depIDs map[string]string, nativeBytes map[string][]byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "v=llgo2-m12\npkg=%s\ntarget=%s\ngover=%s\nopt=%d\n", pf.ImportPath, targetFP, pf.GoVersion, opt)
	for _, sf := range pf.Sources {
		sh := sha256.Sum256([]byte(sf.Src))
		fmt.Fprintf(h, "src:%s=%x\n", filepath.Base(sf.Name), sh[:8])
	}
	for _, af := range pf.AsmFiles {
		ah := sha256.Sum256([]byte(af.Src))
		fmt.Fprintf(h, "asm:%s=%x\n", filepath.Base(af.Name), ah[:8])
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
func (c *Cache) GetOrCompileRuntime(runtimeC, targetFP string, opt backend.OptLevel, tmpDir string) (string, error) {
	if runtimeC == "" {
		return "", nil
	}
	data, err := os.ReadFile(runtimeC)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "rt=v1\ntarget=%s\nopt=%d\n", targetFP, opt)
	h.Write(data)
	key := "rt_" + hex.EncodeToString(h.Sum(nil))[:20] + ".o"

	outPath := filepath.Join(tmpDir, key)
	if c != nil && c.Dir != "" {
		outPath = filepath.Join(c.Dir, key)
		if _, err := os.Stat(outPath); err == nil {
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
	tmpObj := outPath + ".tmp.o"
	args := []string{"-c", optFlag, "-ffunction-sections", "-fdata-sections", runtimeC, "-o", tmpObj}
	cmd := exec.Command("clang", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("driver: compile runtime C failed: %v\n%s", err, string(out))
	}
	if err := os.Rename(tmpObj, outPath); err != nil {
		return "", err
	}
	return outPath, nil
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
