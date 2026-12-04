package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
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
	fmt.Fprintf(h, "v=llgo2-m7\npkg=%s\ntarget=%s\ngover=%s\nopt=%d\n", pf.ImportPath, targetFP, pf.GoVersion, opt)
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

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
