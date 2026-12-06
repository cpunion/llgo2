// Package native compiles per-TU C/C++/ObjC/Assembly companion sources
// (LLGoFiles and cgo-generated C files) with Clang -MMD -MF header depfile
// tracking and content-addressed .o caching.
package native

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/xgo-dev/llgo2/directive"
)

// CompileRequest describes one native translation unit compilation.
type CompileRequest struct {
	WorkDir    string   // Package directory (for relative include paths)
	SourcePath string   // Absolute path to .c/.cpp/.cc/.mm/.S file
	Flags      []string // Extra compiler flags (-I, -D, -O2, etc.)
	TargetFP   string   // Target fingerprint for cache isolation
	CacheDir   string   // Optional persistent content-addressed cache dir
	TempDir    string   // Scratch directory if CacheDir is empty
}

var nativeTmpSeq uint64

// CompileUnit compiles a single C/C++ translation unit into a .o file, reusing
// a cached object file whenever the source, compiler flags, target, and every
// header listed in its Clang depfile (.d) remain byte-identical.
func CompileUnit(req CompileRequest) (objPath string, cacheHit bool, err error) {
	srcBytes, err := os.ReadFile(req.SourcePath)
	if err != nil {
		return "", false, fmt.Errorf("native: read %s: %w", req.SourcePath, err)
	}
	baseKey := computeBaseKey(req.SourcePath, srcBytes, req.Flags, req.TargetFP)

	if req.CacheDir != "" {
		if err := os.MkdirAll(req.CacheDir, 0o755); err != nil {
			return "", false, err
		}
		metaPath := filepath.Join(req.CacheDir, "tu_"+baseKey+".meta")
		candObj := filepath.Join(req.CacheDir, "tu_"+baseKey+".o")
		if validCachedMeta(metaPath, candObj) {
			return candObj, true, nil
		}
		objPath = candObj
	} else {
		dir := req.TempDir
		if dir == "" {
			dir = os.TempDir()
		}
		objPath = filepath.Join(dir, "tu_"+baseKey+".o")
	}

	ext := strings.ToLower(filepath.Ext(req.SourcePath))
	isCpp := ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".mm"
	isAsm := ext == ".s"
	wantLTO := false
	for _, f := range req.Flags {
		if strings.HasPrefix(f, "-flto") {
			wantLTO = true
			break
		}
	}
	cc := "clang"
	if isCpp {
		cc = "clang++"
	}
	// When emitting ThinLTO bitcode for joint C+Go LLVM 22 LTO, prefer LLVM 22 clang
	// so the bitcode summary matches LLVM 22 directly with zero version upgrade overhead.
	if wantLTO && !isAsm {
		baseTool := "clang"
		if isCpp {
			baseTool = "clang++"
		}
		for _, cand := range []string{
			"/opt/homebrew/opt/llvm@22/bin/" + baseTool,
			"/usr/local/opt/llvm@22/bin/" + baseTool,
			"/usr/lib/llvm-22/bin/" + baseTool,
		} {
			if _, serr := os.Stat(cand); serr == nil {
				cc = cand
				break
			}
		}
	}

	seq := atomic.AddUint64(&nativeTmpSeq, 1)
	tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", objPath, os.Getpid(), seq)
	depPath := fmt.Sprintf("%s.%d.%d.tmp.d", objPath, os.Getpid(), seq)
	defer os.Remove(depPath)

	args := []string{"-c", "-ffunction-sections", "-fdata-sections"}
	for _, f := range req.Flags {
		if isAsm && strings.HasPrefix(f, "-flto") {
			continue
		}
		args = append(args, f)
	}
	args = append(args, "-MMD", "-MF", depPath, req.SourcePath, "-o", tmpObj)

	cmd := exec.Command(cc, args...)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(tmpObj)
		return "", false, fmt.Errorf("native: compile %s failed: %v\n%s", filepath.Base(req.SourcePath), err, string(out))
	}
	if err := os.Rename(tmpObj, objPath); err != nil {
		return "", false, err
	}

	if req.CacheDir != "" {
		if depBytes, derr := os.ReadFile(depPath); derr == nil {
			deps := ParseDepfile(string(depBytes))
			metaContent := buildDepMeta(deps)
			_ = os.WriteFile(filepath.Join(req.CacheDir, "tu_"+baseKey+".meta"), []byte(metaContent), 0o644)
		}
	}
	return objPath, false, nil
}

// ExpandFlags expands whitelisted $(...) command substitutions (e.g. pkg-config)
// and splits into compiler arguments.
func ExpandFlags(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if err := directive.ValidateCommandSubst(raw); err != nil {
		return nil, err
	}
	var out strings.Builder
	for i := 0; i < len(raw); i++ {
		if i+1 < len(raw) && raw[i] == '$' && raw[i+1] == '(' {
			end := strings.IndexByte(raw[i+2:], ')')
			if end < 0 {
				return nil, fmt.Errorf("native: unterminated $(...)")
			}
			cmdStr := strings.TrimSpace(raw[i+2 : i+2+end])
			parts := strings.Fields(cmdStr)
			res, err := exec.Command(parts[0], parts[1:]...).Output()
			if err != nil {
				return nil, fmt.Errorf("native: expand %q: %w", cmdStr, err)
			}
			out.WriteString(strings.TrimSpace(string(res)))
			i += 2 + end
			continue
		}
		out.WriteByte(raw[i])
	}
	return strings.Fields(out.String()), nil
}

// ParseDepfile parses a Makefile-style Clang -MMD -MF dependency file and
// returns the sorted list of prerequisite paths.
func ParseDepfile(content string) []string {
	// Join backslash-newline continuations.
	joined := strings.ReplaceAll(content, "\\\r\n", " ")
	joined = strings.ReplaceAll(joined, "\\\n", " ")
	idx := strings.IndexByte(joined, ':')
	if idx < 0 {
		return nil
	}
	rest := joined[idx+1:]
	var paths []string
	seen := make(map[string]bool)
	var cur strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '\\' && i+1 < len(rest) && rest[i+1] == ' ' {
			cur.WriteByte(' ')
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if cur.Len() > 0 {
				p := cur.String()
				if !seen[p] {
					seen[p] = true
					paths = append(paths, p)
				}
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		p := cur.String()
		if !seen[p] {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths
}

func computeBaseKey(srcPath string, srcBytes []byte, flags []string, targetFP string) string {
	h := sha256.New()
	fmt.Fprintf(h, "tu-v1\n%s\n%s\n%s\n", filepath.Base(srcPath), targetFP, strings.Join(flags, "\x00"))
	h.Write(srcBytes)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func buildDepMeta(deps []string) string {
	var b strings.Builder
	b.WriteString("v1\n")
	for _, p := range deps {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&b, "%x\t%s\n", sum[:8], p)
	}
	return b.String()
}

func validCachedMeta(metaPath, objPath string) bool {
	if _, err := os.Stat(objPath); err != nil {
		return false
	}
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 1 || lines[0] != "v1" {
		return false
	}
	for _, line := range lines[1:] {
		tab := strings.IndexByte(line, '\t')
		if tab <= 0 {
			return false
		}
		wantHex := line[:tab]
		path := line[tab+1:]
		raw, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:8]) != wantHex {
			return false
		}
	}
	return true
}
