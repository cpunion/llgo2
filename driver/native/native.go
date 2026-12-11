// Package native compiles per-TU C/C++/ObjC/Assembly companion sources
// (same-directory sibling native files and cgo-generated C files) with Clang -MMD -MF header depfile
// tracking and content-addressed .o caching.
package native

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	TargetOS   string   // Optional target GOOS (e.g. "linux", "darwin", "windows")
	TargetFP   string   // Target fingerprint for cache isolation
	CacheDir   string   // Optional persistent content-addressed cache dir
	TempDir    string   // Scratch directory if CacheDir is empty
}

var nativeTmpSeq uint64

func resolveCompiler(isCpp, isAsm, wantLTO bool) string {
	cc := "clang"
	if isCpp {
		cc = "clang++"
	}
	// Prefer LLVM 22 clang/clang++ when emitting ThinLTO bitcode or compiling C++
	// so bitcode summaries and libc++-22-dev headers/ABI match LLVM 22 directly.
	if (wantLTO || isCpp) && !isAsm {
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
	return cc
}

func isLinuxCompileTarget(req CompileRequest) bool {
	if req.TargetOS != "" {
		return req.TargetOS == "linux"
	}
	if strings.Contains(req.TargetFP, "linux") {
		return true
	}
	return (req.TargetFP == "" || req.TargetFP == "host") && runtime.GOOS == "linux"
}

func hasLinuxLibCXXHeaders(cc string) bool {
	candidates := []string{
		"/usr/lib/llvm-22/include/c++/v1",
		"/usr/include/c++/v1",
	}
	if filepath.IsAbs(cc) {
		candidates = append([]string{filepath.Join(filepath.Dir(filepath.Dir(cc)), "include", "c++", "v1")}, candidates...)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return true
		}
	}
	return false
}

func applyLinuxLibCXXFlag(flags []string, isCpp bool, ext string, isLinux, hasLibCXX bool) []string {
	if !isCpp || ext == ".mm" || !isLinux || !hasLibCXX {
		return flags
	}
	for _, f := range flags {
		if strings.HasPrefix(f, "-stdlib=") {
			return flags
		}
	}
	return append(append([]string(nil), flags...), "-stdlib=libc++")
}

// CompileUnit compiles a single C/C++ translation unit into a .o file, reusing
// a cached object file whenever the source, compiler flags, target, and every
// header listed in its Clang depfile (.d) remain byte-identical.
func CompileUnit(req CompileRequest) (objPath string, cacheHit bool, err error) {
	srcBytes, err := os.ReadFile(req.SourcePath)
	if err != nil {
		return "", false, fmt.Errorf("native: read %s: %w", req.SourcePath, err)
	}
	ext := strings.ToLower(filepath.Ext(req.SourcePath))
	isCpp := ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".mm"
	isAsm := ext == ".s" || ext == ".asm"

	wantLTO := false
	for _, f := range req.Flags {
		if strings.HasPrefix(f, "-flto") {
			wantLTO = true
			break
		}
	}
	cc := resolveCompiler(isCpp, isAsm, wantLTO)

	isLinuxTarget := isLinuxCompileTarget(req)
	effFlags := applyLinuxLibCXXFlag(req.Flags, isCpp, ext, isLinuxTarget, isLinuxTarget && hasLinuxLibCXXHeaders(cc))
	if isLinuxTarget && !isAsm {
		effFlags = append(append([]string(nil), effFlags...), "-fPIC")
	}

	baseKey := computeBaseKey(req.SourcePath, srcBytes, effFlags, req.TargetFP)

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

	seq := atomic.AddUint64(&nativeTmpSeq, 1)
	tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", objPath, os.Getpid(), seq)
	depPath := fmt.Sprintf("%s.%d.%d.tmp.d", objPath, os.Getpid(), seq)
	defer os.Remove(depPath)

	args := []string{"-c", "-ffunction-sections", "-fdata-sections"}
	for _, f := range effFlags {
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
		// On Windows, os.Rename fails when objPath already exists; remove and retry.
		_ = os.Remove(objPath)
		if err2 := os.Rename(tmpObj, objPath); err2 != nil {
			if _, stErr := os.Stat(objPath); stErr == nil {
				_ = os.Remove(tmpObj)
			} else {
				_ = os.Remove(tmpObj)
				return "", false, err2
			}
		}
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

// ExpandFlags expands semicolon-separated alternative flag expressions (trying each
// non-empty alternative in order and returning the first non-empty result),
// $VAR/${VAR} environment variables, and whitelisted $(...) command substitutions
// (e.g. pkg-config / llvm-config).
func ExpandFlags(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	segments := splitFlagAlternatives(raw)
	var lastErr error
	anyOK := false
	for _, seg := range segments {
		if strings.TrimSpace(seg) == "" {
			continue
		}
		flags, err := expandFlagSegment(seg)
		if err != nil {
			lastErr = err
			continue
		}
		anyOK = true
		if len(flags) > 0 {
			return flags, nil
		}
	}
	if anyOK {
		return nil, nil
	}
	return nil, lastErr
}

// NormalizeLinkFlags converts bare library tokens (e.g. "c++" or "/opt/foo/bar"
// ExpandLinkTokens expands shorthand linker tokens (e.g. `c++`) into "-l..." / "-L..." linker flags while
// preserving flags ("-..."), archives, objects, and existing library file paths.
func NormalizeLinkFlags(args []string) []string {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return args
	}
	first := args[0]
	switch strings.ToLower(filepath.Ext(first)) {
	case ".a", ".o", ".so", ".dylib", ".lib", ".dll", ".tbd":
		return args
	}
	if st, err := os.Stat(first); err == nil && !st.IsDir() {
		return args
	}
	dir, lib := filepath.Split(first)
	if lib == "" {
		return args
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, "-l"+lib)
	if dir = strings.TrimRight(dir, "/\\"); dir != "" {
		out = append(out, "-L"+dir)
	}
	out = append(out, args[1:]...)
	return out
}

func splitFlagAlternatives(raw string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(raw); i++ {
		if i+1 < len(raw) && raw[i] == '$' && raw[i+1] == '(' {
			depth++
			i++
			continue
		}
		if raw[i] == ')' && depth > 0 {
			depth--
			continue
		}
		if raw[i] == ';' && depth == 0 {
			parts = append(parts, raw[start:i])
			start = i + 1
		}
	}
	parts = append(parts, raw[start:])
	return parts
}

func isEnvIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isEnvIdentCont(c byte) bool {
	return isEnvIdentStart(c) || (c >= '0' && c <= '9')
}

func expandFlagSegment(raw string) ([]string, error) {
	if err := directive.ValidateCommandSubst(raw); err != nil {
		return nil, err
	}
	var out strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '$' || i+1 >= len(raw) {
			out.WriteByte(raw[i])
			continue
		}
		next := raw[i+1]
		if next == '(' {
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
		if next == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				return nil, fmt.Errorf("native: unterminated ${...}")
			}
			name := raw[i+2 : i+2+end]
			out.WriteString(os.Getenv(name))
			i += 2 + end
			continue
		}
		if isEnvIdentStart(next) {
			j := i + 2
			for j < len(raw) && isEnvIdentCont(raw[j]) {
				j++
			}
			out.WriteString(os.Getenv(raw[i+1 : j]))
			i = j - 1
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
