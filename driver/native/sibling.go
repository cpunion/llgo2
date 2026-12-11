package native

import (
	"go/build/constraint"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/target"
)

// IsNativeSourceExt reports whether ext (including leading dot) is a sibling
// native source file auto-compiled in any Go package directory.
// Lowercase ".s" is intentionally excluded because it is Go Plan 9 assembly.
func IsNativeSourceExt(ext string) bool {
	if ext == ".S" {
		return true
	}
	switch strings.ToLower(ext) {
	case ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".asm":
		return true
	}
	return false
}

// IsNativeHeaderExt reports whether ext is a C/C++/ObjC header file whose
// contents should participate in package ActionID cache digests.
func IsNativeHeaderExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".h", ".hh", ".hpp", ".hxx":
		return true
	}
	return false
}

// IsCXXSourcePath reports whether path is a C++ / Objective-C++ source file.
func IsCXXSourcePath(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".cpp", ".cc", ".cxx", ".mm":
		return true
	}
	return false
}

// DiscoverSiblingFiles returns the sorted list of target-matching native source
// files (.c/.cc/.cpp/.cxx/.m/.mm/.S/.asm) in pkgDir. Files starting with "." or
// "_", ending with "_test.*", or excluded by *_GOOS / *_GOARCH / *_GOOS_GOARCH
// suffixes or //go:build / // +build comments are skipped.
func DiscoverSiblingFiles(pkgDir string, spec *target.Spec) []string {
	if pkgDir == "" || strings.HasPrefix(pkgDir, "<") {
		return nil
	}
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		if !IsNativeSourceExt(filepath.Ext(name)) {
			continue
		}
		full := filepath.Join(pkgDir, name)
		if !MatchSiblingFile(name, full, spec) {
			continue
		}
		out = append(out, full)
	}
	sort.Strings(out)
	return out
}

// MatchSiblingFile applies Go's *_GOOS / *_GOARCH / *_GOOS_GOARCH filename
// suffix rules and leading //go:build / // +build constraint comments to a
// sibling native source file.
func MatchSiblingFile(name, fullPath string, spec *target.Spec) bool {
	goos, goarch := "", ""
	if spec != nil {
		goos, goarch = spec.GOOS, spec.GOARCH
	}
	base := strings.TrimSuffix(name, filepath.Ext(name))
	if strings.HasSuffix(base, "_test") {
		return false
	}
	// Check Go's _GOOS, _GOARCH, _GOOS_GOARCH filename suffix conventions.
	parts := strings.Split(base, "_")
	if len(parts) >= 2 && goos != "" && goarch != "" {
		knownOS := map[string]bool{
			"darwin": true, "linux": true, "windows": true, "freebsd": true,
			"netbsd": true, "openbsd": true, "dragonfly": true, "solaris": true,
			"plan9": true, "aix": true, "android": true, "ios": true, "js": true, "wasip1": true,
		}
		knownArch := map[string]bool{
			"amd64": true, "arm64": true, "386": true, "arm": true, "riscv64": true,
			"ppc64": true, "ppc64le": true, "s390x": true, "mips": true, "mips64": true,
			"loong64": true, "wasm": true,
		}
		last := parts[len(parts)-1]
		prev := ""
		if len(parts) >= 3 {
			prev = parts[len(parts)-2]
		}
		if knownArch[last] {
			if last != goarch {
				return false
			}
			if prev != "" && knownOS[prev] && prev != goos {
				return false
			}
		} else if knownOS[last] {
			if last != goos {
				return false
			}
		}
	}
	// Check optional //go:build or // +build constraints in leading comment lines.
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return true
	}
	tags := map[string]bool{"cgo": true, "gc": true, "llgo2": true}
	if goos != "" {
		tags[goos] = true
		if goos == "darwin" || goos == "linux" || goos == "freebsd" || goos == "netbsd" || goos == "openbsd" || goos == "dragonfly" || goos == "solaris" || goos == "android" || goos == "ios" || goos == "aix" {
			tags["unix"] = true
		}
	}
	if goarch != "" {
		tags[goarch] = true
	}
	if spec != nil {
		for _, bt := range spec.BuildTags {
			tags[bt] = true
		}
	}
	var goBuildExpr constraint.Expr
	var plusBuildExprs []constraint.Expr
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "//") {
			if constraint.IsGoBuild(t) {
				if ex, err := constraint.Parse(t); err == nil {
					goBuildExpr = ex
				}
			} else if constraint.IsPlusBuild(t) {
				if ex, err := constraint.Parse(t); err == nil {
					plusBuildExprs = append(plusBuildExprs, ex)
				}
			}
			continue
		}
		if strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
			continue
		}
		break
	}
	if goBuildExpr != nil {
		return goBuildExpr.Eval(func(tag string) bool { return tags[tag] })
	}
	for _, ex := range plusBuildExprs {
		if !ex.Eval(func(tag string) bool { return tags[tag] }) {
			return false
		}
	}
	return true
}
