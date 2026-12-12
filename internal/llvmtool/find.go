// Package llvmtool provides a single canonical discovery helper for LLVM 22
// toolchain binaries (clang, ld.lld, wasm-ld, llvm-ar, etc.) shared across
// driver/link, driver/native, and backend/tier0.
package llvmtool

import (
	"fmt"
	"os"
	"os/exec"
)

// FindClang locates a clang binary, preferring LLVM 22 installations before
// falling back to PATH.
func FindClang() string {
	candidates := []string{
		"/opt/homebrew/opt/llvm@22/bin/clang",
		"/usr/local/opt/llvm@22/bin/clang",
		"/usr/lib/llvm-22/bin/clang",
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	for _, name := range []string{"clang-22", "clang"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return "clang"
}

// FindTool locates an LLVM/LLD tool binary (e.g. "ld.lld", "wasm-ld", "llvm-ar",
// "clang++") across standard Homebrew / Debian LLVM 22 prefixes and PATH.
func FindTool(name string) (string, error) {
	candidates := []string{
		"/opt/homebrew/opt/lld@22/bin/" + name,
		"/opt/homebrew/opt/llvm@22/bin/" + name,
		"/opt/homebrew/bin/" + name,
		"/usr/local/opt/llvm@22/bin/" + name,
		"/usr/lib/llvm-22/bin/" + name,
		"/usr/bin/" + name + "-22",
		"/usr/bin/" + name,
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	if p, err := exec.LookPath(name + "-22"); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}
