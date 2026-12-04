// Command syncplan9asm reproducibly syncs the pure-Go Plan 9 assembly parser and
// LLVM IR (.ll) translator from github.com/xgo-dev/plan9asm into llgo2's
// internal/plan9asm/ package with zero external dependencies (excluding the 4
// github.com/xgo-dev/llvm wrapper files).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var skipFiles = map[string]bool{
	"go_translate.go":            true,
	"native_module.go":           true,
	"translate_module.go":        true,
	"translate_module_direct.go": true,
}

func main() {
	srcDir := flag.String("src", "", "source directory containing github.com/xgo-dev/plan9asm")
	dstRoot := flag.String("dst", "", "destination llgo2 repository root")
	flag.Parse()

	if *srcDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fatal(err)
		}
		matches, _ := filepath.Glob(filepath.Join(home, "go/pkg/mod/github.com/xgo-dev/plan9asm@*"))
		if len(matches) == 0 {
			fatal(fmt.Errorf("plan9asm source directory not found; pass -src"))
		}
		*srcDir = matches[len(matches)-1]
	}
	if *dstRoot == "" {
		wd, err := os.Getwd()
		if err != nil {
			fatal(err)
		}
		*dstRoot = wd
	}

	dstDir := filepath.Join(*dstRoot, "internal", "plan9asm")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		fatal(err)
	}

	entries, err := os.ReadDir(*srcDir)
	if err != nil {
		fatal(err)
	}

	copied := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || skipFiles[name] {
			continue
		}
		data, err := os.ReadFile(filepath.Join(*srcDir, name))
		if err != nil {
			fatal(err)
		}
		if bytes.Contains(data, []byte(`"github.com/xgo-dev/llvm"`)) {
			fatal(fmt.Errorf("%s unexpectedly imports github.com/xgo-dev/llvm", name))
		}
		if name == "translate.go" {
			oldTranslate := []byte(`func Translate(file *File, opt Options) (string, error) {
	mod, err := TranslateModule(file, opt)
	if err != nil {
		return "", err
	}
	defer mod.Dispose()
	return mod.String(), nil
}`)
			newTranslate := []byte(`func Translate(file *File, opt Options) (string, error) {
	return translateIRText(file, opt)
}`)
			if !bytes.Contains(data, oldTranslate) {
				fatal(fmt.Errorf("translate.go: expected Translate wrapper not found"))
			}
			data = bytes.Replace(data, oldTranslate, newTranslate, 1)
		}
		var out bytes.Buffer
		out.WriteString("// Code synced by cmd/chore/syncplan9asm from github.com/xgo-dev/plan9asm. DO NOT EDIT.\n\n")
		out.Write(data)
		if err := os.WriteFile(filepath.Join(dstDir, name), out.Bytes(), fs.FileMode(0o644)); err != nil {
			fatal(err)
		}
		copied++
	}

	// Copy LICENSE for proper attribution.
	if lic, err := os.ReadFile(filepath.Join(*srcDir, "LICENSE")); err == nil {
		_ = os.WriteFile(filepath.Join(dstDir, "LICENSE"), lic, fs.FileMode(0o644))
	}

	fmt.Printf("syncplan9asm: synced %d pure-Go files from %s into %s\n", copied, *srcDir, dstDir)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "syncplan9asm: %v\n", err)
	os.Exit(1)
}
