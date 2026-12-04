// Command syncgofront reproducibly syncs Go's official cmd/compile/internal/{syntax,types2}
// and internal/types/errors into llgo2's internal/gofront/ with minimal, auditable
// Go 1.20 host compatibility shims (zero LLGo semantic mutations).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const modPrefix = "github.com/xgo-dev/llgo2/internal/gofront"

func main() {
	goroot := flag.String("goroot", runtime.GOROOT(), "source GOROOT to sync from")
	dstRoot := flag.String("dst", "", "destination llgo2 repository root")
	flag.Parse()
	if *dstRoot == "" {
		wd, err := os.Getwd()
		if err != nil {
			fatal(err)
		}
		*dstRoot = wd
	}

	syncSpecs := []struct {
		srcRel string
		dstRel string
		skip   map[string]bool
	}{
		{
			srcRel: "src/internal/types/errors",
			dstRel: "internal/gofront/errors",
			skip:   map[string]bool{"generrordocs.go": true},
		},
		{
			srcRel: "src/cmd/compile/internal/syntax",
			dstRel: "internal/gofront/syntax",
			skip:   map[string]bool{"testing.go": true},
		},
		{
			srcRel: "src/cmd/compile/internal/types2",
			dstRel: "internal/gofront/types2",
			skip:   map[string]bool{"generate.go": true, "generate_test.go": true},
		},
	}

	for _, sp := range syncSpecs {
		srcDir := filepath.Join(*goroot, sp.srcRel)
		dstDir := filepath.Join(*dstRoot, sp.dstRel)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			fatal(err)
		}
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || sp.skip[name] {
				continue
			}
			data, err := os.ReadFile(filepath.Join(srcDir, name))
			if err != nil {
				fatal(err)
			}
			out := transform(sp.dstRel, name, string(data))
			if formatted, err := format.Source([]byte(out)); err == nil {
				out = string(formatted)
			}
			if err := os.WriteFile(filepath.Join(dstDir, name), []byte(out), fs.FileMode(0o644)); err != nil {
				fatal(err)
			}
		}
	}
	fmt.Println("syncgofront: synced syntax, types2, and errors from", *goroot)
}

func transform(pkgRel, name, src string) string {
	// Rewrite internal and Go 1.21+ helper imports to internal/gofront.
	replacements := [][2]string{
		{`"cmd/compile/internal/syntax"`, `"` + modPrefix + `/syntax"`},
		{`"internal/goversion"`, `"` + modPrefix + `/goversion"`},
		{`"internal/types/errors"`, `"` + modPrefix + `/errors"`},
		{`"cmp"`, `"` + modPrefix + `/go20compat/cmp"`},
		{`"slices"`, `"` + modPrefix + `/go20compat/slices"`},
		{`"go/version"`, `"` + modPrefix + `/go20compat/version"`},
		{`"go/build/constraint"`, `"` + modPrefix + `/go20compat/constraint"`},
		{`"iter"`, `"` + modPrefix + `/go20compat/iter"`},
		{"//go:generate ", "// syncgofront disabled go:generate: "},
	}
	for _, r := range replacements {
		src = strings.ReplaceAll(src, r[0], r[1])
	}

	// Minimal Go 1.20 backport transforms for Go 1.21+ builtins / range-over-func in types2.
	if pkgRel == "internal/gofront/types2" {
		src = backportTypes2(name, src)
	}
	if pkgRel == "internal/gofront/syntax" {
		src = backportSyntax(name, src)
	}

	var buf bytes.Buffer
	buf.WriteString("// Code synced by cmd/chore/syncgofront from official Go GOROOT. DO NOT EDIT.\n\n")
	buf.WriteString(src)
	return buf.String()
}

func backportSyntax(name, src string) string {
	// Single-pass directive forwarding: extend syntax scanner/parser to pass
	// //llgo:*, // llgo:*, //llgointernal:*, and //export directly to PragmaHandler
	// without any second-pass comment scanning.
	if name == "scanner.go" {
		src = strings.ReplaceAll(src,
			`	// are we saving directives? or is this definitely not a directive?
	if s.mode&directives == 0 || (s.ch != 'g' && s.ch != 'l') {
		s.stop()
		s.skipLine()
		return
	}

	// recognize go: or line directives
	prefix := "go:"
	if s.ch == 'l' {
		prefix = "line "
	}
	for _, m := range prefix {
		if s.ch != m {
			s.stop()
			s.skipLine()
			return
		}
		s.nextch()
	}

	// directive text
	s.skipLine()
	s.comment(string(s.segment()))`,
			`	// are we saving directives? or is this definitely not a directive?
	if s.mode&directives == 0 || (s.ch != 'g' && s.ch != 'l' && s.ch != 'e' && s.ch != ' ') {
		s.stop()
		s.skipLine()
		return
	}

	// recognize go:, line, llgo:, llgointernal:, " llgo:", and export directives in one pass
	s.skipLine()
	seg := string(s.segment())
	hasPrefix := func(str, pfx string) bool {
		return len(str) >= len(pfx) && str[:len(pfx)] == pfx
	}
	if hasPrefix(seg, "//go:") ||
		hasPrefix(seg, "//line ") ||
		hasPrefix(seg, "//llgo:") ||
		hasPrefix(seg, "// llgo:") ||
		hasPrefix(seg, "//llgointernal:") ||
		hasPrefix(seg, "//export ") ||
		hasPrefix(seg, "//export\t") {
		s.comment(seg)
	}`)
	}
	if name == "parser.go" {
		src = strings.ReplaceAll(src,
			`			// go: directive (but be conservative and test)
			if strings.HasPrefix(text, "go:") {`,
			`			// go: / llgo: / llgointernal: / export directives (single-pass PragmaHandler)
			if strings.HasPrefix(text, "go:") ||
				strings.HasPrefix(text, "llgo:") ||
				strings.HasPrefix(text, " llgo:") ||
				strings.HasPrefix(text, "llgointernal:") ||
				strings.HasPrefix(text, "export ") ||
				strings.HasPrefix(text, "export\t") {`)
	}
	// Replace any Go 1.21+ min/max builtin calls if present.
	src = strings.ReplaceAll(src, "min(", "go20Min(")
	src = strings.ReplaceAll(src, "max(", "go20Max(")
	// Avoid renaming method/identifier endings like "admin(".
	src = strings.ReplaceAll(src, "adgo20Min(", "admin(")
	return src
}

func backportTypes2(name, src string) string {
	// Backport Go 1.21+ builtins/stdlib helpers where used in types2.
	if name == "format.go" {
		src = strings.ReplaceAll(src, "max(5-w, 0)", "go20MaxInt(5-w, 0)")
	}
	if name == "check.go" {
		src = strings.ReplaceAll(src, "clear(", "go20ClearMap(")
	}
	if name == "builtins.go" || name == "const.go" || name == "index.go" {
		src = strings.ReplaceAll(src, "constant.StringLen(", "go20ConstantStringLen(")
	}
	if name == "named.go" {
		src = strings.ReplaceAll(src, "atomic.OrUint32(", "go20AtomicOrUint32(")
	}
	// Backport the 6 Go 1.23 range-over-func typeset(...) loops using typesetPairs slice.
	switch name {
	case "under.go":
		src = strings.ReplaceAll(src, `import "`+modPrefix+`/go20compat/iter"`+"\n", "")
		src = strings.ReplaceAll(src,
			`func typeset(t Type) iter.Seq2[Type, Type] {
	return func(yield func(t, u Type) bool) {
		all(t, yield)
	}
}`,
			`type typesetPair struct {
	t, u Type
}

func typesetPairs(t Type) []typesetPair {
	var out []typesetPair
	all(t, func(t, u Type) bool {
		out = append(out, typesetPair{t, u})
		return true
	})
	return out
}`)
		src = strings.ReplaceAll(src,
			`	for t, u := range typeset(t) {`,
			`	for _, _tp := range typesetPairs(t) {
		t, u := _tp.t, _tp.u`)
	case "signature.go":
		src = strings.ReplaceAll(src,
			`		for t := range typeset(last) {`,
			`		for _, _tp := range typesetPairs(last) {
			t := _tp.t`)
	case "index.go":
		src = strings.ReplaceAll(src,
			`	for t, u := range typeset(x.typ()) {`,
			`	for _, _tp := range typesetPairs(x.typ()) {
		t, u := _tp.t, _tp.u`)
	case "builtins.go":
		src = strings.ReplaceAll(src,
			`				for _, u := range typeset(y.typ()) {`,
			`				for _, _tp := range typesetPairs(y.typ()) {
					u := _tp.u`)
		src = strings.ReplaceAll(src,
			`			for _, u := range typeset(y.typ()) {`,
			`			for _, _tp := range typesetPairs(y.typ()) {
				u := _tp.u`)
		src = strings.ReplaceAll(src,
			`	for _, u := range typeset(x.typ()) {`,
			`	for _, _tp := range typesetPairs(x.typ()) {
		u := _tp.u`)
	}
	return src
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "syncgofront:", err)
	os.Exit(1)
}
