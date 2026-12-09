// Package directive implements strict single-pass parsing and semantic
// validation for all Go and LLGo source directives, linkname namespaces,
// LLGoPackage/LLGoFiles metadata, and built-in compiler/LLVM intrinsic tables.
//
// It has zero dependency on go/ast, syntax, or types2 so that syntax.Parse's
// PragmaHandler can invoke it inline during the single lexical/parse pass.
package directive

import (
	"fmt"
	"strconv"
	"strings"
)

func parseEmbedPatterns(args string) []string {
	var out []string
	i := 0
	for i < len(args) {
		for i < len(args) && (args[i] == ' ' || args[i] == '\t') {
			i++
		}
		if i >= len(args) {
			break
		}
		c := args[i]
		if c == '"' || c == '`' {
			start := i
			i++
			for i < len(args) {
				if c == '"' && args[i] == '\\' && i+1 < len(args) {
					i += 2
					continue
				}
				if args[i] == c {
					i++
					break
				}
				i++
			}
			tok := args[start:i]
			if unq, err := strconv.Unquote(tok); err == nil {
				out = append(out, unq)
			} else {
				out = append(out, strings.Trim(tok, "\"`"))
			}
		} else {
			start := i
			for i < len(args) && args[i] != ' ' && args[i] != '\t' {
				i++
			}
			out = append(out, args[start:i])
		}
	}
	return out
}

// Kind identifies a parsed directive kind.
type Kind uint16

const (
	KindUnknown Kind = iota
	// Standard Go directives.
	KindGoLinkname
	KindGoNoInline
	KindGoNoSplit
	KindGoNoEscape
	KindGoUintptrEscapes
	KindGoUintptrKeepAlive
	KindGoNoInterface
	KindGoEmbed
	KindGoWasmImport
	KindGoWasmExport
	KindGoBuild
	KindGoCgo

	// LLGo extension directives.
	KindLLGoLink
	KindLLGoCdecl
	KindLLGoStdcall
	KindLLGoTypeLegacy // //llgo:type C or //llgo:type stdcall (deprecated)
	KindLLGoNonBlocking
	KindLLGoExport
	KindLLGoEnv
	KindLLGoSkip
	KindLLGoSkipAll

	// LLGo runtime internal directives.
	KindLLGoInternalTLS
	KindLLGoInternalGLS

	// Export directive.
	KindExport
)

// CallConv identifies a native calling convention declared via //llgo:cdecl,
// //llgo:stdcall, or legacy //llgo:type C / //llgo:type stdcall.
type CallConv uint8

const (
	CallConvGo CallConv = iota
	CallConvC
	CallConvStdcall
)

func (c CallConv) String() string {
	switch c {
	case CallConvC:
		return "C"
	case CallConvStdcall:
		return "stdcall"
	default:
		return "go"
	}
}

// Locality identifies thread-local or goroutine-local package variable storage.
type Locality uint8

const (
	LocalityNone Locality = iota
	LocalityThread
	LocalityGoroutine
)

func (l Locality) String() string {
	switch l {
	case LocalityThread:
		return "tls"
	case LocalityGoroutine:
		return "gls"
	default:
		return ""
	}
}

// LinkNamespace classifies a //go:linkname or //llgo:link target prefix.
type LinkNamespace uint8

const (
	LinkGo LinkNamespace = iota
	LinkC
	LinkStdcall
	LinkPy
	LinkLLGo
	LinkLLVM
	LinkWasmImport
)

func (n LinkNamespace) String() string {
	switch n {
	case LinkC:
		return "C"
	case LinkStdcall:
		return "stdcall"
	case LinkPy:
		return "py"
	case LinkLLGo:
		return "llgo"
	case LinkLLVM:
		return "llvm"
	case LinkWasmImport:
		return "wasmimport"
	default:
		return "go"
	}
}

// ParseLinkTarget splits a link target into its namespace and symbol name.
// For LinkLLVM, the full "llvm.*" name is preserved.
func ParseLinkTarget(target string) (LinkNamespace, string) {
	switch {
	case strings.HasPrefix(target, "C."):
		return LinkC, target[len("C."):]
	case strings.HasPrefix(target, "stdcall."):
		return LinkStdcall, target[len("stdcall."):]
	case strings.HasPrefix(target, "py."):
		return LinkPy, target[len("py."):]
	case strings.HasPrefix(target, "llgo."):
		return LinkLLGo, target[len("llgo."):]
	case strings.HasPrefix(target, "llvm."):
		return LinkLLVM, target
	default:
		return LinkGo, target
	}
}

// RawDirective is the single-pass parsed representation of one comment line.
type RawDirective struct {
	Kind    Kind
	Name    string // Normalized name: "go:linkname", "llgo:cdecl", "llgointernal:tls", "export"
	Args    string
	Raw     string
	Line    uint32
	Col     uint32
	Warning string // Optional deprecation warning (e.g. //llgo:type C -> //llgo:cdecl)
}

// ParseLine parses a single comment line (starting with "//") into a typed
// RawDirective. Returns (dir, true, nil) for recognized directives,
// (_, false, nil) for ordinary comments, and (_, true, err) for malformed or
// explicitly rejected legacy directives.
func ParseLine(raw string, line, col uint32) (RawDirective, bool, error) {
	var namespace, body string
	switch {
	case strings.HasPrefix(raw, "//go:"):
		namespace, body = "go:", raw[len("//go:"):]
	case strings.HasPrefix(raw, "//llgointernal:"):
		namespace, body = "llgointernal:", raw[len("//llgointernal:"):]
	case strings.HasPrefix(raw, "//llgo:"):
		namespace, body = "llgo:", raw[len("//llgo:"):]
	case strings.HasPrefix(raw, "// llgo:"):
		namespace, body = "llgo:", raw[len("// llgo:"):]
	case strings.HasPrefix(raw, "//export ") || strings.HasPrefix(raw, "//export\t"):
		args := strings.TrimSpace(raw[len("//export"):])
		if args == "" {
			return RawDirective{}, false, nil
		}
		return RawDirective{
			Kind: KindExport,
			Name: "export",
			Args: args,
			Raw:  raw,
			Line: line,
			Col:  col,
		}, true, nil
	default:
		return RawDirective{}, false, nil
	}

	body = strings.TrimSpace(body)
	if body == "" {
		return RawDirective{}, false, nil
	}
	name, args := body, ""
	if idx := strings.IndexAny(body, " \t"); idx >= 0 {
		name, args = body[:idx], strings.TrimSpace(body[idx+1:])
	}
	fullName := namespace + name
	// Go compiler flag directives (//go:noinline, //go:nosplit, etc.) ignore trailing
	// comments like `//go:noinline // ERROR ...`.
	if strings.HasPrefix(args, "//") {
		args = ""
	}
	d := RawDirective{
		Name: fullName,
		Args: args,
		Raw:  raw,
		Line: line,
		Col:  col,
	}

	switch fullName {
	case "go:linkname", "go:linknamestd":
		d.Kind = KindGoLinkname
	case "go:noinline":
		if args != "" {
			return d, true, fmt.Errorf("//go:noinline does not accept arguments")
		}
		d.Kind = KindGoNoInline
	case "go:nosplit":
		if args != "" {
			return d, true, fmt.Errorf("//go:nosplit does not accept arguments")
		}
		d.Kind = KindGoNoSplit
	case "go:noescape":
		if args != "" {
			return d, true, fmt.Errorf("//go:noescape does not accept arguments")
		}
		d.Kind = KindGoNoEscape
	case "go:uintptrescapes":
		if args != "" {
			return d, true, fmt.Errorf("//go:uintptrescapes does not accept arguments")
		}
		d.Kind = KindGoUintptrEscapes
	case "go:uintptrkeepalive":
		if args != "" {
			return d, true, fmt.Errorf("//go:uintptrkeepalive does not accept arguments")
		}
		d.Kind = KindGoUintptrKeepAlive
	case "go:nointerface":
		if args != "" {
			return d, true, fmt.Errorf("//go:nointerface does not accept arguments")
		}
		d.Kind = KindGoNoInterface
	case "go:embed":
		d.Kind = KindGoEmbed
	case "go:wasmimport":
		d.Kind = KindGoWasmImport
	case "go:wasmexport":
		d.Kind = KindGoWasmExport
	case "go:build":
		d.Kind = KindGoBuild
	case "llgo:link":
		d.Kind = KindLLGoLink
	case "llgo:cdecl":
		if args != "" {
			return d, true, fmt.Errorf("//llgo:cdecl does not accept arguments")
		}
		d.Kind = KindLLGoCdecl
	case "llgo:stdcall":
		if args != "" {
			return d, true, fmt.Errorf("//llgo:stdcall does not accept arguments")
		}
		d.Kind = KindLLGoStdcall
	case "llgo:type":
		switch args {
		case "C":
			d.Kind = KindLLGoTypeLegacy
			d.Warning = "//llgo:type C is deprecated; use //llgo:cdecl"
		case "stdcall":
			d.Kind = KindLLGoTypeLegacy
			d.Warning = "//llgo:type stdcall is deprecated; use //llgo:stdcall"
		default:
			d.Kind = KindUnknown
		}
	case "llgo:nonblocking":
		if args != "" {
			return d, true, fmt.Errorf("//llgo:nonblocking does not accept arguments")
		}
		d.Kind = KindLLGoNonBlocking
	case "llgo:export":
		d.Kind = KindLLGoExport
	case "llgo:env":
		d.Kind = KindLLGoEnv
	case "llgo:skip":
		d.Kind = KindLLGoSkip
	case "llgo:skipall":
		d.Kind = KindLLGoSkipAll
	case "llgointernal:tls":
		if args != "" {
			return d, true, fmt.Errorf("//llgointernal:tls does not accept arguments")
		}
		d.Kind = KindLLGoInternalTLS
	case "llgointernal:gls":
		if args != "" {
			return d, true, fmt.Errorf("//llgointernal:gls does not accept arguments")
		}
		d.Kind = KindLLGoInternalGLS
	case "llgo:threadlocal":
		return d, true, fmt.Errorf("//llgo:threadlocal is not supported; use //llgointernal:tls")
	case "llgo:goroutinelocal":
		return d, true, fmt.Errorf("//llgo:goroutinelocal is not supported; use //llgointernal:gls")
	default:
		if strings.HasPrefix(fullName, "go:cgo_") {
			d.Kind = KindGoCgo
		} else {
			d.Kind = KindUnknown
		}
	}
	return d, true, nil
}

// ParseLinknameArgs splits "<local> [target]" from a linkname/llgo:link argument string.
func ParseLinknameArgs(args string) (local, target string) {
	fields := strings.Fields(args)
	if len(fields) != 0 {
		local = fields[0]
		target = strings.Join(fields[1:], " ")
	}
	return
}

// LinkSpec describes one validated //go:linkname or //llgo:link entry.
type LinkSpec struct {
	Directive string // "go:linkname" or "llgo:link"
	Local     string
	Target    string
	Namespace LinkNamespace
	Symbol    string
	Line      uint32
	Col       uint32
}

// WasmImport describes a //go:wasmimport <module> <name> directive.
type WasmImport struct {
	Module string
	Name   string
	Line   uint32
	Col    uint32
}

// Pragma is the typed pragma object attached directly to a syntax AST node
// during single-pass parsing (implements syntax.Pragma via empty interface).
type Pragma struct {
	CallConv      CallConv
	CallConvName  string
	Locality      Locality
	Links         []LinkSpec
	WasmImport    *WasmImport
	WasmImportErr error
	WasmExport    string
	Export        string
	EmbedPatterns []string
	SkipAll       bool
	SkipNames     []string
	NoInline      bool
	NoSplit       bool
	NoEscape      bool
	UintptrEscape bool
	NoInterface   bool
	NonBlocking   bool
	ClosureEnv    bool
	Warnings      []string
	Errors        []error
}

// Apply merges a single-pass parsed directive into p.
func (p *Pragma) Apply(d RawDirective, parseErr error) {
	if parseErr != nil {
		p.Errors = append(p.Errors, parseErr)
		return
	}
	if d.Warning != "" {
		p.Warnings = append(p.Warnings, d.Warning)
	}
	switch d.Kind {
	case KindGoNoInline:
		p.NoInline = true
	case KindGoNoSplit:
		p.NoSplit = true
	case KindGoNoEscape:
		p.NoEscape = true
	case KindGoUintptrEscapes, KindGoUintptrKeepAlive:
		p.UintptrEscape = true
	case KindGoNoInterface:
		p.NoInterface = true
	case KindLLGoNonBlocking:
		p.NonBlocking = true
	case KindLLGoEnv:
		p.ClosureEnv = true
	case KindLLGoSkipAll:
		p.SkipAll = true
	case KindLLGoSkip:
		p.SkipNames = append(p.SkipNames, strings.Fields(d.Args)...)
	case KindGoEmbed:
		p.EmbedPatterns = append(p.EmbedPatterns, parseEmbedPatterns(d.Args)...)
	case KindExport:
		p.Export = d.Args
	case KindGoWasmExport, KindLLGoExport:
		if fields := strings.Fields(d.Args); len(fields) > 0 {
			p.WasmExport = fields[0]
		}
	case KindGoWasmImport:
		fields := strings.Fields(d.Args)
		if len(fields) != 2 {
			p.WasmImport = nil
			p.WasmImportErr = fmt.Errorf("//go:wasmimport expects 2 arguments (module name), got %d", len(fields))
		} else {
			p.WasmImport = &WasmImport{Module: fields[0], Name: fields[1], Line: d.Line, Col: d.Col}
			p.WasmImportErr = nil
		}
	case KindGoLinkname, KindLLGoLink:
		local, tgt := ParseLinknameArgs(d.Args)
		ns, sym := ParseLinkTarget(tgt)
		p.Links = append(p.Links, LinkSpec{
			Directive: d.Name,
			Local:     local,
			Target:    tgt,
			Namespace: ns,
			Symbol:    sym,
			Line:      d.Line,
			Col:       d.Col,
		})
	case KindLLGoCdecl:
		p.setCallConv(CallConvC, "//llgo:cdecl")
	case KindLLGoStdcall:
		p.setCallConv(CallConvStdcall, "//llgo:stdcall")
	case KindLLGoTypeLegacy:
		if d.Args == "C" {
			p.setCallConv(CallConvC, "//llgo:type C")
		} else if d.Args == "stdcall" {
			p.setCallConv(CallConvStdcall, "//llgo:type stdcall")
		}
	case KindLLGoInternalTLS:
		p.setLocality(LocalityThread)
	case KindLLGoInternalGLS:
		p.setLocality(LocalityGoroutine)
	}
}

func (p *Pragma) setCallConv(cc CallConv, name string) {
	if p.CallConv != CallConvGo {
		p.Errors = append(p.Errors, fmt.Errorf("conflicting calling-convention directives on one type: %s and %s", p.CallConvName, name))
		return
	}
	p.CallConv = cc
	p.CallConvName = name
}

func (p *Pragma) setLocality(loc Locality) {
	if p.Locality != LocalityNone && p.Locality != loc {
		p.Errors = append(p.Errors, fmt.Errorf("//llgointernal:tls and //llgointernal:gls cannot apply to the same variable declaration"))
		return
	}
	p.Locality = loc
}

// PackageKind classifies a package's LLGoPackage declaration.
type PackageKind uint8

const (
	PkgNormal PackageKind = iota
	PkgLLGo
	PkgPyModule
	PkgNoInit
	PkgDeclOnly
	PkgLinkIR
	PkgLinkExtern
)

// ParsePackageKind classifies the string value of a package's LLGoPackage constant.
func ParsePackageKind(v string) (PackageKind, string) {
	switch v {
	case "link":
		return PkgLinkIR, ""
	case "decl":
		return PkgDeclOnly, ""
	case "noinit":
		return PkgNoInit, ""
	default:
		if strings.HasPrefix(v, "link:") {
			return PkgLinkExtern, strings.TrimSpace(v[5:])
		}
		if strings.HasPrefix(v, "py.") {
			return PkgPyModule, v[3:]
		}
		if strings.HasPrefix(v, "decl:") {
			return PkgDeclOnly, strings.TrimSpace(v[5:])
		}
	}
	return PkgLLGo, ""
}

// FilesSpec represents a parsed package-level LLGoFiles constant:
// "[<cflags>:]file1[;file2;...]".
type FilesSpec struct {
	CFlags string
	Files  []string
}

// ParseLLGoFiles parses an LLGoFiles constant value and validates that any
// $(...) command substitution uses only whitelisted build tools (pkg-config,
// llvm-config).
func ParseLLGoFiles(raw string) (FilesSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return FilesSpec{}, fmt.Errorf("LLGoFiles must not be empty")
	}
	var cflags, filePart string
	if idx := findCFlagsColon(raw); idx >= 0 {
		cflags = strings.TrimSpace(raw[:idx])
		filePart = strings.TrimSpace(raw[idx+1:])
	} else {
		filePart = raw
	}
	if err := ValidateCommandSubst(cflags); err != nil {
		return FilesSpec{}, err
	}
	parts := strings.Split(filePart, ";")
	files := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			files = append(files, p)
		}
	}
	if len(files) == 0 {
		return FilesSpec{}, fmt.Errorf("LLGoFiles specifies no native source files")
	}
	return FilesSpec{CFlags: cflags, Files: files}, nil
}

// findCFlagsColon finds the top-level ':' separating cflags from the file list,
// ignoring colons nested inside $(...).
func findCFlagsColon(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '(' {
			depth++
			i++
			continue
		}
		if s[i] == ')' && depth > 0 {
			depth--
			continue
		}
		if s[i] == ':' && depth == 0 {
			return i
		}
	}
	return -1
}

// ValidateCommandSubst ensures every $(...) invocation in flags uses only
// whitelisted metadata tools (pkg-config or llvm-config).
func ValidateCommandSubst(flags string) error {
	for i := 0; i < len(flags); i++ {
		if flags[i] == '`' {
			return fmt.Errorf("backtick command substitution is not allowed in flags")
		}
		if i+1 < len(flags) && flags[i] == '$' && flags[i+1] == '(' {
			start := i + 2
			depth := 1
			j := start
			for j < len(flags) && depth > 0 {
				if j+1 < len(flags) && flags[j] == '$' && flags[j+1] == '(' {
					depth++
					j += 2
					continue
				}
				if flags[j] == ')' {
					depth--
					if depth == 0 {
						break
					}
				}
				j++
			}
			if depth != 0 {
				return fmt.Errorf("unterminated $(...) in flags")
			}
			inner := strings.TrimSpace(flags[start:j])
			fields := strings.Fields(inner)
			if len(fields) == 0 {
				return fmt.Errorf("empty $() command substitution in flags")
			}
			switch fields[0] {
			case "pkg-config", "llvm-config":
			default:
				return fmt.Errorf("disallowed command %q in $(...); only pkg-config and llvm-config are allowed", fields[0])
			}
			i = j
		}
	}
	return nil
}
