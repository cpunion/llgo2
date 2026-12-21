package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
	"github.com/xgo-dev/llgo2/mir/coro"
)

// pkgStringOverride describes a resolved package-level string global override
// injected by -ldflags -X or -ldflags -k (GOEXPERIMENT=fieldtrack).
type pkgStringOverride struct {
	Sym   string
	SymID hir.StrID
	Type  hir.TypeID
	Value string
}

// unitBuildExtra carries optional per-package build instrumentation flags
// (zero-valued on normal builds with zero overhead).
type unitBuildExtra struct {
	stringOverrides            []pkgStringOverride
	maySuspendExt              *coro.ExternalMaySuspend
	disableExportedIfaceEscape bool
	hasCCallback               bool
}

// LDFlagsSpec holds parsed Go -ldflags options supported by llgo2.
type LDFlagsSpec struct {
	StringOverrides map[string]string
	FieldTrackSym   string
	StripSym        bool
	StripDebug      bool
	ExtLD           string
	ExtLDFlags      []string
}

// GCFlagsSpec holds parsed Go -gcflags options supported by llgo2.
type GCFlagsSpec struct {
	Lang             string
	DisableOpt       bool // -N
	DisableInline    bool // -l
	EscapeDiagLevel  int  // -m (repeatable)
	FloatToUint32Sat bool // -d=converthash=qy
}

func stripAllPatternPrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	// Check for Go package pattern prefix like `all=...` or `pkg=...` before first flag.
	if !strings.HasPrefix(s, "-") {
		if eq := strings.IndexByte(s, '='); eq > 0 {
			pat := strings.TrimSpace(s[:eq])
			if pat != "all" && pat != "." && pat != "./..." {
				return "", fmt.Errorf("per-package flag pattern %q is not supported; use unpatterned or all=", pat)
			}
			s = strings.TrimSpace(s[eq+1:])
		}
	}
	return s, nil
}

// ParseLDFlagsFull parses Go linker flags supported by llgo2:
//   - -X importpath.name=value (and legacy -X importpath.name value)
//   - -k=importpath.name (and -k importpath.name) for GOEXPERIMENT=fieldtrack
//   - -s (omit symbol table), -w (omit DWARF), -compressdwarf
//   - -extld <linker>, -extldflags <flags>
func ParseLDFlagsFull(raw string) (LDFlagsSpec, error) {
	var spec LDFlagsSpec
	cleaned, err := stripAllPatternPrefix(raw)
	if err != nil {
		return spec, err
	}
	args := splitFlagWords(cleaned)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-X":
			if i+1 < len(args) {
				i++
				kv := args[i]
				if eq := strings.IndexByte(kv, '='); eq > 0 {
					if spec.StringOverrides == nil {
						spec.StringOverrides = make(map[string]string)
					}
					spec.StringOverrides[kv[:eq]] = kv[eq+1:]
				} else if i+1 < len(args) {
					i++
					if spec.StringOverrides == nil {
						spec.StringOverrides = make(map[string]string)
					}
					spec.StringOverrides[kv] = args[i]
				}
			}
		case strings.HasPrefix(a, "-X="):
			kv := strings.TrimPrefix(a, "-X=")
			if eq := strings.IndexByte(kv, '='); eq > 0 {
				if spec.StringOverrides == nil {
					spec.StringOverrides = make(map[string]string)
				}
				spec.StringOverrides[kv[:eq]] = kv[eq+1:]
			}
		case a == "-k":
			if i+1 < len(args) {
				i++
				spec.FieldTrackSym = args[i]
			}
		case strings.HasPrefix(a, "-k="):
			spec.FieldTrackSym = strings.TrimPrefix(a, "-k=")
		case a == "-s":
			spec.StripSym = true
		case a == "-w":
			spec.StripDebug = true
		case a == "-compressdwarf" || strings.HasPrefix(a, "-compressdwarf="):
			// Accepted for Go compatibility.
		case a == "-extld":
			if i+1 < len(args) {
				i++
				spec.ExtLD = args[i]
			}
		case strings.HasPrefix(a, "-extld="):
			spec.ExtLD = strings.TrimPrefix(a, "-extld=")
		case a == "-extldflags":
			if i+1 < len(args) {
				i++
				spec.ExtLDFlags = append(spec.ExtLDFlags, splitFlagWords(args[i])...)
			}
		case strings.HasPrefix(a, "-extldflags="):
			spec.ExtLDFlags = append(spec.ExtLDFlags, splitFlagWords(strings.TrimPrefix(a, "-extldflags="))...)
		}
	}
	return spec, nil
}

// ParseLDFlags parses Go linker flags relevant to llgo2 compilation:
//   - -X importpath.name=value (and legacy -X importpath.name value)
//   - -k=importpath.name (and -k importpath.name) for GOEXPERIMENT=fieldtrack
func ParseLDFlags(raw string) (stringOverrides map[string]string, fieldTrackSym string) {
	spec, _ := ParseLDFlagsFull(raw)
	return spec.StringOverrides, spec.FieldTrackSym
}

// ParseGCFlags parses Go compiler flags (-gcflags) supported by llgo2 and rejects
// gc-internal flags that have no meaningful implementation.
func ParseGCFlags(raw string) (GCFlagsSpec, error) {
	var spec GCFlagsSpec
	cleaned, err := stripAllPatternPrefix(raw)
	if err != nil {
		return spec, err
	}
	args := splitFlagWords(cleaned)
	for i := 0; i < len(args); i++ {
		a := args[i]
		name := a
		val := ""
		hasEq := false
		if eq := strings.IndexByte(a, '='); eq > 0 {
			name = a[:eq]
			val = a[eq+1:]
			hasEq = true
		}
		switch name {
		case "-lang":
			if !hasEq {
				if i+1 >= len(args) {
					return spec, fmt.Errorf("-gcflags: -lang requires a version argument")
				}
				i++
				val = args[i]
			}
			spec.Lang = val
		case "-N":
			spec.DisableOpt = true
		case "-l":
			if !hasEq || val == "" || val == "1" || val == "true" {
				spec.DisableInline = true
			} else if val == "0" || val == "false" {
				spec.DisableInline = false
			}
		case "-m":
			if !hasEq || val == "" || val == "true" {
				spec.EscapeDiagLevel++
			} else if val == "2" {
				spec.EscapeDiagLevel += 2
			} else if val == "1" {
				spec.EscapeDiagLevel++
			}
		case "-d":
			if !hasEq {
				if i+1 >= len(args) {
					return spec, fmt.Errorf("-gcflags: -d requires an argument")
				}
				i++
				val = args[i]
			}
			if strings.Contains(val, "converthash=qy") {
				spec.FloatToUint32Sat = true
			}
		case "-B", "-e", "-complete", "-std", "-c":
			// Accepted cleanly.
		case "-live", "-race", "-msan", "-asan", "-wb", "-smallframes", "-shared", "-dynlink", "-+", "-h":
			return spec, fmt.Errorf("unsupported -gcflags option %q in llgo2", name)
		}
	}
	return spec, nil
}

// HasGoExperiment reports whether the named experiment is enabled via GOEXPERIMENT.
func HasGoExperiment(name string) bool {
	raw := os.Getenv("GOEXPERIMENT")
	if raw == "" {
		return false
	}
	enabled := false
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == name {
			enabled = true
		} else if tok == "no"+name {
			enabled = false
		}
	}
	return enabled
}

// splitFlagWords splits a shell-style flag string respecting single and double quotes.
func splitFlagWords(s string) []string {
	var out []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'', '"':
			quote = c
			inToken = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				inToken = true
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out
}

// resolvePkgStringOverrides matches global string variables in pkg against
// -ldflags -X / -k override keys (accepting both "<pkg.Path>.<Var>" and
// "main.<Var>" when pkg.Name == "main").
func resolvePkgStringOverrides(pkg *hir.Package, overrides map[string]string) []pkgStringOverride {
	if pkg == nil || len(overrides) == 0 {
		return nil
	}
	var out []pkgStringOverride
	for gi := range pkg.Globals {
		g := &pkg.Globals[gi]
		if g.Extern {
			continue
		}
		if int(g.Type) >= len(pkg.Types) || pkg.Types[g.Type].Kind != hir.TypeString {
			continue
		}
		sym := pkg.Str(g.Sym)
		val, ok := overrides[sym]
		if !ok && pkg.Name == "main" {
			val, ok = overrides["main."+pkg.Str(g.Name)]
		}
		if !ok {
			continue
		}
		out = append(out, pkgStringOverride{
			Sym:   sym,
			SymID: g.Sym,
			Type:  g.Type,
			Value: val,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sym < out[j].Sym })
	return out
}

func hashStringOverrides(overrides []pkgStringOverride) string {
	h := sha256.New()
	for _, ov := range overrides {
		h.Write([]byte(ov.Sym))
		h.Write([]byte{0})
		h.Write([]byte(ov.Value))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:6])
}

// canonicalFieldTrackTypeName normalizes an HIR named struct TypeDesc.Name into
// Go's canonical fieldtrack prefix ("main.T" for package main, "<importpath>.T" otherwise).
func canonicalFieldTrackTypeName(raw string) string {
	if raw == "" {
		return ""
	}
	if sep := strings.IndexByte(raw, '\x1f'); sep >= 0 {
		after := raw[sep+1:]
		if dot := strings.IndexByte(after, '.'); dot >= 0 {
			pkgName := after[:dot]
			rest := after[dot+1:]
			if pkgName == "main" {
				return "main." + rest
			}
			return raw[:sep] + "." + rest
		}
		return raw[:sep]
	}
	return raw
}

// collectFieldTrack walks all reachable HIR function bodies and records every
// accessed struct field tagged `go:"track"`, formatted as "<Type>.<Field>\t<fn>\n"
// lines matching Go's `GOEXPERIMENT=fieldtrack` + `-ldflags -k` contract.
func collectFieldTrack(hirReaders map[string]*hir.Reader, reachRep *reach.Report) string {
	if reachRep == nil || len(hirReaders) == 0 {
		return ""
	}
	// fieldKey ("pkg.Type.Field") -> set of referencing function symbols
	refsByField := make(map[string]map[string]bool)

	recordField := func(pkg *hir.Package, structTid hir.TypeID, fieldIdx int32, funcSym string) {
		if structTid == 0 || int(structTid) >= len(pkg.Types) {
			return
		}
		td := &pkg.Types[structTid]
		if td.Kind == hir.TypePointer && td.Elem != 0 && int(td.Elem) < len(pkg.Types) {
			td = &pkg.Types[td.Elem]
		}
		if td.Kind != hir.TypeStruct {
			return
		}
		if int(fieldIdx) < 0 || int(fieldIdx) >= len(td.Fields) {
			return
		}
		f := &td.Fields[fieldIdx]
		tag := pkg.Str(f.Tag)
		if tag == "" || reflect.StructTag(tag).Get("go") != "track" {
			return
		}
		tname := canonicalFieldTrackTypeName(pkg.Str(td.Name))
		if tname == "" {
			return
		}
		fname := pkg.Str(f.Name)
		if idx := strings.LastIndexByte(fname, '\x1f'); idx >= 0 {
			fname = fname[idx+1:]
		}
		key := tname + "." + fname
		m := refsByField[key]
		if m == nil {
			m = make(map[string]bool)
			refsByField[key] = m
		}
		m[funcSym] = true
	}

	var walkExpr func(pkg *hir.Package, e *hir.Expr, funcSym string)
	walkExpr = func(pkg *hir.Package, e *hir.Expr, funcSym string) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprField:
			if len(e.Args) > 0 {
				recordField(pkg, e.Args[0].Type, e.FieldIdx, funcSym)
			}
		case hir.ExprComposite:
			if e.Type != 0 && int(e.Type) < len(pkg.Types) && pkg.Types[e.Type].Kind == hir.TypeStruct {
				if len(e.FieldInits) > 0 {
					for _, fi := range e.FieldInits {
						recordField(pkg, e.Type, fi, funcSym)
					}
				} else {
					for i := range e.Args {
						recordField(pkg, e.Type, int32(i), funcSym)
					}
				}
			}
		}
		for i := range e.Args {
			walkExpr(pkg, &e.Args[i], funcSym)
		}
	}

	var walkStmts func(pkg *hir.Package, stmts []hir.Stmt, funcSym string)
	walkStmts = func(pkg *hir.Package, stmts []hir.Stmt, funcSym string) {
		for i := range stmts {
			s := &stmts[i]
			walkExpr(pkg, &s.Target, funcSym)
			walkExpr(pkg, &s.Expr, funcSym)
			walkExpr(pkg, &s.Cond, funcSym)
			if len(s.Body) > 0 {
				walkStmts(pkg, s.Body, funcSym)
			}
			if len(s.ElseBody) > 0 {
				walkStmts(pkg, s.ElseBody, funcSym)
			}
			if len(s.Post) > 0 {
				walkStmts(pkg, s.Post, funcSym)
			}
		}
	}

	pkgPaths := make([]string, 0, len(reachRep.ReachableFuncs))
	for p := range reachRep.ReachableFuncs {
		pkgPaths = append(pkgPaths, p)
	}
	sort.Strings(pkgPaths)

	for _, impPath := range pkgPaths {
		reader := hirReaders[impPath]
		if reader == nil || reader.Pkg == nil {
			continue
		}
		keepFuncs := reachRep.ReachableFuncs[impPath]
		for i := range reader.Pkg.Funcs {
			fs := &reader.Pkg.Funcs[i]
			if !keepFuncs[fs.ID] || (fs.Flags&hir.FlagHasBody) == 0 {
				continue
			}
			body, err := reader.DecodeBodyTransient(fs.ID)
			if err != nil || body == nil {
				continue
			}
			sym := reader.Pkg.Str(fs.Sym)
			if sym == "" {
				sym = reader.Pkg.Str(fs.Name)
			}
			walkStmts(reader.Pkg, body.Stmts, sym)
		}
	}

	if len(refsByField) == 0 {
		return ""
	}
	keys := make([]string, 0, len(refsByField))
	for k := range refsByField {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	for _, k := range keys {
		refSet := refsByField[k]
		refs := make([]string, 0, len(refSet))
		for r := range refSet {
			refs = append(refs, r)
		}
		sort.Strings(refs)
		sb.WriteString(k)
		sb.WriteByte('\t')
		sb.WriteString(strings.Join(refs, " "))
		sb.WriteByte('\n')
	}
	return sb.String()
}
