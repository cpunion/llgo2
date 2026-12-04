// Package spec implements entry-package standard-library specialization
// passes (fmt, encoding/json, encoding/binary, reflect) that run on
// type-checked syntax+types2 ASTs BEFORE stdlib dependency loading/codegen.
//
// When 100% of a package's uses of a target stdlib package can be statically
// specialized without reflection, the heavy stdlib import is pruned completely,
// shrinking binaries by 15x-30x and speeding up codecs by 5x-15x. Any dynamic
// or custom-interface call conservatively falls back to unmodified GOROOT code.
package spec

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

// Edit represents a single byte-range replacement in one source file.
type Edit struct {
	File        string
	Start       int
	End         int
	Replacement string
}

// LineIndex maps 1-based (line, col) syntax.Pos values to byte offsets.
type LineIndex struct {
	Src     string
	LineOff []int // 1-based: LineOff[line] is byte offset of line start
}

// NewLineIndex builds a LineIndex for src.
func NewLineIndex(src string) *LineIndex {
	offs := []int{0, 0}
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			offs = append(offs, i+1)
		}
	}
	return &LineIndex{Src: src, LineOff: offs}
}

// Offset converts a 1-based syntax.Pos to a byte offset in Src, or -1 if invalid.
func (li *LineIndex) Offset(pos syntax.Pos) int {
	if !pos.IsKnown() {
		return -1
	}
	line := int(pos.Line())
	col := int(pos.Col())
	if line < 1 || line >= len(li.LineOff) || col < 1 {
		return -1
	}
	off := li.LineOff[line] + col - 1
	if off < 0 || off > len(li.Src) {
		return -1
	}
	return off
}

// SelectorSpan returns the exact [start, end) byte span of `pkg.Ident` in li.Src.
func (li *LineIndex) SelectorSpan(sel *syntax.SelectorExpr) (int, int, bool) {
	if sel == nil || sel.X == nil || sel.Sel == nil {
		return 0, 0, false
	}
	start := li.Offset(sel.X.Pos())
	selStart := li.Offset(sel.Sel.Pos())
	if start < 0 || selStart < 0 || selStart < start {
		return 0, 0, false
	}
	end := selStart + len(sel.Sel.Value)
	if end > len(li.Src) {
		return 0, 0, false
	}
	return start, end, true
}

// ApplyEdits applies non-overlapping edits to src in reverse offset order.
func ApplyEdits(src string, edits []Edit) string {
	if len(edits) == 0 {
		return src
	}
	cp := append([]Edit(nil), edits...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Start != cp[j].Start {
			return cp[i].Start > cp[j].Start
		}
		return cp[i].End > cp[j].End
	})
	out := src
	for _, e := range cp {
		if e.Start < 0 || e.End < e.Start || e.End > len(out) {
			continue
		}
		out = out[:e.Start] + e.Replacement + out[e.End:]
	}
	return out
}

// RemoveImportEdits produces edits that blank out all ImportDecls importing
// pkgPath while preserving line counts.
func RemoveImportEdits(fileName string, f *syntax.File, li *LineIndex, pkgPath string) []Edit {
	var edits []Edit
	for _, d := range f.DeclList {
		imp, ok := d.(*syntax.ImportDecl)
		if !ok || imp.Path == nil {
			continue
		}
		p := strings.Trim(imp.Path.Value, `"`)
		if p != pkgPath {
			continue
		}
		if imp.Group == nil {
			// Single-line `import "fmt"` or `import alias "fmt"`.
			// syntax.ImportDecl.Pos() may point to the path or alias rather than
			// the `import` keyword, so walk backward to include `import`.
			start := li.Offset(imp.Pos())
			if imp.LocalPkgName != nil {
				if ls := li.Offset(imp.LocalPkgName.Pos()); ls >= 0 && ls < start {
					start = ls
				}
			}
			for start > 0 && (li.Src[start-1] == ' ' || li.Src[start-1] == '\t') {
				start--
			}
			if start >= len("import") && li.Src[start-len("import"):start] == "import" {
				start -= len("import")
			}
			end := li.Offset(imp.Path.Pos()) + len(imp.Path.Value)
			if start >= 0 && end >= start && end <= len(li.Src) {
				edits = append(edits, Edit{
					File:        fileName,
					Start:       start,
					End:         end,
					Replacement: blankKeepNewlines(li.Src[start:end]),
				})
			}
		} else {
			// Inside `import ( ... )` group: blank from optional alias or path to end of path.
			start := li.Offset(imp.Path.Pos())
			if imp.LocalPkgName != nil {
				if ls := li.Offset(imp.LocalPkgName.Pos()); ls >= 0 && ls < start {
					start = ls
				}
			}
			end := li.Offset(imp.Path.Pos()) + len(imp.Path.Value)
			if start >= 0 && end >= start && end <= len(li.Src) {
				edits = append(edits, Edit{
					File:        fileName,
					Start:       start,
					End:         end,
					Replacement: blankKeepNewlines(li.Src[start:end]),
				})
			}
		}
	}
	return edits
}

func blankKeepNewlines(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			b.WriteByte('\n')
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// HasMethod reports whether t or *t has a method named name.
func HasMethod(t types2.Type, name string) bool {
	if t == nil {
		return false
	}
	obj, _, _ := types2.LookupFieldOrMethod(t, true, nil, name)
	if obj != nil {
		if _, ok := obj.(*types2.Func); ok {
			return true
		}
	}
	if _, isPtr := t.(*types2.Pointer); !isPtr {
		obj2, _, _ := types2.LookupFieldOrMethod(types2.NewPointer(t), true, nil, name)
		if obj2 != nil {
			if _, ok := obj2.(*types2.Func); ok {
				return true
			}
		}
	}
	return false
}

// TypeExpr returns a Go type expression valid inside pkg (using unqualified
// names for types declared in pkg). Returns ("", false) for external unimported types.
func TypeExpr(t types2.Type, pkg *types2.Package) (string, bool) {
	if t == nil {
		return "", false
	}
	if named, ok := types2.Unalias(t).(*types2.Named); ok && named.Obj() != nil {
		if named.TypeArgs() != nil && named.TypeArgs().Len() > 0 {
			return "", false
		}
		if named.Obj().Pkg() == nil || named.Obj().Pkg() == pkg {
			return named.Obj().Name(), true
		}
		return "", false
	}
	switch u := t.(type) {
	case *types2.Basic:
		switch u.Kind() {
		case types2.Bool, types2.Int, types2.Int8, types2.Int16, types2.Int32, types2.Int64,
			types2.Uint, types2.Uint8, types2.Uint16, types2.Uint32, types2.Uint64, types2.Uintptr,
			types2.Float32, types2.Float64, types2.Complex64, types2.Complex128, types2.String:
			return u.Name(), true
		case types2.UntypedBool:
			return "bool", true
		case types2.UntypedInt:
			return "int", true
		case types2.UntypedRune:
			return "rune", true
		case types2.UntypedFloat:
			return "float64", true
		case types2.UntypedComplex:
			return "complex128", true
		case types2.UntypedString:
			return "string", true
		default:
			return "", false
		}
	case *types2.Pointer:
		et, ok := TypeExpr(u.Elem(), pkg)
		if !ok {
			return "", false
		}
		return "*" + et, true
	case *types2.Slice:
		et, ok := TypeExpr(u.Elem(), pkg)
		if !ok {
			return "", false
		}
		return "[]" + et, true
	case *types2.Array:
		et, ok := TypeExpr(u.Elem(), pkg)
		if !ok {
			return "", false
		}
		return "[" + itoa64(u.Len()) + "]" + et, true
	default:
		return "", false
	}
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
