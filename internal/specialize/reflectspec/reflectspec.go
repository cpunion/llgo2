// Package reflectspec folds pure static reflect.TypeOf(x).Name()/Size()/NumField()
// queries into compile-time constants so programs that only inspect static type
// metadata do not pull in the entire reflect package.
package reflectspec

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/internal/specialize"
)

// Result holds edits and generated helpers for static reflect folding.
type Result struct {
	Edits        []spec.Edit
	GeneratedSrc string
}

type reflCall struct {
	fileName string
	outerSel *syntax.SelectorExpr // reflect.TypeOf(x).Method
	innerSel *syntax.SelectorExpr // reflect.TypeOf
	argExpr  syntax.Expr
	argType  types2.Type
	method   string // "Name", "Size", "NumField"
}

// Plan folds static reflect.TypeOf(x).Name()/Size()/NumField() calls iff all
// uses of "reflect" in cp are covered.
func Plan(cp *frontend.CheckedPackage, idxByFile map[string]*spec.LineIndex) *Result {
	if cp == nil || cp.Info == nil || cp.Pkg == nil || cp.Layout == nil {
		return nil
	}
	hasRefl := false
	for _, imp := range cp.Pkg.Imports() {
		if imp.Path() == "reflect" {
			hasRefl = true
			break
		}
	}
	if !hasRefl {
		return nil
	}

	reflSels := make(map[*syntax.SelectorExpr]bool)
	var calls []reflCall
	aborted := false

	for _, f := range cp.Files {
		fname := f.Pos().RelFilename()
		syntax.Inspect(f, func(n syntax.Node) bool {
			if aborted || n == nil {
				return false
			}
			if sel, ok := n.(*syntax.SelectorExpr); ok {
				if obj := cp.Info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "reflect" {
					reflSels[sel] = true
				}
			}
			outerCall, ok := n.(*syntax.CallExpr)
			if !ok || len(outerCall.ArgList) != 0 {
				return true
			}
			outerSel, ok := outerCall.Fun.(*syntax.SelectorExpr)
			if !ok {
				return true
			}
			mname := outerSel.Sel.Value
			if mname != "Name" && mname != "Size" && mname != "NumField" {
				return true
			}
			innerCall, ok := outerSel.X.(*syntax.CallExpr)
			if !ok || len(innerCall.ArgList) != 1 || innerCall.HasDots {
				return true
			}
			innerSel, ok := innerCall.Fun.(*syntax.SelectorExpr)
			if !ok {
				return true
			}
			fn, ok := cp.Info.Uses[innerSel.Sel].(*types2.Func)
			if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "reflect" || fn.Name() != "TypeOf" {
				return true
			}
			argT := cp.Info.Types[innerCall.ArgList[0]].Type
			if argT == nil {
				aborted = true
				return false
			}
			// Must be concrete (not interface) so runtime type is statically known!
			if _, isIface := argT.Underlying().(*types2.Interface); isIface {
				aborted = true
				return false
			}
			if mname == "NumField" {
				if _, isStruct := argT.Underlying().(*types2.Struct); !isStruct {
					aborted = true
					return false
				}
			}
			if _, ok := spec.TypeExpr(argT, cp.Pkg); !ok {
				aborted = true
				return false
			}
			calls = append(calls, reflCall{
				fileName: fname, outerSel: outerSel, innerSel: innerSel,
				argExpr: innerCall.ArgList[0], argType: argT, method: mname,
			})
			return true
		})
	}
	if aborted || len(calls) == 0 {
		return nil
	}
	accepted := make(map[*syntax.SelectorExpr]bool, len(calls)*2)
	for _, c := range calls {
		accepted[c.innerSel] = true
		accepted[c.outerSel] = true
	}
	for sel := range reflSels {
		if !accepted[sel] {
			return nil
		}
	}

	res := &Result{}
	var code strings.Builder
	for i, c := range calls {
		li := idxByFile[c.fileName]
		if li == nil {
			return nil
		}
		start, _, ok := li.SelectorSpan(c.innerSel)
		if !ok {
			return nil
		}
		// End right after `.Method()` -> outerSel.Sel + len(method) + "()"
		mStart := li.Offset(c.outerSel.Sel.Pos())
		if mStart < 0 {
			return nil
		}
		mEnd := mStart + len(c.method)
		// Skip whitespace and "()"
		for mEnd < len(li.Src) && (li.Src[mEnd] == ' ' || li.Src[mEnd] == '\t') {
			mEnd++
		}
		if mEnd+1 >= len(li.Src) || li.Src[mEnd] != '(' || li.Src[mEnd+1] != ')' {
			return nil
		}
		mEnd += 2

		te, _ := spec.TypeExpr(c.argType, cp.Pkg)
		// Replace `reflect.TypeOf` with helper name, and erase `.Method()` suffix!
		innerStart, innerEnd, ok := li.SelectorSpan(c.innerSel)
		if !ok {
			return nil
		}
		// Find dot before outerSel.Sel
		dotPos := mStart - 1
		for dotPos > innerEnd && li.Src[dotPos] != '.' {
			dotPos--
		}
		if dotPos <= innerEnd {
			return nil
		}
		helperName := fmt.Sprintf("__llgo2_spec_refl_%d", i)
		_ = start
		res.Edits = append(res.Edits,
			spec.Edit{File: c.fileName, Start: innerStart, End: innerEnd, Replacement: helperName},
			spec.Edit{File: c.fileName, Start: dotPos, End: mEnd, Replacement: ""},
		)

		switch c.method {
		case "Name":
			tname := ""
			if named, ok := types2.Unalias(c.argType).(*types2.Named); ok && named.Obj() != nil {
				tname = named.Obj().Name()
			} else if b, ok := c.argType.(*types2.Basic); ok {
				tname = b.Name()
			}
			fmt.Fprintf(&code, "func %s(_ %s) string { return %q }\n\n", helperName, te, tname)
		case "Size":
			sz := cp.Layout.Layout(c.argType).Size
			fmt.Fprintf(&code, "func %s(_ %s) uintptr { return %d }\n\n", helperName, te, sz)
		case "NumField":
			nf := c.argType.Underlying().(*types2.Struct).NumFields()
			fmt.Fprintf(&code, "func %s(_ %s) int { return %d }\n\n", helperName, te, nf)
		}
	}
	res.GeneratedSrc = code.String()
	return res
}
