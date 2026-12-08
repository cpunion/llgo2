package ast_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

func checkNodeSpan(t *testing.T, fset *token.FileSet, src, kind string, pos, end token.Pos, wantSubstr string) string {
	t.Helper()
	if !pos.IsValid() || !end.IsValid() || pos >= end {
		t.Fatalf("%s invalid span: pos=%v end=%v", kind, pos, end)
	}
	startOff := fset.Position(pos).Offset
	endOff := fset.Position(end).Offset
	if startOff < 0 || startOff >= endOff || endOff > len(src) {
		t.Fatalf("%s offsets out of range: [%d, %d) len=%d", kind, startOff, endOff, len(src))
	}
	snippet := src[startOff:endOff]
	if wantSubstr != "" && !strings.Contains(snippet, wantSubstr) {
		t.Fatalf("%s snippet %q does not contain %q", kind, snippet, wantSubstr)
	}
	return snippet
}

func TestPublicAPISymbols(t *testing.T) {
	// Keep interface / non-callable type assertions.
	var _ ast.ChanDir
	var _ ast.Decl
	var _ ast.Expr
	var _ ast.FieldFilter
	var _ ast.Filter
	var _ ast.Importer
	var _ ast.MergeMode
	var _ ast.Node
	var _ ast.Spec
	var _ ast.Stmt
	var _ ast.Visitor

	src := `// doc header
package p

import "fmt"

type Pair[A, B any] struct {
	First A
	Ptr   *int
	Arr   [2]int
	Map   map[string]int
	Ch    chan int
}

type Iface interface {
	M(x ...int) int
}

// valDoc
var Global = 1

func fn(x int) int { return x }

func exercise(ch chan int, s []int, anyv any, p Pair[int, string]) int {
	var local int
	local = (1 + 2)
	local++
	p.Arr[0] = 3
	_ = s[0:1]
	_ = Pair[int, string]{First: 1}
	f := func(v int) int { return !false && v > 0; return 0 }
	_ = f(1)
	defer fn(local)
	go fn(local)
	if true {
		;
	}
L:
	for i := 0; i < 1; i++ {
		break L
	}
	for range s {
	}
	switch local {
	case 3:
	}
	switch anyv.(type) {
	case int:
		_ = anyv.(int)
	}
	select {
	case <-ch:
	default:
		ch <- 1
	}
	return fmt.Sprintf("%d", local)[0] // unreachable comment
}
`

	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "sample.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}

	seen := make(map[string]bool)
	record := func(kind string, pos, end token.Pos, wantSubstr string) {
		seen[kind] = true
		checkNodeSpan(t, fset, src, kind, pos, end, wantSubstr)
	}

	ast.Inspect(parsed, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.ArrayType:
			want := "[]int"
			if x.Len != nil {
				want = "[2]int"
			}
			record("ArrayType", x.Pos(), x.End(), want)
		case *ast.AssignStmt:
			record("AssignStmt", x.Pos(), x.End(), "=")
		case *ast.BasicLit:
			record("BasicLit", x.Pos(), x.End(), x.Value)
		case *ast.BinaryExpr:
			record("BinaryExpr", x.Pos(), x.End(), "")
		case *ast.BlockStmt:
			record("BlockStmt", x.Pos(), x.End(), "{")
		case *ast.BranchStmt:
			record("BranchStmt", x.Pos(), x.End(), "break L")
		case *ast.CallExpr:
			record("CallExpr", x.Pos(), x.End(), "(")
		case *ast.CaseClause:
			record("CaseClause", x.Pos(), x.End(), "case")
		case *ast.ChanType:
			record("ChanType", x.Pos(), x.End(), "chan int")
		case *ast.CommClause:
			record("CommClause", x.Pos(), x.End(), "")
		case *ast.Comment:
			record("Comment", x.Pos(), x.End(), x.Text)
		case *ast.CommentGroup:
			record("CommentGroup", x.Pos(), x.End(), "//")
			if txt := x.Text(); txt == "" {
				t.Fatal("CommentGroup.Text() returned empty string")
			}
		case *ast.CompositeLit:
			record("CompositeLit", x.Pos(), x.End(), "{First: 1}")
		case *ast.DeclStmt:
			record("DeclStmt", x.Pos(), x.End(), "var local int")
		case *ast.DeferStmt:
			record("DeferStmt", x.Pos(), x.End(), "defer fn(local)")
		case *ast.Ellipsis:
			record("Ellipsis", x.Pos(), x.End(), "...int")
		case *ast.EmptyStmt:
			record("EmptyStmt", x.Pos(), x.End(), ";")
		case *ast.ExprStmt:
			record("ExprStmt", x.Pos(), x.End(), "")
		case *ast.Field:
			record("Field", x.Pos(), x.End(), "")
		case *ast.FieldList:
			if x.Opening.IsValid() {
				record("FieldList", x.Pos(), x.End(), "")
			} else if !x.Pos().IsValid() || !x.End().IsValid() {
				t.Fatal("empty FieldList returned invalid Pos/End")
			} else {
				seen["FieldList"] = true
			}
		case *ast.File:
			record("File", x.Pos(), x.End(), "package p")
		case *ast.ForStmt:
			record("ForStmt", x.Pos(), x.End(), "for i := 0")
		case *ast.FuncDecl:
			record("FuncDecl", x.Pos(), x.End(), "func "+x.Name.Name)
		case *ast.FuncLit:
			record("FuncLit", x.Pos(), x.End(), "func(v int)")
		case *ast.FuncType:
			record("FuncType", x.Pos(), x.End(), "")
		case *ast.GenDecl:
			record("GenDecl", x.Pos(), x.End(), "")
		case *ast.GoStmt:
			record("GoStmt", x.Pos(), x.End(), "go fn(local)")
		case *ast.Ident:
			record("Ident", x.Pos(), x.End(), x.Name)
		case *ast.IfStmt:
			record("IfStmt", x.Pos(), x.End(), "if true")
		case *ast.ImportSpec:
			record("ImportSpec", x.Pos(), x.End(), `"fmt"`)
		case *ast.IncDecStmt:
			record("IncDecStmt", x.Pos(), x.End(), "++")
		case *ast.IndexExpr:
			record("IndexExpr", x.Pos(), x.End(), "")
		case *ast.IndexListExpr:
			record("IndexListExpr", x.Pos(), x.End(), "Pair[int, string]")
		case *ast.InterfaceType:
			record("InterfaceType", x.Pos(), x.End(), "interface")
		case *ast.KeyValueExpr:
			record("KeyValueExpr", x.Pos(), x.End(), "First: 1")
		case *ast.LabeledStmt:
			record("LabeledStmt", x.Pos(), x.End(), "L:")
		case *ast.MapType:
			record("MapType", x.Pos(), x.End(), "map[string]int")
		case *ast.ParenExpr:
			record("ParenExpr", x.Pos(), x.End(), "(1 + 2)")
		case *ast.RangeStmt:
			record("RangeStmt", x.Pos(), x.End(), "for range s")
		case *ast.ReturnStmt:
			record("ReturnStmt", x.Pos(), x.End(), "return")
		case *ast.SelectStmt:
			record("SelectStmt", x.Pos(), x.End(), "select")
		case *ast.SelectorExpr:
			record("SelectorExpr", x.Pos(), x.End(), x.Sel.Name)
		case *ast.SendStmt:
			record("SendStmt", x.Pos(), x.End(), "ch <- 1")
		case *ast.SliceExpr:
			record("SliceExpr", x.Pos(), x.End(), "s[0:1]")
		case *ast.StarExpr:
			record("StarExpr", x.Pos(), x.End(), "*int")
		case *ast.StructType:
			record("StructType", x.Pos(), x.End(), "struct")
		case *ast.SwitchStmt:
			record("SwitchStmt", x.Pos(), x.End(), "switch local")
		case *ast.TypeAssertExpr:
			want := ".(int)"
			if x.Type == nil {
				want = ".(type)"
			}
			record("TypeAssertExpr", x.Pos(), x.End(), want)
		case *ast.TypeSpec:
			record("TypeSpec", x.Pos(), x.End(), x.Name.Name)
		case *ast.TypeSwitchStmt:
			record("TypeSwitchStmt", x.Pos(), x.End(), "anyv.(type)")
		case *ast.UnaryExpr:
			record("UnaryExpr", x.Pos(), x.End(), "")
		case *ast.ValueSpec:
			record("ValueSpec", x.Pos(), x.End(), "")
		}
		return true
	})

	requiredNodes := []string{
		"ArrayType", "AssignStmt", "BasicLit", "BinaryExpr", "BlockStmt",
		"BranchStmt", "CallExpr", "CaseClause", "ChanType", "CommClause",
		"Comment", "CommentGroup", "CompositeLit", "DeclStmt", "DeferStmt",
		"Ellipsis", "EmptyStmt", "ExprStmt", "Field", "FieldList",
		"File", "ForStmt", "FuncDecl", "FuncLit", "FuncType",
		"GenDecl", "GoStmt", "Ident", "IfStmt", "ImportSpec",
		"IncDecStmt", "IndexExpr", "IndexListExpr", "InterfaceType", "KeyValueExpr",
		"LabeledStmt", "MapType", "ParenExpr", "RangeStmt", "ReturnStmt",
		"SelectStmt", "SelectorExpr", "SendStmt", "SliceExpr", "StarExpr",
		"StructType", "SwitchStmt", "TypeAssertExpr", "TypeSpec", "TypeSwitchStmt",
		"UnaryExpr", "ValueSpec",
	}
	for _, k := range requiredNodes {
		if !seen[k] {
			t.Fatalf("did not visit %s during parsed AST inspection", k)
		}
	}

	// Verify Package.Pos/End behavior (ast.Package reports token.NoPos by spec).
	pkg := &ast.Package{Name: "p", Files: map[string]*ast.File{"sample.go": parsed}}
	if pkg.Pos() != token.NoPos || pkg.End() != token.NoPos {
		t.Fatalf("Package span = [%v, %v), want [NoPos, NoPos)", pkg.Pos(), pkg.End())
	}

	// Verify BadExpr / BadStmt / BadDecl from malformed sources and exact From/To spans.
	badExprFile, badExprErr := parser.ParseFile(fset, "bad_expr.go", "package p\nvar _ = @\n", 0)
	if badExprErr == nil || badExprFile == nil {
		t.Fatalf("expected parse error for malformed expr")
	}
	var gotBadExpr *ast.BadExpr
	ast.Inspect(badExprFile, func(n ast.Node) bool {
		if b, ok := n.(*ast.BadExpr); ok {
			gotBadExpr = b
		}
		return true
	})
	if gotBadExpr == nil || !gotBadExpr.Pos().IsValid() || gotBadExpr.Pos() > gotBadExpr.End() || gotBadExpr.Pos() != gotBadExpr.From || gotBadExpr.End() != gotBadExpr.To {
		t.Fatalf("unexpected parsed BadExpr: %+v", gotBadExpr)
	}

	badStmtFile, badStmtErr := parser.ParseFile(fset, "bad_stmt.go", "package p\nfunc f() { @ }\n", 0)
	if badStmtErr == nil || badStmtFile == nil {
		t.Fatalf("expected parse error for malformed stmt")
	}
	var gotBadStmt *ast.BadStmt
	ast.Inspect(badStmtFile, func(n ast.Node) bool {
		if b, ok := n.(*ast.BadStmt); ok {
			gotBadStmt = b
		}
		return true
	})
	if gotBadStmt == nil || !gotBadStmt.Pos().IsValid() || gotBadStmt.Pos() >= gotBadStmt.End() || gotBadStmt.Pos() != gotBadStmt.From || gotBadStmt.End() != gotBadStmt.To {
		t.Fatalf("unexpected parsed BadStmt: %+v", gotBadStmt)
	}

	badDeclFile, badDeclErr := parser.ParseFile(fset, "bad_decl.go", "package p\n123\nfunc ok() {}\n", 0)
	if badDeclErr == nil || badDeclFile == nil {
		t.Fatalf("expected parse error for malformed decl")
	}
	var gotBadDecl *ast.BadDecl
	ast.Inspect(badDeclFile, func(n ast.Node) bool {
		if b, ok := n.(*ast.BadDecl); ok {
			gotBadDecl = b
		}
		return true
	})
	if gotBadDecl == nil || !gotBadDecl.Pos().IsValid() || gotBadDecl.Pos() >= gotBadDecl.End() || gotBadDecl.Pos() != gotBadDecl.From || gotBadDecl.End() != gotBadDecl.To {
		t.Fatalf("unexpected parsed BadDecl: %+v", gotBadDecl)
	}

	// Verify attached & detached Object.Pos().
	detachedObj := ast.NewObj(ast.Var, "detached")
	if detachedObj.Pos() != token.NoPos {
		t.Fatalf("detached Object.Pos() = %v, want NoPos", detachedObj.Pos())
	}
	var globalDecl *ast.GenDecl
	for _, d := range parsed.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
			globalDecl = gd
			break
		}
	}
	if globalDecl == nil {
		t.Fatal("missing Global var decl")
	}
	globalSpec := globalDecl.Specs[0].(*ast.ValueSpec)
	attachedObj := ast.NewObj(ast.Var, "Global")
	attachedObj.Decl = globalSpec
	if attachedObj.Pos() != globalSpec.Pos() {
		t.Fatalf("attached Object.Pos() = %v, want %v", attachedObj.Pos(), globalSpec.Pos())
	}

	// Verify CommentMap Comments, Filter, String, and Update.
	cmap := ast.NewCommentMap(fset, parsed, parsed.Comments)
	cmts := cmap.Comments()
	if len(cmts) == 0 || !strings.Contains(cmap.String(), "valDoc") {
		t.Fatalf("CommentMap unexpected: len=%d str=%q", len(cmts), cmap.String())
	}
	filteredEmpty := cmap.Filter(ast.NewIdent("unrelated"))
	if len(filteredEmpty.Comments()) != 0 {
		t.Fatalf("filtered unrelated AST should have 0 comments, got %d", len(filteredEmpty.Comments()))
	}
	replacement := ast.NewIdent("Replacement")
	moved := cmap.Update(globalDecl, replacement)
	if moved != replacement || len(cmap[globalDecl]) != 0 || len(cmap[replacement]) == 0 {
		t.Fatalf("CommentMap.Update failed: old=%d new=%d", len(cmap[globalDecl]), len(cmap[replacement]))
	}

	// Verify NotNilFilter for both non-nil and typed-nil values.
	if !ast.NotNilFilter("", reflect.ValueOf(1)) {
		t.Fatal("NotNilFilter(1) = false, want true")
	}
	if ast.NotNilFilter("", reflect.ValueOf((*ast.Ident)(nil))) {
		t.Fatal("NotNilFilter(nil *Ident) = true, want false")
	}

	// Verify ast.Print formats the node as expected.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	var outBuf bytes.Buffer
	copyDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(&outBuf, pr)
		copyDone <- err
	}()
	origStdout := os.Stdout
	os.Stdout = pw
	printErr := ast.Print(fset, ast.NewIdent("helloPrint"))
	os.Stdout = origStdout
	_ = pw.Close()
	if copyErr := <-copyDone; copyErr != nil {
		_ = pr.Close()
		t.Fatalf("reading Print pipe: %v", copyErr)
	}
	_ = pr.Close()
	if printErr != nil {
		t.Fatalf("ast.Print: %v", printErr)
	}
	if !strings.Contains(outBuf.String(), "*ast.Ident") || !strings.Contains(outBuf.String(), "helloPrint") {
		t.Fatalf("ast.Print output unexpected: %q", outBuf.String())
	}
}
