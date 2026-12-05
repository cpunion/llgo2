package exportcache_test

import (
	"fmt"
	"testing"

	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/target"
)

type memImporter map[string]*types2.Package

func (m memImporter) Import(path string) (*types2.Package, error) {
	if path == "unsafe" {
		return types2.Unsafe, nil
	}
	if p, ok := m[path]; ok {
		return p, nil
	}
	return nil, fmt.Errorf("missing %q", path)
}

func TestBinaryExportRoundTrip(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("resolve target: %v", err)
	}

	srcA := `package a

import "unsafe"

const (
	CBool   = true
	CStr    = "hello"
	CInt    = 42
	CBigInt = 1 << 200
	CRat    = 1.0 / 3.0
	CFloat  = 3.141592653589793
	CComplx = 1 + 2i
)

type hidden struct {
	val int
}

func (h *hidden) secret() int { return h.val }

type Node struct {
	Next *Node
	Raw  unsafe.Pointer
	h    *hidden
	Tag  string ` + "`json:\"tag\"`" + `
}

func (n *Node) Self() *Node { return n }

type AliasOuter = AliasInner
type AliasInner = *Node

type Box[T comparable] struct {
	Val T
}

func (b *Box[U]) Get() U { return b.Val }

type AHolder[T ZConstraint[T]] struct {
	Elem T
}

type ZConstraint[U any] interface {
	Self() U
}

type Ordered interface {
	~int | ~string
}

type Pair[T any] = [2]T

type MyErr interface {
	error
	Code() int
	internalMark()
}

var (
	GlobalBox  Box[int]
	GlobalPair Pair[string]
	GlobalByte byte
	GlobalRune rune
	GlobalAny  any
	GlobalCh   chan<- int
	GlobalMap  map[string][4]byte
)

func MakeHidden() *hidden { return &hidden{val: 7} }
func Min[T Ordered](a, b T) T {
	if a < b {
		return a
	}
	return b
}
func Variadic(prefix string, args ...any) (int, error) { return 0, nil }
`

	cpA, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath: "example.com/a",
		Target:  spec,
	}, []frontend.SourceFile{{Name: "a.go", Src: srcA}})
	if err != nil {
		t.Fatalf("check a: %v", err)
	}

	blobA, err := exportcache.EncodePackage(cpA.Pkg)
	if err != nil {
		t.Fatalf("encode a: %v", err)
	}

	decA, err := exportcache.DecodePackage(blobA, memImporter{}, nil)
	if err != nil {
		t.Fatalf("decode a: %v", err)
	}

	// Now check package b against decoded a, then encode & decode b too!
	srcB := `package b

import "example.com/a"

type Wrapper struct {
	a.Node
	B a.Box[string]
	P a.Pair[int]
	A a.AliasOuter
	E a.MyErr
}

const BigPlus = a.CBigInt + 1
var H = a.MakeHidden()

func Use(w *Wrapper) string {
	_ = a.Min(1, 2)
	_, _ = a.Variadic("x", a.GlobalByte, a.GlobalRune, a.GlobalAny)
	return w.B.Get()
}
`
	cpB, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:  "example.com/b",
		Target:   spec,
		Importer: memImporter{"example.com/a": decA},
	}, []frontend.SourceFile{{Name: "b.go", Src: srcB}})
	if err != nil {
		t.Fatalf("check b against decoded a: %v", err)
	}

	blobB, err := exportcache.EncodePackage(cpB.Pkg)
	if err != nil {
		t.Fatalf("encode b: %v", err)
	}

	// Decode a & b into a fresh importer and check package c referencing both!
	fresh := memImporter{}
	decA2, err := exportcache.DecodePackage(blobA, fresh, nil)
	if err != nil {
		t.Fatalf("decode a2: %v", err)
	}
	fresh["example.com/a"] = decA2
	decB2, err := exportcache.DecodePackage(blobB, fresh, nil)
	if err != nil {
		t.Fatalf("decode b2: %v", err)
	}
	fresh["example.com/b"] = decB2

	srcC := `package main

import (
	"example.com/a"
	"example.com/b"
)

func main() {
	var w b.Wrapper
	var n *a.Node = w.Self()
	w.A = n
	_ = b.Use(&w)
	const diff = b.BigPlus - (1 << 200)
	var _ [diff]byte
	_ = b.H
	var _ int = a.GlobalBox.Get()
	var _ [2]string = a.GlobalPair
	var _ bool = a.CBool
	var _ string = a.CStr
	var _ float64 = a.CRat + a.CFloat
	var _ complex128 = a.CComplx
}
`
	if _, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:  "main",
		Target:   spec,
		Importer: fresh,
	}, []frontend.SourceFile{{Name: "main.go", Src: srcC}}); err != nil {
		t.Fatalf("check c against decoded a+b: %v", err)
	}
}
