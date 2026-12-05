package llvm_test

import (
	"crypto/elliptic"
	"fmt"
	"strings"
	"testing"
)

func TestM19UnifiedABIRTTIAndIfaceTraps(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	wantX, wantY := elliptic.P256().ScalarBaseMult(key)
	wantLine := fmt.Sprintf("p256=%x:%x", wantX.Bytes(), wantY.Bytes())

	src := `package main

import (
	"crypto/elliptic"
	"encoding/hex"
	"fmt"
	"io"
	"reflect"
	"strings"
)

type IntFoo struct{ v int }
func (x *IntFoo) Foo() int { return x.v }

type StrFoo struct{ s string }
func (x *StrFoo) Foo() string { return x.s }

type IIntFoo interface{ Foo() int }
type IStrFoo interface{ Foo() string }

func main() {
	// 1. Generic instantiated vtable/RTTI distinctness (P224 vs P256 vs P384).
	key := []byte("0123456789abcdef0123456789abcdef")
	_ = elliptic.P224()
	px, py := elliptic.P256().ScalarBaseMult(key)
	if px == nil || py == nil {
		panic("elliptic P256 returned nil")
	}

	// 2. Anonymous struct canonical identity (must NOT collide on "struct { ... }").
	var a any = struct{ A int }{A: 7}
	var b any = struct{ B string }{B: "hi"}
	var c any = struct{ A int ` + "`json:\"a\"`" + ` }{A: 7}
	if reflect.TypeOf(a) == reflect.TypeOf(b) {
		panic("distinct anonymous structs collided in RTTI!")
	}
	if reflect.TypeOf(a) == reflect.TypeOf(c) {
		panic("anonymous structs with different tags collided in RTTI!")
	}
	if _, ok := a.(struct{ B string }); ok {
		panic("wrong anonymous struct type assertion succeeded!")
	}
	if v, ok := a.(struct{ A int }); !ok || v.A != 7 {
		panic("matching anonymous struct type assertion failed!")
	}

	// 3. Anonymous func canonical identity (must NOT collide on "func(...)").
	var f1 any = func(x int) int { return x + 1 }
	var f2 any = func(s string) bool { return len(s) > 0 }
	if reflect.TypeOf(f1) == reflect.TypeOf(f2) {
		panic("distinct func types collided in RTTI!")
	}

	// 4. Method signature mismatch in dynamic interface assertion (Trap 1).
	var ifoo any = &IntFoo{v: 42}
	if _, ok := ifoo.(IStrFoo); ok {
		panic("interface assertion matched wrong method signature!")
	}
	if got, ok := ifoo.(IIntFoo); !ok || got.Foo() != 42 {
		panic("interface assertion failed on matching signature!")
	}

	// 5. Repeated dynamic interface assertions hit hashed itabCache (Trap 4).
	var r any = strings.NewReader("abc")
	for i := 0; i < 2000; i++ {
		rd, ok := r.(io.Reader)
		if !ok || rd == nil {
			panic("io.Reader assert failed")
		}
	}

	// 6. Typed abi.MapType access via reflect (Trap 3).
	m := map[string]int{"k": 99}
	mv := reflect.ValueOf(m)
	if mv.MapIndex(reflect.ValueOf("k")).Int() != 99 {
		panic("reflect MapIndex failed")
	}

	fmt.Printf("p256=%s:%s\nrtti_traps=PASS\n",
		hex.EncodeToString(px.Bytes()),
		hex.EncodeToString(py.Bytes()))
}
`
	out := buildAndRunModuleWithEnv(t, "m19_rtti_iface", src)
	if !strings.Contains(out, wantLine) || !strings.Contains(out, "rtti_traps=PASS") {
		t.Fatalf("unexpected output:\ngot:\n%s\nwant line: %s", out, wantLine)
	}
}
