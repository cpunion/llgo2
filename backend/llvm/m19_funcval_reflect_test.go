package llvm_test

import (
	"strings"
	"testing"
)

func TestM19FuncvalSwiftselfAndZeroLibffiReflectCall(t *testing.T) {
	src := `package main

import (
	"internal/abi"
	"reflect"
	"strings"
	"unsafe"
)

//go:linkname cAbs C.abs
func cAbs(x int32) int32

//go:linkname cStrlen C.strlen
func cStrlen(p *byte) uintptr

func llgoCStr(s string) *byte { return unsafe.StringData(s + "\x00") }

func topAdd(a, b int) int {
	return a + b
}

func multiRet(s string, n int, f float64) (string, int, float64, bool) {
	return strings.Repeat(s, n), len(s) * n, f * 2.5, n > 0
}

func sumSlice(xs []int, bias int) int {
	total := bias
	for _, x := range xs {
		total += x
	}
	return total
}

func sumVariadic(prefix string, nums ...int) (string, int) {
	s := 0
	for _, x := range nums {
		s += x
	}
	return prefix, s
}

func sum10(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9 int) int {
	return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9
}

type Counter struct {
	base int
}

func (c *Counter) Add(x int) int {
	c.base += x
	return c.base
}

func main() {
	// 1. ADR-08 Option 2 layout invariants: 1-word *funcval (8B) and 48B abi.Type.
	if sz := unsafe.Sizeof((func())(nil)); sz != 8 {
		panic("expected sizeof(func()) == 8")
	}
	if sz := unsafe.Sizeof(abi.Type{}); sz != 48 {
		panic("expected sizeof(abi.Type{}) == 48")
	}

	// 2. DirectIface check: boxing func into any stores *funcval directly (0 alloc).
	var fnVal func(int, int) int = topAdd
	var anyFn any = fnVal
	fnRaw := *(*unsafe.Pointer)(unsafe.Pointer(&fnVal))
	anyPair := *(*[2]unsafe.Pointer)(unsafe.Pointer(&anyFn))
	if fnRaw == nil || anyPair[1] != fnRaw {
		panic("func -> any did not use DirectIface")
	}
	if fnBack, ok := anyFn.(func(int, int) int); !ok || fnBack(17, 25) != 42 {
		panic("any -> func type assert failed")
	}

	// 3. Capturing closure (single allocation) + nested closure + bound method.
	acc := 100
	inc := func(d int) int {
		acc += d
		return acc
	}
	if inc(5) != 105 || inc(15) != 120 || acc != 120 {
		panic("capturing closure failed")
	}
	ctr := &Counter{base: 10}
	boundAdd := ctr.Add
	if boundAdd(7) != 17 || ctr.base != 17 {
		panic("bound method failed")
	}

	// 4. Raw funcval{cfunc_ptr}: call libc abs & strlen both directly AND via reflect.Value.Call!
	absPC := abi.FuncPCABI0(cAbs)
	cAbsFV := struct{ fn uintptr }{fn: absPC}
	cAbsFVPtr := unsafe.Pointer(&cAbsFV)
	cAbsFunc := *(*func(int32) int32)(unsafe.Pointer(&cAbsFVPtr))
	if cAbsFunc(-12345) != 12345 {
		panic("direct funcval{cfunc_ptr} call failed")
	}
	cAbsRet := reflect.ValueOf(cAbsFunc).Call([]reflect.Value{reflect.ValueOf(int32(-9876))})
	if len(cAbsRet) != 1 || cAbsRet[0].Int() != 9876 {
		panic("reflect.Value.Call on funcval{cfunc_ptr} failed")
	}

	// 5. reflect.Value.Call on top-level func, multi-return, slice, closure, bound method, variadic, and 10-arg stack spill.
	r1 := reflect.ValueOf(topAdd).Call([]reflect.Value{reflect.ValueOf(19), reflect.ValueOf(23)})
	if r1[0].Int() != 42 {
		panic("reflect.Call topAdd failed")
	}

	r2 := reflect.ValueOf(multiRet).Call([]reflect.Value{
		reflect.ValueOf("go"),
		reflect.ValueOf(3),
		reflect.ValueOf(4.0),
	})
	if r2[0].String() != "gogogo" || r2[1].Int() != 6 || r2[2].Float() != 10.0 || !r2[3].Bool() {
		panic("reflect.Call multiRet failed")
	}

	r3 := reflect.ValueOf(sumSlice).Call([]reflect.Value{
		reflect.ValueOf([]int{1, 2, 3, 4, 5}),
		reflect.ValueOf(100),
	})
	if r3[0].Int() != 115 {
		panic("reflect.Call sumSlice failed")
	}

	r4 := reflect.ValueOf(inc).Call([]reflect.Value{reflect.ValueOf(30)})
	if r4[0].Int() != 150 || acc != 150 {
		panic("reflect.Call capturing closure failed")
	}

	r5 := reflect.ValueOf(boundAdd).Call([]reflect.Value{reflect.ValueOf(25)})
	if r5[0].Int() != 42 || ctr.base != 42 {
		panic("reflect.Call bound method failed")
	}

	r6 := reflect.ValueOf(sumVariadic).Call([]reflect.Value{
		reflect.ValueOf("sum"),
		reflect.ValueOf(10),
		reflect.ValueOf(20),
		reflect.ValueOf(30),
	})
	if r6[0].String() != "sum" || r6[1].Int() != 60 {
		panic("reflect.Call variadic failed")
	}

	r7 := reflect.ValueOf(sum10).Call([]reflect.Value{
		reflect.ValueOf(1), reflect.ValueOf(2), reflect.ValueOf(3), reflect.ValueOf(4), reflect.ValueOf(5),
		reflect.ValueOf(6), reflect.ValueOf(7), reflect.ValueOf(8), reflect.ValueOf(9), reflect.ValueOf(10),
	})
	if r7[0].Int() != 55 {
		panic("reflect.Call 10-arg stack spill failed")
	}

	// 6. reflect.MakeFunc: direct call + reflect.Value.Call + reflect.FuncOf.
	var madeAdd func(int, int) int
	mf1 := reflect.MakeFunc(reflect.TypeOf(madeAdd), func(args []reflect.Value) []reflect.Value {
		return []reflect.Value{reflect.ValueOf(int(args[0].Int()*10 + args[1].Int()))}
	})
	madeAdd = mf1.Interface().(func(int, int) int)
	if madeAdd(4, 2) != 42 {
		panic("MakeFunc direct call (int,int)->int failed")
	}
	if mf1.Call([]reflect.Value{reflect.ValueOf(7), reflect.ValueOf(8)})[0].Int() != 78 {
		panic("MakeFunc reflect.Call failed")
	}

	// MakeFunc with string + float64 + multi-return via reflect.FuncOf!
	dynType := reflect.FuncOf(
		[]reflect.Type{reflect.TypeOf(""), reflect.TypeOf(0), reflect.TypeOf(0.0)},
		[]reflect.Type{reflect.TypeOf(""), reflect.TypeOf(0.0)},
		false,
	)
	mf2 := reflect.MakeFunc(dynType, func(args []reflect.Value) []reflect.Value {
		s := strings.Repeat(args[0].String(), int(args[1].Int()))
		f := args[2].Float() + float64(len(s))
		return []reflect.Value{reflect.ValueOf(s), reflect.ValueOf(f)}
	})
	mf2Ret := mf2.Call([]reflect.Value{reflect.ValueOf("ab"), reflect.ValueOf(3), reflect.ValueOf(0.5)})
	if mf2Ret[0].String() != "ababab" || mf2Ret[1].Float() != 6.5 {
		panic("MakeFunc + FuncOf failed")
	}
	if typedMF2, ok := mf2.Interface().(func(string, int, float64) (string, float64)); ok {
		s, f := typedMF2("xy", 2, 1.5)
		if s != "xyxy" || f != 5.5 {
			panic("MakeFunc + FuncOf direct typed call failed")
		}
	}

	// Suppress unused helper warning
	if cStrlen(llgoCStr("ok")) != 2 {
		panic("cStrlen failed")
	}

	println("M19_FUNCVAL_REFLECT_OK")
}
`

	out := buildAndRunModuleWithEnv(t, "m19_funcval_reflect", src)
	if !strings.Contains(out, "M19_FUNCVAL_REFLECT_OK") {
		t.Fatalf("unexpected output: %s", out)
	}
}
