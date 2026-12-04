package llvm_test

import (
	"runtime"
	"strings"
	"testing"
)

func TestM19DynamicLLVMIntrinsicsAndMinimalBuiltins(t *testing.T) {
	archIntrinsicDecl := ""
	archIntrinsicCall := `println("arch=skip")`
	if runtime.GOARCH == "arm64" {
		archIntrinsicDecl = `
//go:linkname crc32cb llvm.aarch64.crc32cb
func crc32cb(crc uint32, v uint32) uint32
`
		archIntrinsicCall = `
	c := crc32cb(0, 0x41)
	if c == 0 {
		panic("aarch64 crc32cb returned 0")
	}
	println("arch=ok")
`
	} else if runtime.GOARCH == "amd64" {
		archIntrinsicDecl = `
//go:linkname crc32b llvm.x86.sse42.crc32.32.8
func crc32b(crc uint32, v uint8) uint32
`
		archIntrinsicCall = `
	c := crc32b(0, 0x41)
	if c == 0 {
		panic("x86 crc32b returned 0")
	}
	println("arch=ok")
`
	}

	src := `package main

import (
	"unsafe"
)

//go:linkname ctpop64 llvm.ctpop.i64
func ctpop64(x uint64) uint64

//go:linkname fshl32 llvm.fshl.i32
func fshl32(a, b, s uint32) uint32

//go:linkname ctlz64 llvm.ctlz
func ctlz64(x uint64, isZeroPoison bool) uint64

//go:linkname saddOvf llvm.sadd.with.overflow
func saddOvf(a, b int64) (int64, bool)

//go:linkname sqrt64 llvm.sqrt
func sqrt64(x float64) float64

//go:linkname fma64 llvm.fma
func fma64(a, b, c float64) float64

//go:linkname cstr llgo.cstr
func cstr(s string) *byte

//go:linkname allocaBytes llgo.alloca
func allocaBytes(n uintptr) unsafe.Pointer

//go:linkname allocaCStr llgo.allocaCStr
func allocaCStr(s string) *byte

//go:linkname funcAddr llgo.funcAddr
func funcAddr(fn func()) uintptr

//go:linkname keepAlive llgo.keepAlive
func keepAlive(p unsafe.Pointer)

//go:linkname noescape llgo.noescape
func noescape(p unsafe.Pointer) unsafe.Pointer

//go:linkname cStrlen C.strlen
func cStrlen(p *byte) uintptr
` + archIntrinsicDecl + `
func dummyTarget() {}

func main() {
	if ctpop64(0xF0F000FF) != 16 {
		panic("ctpop64 failed")
	}
	if fshl32(0x12345678, 0x12345678, 8) != 0x34567812 {
		panic("fshl32 failed")
	}
	if ctlz64(0x00FF000000000000, false) != 8 {
		panic("ctlz64 failed")
	}
	sum1, ovf1 := saddOvf(10, 20)
	if sum1 != 30 || ovf1 {
		panic("saddOvf no-overflow failed")
	}
	_, ovf2 := saddOvf(1<<62, 1<<62)
	if !ovf2 {
		panic("saddOvf overflow failed")
	}
	if sqrt64(81.0) != 9.0 {
		panic("sqrt64 failed")
	}
	if fma64(3.0, 4.0, 5.0) != 17.0 {
		panic("fma64 failed")
	}

	// Minimal llgo.* builtins
	if cStrlen(cstr("hello")) != 5 {
		panic("llgo.cstr failed")
	}
	buf := allocaBytes(16)
	*(*uint64)(noescape(buf)) = 0xCAFEBABE
	keepAlive(buf)
	if *(*uint64)(buf) != 0xCAFEBABE {
		panic("llgo.alloca/noescape/keepAlive failed")
	}
	dyn := "world" + "!"
	cs := allocaCStr(dyn)
	if cStrlen(cs) != 6 {
		panic("llgo.allocaCStr failed")
	}
	if funcAddr(dummyTarget) == 0 {
		panic("llgo.funcAddr failed")
	}
` + archIntrinsicCall + `
	println("intrinsics=PASS")
}
`
	out := buildAndRunModuleWithEnv(t, "m19_intrinsics", src)
	if !strings.Contains(out, "intrinsics=PASS") {
		t.Fatalf("unexpected output: %q", out)
	}
	if (runtime.GOARCH == "arm64" || runtime.GOARCH == "amd64") && !strings.Contains(out, "arch=ok") {
		t.Fatalf("expected arch=ok on %s, got: %q", runtime.GOARCH, out)
	}
}
