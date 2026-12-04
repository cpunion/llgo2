//go:build llgo2

package runtime

import "unsafe"

const Compiler = "llgo2"

func GC() { gcCollect() }

func Gosched() {
	rtYield()
	rtGosched()
}

func Goexit() { panic("runtime.Goexit") }

func GOMAXPROCS(n int) int {
	if n < 1 {
		return int(rtSetGomaxprocs(0))
	}
	return int(rtSetGomaxprocs(int64(n)))
}

func NumCPU() int { return 1 }

func NumGoroutine() int { return 1 }

func KeepAlive(x any) {}

func GOROOT() string { return "" }

type Func struct {
	name string
}

func (f *Func) Name() string {
	if f == nil {
		return ""
	}
	return f.name
}

func Caller(skip int) (pc uintptr, file string, line int, ok bool) {
	return 0, "", 0, false
}

func FuncForPC(pc uintptr) *Func {
	return nil
}

type Frame struct {
	PC       uintptr
	Func     *Func
	Function string
	File     string
	Line     int
	Entry    uintptr
}

type Frames struct{}

func (ci *Frames) Next() (frame Frame, more bool) {
	return Frame{}, false
}

func Callers(skip int, pc []uintptr) int {
	return 0
}

func CallersFrames(callers []uintptr) *Frames {
	return &Frames{}
}

func Stack(buf []byte, all bool) int {
	return 0
}

func SetFinalizer(obj any, finalizer any) {}

type Cleanup struct{}

func (c Cleanup) Stop() {}

func AddCleanup[T, S any](ptr *T, cleanup func(S), arg S) Cleanup {
	return Cleanup{}
}

type coro struct{}

//go:linkname newcoro runtime.newcoro
func newcoro(f func(*coro)) *coro {
	return &coro{}
}

//go:linkname coroswitch runtime.coroswitch
func coroswitch(c *coro) {}

var randState uint64 = 0x9e3779b97f4a7c15

//go:linkname runtimeRand runtime.rand
func runtimeRand() uint64 {
	x := randState
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	randState = x
	return x
}

//go:linkname runtimeBootstrapRand runtime.bootstrapRand
func runtimeBootstrapRand() uint64 { return runtimeRand() }

//go:linkname runtimeRandn runtime.randn
func runtimeRandn(n uint32) uint32 {
	return uint32((uint64(uint32(runtimeRand())) * uint64(n)) >> 32)
}

type Error interface {
	error
	RuntimeError()
}

type errorString string

func (e errorString) RuntimeError() {}
func (e errorString) Error() string { return "runtime error: " + string(e) }

//go:linkname overflowError runtime.overflowError
var overflowError = error(errorString("integer overflow"))

//go:linkname divideError runtime.divideError
var divideError = error(errorString("integer divide by zero"))

var staticUint64s [256]uint64

func init() {
	for i := 0; i < 256; i++ {
		staticUint64s[i] = uint64(i)
	}
}

//go:linkname runtimeGetStaticuint64s runtime.getStaticuint64s
func runtimeGetStaticuint64s() *[256]uint64 { return &staticUint64s }

//go:linkname runtimeReflectcall runtime.reflectcall
func runtimeReflectcall(stackArgsType, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs unsafe.Pointer) {
}

// internal/abi FuncPC fallback for indirect calls (direct calls are lowered as intrinsics).

//go:linkname abiFuncPCABI0 internal/abi.FuncPCABI0
func abiFuncPCABI0(f any) uintptr {
	p := *(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(&f), 8))
	if p == nil {
		return 0
	}
	return *(*uintptr)(p)
}

//go:linkname abiFuncPCABIInternal internal/abi.FuncPCABIInternal
func abiFuncPCABIInternal(f any) uintptr {
	return abiFuncPCABI0(f)
}
