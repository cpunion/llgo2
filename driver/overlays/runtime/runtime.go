//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

const Compiler = "gc"

func GC() { gcCollect() }

func Gosched() {
	rtGosched()
}

func Goexit() { rtGoexit() }

func Breakpoint() {}

func GOMAXPROCS(n int) int {
	if n < 1 {
		return int(rtSetGomaxprocs(0))
	}
	return int(rtSetGomaxprocs(int64(n)))
}

func NumCPU() int {
	n := int(rtNumCPU())
	if n < 1 {
		return 1
	}
	return n
}

func NumGoroutine() int {
	n := int(rtNumGoroutine())
	if n < 1 {
		return 1
	}
	return n
}

//go:noinline
func KeepAlive(x any) {}

func GOROOT() string {
	n := rtEnvCount()
	for i := int64(0); i < n; i++ {
		var l int64
		p := rtEnvPtr(i, &l)
		s := unsafe.String(p, int(l))
		if len(s) >= 7 && s[:7] == "GOROOT=" {
			return s[7:]
		}
	}
	return defaultGOROOT
}

func SetFinalizer(obj any, finalizer any) {
	if obj == nil {
		panic("runtime.SetFinalizer: first argument is nil")
	}
	objPair := *(*[2]unsafe.Pointer)(unsafe.Pointer(&obj))
	objT := objPair[0]
	objPtr := objPair[1]
	if rtTypeKind(objT) != abi.Pointer {
		panic("runtime.SetFinalizer: first argument is not a pointer")
	}
	if objPtr == nil {
		panic("runtime.SetFinalizer: cannot pass nil pointer to finalizer")
	}
	if finalizer == nil {
		rtSetFinalizer(objPtr, nil)
		return
	}
	finPair := *(*[2]unsafe.Pointer)(unsafe.Pointer(&finalizer))
	finT := finPair[0]
	finFV := finPair[1]
	if rtTypeKind(finT) != abi.Func {
		panic("runtime.SetFinalizer: second argument is not a function")
	}
	if finFV == nil {
		rtSetFinalizer(objPtr, nil)
		return
	}
	ft := (*abi.FuncType)(finT)
	if ft.NumIn() != 1 || ft.IsVariadic() {
		panic("runtime.SetFinalizer: cannot pass argument to finalizer")
	}
	argAbiT := ft.In(0)
	argT := unsafe.Pointer(argAbiT)
	argKind := argAbiT.Kind()
	ok := false
	var ifaceTab unsafe.Pointer
	if argT == objT {
		ok = true
	} else if argKind == abi.Pointer { // pointer: assignable if underlying elem type matches & one is unnamed
		objElem := (*abi.PtrType)(objT).Elem
		argElem := (*abi.PtrType)(argT).Elem
		if objElem == argElem && ((*abi.Type)(objT).TFlag&abi.TFlagNamed == 0 || argAbiT.TFlag&abi.TFlagNamed == 0) {
			ok = true
		}
	} else if argKind == abi.Interface { // interface: assignable if objT implements argT
		ifaceTab, ok = rtBuildIfaceTab(objT, argT, false)
	}
	if !ok {
		panic("runtime.SetFinalizer: cannot pass argument to finalizer")
	}
	outs := ft.OutSlice()
	var retSize int64
	if len(outs) == 1 {
		retSize = rtTypeSize(unsafe.Pointer(outs[0]))
	} else if len(outs) > 1 {
		for _, ot := range outs {
			sz := rtTypeSize(unsafe.Pointer(ot))
			retSize += (sz + 7) &^ 7
		}
	}
	ensureCleanupWorker()
	rtSetFinalizerEx(objPtr, finFV, ifaceTab, retSize)
}

type Cleanup struct {
	id uint64
}

func (c Cleanup) Stop() {
	if c.id != 0 {
		rtStopCleanup(c.id)
	}
}

var (
	cleanupWorkerStarted unsafe.Pointer
	cleanupWorkerSentinel int
)

func ensureCleanupWorker() {
	if rtAtomicCASPtr(&cleanupWorkerStarted, nil, unsafe.Pointer(&cleanupWorkerSentinel)) {
		prev := rtSynctestSetBubble(nil)
		prevSys := rtCoroSetSpawnSystem(1)
		go func() {
			for {
				rtCleanupRunNext()
			}
		}()
		rtCoroSetSpawnSystem(prevSys)
		rtSynctestSetBubble(prev)
	}
}

func AddCleanup[T, S any](ptr *T, cleanup func(S), arg S) Cleanup {
	if ptr == nil || cleanup == nil {
		return Cleanup{}
	}
	ensureCleanupWorker()
	cb := func() { cleanup(arg) }
	fv := *(*unsafe.Pointer)(unsafe.Pointer(&cb))
	id := rtAddCleanup(unsafe.Pointer(ptr), fv)
	return Cleanup{id: id}
}

type coro struct {
	toCoro   chan struct{}
	fromCoro chan struct{}
	inCoro   bool
}

//go:linkname newcoro runtime.newcoro
func newcoro(f func(*coro)) *coro {
	c := &coro{
		toCoro:   make(chan struct{}),
		fromCoro: make(chan struct{}),
	}
	go func() {
		<-c.toCoro
		c.inCoro = true
		defer func() {
			c.inCoro = false
			c.fromCoro <- struct{}{}
		}()
		f(c)
	}()
	return c
}

//go:linkname coroswitch runtime.coroswitch
func coroswitch(c *coro) {
	if c == nil {
		return
	}
	if c.inCoro {
		c.inCoro = false
		c.fromCoro <- struct{}{}
		<-c.toCoro
		c.inCoro = true
	} else {
		c.toCoro <- struct{}{}
		<-c.fromCoro
	}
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

//go:linkname goPanicDiv0 __llgo2_go_panic_div0
func goPanicDiv0() { panic(divideError) }

func gopanic(e any) { panic(e) }

//go:linkname goPanicRuntimeError __llgo2_go_panic_error
func goPanicRuntimeError(ptr *byte, n int64) {
	if ptr == nil || n <= 0 {
		panic(errorString("runtime error"))
	}
	s := string(unsafe.Slice(ptr, int(n)))
	const pfx = "runtime error: "
	if len(s) >= len(pfx) && s[:len(pfx)] == pfx {
		s = s[len(pfx):]
	}
	panic(errorString(s))
}

type TypeAssertionError struct {
	msg string
}

func (*TypeAssertionError) RuntimeError() {}

func (e *TypeAssertionError) Error() string {
	if e == nil || e.msg == "" {
		return "interface conversion: interface is nil, not interface"
	}
	return e.msg
}

//go:linkname goPanicTypeAssertionError __llgo2_go_panic_type_assert
func goPanicTypeAssertionError(ptr *byte, n int64) {
	var s string
	if ptr != nil && n > 0 {
		s = string(unsafe.Slice(ptr, int(n)))
	}
	panic(&TypeAssertionError{msg: s})
}

var staticUint64s [256]uint64

func init() {
	for i := 0; i < 256; i++ {
		staticUint64s[i] = uint64(i)
	}
	rtMprofSetRatePtr(unsafe.Pointer(&MemProfileRate))
}

//go:linkname runtimeGetStaticuint64s runtime.getStaticuint64s
func runtimeGetStaticuint64s() *[256]uint64 { return &staticUint64s }

//go:linkname runtimeReflectcall runtime.reflectcall
func runtimeReflectcall(stackArgsType, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs unsafe.Pointer) {
	rtCoroNoSuspendEnter()
	defer rtCoroNoSuspendExit()
	rtReflectcall(stackArgsType, fn, stackArgs, stackArgsSize, stackRetOffset, frameSize, regArgs)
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

//go:linkname runtimeNanotime runtime.nanotime
func runtimeNanotime() int64 {
	return rtNanotime()
}

//go:linkname runtimeGetAuxv runtime.getAuxv
func runtimeGetAuxv() []uintptr {
	var buf [128]uintptr
	n := rtGetAuxv(&buf[0], int64(len(buf)))
	if n <= 0 {
		return nil
	}
	out := make([]uintptr, n)
	copy(out, buf[:n])
	return out
}

//go:linkname runtimeMemmove runtime.memmove
func runtimeMemmove(dst, src unsafe.Pointer, n uintptr) {
	if n == 0 || dst == nil || src == nil || dst == src {
		return
	}
	const word = unsafe.Sizeof(uintptr(0))
	if (uintptr(dst)|uintptr(src)|n)&(word-1) == 0 {
		words := n / word
		if uintptr(dst) < uintptr(src) {
			for i := uintptr(0); i < words; i++ {
				*(*uintptr)(unsafe.Add(dst, i*word)) = *(*uintptr)(unsafe.Add(src, i*word))
			}
		} else {
			for i := words; i > 0; i-- {
				off := (i - 1) * word
				*(*uintptr)(unsafe.Add(dst, off)) = *(*uintptr)(unsafe.Add(src, off))
			}
		}
		return
	}
	rtMemmove(dst, src, int64(n), false)
}

//go:linkname runtimeMemclrNoHeapPointers runtime.memclrNoHeapPointers
func runtimeMemclrNoHeapPointers(ptr unsafe.Pointer, n uintptr) {
	if n == 0 || ptr == nil {
		return
	}
	const word = unsafe.Sizeof(uintptr(0))
	if (uintptr(ptr)|n)&(word-1) == 0 {
		words := n / word
		for i := uintptr(0); i < words; i++ {
			*(*uintptr)(unsafe.Add(ptr, i*word)) = 0
		}
		return
	}
	rtMemclr(ptr, int64(n))
}

// Pinner is a set of Go objects each pinned to a fixed location in memory.
// Because llgo2's GC is non-moving, retaining references until Unpin is sufficient
// to keep pinned objects alive at their exact addresses.
type Pinner struct {
	pinner *pinnerState
}

type pinnerState struct {
	refs     []unsafe.Pointer
	refStore [4]unsafe.Pointer
}

func (p *Pinner) Pin(pointer any) {
	if pointer == nil {
		return
	}
	ef := *(*[2]unsafe.Pointer)(unsafe.Pointer(&pointer))
	typ := (*abi.Type)(ef[0])
	if typ == nil {
		return
	}
	k := typ.Kind()
	if k != abi.Pointer && k != abi.UnsafePointer && k != abi.Func {
		panic(errorString("runtime.Pinner: argument is not a pointer"))
	}
	if ef[1] == nil {
		return
	}
	if p.pinner == nil {
		ps := new(pinnerState)
		ps.refs = ps.refStore[:0]
		p.pinner = ps
	}
	p.pinner.refs = append(p.pinner.refs, ef[1])
}

func (p *Pinner) Unpin() {
	if p == nil || p.pinner == nil {
		return
	}
	clear(p.pinner.refs)
	p.pinner.refs = p.pinner.refStore[:0]
}
