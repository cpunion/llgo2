//go:build llgo2

package runtime

import "unsafe"

const Compiler = "gc"

func GC() { gcCollect() }

func Gosched() {
	rtYield()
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
	if rtTypeKind(objT) != 22 { // abi.Pointer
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
	if rtTypeKind(finT) != 19 { // abi.Func
		panic("runtime.SetFinalizer: second argument is not a function")
	}
	if finFV == nil {
		rtSetFinalizer(objPtr, nil)
		return
	}
	ft := (*rtAbiFuncType)(finT)
	inCount := int(ft.InCount)
	outCount := int(ft.OutCount & 0x7fff)
	isVariadic := (ft.OutCount & 0x8000) != 0
	if inCount != 1 || isVariadic {
		panic("runtime.SetFinalizer: cannot pass argument to finalizer")
	}
	ioOff := unsafe.Sizeof(rtAbiFuncType{})
	if ft.TFlag&1 != 0 { // abi.TFlagUncommon
		ioOff += 16
	}
	inOut := unsafe.Slice((*unsafe.Pointer)(unsafe.Add(finT, ioOff)), inCount+outCount)
	argT := inOut[0]
	argKind := rtTypeKind(argT)
	ok := false
	var ifaceTab unsafe.Pointer
	if argT == objT {
		ok = true
	} else if argKind == 22 { // pointer: assignable if underlying elem type matches & one is unnamed
		objElem := (*rtAbiPtrType)(objT).Elem
		argElem := (*rtAbiPtrType)(argT).Elem
		if objElem == argElem && ((*rtAbiType)(objT).TFlag&4 == 0 || (*rtAbiType)(argT).TFlag&4 == 0) {
			ok = true
		}
	} else if argKind == 20 { // interface: assignable if objT implements argT
		ifaceTab, ok = rtBuildIfaceTab(objT, argT, false)
	}
	if !ok {
		panic("runtime.SetFinalizer: cannot pass argument to finalizer")
	}
	var retSize int64
	if outCount == 1 {
		retSize = rtTypeSize(inOut[1])
	} else if outCount > 1 {
		for i := 0; i < outCount; i++ {
			sz := rtTypeSize(inOut[1+i])
			retSize += (sz + 7) &^ 7
		}
	}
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
		go func() {
			for {
				fv := rtCleanupDequeue()
				if fv != nil {
					rtCallFV0(fv)
					rtCleanupDone()
				}
			}
		}()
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

//go:linkname goPanicDiv0 __llgo2_go_panic_div0
func goPanicDiv0() { panic(divideError) }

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

//go:linkname runtimeMemhash runtime.memhash
func runtimeMemhash(p unsafe.Pointer, seed, s uintptr) uintptr {
	h := uint64(seed) ^ 14695981039346656037
	if p != nil && s > 0 {
		b := unsafe.Slice((*byte)(p), int(s))
		for _, c := range b {
			h ^= uint64(c)
			h *= 1099511628211
		}
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return uintptr(h)
}

//go:linkname runtimeMemhash32 runtime.memhash32
func runtimeMemhash32(p unsafe.Pointer, seed uintptr) uintptr {
	return runtimeMemhash(p, seed, 4)
}

//go:linkname runtimeMemhash64 runtime.memhash64
func runtimeMemhash64(p unsafe.Pointer, seed uintptr) uintptr {
	return runtimeMemhash(p, seed, 8)
}

//go:linkname runtimeFastrand64 runtime.fastrand64
func runtimeFastrand64() uint64 {
	return runtimeRand()
}

//go:linkname runtimeNanotime runtime.nanotime
func runtimeNanotime() int64 {
	return rtNanotime()
}

//go:linkname runtimeGetAuxv runtime.getAuxv
func runtimeGetAuxv() []uintptr {
	return nil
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
