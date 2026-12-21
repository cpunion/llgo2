//go:build llgo2

package runtime

import "unsafe"

//go:linkname rtCFenceEnable C.__llgo2_c_fence_enable
func rtCFenceEnable()

//go:linkname rtSetCgoCBTramp C.__llgo2_set_cgo_cb_tramp
func rtSetCgoCBTramp(fv unsafe.Pointer)

//go:linkname rtCallCgoExp C.__llgo2_call_cgo_exp
func rtCallCgoExp(fn, a unsafe.Pointer)

//go:linkname rtCFenceInterceptPanic C.__llgo2_c_fence_intercept_if_panicking
func rtCFenceInterceptPanic()

// rtCgoCallbackTramp wraps C->Go //export invocations (from crosscall2) in a
// Go DWARF EH frame so that any unrecovered panic or runtime.Goexit escaping
// back into an enclosing C frame (e.g. Alpine musl bsearch/qsort with 0 FDEs,
// -fno-unwind-tables .so, hand-written asm, or C++ noexcept) is intercepted
// right at the Go boundary and jumped cleanly to the enclosing Go->C fence
// (discarding the C stack identically to Go's runtime.unwindm).
//
//go:noinline
func rtCgoCallbackTramp(fn, a unsafe.Pointer) {
	defer rtCFenceInterceptPanic()
	rtCallCgoExp(fn, a)
}

// rtRegisterCgoCallbackTramp is called from cgo-generated init() only in
// packages that declare //export functions, keeping non-cgo and callback-free
// binaries free of C-fence overhead.
//
//go:linkname rtRegisterCgoCallbackTramp runtime.__llgo2_register_cgo_cb_tramp
func rtRegisterCgoCallbackTramp() {
	rtCFenceEnable()
	cb := rtCgoCallbackTramp
	rtSetCgoCBTramp(*(*unsafe.Pointer)(unsafe.Pointer(&cb)))
}
