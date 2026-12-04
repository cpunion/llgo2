// Package llvm implements llgo2's self-owned LLVM 22 backend using a minimal
// 6-function C++20 RAII shim (cshim.cpp). Each package crosses the CGo boundary
// exactly ONCE using the compact Low-MIR binary wire format.
package llvm

/*
#cgo darwin CXXFLAGS: -I/opt/homebrew/opt/llvm@22/include -std=c++17 -fno-exceptions
#cgo darwin LDFLAGS: -L/opt/homebrew/opt/llvm@22/lib -Wl,-rpath,/opt/homebrew/opt/llvm@22/lib -lLLVM-22
#cgo linux CXXFLAGS: -I/usr/lib/llvm-22/include -std=c++17 -fno-exceptions
#cgo linux LDFLAGS: -L/usr/lib/llvm-22/lib -Wl,-rpath,/usr/lib/llvm-22/lib -lLLVM-22

#include <stdlib.h>
#include "llgo2_llvm.h"
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/wire"
	"github.com/xgo-dev/llgo2/target"
)

// Backend wraps a reusable LLVM 22 native session (LLVMContext + TargetMachine).
type Backend struct {
	mu   sync.Mutex
	sess *C.llgo2_session
	spec *target.Spec
}

// New creates a self-owned LLVM 22 Backend configured for spec.
func New(spec *target.Spec, optLevel backend.OptLevel, functionSections bool) (*Backend, error) {
	if spec == nil {
		return nil, fmt.Errorf("backend/llvm: target spec is required")
	}
	cTriple := C.CString(spec.Triple)
	defer C.free(unsafe.Pointer(cTriple))
	cCPU := C.CString(spec.CPU)
	defer C.free(unsafe.Pointer(cCPU))
	cFeat := C.CString(spec.Features)
	defer C.free(unsafe.Pointer(cFeat))

	var fs C.uint8_t
	if functionSections {
		fs = 1
	}
	sopts := C.llgo2_session_opts{
		triple:            cTriple,
		cpu:               cCPU,
		features:          cFeat,
		opt_level:         C.uint8_t(optLevel),
		function_sections: fs,
	}
	var cErr *C.char
	sess := C.llgo2_session_create(&sopts, &cErr)
	if sess == nil {
		msg := "unknown LLVM session error"
		if cErr != nil {
			msg = C.GoString(cErr)
			C.llgo2_string_free(cErr)
		}
		return nil, fmt.Errorf("backend/llvm: %s", msg)
	}
	return &Backend{sess: sess, spec: spec}, nil
}

// CompileUnit encodes unit to Low-MIR wire bytes and invokes the LLVM 22 C++20
// shim in a SINGLE CGo call.
func (b *Backend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if unit == nil {
		return nil, fmt.Errorf("backend/llvm: nil compilation unit")
	}
	buf := wire.Encode(unit)
	if len(buf) == 0 {
		return nil, fmt.Errorf("backend/llvm: empty wire buffer")
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sess == nil {
		return nil, fmt.Errorf("backend/llvm: session already closed")
	}

	copts := C.llgo2_compile_opts{
		opt_level:    C.uint8_t(opts.OptLevel),
		emit_object:  boolU8(opts.EmitObject),
		emit_ir:      boolU8(opts.EmitIR),
		emit_bitcode: boolU8(opts.EmitBitcode),
		debug_info:   boolU8(opts.DebugInfo),
	}
	var cres C.llgo2_compile_result
	var cErr *C.char
	rc := C.llgo2_compile_unit(
		b.sess,
		(*C.uint8_t)(unsafe.Pointer(&buf[0])),
		C.size_t(len(buf)),
		&copts,
		&cres,
		&cErr,
	)
	if rc != 0 {
		msg := "LLVM compilation failed"
		if cErr != nil {
			msg = C.GoString(cErr)
			C.llgo2_string_free(cErr)
		}
		return nil, fmt.Errorf("backend/llvm: %s", msg)
	}
	defer C.llgo2_result_free(&cres)

	res := &backend.Result{}
	if cres.obj_len > 0 && cres.obj_data != nil {
		res.Object = C.GoBytes(unsafe.Pointer(cres.obj_data), C.int(cres.obj_len))
	}
	if cres.bc_len > 0 && cres.bc_data != nil {
		res.Bitcode = C.GoBytes(unsafe.Pointer(cres.bc_data), C.int(cres.bc_len))
	}
	if cres.ir_len > 0 && cres.ir_text != nil {
		res.IR = C.GoStringN(cres.ir_text, C.int(cres.ir_len))
	}
	return res, nil
}

// CompileLL compiles textual LLVM IR (.ll) directly in-memory through our
// LLVM 22 C++20 session (used for Plan 9 .s assembly translated by internal/plan9asm).
func (b *Backend) CompileLL(llText string, opts backend.Options) (*backend.Result, error) {
	if len(llText) == 0 {
		return nil, fmt.Errorf("backend/llvm: empty LL text")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sess == nil {
		return nil, fmt.Errorf("backend/llvm: session already closed")
	}
	copts := C.llgo2_compile_opts{
		opt_level:    C.uint8_t(opts.OptLevel),
		emit_object:  boolU8(opts.EmitObject),
		emit_ir:      boolU8(opts.EmitIR),
		emit_bitcode: boolU8(opts.EmitBitcode),
		debug_info:   boolU8(opts.DebugInfo),
	}
	var cres C.llgo2_compile_result
	var cErr *C.char
	cstr := C.CString(llText)
	defer C.free(unsafe.Pointer(cstr))
	rc := C.llgo2_compile_ll(
		b.sess,
		cstr,
		C.size_t(len(llText)),
		&copts,
		&cres,
		&cErr,
	)
	if rc != 0 {
		msg := "LLVM LL compilation failed"
		if cErr != nil {
			msg = C.GoString(cErr)
			C.llgo2_string_free(cErr)
		}
		return nil, fmt.Errorf("backend/llvm: %s", msg)
	}
	defer C.llgo2_result_free(&cres)

	res := &backend.Result{}
	if cres.obj_len > 0 && cres.obj_data != nil {
		res.Object = C.GoBytes(unsafe.Pointer(cres.obj_data), C.int(cres.obj_len))
	}
	if cres.bc_len > 0 && cres.bc_data != nil {
		res.Bitcode = C.GoBytes(unsafe.Pointer(cres.bc_data), C.int(cres.bc_len))
	}
	if cres.ir_len > 0 && cres.ir_text != nil {
		res.IR = C.GoStringN(cres.ir_text, C.int(cres.ir_len))
	}
	return res, nil
}

// Close releases the underlying LLVM 22 session resources.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sess != nil {
		C.llgo2_session_destroy(b.sess)
		b.sess = nil
	}
	return nil
}

func boolU8(v bool) C.uint8_t {
	if v {
		return 1
	}
	return 0
}
