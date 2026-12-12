// Package llvm implements llgo2's self-owned LLVM 22 backend using a minimal
// 6-function C++20 RAII shim (cshim.cpp). Each package crosses the CGo boundary
// exactly ONCE using the compact Low-MIR binary wire format.
//
// Backend maintains an internal pool of independent llgo2_session handles (each
// owning its own LLVMContext and TargetMachine) so multiple goroutines can run
// CompileUnit and CompileLL concurrently across CPU cores, and a single Backend
// instance can be reused across requests in a future resident build server.
package llvm

/*
#cgo darwin CXXFLAGS: -I/opt/homebrew/opt/llvm@22/include -std=c++17 -fno-exceptions
#cgo darwin LDFLAGS: -L/opt/homebrew/opt/llvm@22/lib -Wl,-rpath,/opt/homebrew/opt/llvm@22/lib -lLLVM-22
#cgo linux CXXFLAGS: -I/usr/lib/llvm-22/include -std=c++17 -fno-exceptions
#cgo linux LDFLAGS: -L/usr/lib/llvm-22/lib -Wl,-rpath,/usr/lib/llvm-22/lib -lLLVM-22
#cgo windows,arm64 CXXFLAGS: -IC:/msys64/clangarm64/include -std=c++17 -fno-exceptions
#cgo windows,arm64 LDFLAGS: -LC:/msys64/clangarm64/lib -lLLVM-22
#cgo windows,amd64 CXXFLAGS: -IC:/msys64/clang64/include -std=c++17 -fno-exceptions
#cgo windows,amd64 LDFLAGS: -LC:/msys64/clang64/lib -lLLVM-22

#include <stdlib.h>
#include "llgo2_llvm.h"
*/
import "C"

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/wire"
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

// Backend wraps a concurrency-safe pool of LLVM 22 native sessions.
type Backend struct {
	spec             *target.Spec
	optLevel         backend.OptLevel
	functionSections bool
	irOnly           bool

	mu     sync.Mutex
	closed bool
	idle   []*C.llgo2_session
	all    []*C.llgo2_session
}

// New creates a self-owned LLVM 22 Backend configured for spec.
func New(spec *target.Spec, optLevel backend.OptLevel, functionSections bool) (*Backend, error) {
	if spec == nil {
		return nil, fmt.Errorf("backend/llvm: target spec is required")
	}
	b := &Backend{
		spec:             spec,
		optLevel:         optLevel,
		functionSections: functionSections,
	}
	// Eagerly create one session so invalid triples/targets fail immediately.
	sess, err := b.createSession()
	if err != nil {
		return nil, err
	}
	b.irOnly = C.llgo2_session_has_target_machine(sess) == 0
	b.idle = append(b.idle, sess)
	b.all = append(b.all, sess)
	return b, nil
}

func (b *Backend) createSession() (*C.llgo2_session, error) {
	cTriple := C.CString(b.spec.Triple)
	defer C.free(unsafe.Pointer(cTriple))
	cCPU := C.CString(b.spec.CPU)
	defer C.free(unsafe.Pointer(cCPU))
	cFeat := C.CString(b.spec.Features)
	defer C.free(unsafe.Pointer(cFeat))

	var fs C.uint8_t
	if b.functionSections {
		fs = 1
	}
	sopts := C.llgo2_session_opts{
		triple:            cTriple,
		cpu:               cCPU,
		features:          cFeat,
		opt_level:         C.uint8_t(b.optLevel),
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
	return sess, nil
}

func (b *Backend) acquireSession() (*C.llgo2_session, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, fmt.Errorf("backend/llvm: session already closed")
	}
	if n := len(b.idle); n > 0 {
		s := b.idle[n-1]
		b.idle = b.idle[:n-1]
		b.mu.Unlock()
		return s, nil
	}
	b.mu.Unlock()

	s, err := b.createSession()
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		C.llgo2_session_destroy(s)
		return nil, fmt.Errorf("backend/llvm: session already closed")
	}
	b.all = append(b.all, s)
	b.mu.Unlock()
	return s, nil
}

func (b *Backend) releaseSession(s *C.llgo2_session) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.idle = append(b.idle, s)
	b.mu.Unlock()
}

// BackendCacheKey identifies the LLVM 22 backend in shared driver caches.
func (b *Backend) BackendCacheKey(*target.Spec) string { return "llvm" }

// CompileUnit encodes unit to Low-MIR wire bytes and invokes the LLVM 22 C++20
// shim in a SINGLE CGo call. Safe for concurrent calls across goroutines.
func (b *Backend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if unit == nil {
		return nil, fmt.Errorf("backend/llvm: nil compilation unit")
	}
	unit = lower.LowerRTTI(unit, lower.Options{
		OptLevel:    opts.OptLevel,
		GOROOTMinor: opts.GOROOTMinor,
		HasPGOGen:   opts.PGOGenDir != "",
	})
	unit = lower.LowerOps(unit, lower.OpsOptions{
		OptLevel:         opts.OptLevel,
		EmitBitcode:      opts.EmitBitcode,
		HasWPD:           len(opts.WPDTargets) > 0,
		FloatToUint32Sat: opts.FloatToUint32Sat,
	})
	unit = lower.LowerCABI(unit)
	unit = lower.LowerDefer(unit)
	buf := wire.Encode(unit)
	if len(buf) == 0 {
		return nil, fmt.Errorf("backend/llvm: empty wire buffer")
	}

	sess, err := b.acquireSession()
	if err != nil {
		return nil, err
	}
	defer b.releaseSession(sess)

	needExternalObj := b.irOnly && opts.EmitObject
	var cPGOProf, cPGOGen, cSan *C.char
	if opts.PGOProfile != "" {
		cPGOProf = C.CString(opts.PGOProfile)
		defer C.free(unsafe.Pointer(cPGOProf))
	}
	if opts.PGOGenDir != "" {
		cPGOGen = C.CString(opts.PGOGenDir)
		defer C.free(unsafe.Pointer(cPGOGen))
	}
	if opts.Sanitizer != "" {
		cSan = C.CString(opts.Sanitizer)
		defer C.free(unsafe.Pointer(cSan))
	}
	var emitLines C.int8_t
	if opts.ForceLineTables {
		emitLines = 1
	} else if opts.DisableLineTables {
		emitLines = -1
	}
	var cWPDBlob *C.char
	if len(opts.WPDTargets) > 0 && !opts.EmitBitcode {
		keys := make([]string, 0, len(opts.WPDTargets))
		for k := range opts.WPDTargets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var wb strings.Builder
		for _, k := range keys {
			tgts := opts.WPDTargets[k]
			if len(tgts) == 0 || len(tgts) > 2 {
				continue
			}
			wb.WriteString(k)
			wb.WriteByte('\t')
			for ti, s := range tgts {
				if ti > 0 {
					wb.WriteByte('\x1f')
				}
				wb.WriteString(s)
			}
			wb.WriteByte('\n')
		}
		if wb.Len() > 0 {
			cWPDBlob = C.CString(wb.String())
			defer C.free(unsafe.Pointer(cWPDBlob))
		}
	}
	copts := C.llgo2_compile_opts{
		opt_level:           C.uint8_t(opts.OptLevel),
		emit_object:         boolU8(opts.EmitObject && !needExternalObj),
		emit_ir:             boolU8(opts.EmitIR || needExternalObj),
		emit_bitcode:        boolU8(opts.EmitBitcode),
		debug_info:          boolU8(opts.DebugInfo),
		float_to_uint32_sat: boolU8(opts.FloatToUint32Sat),
		goroot_minor:        C.uint8_t(opts.GOROOTMinor),
		emit_line_tables:    emitLines,
		pgo_profile:         cPGOProf,
		pgo_gen_dir:         cPGOGen,
		sanitizer:           cSan,
		wpd_blob:            cWPDBlob,
	}
	var cres C.llgo2_compile_result
	var cErr *C.char
	var traceStart time.Time
	traceCompile := os.Getenv("LLGO2_TRACE_COMPILE") != ""
	if traceCompile {
		traceStart = time.Now()
		maxFn, maxVals := "", 0
		for _, fn := range unit.Funcs {
			if len(fn.Values) > maxVals {
				maxVals = len(fn.Values)
				maxFn = fn.Name
			}
		}
		fmt.Fprintf(os.Stderr, "[llgo2-compile-start] pkg=%s funcs=%d maxFn=%s(%d)\n", unit.PkgPath, len(unit.Funcs), maxFn, maxVals)
	}
	rc := C.llgo2_compile_unit(
		sess,
		(*C.uint8_t)(unsafe.Pointer(&buf[0])),
		C.size_t(len(buf)),
		&copts,
		&cres,
		&cErr,
	)
	if traceCompile {
		if dt := time.Since(traceStart); dt >= 100*time.Millisecond {
			fmt.Fprintf(os.Stderr, "[llgo2-compile-done] pkg=%s dur=%v funcs=%d\n", unit.PkgPath, dt, len(unit.Funcs))
		}
	}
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
	if needExternalObj {
		obj, herr := compileIRViaExternalClang(b.spec, res.IR, opts.OptLevel, b.functionSections || opts.FunctionSections)
		if herr != nil {
			return nil, fmt.Errorf("backend/llvm: %w", herr)
		}
		res.Object = obj
		if !opts.EmitIR {
			res.IR = ""
		}
	}
	return res, nil
}

// CompileLL compiles textual LLVM IR (.ll) directly in-memory through a pooled
// LLVM 22 C++20 session. Safe for concurrent calls across goroutines.
func (b *Backend) CompileLL(llText string, opts backend.Options) (*backend.Result, error) {
	if len(llText) == 0 {
		return nil, fmt.Errorf("backend/llvm: empty LL text")
	}
	sess, err := b.acquireSession()
	if err != nil {
		return nil, err
	}
	defer b.releaseSession(sess)

	needExternalObj := b.irOnly && opts.EmitObject
	var cPGOProf, cPGOGen, cSan *C.char
	if opts.PGOProfile != "" {
		cPGOProf = C.CString(opts.PGOProfile)
		defer C.free(unsafe.Pointer(cPGOProf))
	}
	if opts.PGOGenDir != "" {
		cPGOGen = C.CString(opts.PGOGenDir)
		defer C.free(unsafe.Pointer(cPGOGen))
	}
	if opts.Sanitizer != "" {
		cSan = C.CString(opts.Sanitizer)
		defer C.free(unsafe.Pointer(cSan))
	}
	var emitLines C.int8_t
	if opts.ForceLineTables {
		emitLines = 1
	} else if opts.DisableLineTables {
		emitLines = -1
	}
	var cWPDBlob *C.char
	if len(opts.WPDTargets) > 0 && !opts.EmitBitcode {
		keys := make([]string, 0, len(opts.WPDTargets))
		for k := range opts.WPDTargets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var wb strings.Builder
		for _, k := range keys {
			tgts := opts.WPDTargets[k]
			if len(tgts) == 0 || len(tgts) > 2 {
				continue
			}
			wb.WriteString(k)
			wb.WriteByte('\t')
			for ti, s := range tgts {
				if ti > 0 {
					wb.WriteByte('\x1f')
				}
				wb.WriteString(s)
			}
			wb.WriteByte('\n')
		}
		if wb.Len() > 0 {
			cWPDBlob = C.CString(wb.String())
			defer C.free(unsafe.Pointer(cWPDBlob))
		}
	}
	copts := C.llgo2_compile_opts{
		opt_level:           C.uint8_t(opts.OptLevel),
		emit_object:         boolU8(opts.EmitObject && !needExternalObj),
		emit_ir:             boolU8(opts.EmitIR || needExternalObj),
		emit_bitcode:        boolU8(opts.EmitBitcode),
		debug_info:          boolU8(opts.DebugInfo),
		float_to_uint32_sat: boolU8(opts.FloatToUint32Sat),
		goroot_minor:        C.uint8_t(opts.GOROOTMinor),
		emit_line_tables:    emitLines,
		pgo_profile:         cPGOProf,
		pgo_gen_dir:         cPGOGen,
		sanitizer:           cSan,
		wpd_blob:            cWPDBlob,
	}
	var cres C.llgo2_compile_result
	var cErr *C.char
	cstr := C.CString(llText)
	defer C.free(unsafe.Pointer(cstr))
	rc := C.llgo2_compile_ll(
		sess,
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
	if needExternalObj {
		obj, herr := compileIRViaExternalClang(b.spec, res.IR, opts.OptLevel, b.functionSections || opts.FunctionSections)
		if herr != nil {
			return nil, fmt.Errorf("backend/llvm: %w", herr)
		}
		res.Object = obj
		if !opts.EmitIR {
			res.IR = ""
		}
	}
	return res, nil
}

// LinkThinLTO runs in-process LLVM 22 parallel ThinLTO across Go and C/C++
// bitcode inputs, writing native object files into outDir (reusing cacheDir).
func (b *Backend) LinkThinLTO(bcPaths []string, outDir, cacheDir string, optLevel backend.OptLevel, wpdTargets map[string][]string) ([]string, error) {
	if len(bcPaths) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	if cacheDir != "" {
		_ = os.MkdirAll(cacheDir, 0o755)
	}
	triple := ""
	cpu := ""
	features := ""
	if b.spec != nil {
		triple = b.spec.Triple
		cpu = b.spec.CPU
		features = b.spec.Features
	}
	cTriple := C.CString(triple)
	defer C.free(unsafe.Pointer(cTriple))
	cCPU := C.CString(cpu)
	defer C.free(unsafe.Pointer(cCPU))
	cFeat := C.CString(features)
	defer C.free(unsafe.Pointer(cFeat))
	cCache := C.CString(cacheDir)
	defer C.free(unsafe.Pointer(cCache))
	cOut := C.CString(outDir)
	defer C.free(unsafe.Pointer(cOut))

	cPaths := make([]*C.char, len(bcPaths))
	for i, p := range bcPaths {
		cPaths[i] = C.CString(p)
	}
	defer func() {
		for _, cp := range cPaths {
			C.free(unsafe.Pointer(cp))
		}
	}()

	var cWPDKeys, cWPDTargets []*C.char
	var wpdKeysPtr, wpdTargetsPtr **C.char
	if len(wpdTargets) > 0 {
		keys := make([]string, 0, len(wpdTargets))
		for k := range wpdTargets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		cWPDKeys = make([]*C.char, 0, len(keys))
		cWPDTargets = make([]*C.char, 0, len(keys))
		for _, k := range keys {
			tgts := wpdTargets[k]
			if len(tgts) == 0 || len(tgts) > 2 {
				continue
			}
			cWPDKeys = append(cWPDKeys, C.CString(k))
			cWPDTargets = append(cWPDTargets, C.CString(strings.Join(tgts, "\x1f")))
		}
		defer func() {
			for _, p := range cWPDKeys {
				C.free(unsafe.Pointer(p))
			}
			for _, p := range cWPDTargets {
				C.free(unsafe.Pointer(p))
			}
		}()
		if len(cWPDKeys) > 0 {
			wpdKeysPtr = (**C.char)(unsafe.Pointer(&cWPDKeys[0]))
			wpdTargetsPtr = (**C.char)(unsafe.Pointer(&cWPDTargets[0]))
		}
	}

	var outArr **C.char
	var outN C.size_t
	var cErr *C.char
	rc := C.llgo2_run_thinlto(
		cTriple, cCPU, cFeat,
		C.uint8_t(optLevel),
		cCache, cOut,
		(**C.char)(unsafe.Pointer(&cPaths[0])), C.size_t(len(cPaths)),
		wpdKeysPtr, wpdTargetsPtr, C.size_t(len(cWPDKeys)),
		&outArr, &outN, &cErr,
	)
	if rc != 0 {
		msg := "ThinLTO failed"
		if cErr != nil {
			msg = C.GoString(cErr)
			C.llgo2_string_free(cErr)
		}
		return nil, fmt.Errorf("backend/llvm: %s", msg)
	}
	defer C.llgo2_string_array_free(outArr, outN)

	res := make([]string, 0, int(outN))
	if outN > 0 && outArr != nil {
		slice := unsafe.Slice(outArr, int(outN))
		for _, p := range slice {
			if p != nil {
				res = append(res, C.GoString(p))
			}
		}
	}
	return res, nil
}

// Close releases all pooled LLVM 22 session resources.
func (b *Backend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	all := b.all
	b.all = nil
	b.idle = nil
	b.mu.Unlock()

	for _, s := range all {
		C.llgo2_session_destroy(s)
	}
	return nil
}

func boolU8(v bool) C.uint8_t {
	if v {
		return 1
	}
	return 0
}
