//go:build cgo && (darwin || linux)

package kova

/*
#cgo linux LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

typedef int64_t (*kova_compile_kbc_mem_fn)(
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    const uint8_t* target_cstr,
    int64_t opt_level,
    int64_t* out_ptr_slot,
    int64_t* out_len_slot);
typedef int64_t (*kova_compile_kbc_mem_reentrant_fn)(
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    const uint8_t* target_cstr,
    int64_t opt_level,
    int64_t* out_ptr_slot,
    int64_t* out_len_slot,
    int64_t* out_err_ptr_slot,
    int64_t* out_err_len_slot);
typedef int64_t (*kova_thinlto_summary_mem_fn)(
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    int64_t* out_ptr_slot,
    int64_t* out_len_slot,
    int64_t* out_err_ptr_slot,
    int64_t* out_err_len_slot);
typedef int64_t (*kova_compile_kbc_thinlto_mem_reentrant_fn)(
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    const int64_t* peer_ptrs,
    const int64_t* peer_lens,
    int64_t peer_count,
    const uint8_t* target_cstr,
    int64_t opt_level,
    int64_t* out_ptr_slot,
    int64_t* out_len_slot,
    int64_t* out_err_ptr_slot,
    int64_t* out_err_len_slot);
typedef void (*kova_free_buf_fn)(const uint8_t* ptr, int64_t len);
typedef const uint8_t* (*kova_last_error_fn)(void);

typedef struct {
    void*                                     handle;
    kova_compile_kbc_mem_fn                   compile_mem;
    kova_compile_kbc_mem_reentrant_fn         compile_mem_reentrant;
    kova_thinlto_summary_mem_fn               thinlto_summary;
    kova_compile_kbc_thinlto_mem_reentrant_fn compile_thinlto_reentrant;
    kova_free_buf_fn                          free_buf;
    kova_last_error_fn                        last_error;
} llgo2_kova_lib;

static int llgo2_kova_open(const char* path, llgo2_kova_lib* out) {
    void* h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) return 0;
    kova_compile_kbc_mem_reentrant_fn cmr = (kova_compile_kbc_mem_reentrant_fn)dlsym(h, "kova_compile_kbc_mem_reentrant");
    kova_compile_kbc_mem_fn cm = (kova_compile_kbc_mem_fn)dlsym(h, "kova_compile_kbc_mem");
    kova_thinlto_summary_mem_fn ts = (kova_thinlto_summary_mem_fn)dlsym(h, "kova_thinlto_summary_mem");
    kova_compile_kbc_thinlto_mem_reentrant_fn ctr = (kova_compile_kbc_thinlto_mem_reentrant_fn)dlsym(h, "kova_compile_kbc_thinlto_mem_reentrant");
    kova_free_buf_fn fb = (kova_free_buf_fn)dlsym(h, "kova_free_buf");
    kova_last_error_fn le = (kova_last_error_fn)dlsym(h, "kova_last_error");
    if (!fb || (!cmr && !cm)) {
        dlclose(h);
        return 0;
    }
    out->handle = h;
    out->compile_mem = cm;
    out->compile_mem_reentrant = cmr;
    out->thinlto_summary = ts;
    out->compile_thinlto_reentrant = ctr;
    out->free_buf = fb;
    out->last_error = le;
    return 1;
}

static int64_t llgo2_kova_call_thinlto_summary(
    const llgo2_kova_lib* lib,
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    void** out_ptr,
    int64_t* out_len,
    void** out_err_ptr,
    int64_t* out_err_len)
{
    int64_t raw_ptr = 0;
    int64_t raw_err_ptr = 0;
    int64_t err_len = 0;
    int64_t rc = lib->thinlto_summary(
        kbc_ptr, kbc_len, &raw_ptr, out_len, &raw_err_ptr, &err_len);
    if (out_ptr) {
        *out_ptr = (void*)(uintptr_t)raw_ptr;
    }
    if (out_err_ptr) {
        *out_err_ptr = (void*)(uintptr_t)raw_err_ptr;
    }
    if (out_err_len) {
        *out_err_len = err_len;
    }
    return rc;
}

static int64_t llgo2_kova_call_compile_thinlto_reentrant(
    const llgo2_kova_lib* lib,
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    const int64_t* peer_ptrs,
    const int64_t* peer_lens,
    int64_t peer_count,
    const char* target_cstr,
    int64_t opt_level,
    void** out_ptr,
    int64_t* out_len,
    void** out_err_ptr,
    int64_t* out_err_len)
{
    int64_t raw_ptr = 0;
    int64_t raw_err_ptr = 0;
    int64_t err_len = 0;
    int64_t rc = lib->compile_thinlto_reentrant(
        kbc_ptr, kbc_len, peer_ptrs, peer_lens, peer_count,
        (const uint8_t*)target_cstr, opt_level,
        &raw_ptr, out_len, &raw_err_ptr, &err_len);
    if (out_ptr) {
        *out_ptr = (void*)(uintptr_t)raw_ptr;
    }
    if (out_err_ptr) {
        *out_err_ptr = (void*)(uintptr_t)raw_err_ptr;
    }
    if (out_err_len) {
        *out_err_len = err_len;
    }
    return rc;
}

static int64_t llgo2_kova_call_compile_reentrant(
    const llgo2_kova_lib* lib,
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    const char* target_cstr,
    int64_t opt_level,
    void** out_ptr,
    int64_t* out_len,
    void** out_err_ptr,
    int64_t* out_err_len)
{
    int64_t raw_ptr = 0;
    int64_t raw_err_ptr = 0;
    int64_t err_len = 0;
    int64_t rc = lib->compile_mem_reentrant(
        kbc_ptr, kbc_len, (const uint8_t*)target_cstr, opt_level,
        &raw_ptr, out_len, &raw_err_ptr, &err_len);
    if (out_ptr) {
        *out_ptr = (void*)(uintptr_t)raw_ptr;
    }
    if (out_err_ptr) {
        *out_err_ptr = (void*)(uintptr_t)raw_err_ptr;
    }
    if (out_err_len) {
        *out_err_len = err_len;
    }
    return rc;
}

static int64_t llgo2_kova_call_compile(
    const llgo2_kova_lib* lib,
    const uint8_t* kbc_ptr,
    int64_t kbc_len,
    const char* target_cstr,
    int64_t opt_level,
    void** out_ptr,
    int64_t* out_len,
    const char** out_err)
{
    int64_t raw_ptr = 0;
    int64_t rc = lib->compile_mem(kbc_ptr, kbc_len, (const uint8_t*)target_cstr, opt_level, &raw_ptr, out_len);
    if (out_ptr) {
        *out_ptr = (void*)(uintptr_t)raw_ptr;
    }
    if (rc != 0 && out_err) {
        *out_err = lib->last_error ? (const char*)lib->last_error() : "";
    }
    return rc;
}

static void llgo2_kova_call_free(const llgo2_kova_lib* lib, void* ptr, int64_t len) {
    if (ptr != NULL) {
        lib->free_buf((const uint8_t*)ptr, len);
    }
}
*/
import "C"

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/xgo-dev/llgo2/target"
)

var (
	libKovaOnce       sync.Once
	libKovaLoaded     bool
	libKovaLoadedPath string
	libKova           C.llgo2_kova_lib
	libKovaMu         sync.Mutex
)

func candidateLibPaths(explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}
	if env := os.Getenv("LLGO2_KOVA_LIB"); env != "" {
		return []string{env}
	}
	var cands []string
	libName := "libkova.so"
	if runtime.GOOS == "darwin" {
		libName = "libkova.dylib"
	}
	if home, err := os.UserHomeDir(); err == nil {
		cands = append(cands, filepath.Join(home, ".local", "lib", libName))
	}
	cands = append(cands,
		filepath.Join("/usr/local/lib", libName),
		filepath.Join("/opt/homebrew/lib", libName),
		libName,
	)
	return cands
}

func loadLibKova(explicit string) bool {
	libKovaOnce.Do(func() {
		for _, p := range candidateLibPaths(explicit) {
			cp := C.CString(p)
			ok := C.llgo2_kova_open(cp, &libKova)
			C.free(unsafe.Pointer(cp))
			if ok != 0 {
				libKovaLoaded = true
				libKovaLoadedPath = p
				return
			}
		}
	})
	return libKovaLoaded
}

// resolveLibKovaPath locates the on-disk libkova shared library that would be
// used for in-process compilation (without loading it) so BackendCacheKey can
// fingerprint the exact library binary.
func resolveLibKovaPath(explicit string) string {
	for _, p := range candidateLibPaths(explicit) {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if libKovaLoaded && libKovaLoadedPath != "" {
		return libKovaLoadedPath
	}
	return ""
}

// HasReentrantLibKova reports whether the loaded libkova shared library exports
// the lock-free kova_compile_kbc_mem_reentrant entry point.
func HasReentrantLibKova(explicitLib string) bool {
	if !loadLibKova(explicitLib) {
		return false
	}
	return libKova.compile_mem_reentrant != nil
}

// HasThinLTOLibKova reports whether the loaded libkova shared library exports
// ABI 710 K-2 Thin-LTO entry points (kova_thinlto_summary_mem and
// kova_compile_kbc_thinlto_mem_reentrant).
func HasThinLTOLibKova(explicitLib string) bool {
	if !loadLibKova(explicitLib) {
		return false
	}
	return libKova.thinlto_summary != nil && libKova.compile_thinlto_reentrant != nil
}

// cKBCBuf holds a read-only C-heap copy of a peer KBC module shared across
// concurrent Thin-LTO worker goroutines without violating CGo pointer rules.
type cKBCBuf struct {
	ptr  unsafe.Pointer
	size int64
}

func allocCKBCBuf(b []byte) cKBCBuf {
	if len(b) == 0 {
		return cKBCBuf{}
	}
	return cKBCBuf{
		ptr:  C.CBytes(b),
		size: int64(len(b)),
	}
}

func freeCKBCBuf(c cKBCBuf) {
	if c.ptr != nil {
		C.free(c.ptr)
	}
}

func finishReentrantLibKovaCall(apiName string, rc C.int64_t, outPtr unsafe.Pointer, outLen C.int64_t, errPtr unsafe.Pointer, errLen C.int64_t) ([]byte, bool, error) {
	if rc != 0 {
		msg := ""
		if errPtr != nil {
			if errLen > 0 {
				msg = string(C.GoBytes(errPtr, C.int(errLen)))
			} else {
				msg = C.GoString((*C.char)(errPtr))
			}
			C.llgo2_kova_call_free(&libKova, errPtr, errLen)
		}
		if outPtr != nil {
			C.llgo2_kova_call_free(&libKova, outPtr, outLen)
		}
		return nil, true, fmt.Errorf("%s rc=%d: %s", apiName, int64(rc), msg)
	}
	var out []byte
	if outLen > 0 && outPtr != nil {
		out = C.GoBytes(outPtr, C.int(outLen))
	}
	if outPtr != nil {
		C.llgo2_kova_call_free(&libKova, outPtr, outLen)
	}
	if errPtr != nil {
		C.llgo2_kova_call_free(&libKova, errPtr, errLen)
	}
	return out, true, nil
}

func thinLTOSummaryInProcess(kbc []byte, explicitLib string) ([]byte, bool, error) {
	if !loadLibKova(explicitLib) || libKova.thinlto_summary == nil {
		return nil, false, nil
	}
	if len(kbc) == 0 {
		return nil, true, fmt.Errorf("empty kbc buffer")
	}
	var outPtr, errPtr unsafe.Pointer
	var outLen, errLen C.int64_t
	rc := C.llgo2_kova_call_thinlto_summary(
		&libKova,
		(*C.uint8_t)(unsafe.Pointer(&kbc[0])),
		C.int64_t(len(kbc)),
		&outPtr,
		&outLen,
		&errPtr,
		&errLen,
	)
	return finishReentrantLibKovaCall("kova_thinlto_summary_mem", rc, outPtr, outLen, errPtr, errLen)
}

func compileKBCThinLTOInProcess(kbc []byte, peers []cKBCBuf, kovaTarget string, optLevel int64, explicitLib string) ([]byte, bool, error) {
	if !loadLibKova(explicitLib) || libKova.compile_thinlto_reentrant == nil {
		return nil, false, nil
	}
	if len(kbc) == 0 {
		return nil, true, fmt.Errorf("empty kbc buffer")
	}
	if len(peers) > 256 {
		peers = peers[:256]
	}

	cTarget := C.CString(kovaTarget)
	defer C.free(unsafe.Pointer(cTarget))

	var peerPtrs [256]C.int64_t
	var peerLens [256]C.int64_t
	var peerPtrsArg *C.int64_t
	var peerLensArg *C.int64_t
	nPeers := 0
	for _, p := range peers {
		if p.ptr == nil || p.size <= 0 {
			continue
		}
		peerPtrs[nPeers] = C.int64_t(uintptr(p.ptr))
		peerLens[nPeers] = C.int64_t(p.size)
		nPeers++
	}
	if nPeers > 0 {
		peerPtrsArg = &peerPtrs[0]
		peerLensArg = &peerLens[0]
	}

	var outPtr, errPtr unsafe.Pointer
	var outLen, errLen C.int64_t
	rc := C.llgo2_kova_call_compile_thinlto_reentrant(
		&libKova,
		(*C.uint8_t)(unsafe.Pointer(&kbc[0])),
		C.int64_t(len(kbc)),
		peerPtrsArg,
		peerLensArg,
		C.int64_t(nPeers),
		cTarget,
		C.int64_t(optLevel),
		&outPtr,
		&outLen,
		&errPtr,
		&errLen,
	)
	return finishReentrantLibKovaCall("kova_compile_kbc_thinlto_mem_reentrant", rc, outPtr, outLen, errPtr, errLen)
}

// CompileRawKBCForTest invokes the in-process libkova compiler on raw KBC bytes
// (used by unit tests to verify error-buffer isolation and cleanup).
func CompileRawKBCForTest(kbc []byte, spec *target.Spec, explicitLib string) error {
	kt, err := kovaTargetString(spec)
	if err != nil {
		return err
	}
	_, tried, err := compileKBCInProcess(kbc, kt, 2, explicitLib)
	if !tried {
		return ErrLibKovaNotLoaded
	}
	return err
}

func compileKBCInProcess(kbc []byte, kovaTarget string, optLevel int64, explicitLib string) ([]byte, bool, error) {
	if !loadLibKova(explicitLib) {
		return nil, false, nil
	}
	if len(kbc) == 0 {
		return nil, true, fmt.Errorf("empty kbc buffer")
	}

	cTarget := C.CString(kovaTarget)
	defer C.free(unsafe.Pointer(cTarget))

	var outPtr unsafe.Pointer
	var outLen C.int64_t

	// Prefer the lock-free reentrant ABI when exported by libkova: touches zero
	// global error state and runs concurrently across Go compilation workers.
	if libKova.compile_mem_reentrant != nil {
		var errPtr unsafe.Pointer
		var errLen C.int64_t
		rc := C.llgo2_kova_call_compile_reentrant(
			&libKova,
			(*C.uint8_t)(unsafe.Pointer(&kbc[0])),
			C.int64_t(len(kbc)),
			cTarget,
			C.int64_t(optLevel),
			&outPtr,
			&outLen,
			&errPtr,
			&errLen,
		)
		return finishReentrantLibKovaCall("kova_compile_kbc_mem_reentrant", rc, outPtr, outLen, errPtr, errLen)
	}

	// Legacy fallback: serialize calls into non-reentrant kova_compile_kbc_mem.
	var errCStr *C.char
	libKovaMu.Lock()
	rc := C.llgo2_kova_call_compile(
		&libKova,
		(*C.uint8_t)(unsafe.Pointer(&kbc[0])),
		C.int64_t(len(kbc)),
		cTarget,
		C.int64_t(optLevel),
		&outPtr,
		&outLen,
		&errCStr,
	)
	if rc != 0 {
		msg := ""
		if errCStr != nil {
			msg = C.GoString(errCStr)
		}
		libKovaMu.Unlock()
		return nil, true, fmt.Errorf("kova_compile_kbc_mem rc=%d: %s", int64(rc), msg)
	}
	var out []byte
	if outLen > 0 && outPtr != nil {
		out = C.GoBytes(outPtr, C.int(outLen))
	}
	C.llgo2_kova_call_free(&libKova, outPtr, outLen)
	libKovaMu.Unlock()
	return out, true, nil
}
