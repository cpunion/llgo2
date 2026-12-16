package backend

import "strings"

// IsLinkOnceSym reports whether a Go/MIR function symbol should be emitted with
// linkonce_odr linkage (generic instantiations, interface wrappers, thunks,
// bound method adapters, and coroutine spawn/entry helpers).
func IsLinkOnceSym(name string) bool {
	base := name
	switch {
	case strings.HasSuffix(base, "$rescoro"):
		base = base[:len(base)-8]
	case strings.HasSuffix(base, "$coro"):
		base = base[:len(base)-5]
	case strings.HasSuffix(base, "$resume"):
		base = base[:len(base)-7]
	case strings.HasSuffix(base, "$alloc"):
		base = base[:len(base)-6]
	case strings.HasSuffix(base, "$spawn"):
		base = base[:len(base)-6]
	}
	return strings.HasSuffix(base, "$iface") ||
		strings.HasSuffix(base, "$thunk") ||
		strings.HasSuffix(base, "$tfn") ||
		strings.HasSuffix(base, "$cl") ||
		strings.HasSuffix(base, "$gspawn") ||
		strings.HasSuffix(base, "$gentry") ||
		strings.Contains(base, "$bound") ||
		strings.Contains(base, "[")
}

// IsPkgInitSym reports whether name is a package-level init function
// (`pkg.init` or `pkg.init#N`).
func IsPkgInitSym(name string) bool {
	end := len(name)
	if hash := strings.LastIndexByte(name, '#'); hash >= 0 && hash+1 < end {
		allDigits := true
		for k := hash + 1; k < end; k++ {
			if name[k] < '0' || name[k] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			end = hash
		}
	}
	return end > 5 && name[end-5:end] == ".init"
}

// IsInitLikeSym reports whether a function symbol belongs to package startup
// initialization (`*.init` or `*.init.*`).
func IsInitLikeSym(wfName string, decl *FuncDecl) bool {
	fnName := wfName
	if decl != nil && decl.Sym != "" {
		fnName = decl.Sym
	}
	return strings.HasSuffix(fnName, ".init") || strings.Contains(fnName, ".init.") ||
		strings.HasSuffix(wfName, ".init") || strings.Contains(wfName, ".init.")
}

// IsNonSafepointRuntimeSym reports whether a runtime, stdlib, or C library
// symbol cannot trigger a GC safepoint or stack walk. Single source of truth
// shared by mir/lower.LowerGCShadow, backend/tier0, and backend/llvm (via Wire
// DeclFlagNoSafepoint).
func IsNonSafepointRuntimeSym(sym string) bool {
	if strings.HasPrefix(sym, "internal/runtime/atomic.") ||
		strings.HasPrefix(sym, "runtime/internal/atomic.") ||
		strings.HasPrefix(sym, "__llgo2_println_") {
		return true
	}
	switch sym {
	case "__llgo2_gc_wb_ptr", "__llgo2_gc_wb_ptr_tls", "__llgo2_gc_wb_range",
		"__llgo2_gc_push", "__llgo2_gc_push1", "__llgo2_gc_push2", "__llgo2_gc_push3",
		"__llgo2_gc_push4", "__llgo2_gc_push_r1", "__llgo2_gc_push_kr",
		"__llgo2_gc_push_nz", "__llgo2_gc_push_nz_r1", "__llgo2_gc_pop",
		"__llgo2_gc_top", "__llgo2_gc_set_top",
		"__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal", "__llgo2_slice_clear",
		"__llgo2_copy", "__llgo2_str_eq", "__llgo2_str_cmp", "__llgo2_utf8_next",
		"__llgo2_rtype_eq", "__llgo2_chan_len", "__llgo2_chan_cap",
		"__llgo2_time_ns", "__llgo2_nanotime", "__llgo2_realtime_now",
		"__llgo2_cur_pid", "__llgo2_proc_pin", "__llgo2_proc_unpin",
		"__llgo2_procyield", "__llgo2_can_spin", "__llgo2_timer_seq", "__llgo2_timer_wake",
		"__llgo2_weak_load", "__llgo2_tls_rand_state", "__llgo2_cstr_len",
		"__llgo2_complex128_div", "__llgo2_eh_enter_lpad", "__llgo2_eh_end_catch",
		"__llgo2_eh_defer_pop", "__llgo2_eh_coro_defer_pop",
		"__llgo2_panic_finish", "__llgo2_panic_throw", "__llgo2_goexit",
		"__llgo2_recover", "__llgo2_recover_deferred", "__llgo2_recover_inline",
		"__llgo2_sjlj_set_inline_defer", "__llgo2_coro_unwind_sync_below",
		"__llgo2_tls_ptr", "__llgo2_coro_get_susp", "__llgo2_coro_set_susp",
		"__llgo2_coro_init_hdr", "__llgo2_coro_scrub", "__llgo2_eh_dyn_defer_restore",
		"__llgo2_coro_nosuspend_enter", "__llgo2_coro_nosuspend_exit",
		"__llgo2_dstack_push", "__llgo2_dstack_pop", "__llgo2_dstack_get_top", "__llgo2_dstack_eh_anchor",
		"__llgo2_dstack_push_slow", "__llgo2_dstack_pop_slow", "__llgo2_dstack_unwind_to",
		"__llgo2_sleep_park_begin", "__llgo2_sleep_park_commit", "__llgo2_sleep_wake_coro",
		"__llgo2_netpoll_wake_deadline",
		"__llgo2_atomic_add64", "__llgo2_atomic_load64", "__llgo2_atomic_cas_ptr",
		"__llgo2_atomic_store_ptr", "__llgo2_atomic_swap_ptr",
		"__llgo2_mutex_trylock", "__llgo2_mutex_unlock", "__llgo2_wg_add", "__llgo2_wg_is_zero",
		"__tsan_acquire", "__tsan_release",
		"__llgo2_enter_c",
		"internal/bytealg.IndexByte", "internal/bytealg.IndexByteString",
		"internal/bytealg.Compare", "internal/bytealg.Equal",
		"internal/bytealg.Count", "internal/bytealg.CountString",
		"internal/bytealg.Index", "internal/bytealg.IndexString",
		"internal/bytealg.IndexRabinKarp", "internal/bytealg.LastIndexByte",
		"internal/bytealg.LastIndexByteString", "internal/bytealg.Cutover",
		"runtime.memequal", "runtime.memequal0", "runtime.memequal8", "runtime.memequal16",
		"runtime.memequal32", "runtime.memequal64", "runtime.memequal128",
		"runtime.strequal", "runtime.memhash", "runtime.memhash32", "runtime.memhash64",
		"runtime.memhashFallback", "runtime.memhash32Fallback", "runtime.memhash64Fallback",
		"runtime.aeshash", "runtime.aeshash32", "runtime.aeshash64", "runtime.aeshashstr",
		"runtime.strhash", "runtime.fastrand", "runtime.fastrandn", "runtime.fastrand64",
		"runtime.rand", "runtime.rand32", "runtime.rand64",
		"runtime.nanotime", "runtime.walltime", "runtime.KeepAlive",
		"internal/runtime/maps.memHashAES", "internal/runtime/maps.memHash32AES",
		"internal/runtime/maps.memHash64AES", "internal/runtime/maps.memHashFallback",
		"internal/runtime/maps.memHash32Fallback", "internal/runtime/maps.memHash64Fallback",
		"internal/runtime/maps.rand", "internal/runtime/maps.typedmemmove",
		"internal/runtime/maps.typedmemclr",
		"memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strnlen",
		"strcmp", "strncmp", "bcmp", "bzero", "abs", "labs", "llabs",
		"sin", "cos", "tan", "asin", "acos", "atan", "atan2",
		"exp", "exp2", "log", "log2", "log10", "pow", "sqrt", "cbrt", "hypot",
		"floor", "ceil", "trunc", "round", "rint", "fma", "fmod", "remainder",
		"sinf", "cosf", "sqrtf", "floorf", "ceilf", "truncf", "roundf",
		"clock_gettime", "clock_gettime_nsec_np", "mach_absolute_time",
		"__error", "__errno_location":
		return true
	}
	return false
}

// IsThrowOnlyRuntimeSym reports whether a callee only triggers a GC safepoint
// on a panicking/fatal path (never on normal return).
func IsThrowOnlyRuntimeSym(sym string) bool {
	switch sym {
	case "__llgo2_panic_nil", "__llgo2_panic_bounds", "__llgo2_panic_bounds_u",
		"__llgo2_panic_slice_bounds", "__llgo2_panic_div0", "__llgo2_panic_divide", "__llgo2_panic_wrap",
		"__llgo2_panic_shift", "__llgo2_panic_type_assert",
		"__llgo2_unsafe_string_check", "__llgo2_unsafe_slice_check",
		"internal/runtime/maps.fatal",
		"runtime.mapaccess1_fast32", "runtime.mapaccess2_fast32",
		"runtime.mapaccess1_fast64", "runtime.mapaccess2_fast64",
		"runtime.mapaccess1_faststr", "runtime.mapaccess2_faststr",
		"runtime.mapdelete_fast32", "runtime.mapdelete_fast64",
		"runtime.mapdelete_faststr":
		return true
	}
	return false
}

// IsColdCalleeSym reports whether calls to sym should bias enclosing conditional
// branches as unlikely (cold error / slow-path helpers).
func IsColdCalleeSym(sym string) bool {
	switch sym {
	case "fmt.Errorf", "errors.New",
		"__llgo2_proc_pin", "__llgo2_proc_unpin",
		"__llgo2_coro_alloc_frame", "__llgo2_coro_init_hdr",
		"__llgo2_coro_set_susp_wb", "__llgo2_coro_save_frame":
		return true
	}
	return false
}

// IsSkipTBAASym reports whether Go scoped type-based alias metadata must be
// skipped for sym (low-level stdlib/runtime packages performing type punning).
func IsSkipTBAASym(sym string) bool {
	return strings.HasPrefix(sym, "runtime.") ||
		strings.HasPrefix(sym, "reflect.") ||
		strings.HasPrefix(sym, "syscall.") ||
		strings.HasPrefix(sym, "unsafe.") ||
		strings.HasPrefix(sym, "internal/") ||
		strings.HasPrefix(sym, "golang.org/x/sys/") ||
		strings.HasPrefix(sym, "encoding/binary.") ||
		strings.HasPrefix(sym, "math.") ||
		strings.HasPrefix(sym, "crypto/") ||
		strings.HasPrefix(sym, "hash/")
}

// IsTSanSkipSym reports whether sym is a low-level runtime function excluded
// from ThreadSanitizer instrumentation under -race.
func IsTSanSkipSym(sym string) bool {
	return strings.HasPrefix(sym, "runtime.") || strings.HasPrefix(sym, "internal/runtime/sys.")
}

// IsTSanAtomicAsmSym reports whether sym belongs to internal/runtime/atomic
// and should be instrumented under -race.
func IsTSanAtomicAsmSym(sym string) bool {
	return strings.HasPrefix(sym, "internal/runtime/atomic.")
}

// IsTSanRelaxedLoadsSym reports whether aligned 32/64-bit plain loads in sym
// should be promoted to monotonic atomic loads under -race (benign spin reads).
func IsTSanRelaxedLoadsSym(sym string) bool {
	return strings.HasPrefix(sym, "internal/sync.")
}

// IsTSanAcquireLoadsSym reports whether aligned 32/64-bit/pointer plain loads
// in sym should be promoted to acquire atomic loads under -race.
func IsTSanAcquireLoadsSym(sym string) bool {
	return strings.HasPrefix(sym, "sync.(*Pool).pin") || strings.HasPrefix(sym, "sync.(*Pool).getSlow")
}

// IsCallerIntrospectSym reports whether calling sym inspects the caller's stack
// frame so the enclosing function must not be inlined.
func IsCallerIntrospectSym(sym string) bool {
	switch sym {
	case "runtime.Caller", "runtime.Callers", "runtime.Stack", "runtime/debug.Stack":
		return true
	}
	return false
}

// IsDefaultVisSym reports whether sym must keep default (non-hidden) symbol
// visibility on Mach-O/ELF even when non-weak.
func IsDefaultVisSym(sym string) bool {
	switch sym {
	case "main", "_start", "WinMain", "DllMain",
		"__llgo2_go_type_hash", "runtime.llgo2GoTypeHash",
		"os.executablePath", "internal/cpu.__llgo2_init":
		return true
	}
	return strings.HasPrefix(sym, "_cgo") || strings.HasPrefix(sym, "__cgo") || strings.HasPrefix(sym, "crosscall")
}

// IsNoThrowRuntimeSym reports whether a runtime helper symbol never throws a
// Go panic/DWARF exception (so DWARF EH does not need an invoke unwind edge).
func IsNoThrowRuntimeSym(sym string) bool {
	switch sym {
	case "__llgo2_eh_enter_lpad", "__llgo2_eh_end_catch",
		"__llgo2_eh_defer_push", "__llgo2_eh_foreign_defer_push", "__llgo2_eh_defer_pop",
		"__llgo2_eh_coro_defer_push", "__llgo2_eh_coro_defer_pop", "__llgo2_defer_pop",
		"__llgo2_recover", "__llgo2_recover_deferred", "__llgo2_recover_inline",
		"__llgo2_alloc", "__llgo2_alloc_gc", "__llgo2_alloc_gc_ext", "__llgo2_alloc_gc_typed",
		"__llgo2_gc_wb_ptr", "__llgo2_gc_wb_ptr_tls", "__llgo2_gc_wb_range",
		"__llgo2_gc_push", "__llgo2_gc_push1", "__llgo2_gc_push2", "__llgo2_gc_push3",
		"__llgo2_gc_push4", "__llgo2_gc_push_r1", "__llgo2_gc_push_kr",
		"__llgo2_gc_push_nz", "__llgo2_gc_push_nz_r1", "__llgo2_gc_pop",
		"__llgo2_gc_top", "__llgo2_gc_set_top",
		"__llgo2_str_eq", "__llgo2_str_cmp", "__llgo2_tls_ptr",
		"__llgo2_coro_get_susp", "__llgo2_coro_set_susp",
		"__llgo2_coro_alloc_frame", "__llgo2_coro_init_hdr", "__llgo2_coro_scrub",
		"__llgo2_coro_set_susp_wb", "__llgo2_coro_save_frame", "__llgo2_coro_copy_payload",
		"__llgo2_coro_nosuspend_enter", "__llgo2_coro_nosuspend_exit",
		"__llgo2_dstack_push", "__llgo2_dstack_pop", "__llgo2_dstack_get_top", "__llgo2_dstack_eh_anchor",
		"__llgo2_dstack_push_slow", "__llgo2_dstack_pop_slow", "__llgo2_dstack_unwind_to",
		"__llgo2_eh_dyn_defer_save", "__llgo2_eh_dyn_defer_restore",
		"__llgo2_sleep_park_begin", "__llgo2_sleep_park_commit", "__llgo2_sleep_wake_coro",
		"__llgo2_netpoll_wake_deadline", "__llgo2_yield", "__llgo2_gc_safepoint",
		"__llgo2_proc_pin", "__llgo2_proc_unpin":
		return true
	}
	return false
}
