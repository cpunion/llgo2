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

// IsNonSafepointRuntimeSym reports whether a runtime helper symbol cannot
// trigger a GC safepoint or stack walk. Shared by mir/lower.LowerGCShadow and
// backend/tier0.
func IsNonSafepointRuntimeSym(sym string) bool {
	if strings.HasPrefix(sym, "internal/runtime/atomic.") || strings.HasPrefix(sym, "__llgo2_println_") {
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
		"__llgo2_tls_ptr", "__llgo2_eh_enter_lpad", "__llgo2_eh_end_catch",
		"__llgo2_eh_defer_pop", "__llgo2_eh_coro_defer_pop",
		"__llgo2_panic_finish", "__llgo2_panic_throw", "__llgo2_goexit",
		"__llgo2_recover", "__llgo2_recover_deferred", "__llgo2_recover_inline":
		return true
	}
	return false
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
		"__llgo2_dstack_push_slow", "__llgo2_dstack_pop_slow", "__llgo2_dstack_unwind_to",
		"__llgo2_eh_dyn_defer_save", "__llgo2_eh_dyn_defer_restore",
		"__llgo2_sleep_park_begin", "__llgo2_sleep_park_commit", "__llgo2_sleep_wake_coro",
		"__llgo2_netpoll_wake_deadline", "__llgo2_yield", "__llgo2_gc_safepoint":
		return true
	}
	return false
}
