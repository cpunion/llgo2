package coro

import (
	"fmt"
	"io"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// ExternalMaySuspend holds whole-program (or conservative separate-compilation)
// suspension facts used by LowerNativeStacklessUnit.
// FactoryIfaceInfo records the unique concrete vtable returned by a modular
// interface factory (e.g. crypto/md5.New -> *crypto/md5.digest) so both HIR
// MaySuspend analysis and MIR stackless lowering resolve interface calls identically
// at every optimization level (-O0..-O3).
type FactoryIfaceInfo struct {
	IfaceKey string
	MNames   []string
	MSyms    []string
}

type ExternalMaySuspend struct {
	// WholeProgram is true when computed over all reachable packages in the
	// executable. When false (e.g. separate compilation via `go tool compile`),
	// unknown cross-package Go calls, interface invokes, and closure calls
	// conservatively assume they may suspend (still zero-alloc try_sync fast path).
	WholeProgram       bool
	OptSize            bool                                          // Optimize for binary size (-Os/-Oz): skip speed-oriented code-duplicating coro splits
	DebugInfo          bool                                          // Emit coroutine frame DWARF variable metadata & preserve user-named locals
	Funcs              map[string]bool                               // symbol -> maySuspend
	NoSuspendWrappers  map[string]bool                               // closed-world auto-detected pure-leaf short-mutex Guard-1 wrappers
	IfaceMethods       map[string]bool                               // CanonicalMethodSigKey -> maySuspend
	ClosureSigs        map[string]bool                               // CanonicalFuncSigKey -> maySuspend
	DirectCoroSyms     map[string]bool                               // closed-world regular Go funcs guaranteed to export sym+"$coro"
	FactoryIfaces      map[string]FactoryIfaceInfo                   // factory callSym -> unique returned concrete vtable
	DebugPromote       io.Writer                                     // optional writer for promotion diagnostics (e.g. LLGO2_DEBUG_PROMOTE=1)
	NoSelfPtrMask      func(sym string) uint64                       // optional per-param bitmask: param k cannot install self-ptrs, escape, or return
	IfaceNoSelfPtrMask func(methodName string, numParams int) uint64 // optional closed-world iface method intersection of NoSelfPtrMask
}

// IsNoSuspendLeafWrapper reports whether sym is a bounded-duration stdlib
// hot-path / in-memory formatting wrapper (e.g. context.(*cancelCtx).Err/Done,
// fmt.Errorf/Sprintf, sync.(*Pool).pinSlow/Get, time.(*Location).get) whose
// fast path is lock-free or pure in-memory formatting and whose rare cold
// blocking path executes under Guard 1 nosuspend rather than virally infecting
// callers into stackless coroutines.
func IsNoSuspendLeafWrapper(sym string) bool {
	switch sym {
	case "context.(*cancelCtx).Err", "context.(*cancelCtx).Done",
		"context.(*cancelCtx).cancel", "context.(*timerCtx).cancel",
		"context.(*afterFuncCtx).cancel", "context.removeChild",
		"os/signal.(*signalCtx).stop", "os/signal.Stop",
		"fmt.Errorf", "fmt.Sprintf", "fmt.Appendf",
		"fmt.Sprint", "fmt.Sprintln", "fmt.Append", "fmt.Appendln",
		"sync.(*Pool).pinSlow", "sync.(*Pool).Get",
		"time.(*Location).get", "time.initLocal",
		"reflect.compiledTypelinks",
		"internal/godebug.(*Setting).Value", "internal/godebug.(*Setting).IncNonDefault",
		"math/big.divisors":
		return true
	}
	// internal/sync.(*HashTrieMap) mutation/init methods only hold short internal
	// bucket mutexes (never calling user callbacks, unlike All/Range).
	if strings.HasPrefix(sym, "internal/sync.(*HashTrieMap).") {
		rest := sym[len("internal/sync.(*HashTrieMap)."):]
		if idx := strings.IndexByte(rest, '['); idx >= 0 {
			rest = rest[:idx]
		}
		switch rest {
		case "initSlow", "LoadOrStore", "Swap", "CompareAndSwap",
			"CompareAndDelete", "LoadAndDelete", "Delete", "Store", "Clear":
			return true
		}
	}
	return false
}

// isInMemoryWriterPtrType reports whether tid is `*bytes.Buffer` or `*strings.Builder`,
// whose Write/WriteString methods are pure in-memory appends that never block on I/O.
func isInMemoryWriterPtrType(pkg *hir.Package, tid hir.TypeID) bool {
	if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return false
	}
	td := &pkg.Types[tid]
	if td.Kind != hir.TypePointer || td.Elem == 0 || int(td.Elem) >= len(pkg.Types) {
		return false
	}
	elem := &pkg.Types[td.Elem]
	if elem.Kind != hir.TypeStruct {
		return false
	}
	nm := pkg.Str(elem.Name)
	return nm == "bytes.Buffer" || nm == "strings.Builder"
}

func isFmtFprintSym(sym string) bool {
	return sym == "fmt.Fprintf" || sym == "fmt.Fprint" || sym == "fmt.Fprintln"
}

func isInMemoryFmtPrintHIRCall(pkg *hir.Package, sym string, args []hir.Expr) bool {
	if !isFmtFprintSym(sym) || len(args) < 1 {
		return false
	}
	w := &args[0]
	if w.Kind != hir.ExprMakeIface {
		return false
	}
	if w.IntVal >= 0 && int(w.IntVal) < len(pkg.VTables) {
		return isInMemoryWriterPtrType(pkg, pkg.VTables[w.IntVal].ConcreteType)
	}
	if len(w.Args) >= 1 {
		return isInMemoryWriterPtrType(pkg, w.Args[0].Type)
	}
	return false
}

func isInMemoryFmtPrintMIRSite(fn *mir.Func, pkg *hir.Package, vid mir.ValueID) bool {
	if fn == nil || pkg == nil || int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.Op != mir.OpCall || !isFmtFprintSym(v.AuxSym) {
		return false
	}
	args := fn.ValueArgs(vid)
	if len(args) < 2 {
		return false
	}
	wID := args[0]
	if int(wID) >= len(fn.Values) {
		return false
	}
	wv := &fn.Values[wID]
	if wv.Op != mir.OpMakeInterface {
		return false
	}
	if wv.AuxInt >= 0 && int(wv.AuxInt) < len(pkg.VTables) {
		return isInMemoryWriterPtrType(pkg, pkg.VTables[wv.AuxInt].ConcreteType)
	}
	wargs := fn.ValueArgs(wID)
	if len(wargs) >= 1 && int(wargs[0]) < len(fn.Values) {
		return isInMemoryWriterPtrType(pkg, fn.Values[wargs[0]].Type)
	}
	return false
}

// IsLeafSuspendSym reports whether sym is a runtime/stdlib leaf blocking or
// cooperative-yield primitive that can suspend a stackless coroutine via
// `tls->susp_frame`.
func IsLeafSuspendSym(sym string) bool {
	switch sym {
	case "runtime.Gosched", "__llgo2_gosched",
		"time.Sleep", "runtime.timeSleep", "__llgo2_sleep_ns", "__llgo2_sleep_park", "__llgo2_sleep_park_commit",
		"runtime.poll_runtime_pollWait", "internal/poll.runtime_pollWait", "runtime.pollWait", "__llgo2_netpoll_wait",
		"__llgo2_sig_wait",
		"internal/poll.runtime_Semacquire", "runtime.pollSemacquire",
		"internal/sync.runtime_SemacquireMutex", "runtime.internalSyncSemacquireMutex",
		"sync.runtime_Semacquire", "runtime.syncSemacquire", "sync.runtime_SemacquireMutex",
		"sync.runtime_SemacquireRWMutex", "runtime.syncSemacquireRWMutex",
		"sync.runtime_SemacquireRWMutexR", "runtime.syncSemacquireRWMutexR",
		"sync.runtime_SemacquireWaitGroup",
		"runtime.semacquire", "__llgo2_semacquire", "__llgo2_sema_acquire", "__llgo2_sema_acquire_ex", "__llgo2_sema_acquire_durable",
		"sync.runtime_notifyListWait", "runtime.syncNotifyListWait", "__llgo2_notify_wait",
		"internal/synctest.Wait", "testing/synctest.Wait",
		"__llgo2_selectgo", "__llgo2_chan_send_blocking", "__llgo2_chan_recv_blocking",
		"__llgo2_coro_select_park_blocking", "__llgo2_coro_await_child",
		"reflect.rselect", "reflect.chanrecv", "reflect.chansend",
		"reflect.Value.Recv", "reflect.Value.Send", "reflect.Select":
		return true
	}
	return false
}

// CanonicalTypeKey produces a cross-package canonical string key for a Go HIR
// type so interface method & closure signature matching between driver (HIR)
// and mir/coro (MIR) is 100% identical and avoids false cross-signature collisions.
func CanonicalTypeKey(pkg *hir.Package, tid hir.TypeID) string {
	var seenBuf [8]hir.TypeID
	return canonicalTypeKeyDepth(pkg, tid, 0, seenBuf[:0])
}

func canonicalTypeKeyDepth(pkg *hir.Package, tid hir.TypeID, depth int, seen []hir.TypeID) string {
	if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return "void"
	}
	if depth > 4 {
		return "_"
	}
	td := &pkg.Types[tid]
	switch td.Kind {
	case hir.TypeInvalid, hir.TypeVoid:
		return "void"
	case hir.TypeBool:
		return "b"
	case hir.TypeInt:
		return "i"
	case hir.TypeInt8:
		return "i8"
	case hir.TypeInt16:
		return "i16"
	case hir.TypeInt32:
		return "i32"
	case hir.TypeInt64:
		return "i64"
	case hir.TypeUint:
		return "u"
	case hir.TypeUint8:
		return "u8"
	case hir.TypeUint16:
		return "u16"
	case hir.TypeUint32:
		return "u32"
	case hir.TypeUint64:
		return "u64"
	case hir.TypeUintptr:
		return "up"
	case hir.TypeFloat32:
		return "f32"
	case hir.TypeFloat64:
		return "f64"
	case hir.TypeComplex64:
		return "c64"
	case hir.TypeComplex128:
		return "c128"
	case hir.TypeString:
		return "s"
	case hir.TypeUnsafePtr:
		return "p"
	case hir.TypePointer:
		return "*" + canonicalTypeKeyDepth(pkg, td.Elem, depth+1, seen)
	case hir.TypeSlice:
		return "[]" + canonicalTypeKeyDepth(pkg, td.Elem, depth+1, seen)
	case hir.TypeArray:
		return fmt.Sprintf("[%d]%s", td.Len, canonicalTypeKeyDepth(pkg, td.Elem, depth+1, seen))
	case hir.TypeMap:
		return "M[" + canonicalTypeKeyDepth(pkg, td.Key, depth+1, seen) + "]" + canonicalTypeKeyDepth(pkg, td.Elem, depth+1, seen)
	case hir.TypeChan:
		return "C<" + canonicalTypeKeyDepth(pkg, td.Elem, depth+1, seen) + ">"
	case hir.TypeVector:
		return fmt.Sprintf("V%d<%s>", td.Len, canonicalTypeKeyDepth(pkg, td.Elem, depth+1, seen))
	case hir.TypeStruct:
		if name := pkg.Str(td.Name); name != "" {
			return "S:" + name
		}
		var sb strings.Builder
		sb.WriteString("S{")
		for i, f := range td.Fields {
			if i > 0 {
				sb.WriteByte(';')
			}
			sb.WriteString(pkg.Str(f.Name))
			sb.WriteByte(':')
			sb.WriteString(canonicalTypeKeyDepth(pkg, f.Type, depth+1, seen))
		}
		sb.WriteByte('}')
		return sb.String()
	case hir.TypeInterface:
		if len(td.Fields) == 0 {
			return "any"
		}
		for k := len(seen) - 1; k >= 0; k-- {
			if seen[k] == tid {
				return fmt.Sprintf("I^%d", len(seen)-k)
			}
		}
		nextSeen := append(seen, tid)
		var sb strings.Builder
		sb.WriteString("I{")
		for i, f := range td.Fields {
			if i > 0 {
				sb.WriteByte(';')
			}
			sb.WriteString(stripPkgQualMethod(pkg.Str(f.Name)))
			sb.WriteByte(':')
			sb.WriteString(canonicalTypeKeyDepth(pkg, f.Type, depth+1, nextSeen))
		}
		sb.WriteByte('}')
		return sb.String()
	case hir.TypeSignature:
		return canonicalSigFieldsKey(pkg, td.Fields, depth+1, seen)
	case hir.TypeTuple:
		var sb strings.Builder
		sb.WriteByte('(')
		for i, f := range td.Fields {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(canonicalTypeKeyDepth(pkg, f.Type, depth+1, seen))
		}
		sb.WriteByte(')')
		return sb.String()
	default:
		return "?"
	}
}

func stripPkgQualMethod(mname string) string {
	if idx := strings.LastIndexByte(mname, '\x1f'); idx >= 0 {
		return mname[idx+1:]
	}
	return mname
}

func canonicalSigFieldsKey(pkg *hir.Package, fields []hir.FieldDesc, depth int, seen []hir.TypeID) string {
	var sb strings.Builder
	sb.WriteString("F(")
	first := true
	for _, f := range fields {
		if f.Offset != 0 {
			continue
		}
		if !first {
			sb.WriteByte(',')
		}
		first = false
		sb.WriteString(canonicalTypeKeyDepth(pkg, f.Type, depth, seen))
	}
	sb.WriteString(")->(")
	first = true
	for _, f := range fields {
		if f.Offset != 1 {
			continue
		}
		if !first {
			sb.WriteByte(',')
		}
		first = false
		sb.WriteString(canonicalTypeKeyDepth(pkg, f.Type, depth, seen))
	}
	sb.WriteByte(')')
	return sb.String()
}

// CanonicalFuncSigKey builds a canonical key from explicit param & result TypeID slices.
func CanonicalFuncSigKey(pkg *hir.Package, params, results []hir.TypeID) string {
	var seenBuf [8]hir.TypeID
	seen := seenBuf[:0]
	var sb strings.Builder
	sb.WriteString("F(")
	for i, pt := range params {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(canonicalTypeKeyDepth(pkg, pt, 0, seen))
	}
	sb.WriteString(")->(")
	for i, rt := range results {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(canonicalTypeKeyDepth(pkg, rt, 0, seen))
	}
	sb.WriteByte(')')
	return sb.String()
}

// CanonicalSigTypeKey builds a canonical key from a TypeSignature TypeID (or falls
// back to explicit arg/result types when sigTid is not a TypeSignature).
func CanonicalSigTypeKey(pkg *hir.Package, sigTid hir.TypeID, fallbackParams []hir.TypeID, fallbackRet hir.TypeID) string {
	if pkg != nil && sigTid != 0 && int(sigTid) < len(pkg.Types) && pkg.Types[sigTid].Kind == hir.TypeSignature {
		var seenBuf [8]hir.TypeID
		return canonicalSigFieldsKey(pkg, pkg.Types[sigTid].Fields, 0, seenBuf[:0])
	}
	return CanonicalFuncSigKey(pkg, fallbackParams, flattenRetTypes(pkg, fallbackRet))
}

// CanonicalNamedSigTypeKey isolates named Go function types (e.g. context.CancelFunc)
// from unrelated anonymous closures sharing the same underlying signature (func()),
// while falling back to CanonicalSigTypeKey for unnamed function types.
func CanonicalNamedSigTypeKey(pkg *hir.Package, sigTid hir.TypeID, fallbackParams []hir.TypeID, fallbackRet hir.TypeID) string {
	base := CanonicalSigTypeKey(pkg, sigTid, fallbackParams, fallbackRet)
	if pkg != nil && sigTid != 0 && int(sigTid) < len(pkg.Types) {
		td := &pkg.Types[sigTid]
		if td.Kind == hir.TypeSignature && td.Name != 0 {
			if nm := pkg.Str(td.Name); nm != "" {
				return "NF:" + nm + ":" + base
			}
		}
	}
	return base
}

// CanonicalMethodKey combines a method name (stripping any unexported pkg\x1f prefix)
// with a precomputed CanonicalFuncSigKey.
func CanonicalMethodKey(mname, sig string) string {
	return stripPkgQualMethod(mname) + "/" + sig
}

// CanonicalMethodSigKey builds a canonical interface method key "<bareMethodName>/<sig>".
func CanonicalMethodSigKey(pkg *hir.Package, mname string, params, results []hir.TypeID) string {
	return stripPkgQualMethod(mname) + "/" + CanonicalFuncSigKey(pkg, params, results)
}

// CanonicalIfaceMethodKey resolves the canonical interface-isolated method key
// `<CanonicalTypeKey(ifaceTid)>::<bareMethodName>` so distinct Go interfaces
// sharing a method signature (e.g. `io.Writer.Write` vs `hash.Hash.Write`) never
// cross-contaminate each other's MaySuspend sets.
func CanonicalIfaceMethodKey(pkg *hir.Package, ifaceTid hir.TypeID, mname string, slot int, fallbackArgs []hir.TypeID, fallbackRet hir.TypeID) string {
	bare := stripPkgQualMethod(mname)
	if pkg != nil && ifaceTid != 0 && int(ifaceTid) < len(pkg.Types) {
		itd := &pkg.Types[ifaceTid]
		if itd.Kind == hir.TypeInterface && len(itd.Fields) > 0 {
			return CanonicalTypeKey(pkg, ifaceTid) + "::" + bare
		}
	}
	return bare + "/" + CanonicalFuncSigKey(pkg, fallbackArgs, flattenRetTypes(pkg, fallbackRet))
}

func flattenRetTypes(pkg *hir.Package, retTid hir.TypeID) []hir.TypeID {
	if pkg == nil || retTid == 0 || int(retTid) >= len(pkg.Types) {
		return nil
	}
	td := &pkg.Types[retTid]
	switch td.Kind {
	case hir.TypeInvalid, hir.TypeVoid:
		return nil
	case hir.TypeTuple:
		out := make([]hir.TypeID, len(td.Fields))
		for i, f := range td.Fields {
			out[i] = f.Type
		}
		return out
	default:
		return []hir.TypeID{retTid}
	}
}

// IsNeverSuspendSym reports whether sym is a known pure/non-suspending runtime
// or compiler helper (used when WholeProgram == false to avoid unnecessary checks).
func IsNeverSuspendSym(sym string) bool {
	if strings.HasPrefix(sym, "internal/runtime/atomic.") ||
		strings.HasPrefix(sym, "internal/bytealg.") ||
		strings.HasPrefix(sym, "sync/atomic.") ||
		strings.HasPrefix(sym, "__llgo2_println_") ||
		strings.HasPrefix(sym, "__llgo2_atomic_") ||
		strings.HasPrefix(sym, "__llgo2_gc_") ||
		strings.HasPrefix(sym, "__llgo2_coro_") ||
		strings.HasPrefix(sym, "__llgo2_eh_") ||
		strings.HasPrefix(sym, "__llgo2_panic_") ||
		strings.HasPrefix(sym, "__llgo2_str_") ||
		strings.HasPrefix(sym, "__llgo2_bytes_") ||
		strings.HasPrefix(sym, "__llgo2_slice_") ||
		strings.HasPrefix(sym, "__llgo2_map_") ||
		strings.HasPrefix(sym, "__llgo2_iface_") ||
		strings.HasPrefix(sym, "__llgo2_rtype_") ||
		strings.HasPrefix(sym, "__llgo2_alloc") {
		return true
	}
	switch sym {
	case "runtime.memequal", "runtime.memequal0", "runtime.memequal8",
		"runtime.memequal16", "runtime.memequal32", "runtime.memequal64",
		"runtime.memequal128", "runtime.strequal", "runtime.memhash",
		"runtime.memhash32", "runtime.memhash64", "runtime.strhash",
		"runtime.fastrand", "runtime.fastrandn", "runtime.fastrand64",
		"runtime.nanotime", "runtime.walltime", "runtime.KeepAlive",
		"runtime.GC", "runtime.NumCPU", "runtime.GOMAXPROCS", "runtime.NumGoroutine",
		"runtime.SetFinalizer", "runtime.AddCleanup", "runtime.StopCleanup",
		"runtime.Callers", "runtime.CallersFrames", "runtime.Caller",
		"runtime.Stack", "runtime.ReadMemStats", "runtime.FuncForPC",
		"__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal", "__llgo2_copy",
		"__llgo2_utf8_next", "__llgo2_chan_make", "__llgo2_chan_close",
		"__llgo2_chan_len", "__llgo2_chan_cap", "__llgo2_chan_try_send", "__llgo2_chan_try_recv",
		"__llgo2_time_ns", "__llgo2_nanotime", "__llgo2_realtime_now",
		"__llgo2_proc_pin", "__llgo2_proc_unpin", "__llgo2_procyield",
		"__llgo2_can_spin", "__llgo2_weak_load", "__llgo2_tls_rand_state",
		"__llgo2_sema_release", "__llgo2_sema_release_ex",
		"__llgo2_notify_add", "__llgo2_notify_all", "__llgo2_notify_one",
		"__llgo2_netpoll_open", "__llgo2_netpoll_close", "__llgo2_netpoll_unblock",
		"__llgo2_netpoll_set_deadline", "__llgo2_netpoll_reset", "__llgo2_netpoll_wake_deadline",
		"__llgo2_unsafe_string_check", "__llgo2_unsafe_slice_check",
		"__llgo2_g_spawn", "__llgo2_goexit", "__llgo2_yield":
		return true
	}
	return false
}
