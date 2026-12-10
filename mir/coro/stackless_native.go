package coro

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/pass"
)

// ExternalMaySuspend holds whole-program (or conservative separate-compilation)
// suspension facts used by LowerNativeStacklessUnit.
type ExternalMaySuspend struct {
	// WholeProgram is true when computed over all reachable packages in the
	// executable. When false (e.g. separate compilation via `go tool compile`),
	// unknown cross-package Go calls, interface invokes, and closure calls
	// conservatively assume they may suspend (still zero-alloc try_sync fast path).
	WholeProgram      bool
	OptSize           bool            // Optimize for binary size (-Os/-Oz): skip speed-oriented code-duplicating coro splits
	Funcs             map[string]bool // symbol -> maySuspend
	NoSuspendWrappers map[string]bool // closed-world auto-detected pure-leaf short-mutex Guard-1 wrappers
	IfaceMethods      map[string]bool // CanonicalMethodSigKey -> maySuspend
	ClosureSigs    map[string]bool // CanonicalFuncSigKey -> maySuspend
	DirectCoroSyms     map[string]bool                         // closed-world regular Go funcs guaranteed to export sym+"$coro"
	DebugPromote       io.Writer                               // optional writer for promotion diagnostics (e.g. LLGO2_DEBUG_PROMOTE=1)
	NoSelfPtrMask      func(sym string) uint64                 // optional per-param bitmask: param k cannot install self-ptrs, escape, or return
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

// NativeCoroFunc describes the synthesized single-body stackless coroutine
// functions for one MaySuspend function F:
//   - F(p0..pN-1) -> R: thin public entry preserving exact Go ABI & HasClosureEnv
//   - F$coro(frame *Frame, retOut unsafe.Pointer, p0..pN-1) -> int32: single shared body
//   - F$resume(frame *Frame, retOut unsafe.Pointer) -> int32: 2-arg uniform resume trampoline
type NativeCoroFunc struct {
	OrigName       string
	BodyName       string
	ResumeBodyName string // non-empty when loop-reducibility split emits F$rescoro
	ResumeName     string
	HasClosureEnv  bool
	ParamTypes     []hir.TypeID
	ResultType     hir.TypeID
	FramePtrTid    hir.TypeID
	FrameStructID  hir.TypeID
	WrapperFunc    *mir.Func
	BodyFunc       *mir.Func
	ResumeBodyFunc *mir.Func // cold full-resume state machine (F$rescoro) for loop coroutines
	ResumeFunc     *mir.Func
}

// NativeStacklessResult holds all transformed MIR functions and synthesized
// declarations produced by LowerNativeStacklessUnit.
type NativeStacklessResult struct {
	Funcs          []*mir.Func
	Coros          []*NativeCoroFunc
	Spawns         []*StackfulTrampoline // F$gspawn + F$gentry (stackless entry!)
	MaySuspend     map[string]bool
	CalledExtCoros map[string]bool // external Go symbols called directly as sym+"$coro"
	MainEntryFn    string          // non-empty if main.main has a synthesized main$gentry
}

type nativeFrameLayout struct {
	StructTypeID   hir.TypeID
	PtrTypeID      hir.TypeID
	Size           int64
	Align          int64
	PtrData        int64
	PtrBitmap      []uint64
	Fields         []FrameField
	ChildFieldIdx  int32 // always 0 (+0, GC-traced pointer)
	ResumeFieldIdx int32 // always 1 (+8, uint64 code addr, non-GC)
	StateFieldIdx  int32 // always 2 (+16, int32, non-GC)
	FlagsFieldIdx  int32 // always 3 (+20, uint32, non-GC)
	DynDeferField  int32 // -1 if fn has no dynamic defers
	DStackEHField  int32 // -1 if fn has no dstack EH anchor to restore on resume
	AllocField     map[mir.ValueID]int32
	SpillField     map[mir.ValueID]int32
	DeferAllocSet  map[mir.ValueID]bool // allocs read by defer/unwind -> restored before child resume
}

func countMirResults(pkg *hir.Package, tid hir.TypeID) int {
	if tid == 0 || pkg == nil || int(tid) >= len(pkg.Types) {
		return 0
	}
	td := &pkg.Types[tid]
	switch td.Kind {
	case hir.TypeVoid, hir.TypeInvalid:
		return 0
	case hir.TypeTuple:
		return len(td.Fields)
	default:
		return 1
	}
}

func isVoidType(pkg *hir.Package, tid hir.TypeID) bool {
	if tid == 0 || pkg == nil || int(tid) >= len(pkg.Types) {
		return true
	}
	k := pkg.Types[tid].Kind
	return k == hir.TypeVoid || k == hir.TypeInvalid
}

// isLeafWrapperSkipSym reports runtime/stdlib leaf suspend wrappers that simply
// call a C leaf primitive (which sets tls->susp_frame directly) and return
// immediately so their caller observes tls->susp_frame != nil.
func isLeafWrapperSkipSym(sym string) bool {
	switch sym {
	case "runtime.Gosched", "time.Sleep", "runtime.timeSleep",
		"runtime.poll_runtime_pollWait", "internal/poll.runtime_pollWait",
		"internal/sync.runtime_SemacquireMutex",
		"sync.runtime_Semacquire", "sync.runtime_SemacquireMutex",
		"sync.runtime_SemacquireRWMutex", "sync.runtime_SemacquireRWMutexR",
		"sync.runtime_SemacquireWaitGroup",
		"sync.runtime_notifyListWait",
		"internal/synctest.Wait", "testing/synctest.Wait",
		"runtime.goexit", "runtime.Goexit":
		return true
	}
	return false
}

// isSkipLowerSym reports symbols that must remain plain non-coro functions
// because they are low-level non-suspending runtime intrinsics or leaf C
// suspend wrappers. Pure-Go runtime helpers (e.g. runtime.rtSynctestBubbleNew)
// are NOT blanket-skipped so any suspending call inside them is properly lowered.
func isSkipLowerSym(sym string) bool {
	if strings.HasPrefix(sym, "internal/runtime/atomic.") ||
		strings.HasPrefix(sym, "internal/bytealg.") ||
		strings.HasPrefix(sym, "internal/cpu.") {
		return true
	}
	return isLeafWrapperSkipSym(sym) || IsNoSuspendLeafWrapper(sym)
}

// LowerNativeStacklessUnit lowers a compilation unit into llgo2's 1A production
// pure M:N stackless coroutine representation:
//   - Plain non-MaySuspend functions remain 100% untouched native code.
//   - MaySuspend functions use Single-Body Lazy Materialization (`try_sync`):
//     zero heap frame allocation on non-blocking calls, zero code duplication,
//     uniform 24-byte `llgo2_coro_frame_hdr` + `resume(frame, ret_out)` across
//     direct calls, interface calls, closures, channels, select, netpoll, sync,
//     timers, and cooperative loop preemption.
//   - OpGoSpawn targets get zero-alloc F$gspawn + stackless F$gentry trampolines.
func LowerNativeStacklessUnit(
	funcs []*mir.Func,
	pkg *hir.Package,
	paramTypesBySym map[string][]hir.TypeID,
	resultTypeBySym map[string]hir.TypeID,
	hasClosureEnv map[string]bool,
	ext *ExternalMaySuspend,
	ptrSize int64,
	mainSym string,
) (*NativeStacklessResult, error) {
	if ptrSize <= 0 {
		ptrSize = 8
	}

	isNoSuspendWrapper := func(sym string) bool {
		return IsNoSuspendLeafWrapper(sym) || (ext != nil && ext.NoSuspendWrappers[sym])
	}
	isSkipLower := func(sym string) bool {
		return isSkipLowerSym(sym) || (ext != nil && ext.NoSuspendWrappers[sym])
	}

	// Map unit-local functions for intra-unit MaySuspend fixpoint.
	unitFuncs := make(map[string]*mir.Func, len(funcs))
	for _, fn := range funcs {
		unitFuncs[fn.Name] = fn
	}

	maySuspend := make(map[string]bool, len(funcs))
	if ext != nil {
		for s, v := range ext.Funcs {
			if v {
				maySuspend[s] = true
			}
		}
	}

	// Precompute known constant-closure slots per function so open-coded `defer mu.Unlock()`
	// and `f := func() {...}; defer f()` don't spuriously look like arbitrary suspending `func()` calls.
	knownSlotClosure := make(map[string]map[mir.ValueID]string, len(funcs))
	for _, fn := range funcs {
		// Reject any OpAlloc slot whose address escapes to anything other than OpLoad/OpStore dst.
		// Strip the trailing memory-chain arg on RequiresMem ops (and skip memory-chain OpPhi),
		// since OpAlloc itself produces a memory token consumed by subsequent memory ops!
		slotAddrEscapes := make(map[mir.ValueID]bool)
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fn.ValueArgs(mir.ValueID(i))
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for ai := 0; ai < nData; ai++ {
				a := args[ai]
				if int(a) >= len(fn.Values) || fn.Values[a].Op != mir.OpAlloc {
					continue
				}
				if (v.Op == mir.OpLoad && ai == 0) || ((v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && ai == 0) {
					continue
				}
				slotAddrEscapes[a] = true
			}
		}
		slotSym := make(map[mir.ValueID]string)
		slotMulti := make(map[mir.ValueID]bool)
		// Run a small fixpoint (up to 4 hops) so `f := func()...; defer f()`
		// (OpStore(fSlot, OpMakeClosure) -> OpStore(deferSlot, OpLoad(fSlot))) resolves cleanly.
		for iter := 0; iter < 4; iter++ {
			changed := false
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op != mir.OpStore && v.Op != mir.OpWriteBarrier {
					continue
				}
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) < 2 {
					continue
				}
				dst, src := args[0], args[1]
				if int(dst) >= len(fn.Values) || fn.Values[dst].Op != mir.OpAlloc || slotAddrEscapes[dst] || slotMulti[dst] {
					continue
				}
				resolved := ""
				if int(src) < len(fn.Values) {
					sv := &fn.Values[src]
					if sv.Op == mir.OpMakeClosure && sv.AuxSym != "" {
						resolved = sv.AuxSym
					} else if sv.Op == mir.OpLoad {
						largs := fn.ValueArgs(src)
						if len(largs) >= 1 && !slotMulti[largs[0]] && !slotAddrEscapes[largs[0]] {
							if s, ok := slotSym[largs[0]]; ok {
								resolved = s
							} else if iter < 3 && int(largs[0]) < len(fn.Values) && fn.Values[largs[0]].Op == mir.OpAlloc {
								// Wait for source slot to resolve on next pass.
								continue
							}
						}
					}
				}
				if resolved != "" {
					if prev, ok := slotSym[dst]; ok {
						if prev != resolved {
							slotMulti[dst] = true
							delete(slotSym, dst)
							changed = true
						}
					} else {
						slotSym[dst] = resolved
						changed = true
					}
				} else {
					slotMulti[dst] = true
					if _, had := slotSym[dst]; had {
						delete(slotSym, dst)
						changed = true
					}
				}
			}
			if !changed {
				break
			}
		}
		for s := range slotMulti {
			delete(slotSym, s)
		}
		if len(slotSym) > 0 {
			knownSlotClosure[fn.Name] = slotSym
		}
	}

	// Helper: determine whether MIR instruction `vid` inside `fn` can suspend.
	isSuspendSite := func(fn *mir.Func, vid mir.ValueID) bool {
		v := &fn.Values[vid]
		args := fn.ValueArgs(vid)
		switch v.Op {
		case mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect, mir.OpCoroSuspend:
			return true
		case mir.OpPreemptCheck:
			// Proven call-free countable loops (AuxInt > 0) and bounded counted loops
			// (FlagBoundedLoop) keep lightweight GC safepoint polls without becoming
			// coroutine suspend sites.
			return (v.Flags&mir.FlagInLoop) != 0 && (v.Flags&mir.FlagBoundedLoop) == 0 && v.AuxInt <= 0
		case mir.OpForeignCall:
			return IsLeafSuspendSym(v.AuxSym)
		case mir.OpCall:
			sym := v.AuxSym
			if sym == "" {
				return false
			}
			if IsLeafSuspendSym(sym) {
				return true
			}
			if IsNeverSuspendSym(sym) || isNoSuspendWrapper(sym) || isInMemoryFmtPrintMIRSite(fn, pkg, vid) {
				return false
			}
			if maySuspend[sym] {
				return true
			}
			// In separate compilation mode (WholeProgram == false), conservatively
			// treat unknown cross-package Go calls as potentially suspending.
			if ext != nil && !ext.WholeProgram {
				if _, local := unitFuncs[sym]; !local {
					return true
				}
			}
			return false
		case mir.OpIfaceInvoke:
			if len(args) < 2 {
				return false
			}
			if ext == nil || !ext.WholeProgram {
				return true
			}
			ifaceTid := hir.TypeID(0)
			if int(args[0]) < len(fn.Values) {
				ifaceTid = fn.Values[args[0]].Type
			}
			var argTypes []hir.TypeID
			if len(args) > 2 {
				argTypes = make([]hir.TypeID, len(args)-2)
				for k := 1; k < len(args)-1; k++ {
					if int(args[k]) < len(fn.Values) {
						argTypes[k-1] = fn.Values[args[k]].Type
					}
				}
			}
			key := CanonicalIfaceMethodKey(pkg, ifaceTid, v.AuxSym, int(v.AuxInt), argTypes, v.Type)
			return ext.IfaceMethods[key]
		case mir.OpCallClosure:
			if len(args) < 2 {
				return false
			}
			// Dynamic defer drain loop: can suspend iff any pushed dynamic defer in
			// this function (OpDeferRun(2)) can suspend or a foreign range-over-func
			// defer frame was captured (OpDeferRun(4)).
			if v.AuxSym == ".dyn_defer" {
				if ext == nil || !ext.WholeProgram {
					return true
				}
				for i := range fn.Values {
					dv := &fn.Values[i]
					if dv.Op != mir.OpDeferRun {
						continue
					}
					if dv.AuxInt == 4 {
						if ext.ClosureSigs["F()->()"] {
							return true
						}
						continue
					}
					if dv.AuxInt == 2 {
						dargs := fn.ValueArgs(mir.ValueID(i))
						if len(dargs) < 1 {
							continue
						}
						clID := dargs[0]
						resolved := ""
						if int(clID) < len(fn.Values) {
							cv := &fn.Values[clID]
							if cv.Op == mir.OpMakeClosure && cv.AuxSym != "" {
								resolved = cv.AuxSym
							} else if cv.Op == mir.OpLoad {
								largs := fn.ValueArgs(clID)
								if len(largs) >= 1 {
									if sm := knownSlotClosure[fn.Name]; sm != nil {
										resolved = sm[largs[0]]
									}
								}
							}
						}
						if resolved != "" {
							if IsLeafSuspendSym(resolved) || (!IsNeverSuspendSym(resolved) && !isNoSuspendWrapper(resolved) && maySuspend[resolved]) {
								return true
							}
						} else {
							var clTid hir.TypeID
							if int(clID) < len(fn.Values) {
								clTid = fn.Values[clID].Type
							}
							if ext.ClosureSigs[CanonicalNamedSigTypeKey(pkg, clTid, nil, 0)] {
								return true
							}
						}
					}
				}
				return false
			}
			// Check if calling a known non-suspending closure (e.g. open-coded defer mu.Unlock()).
			fnVal := args[0]
			if int(fnVal) < len(fn.Values) {
				fv := &fn.Values[fnVal]
				if fv.Op == mir.OpMakeClosure && fv.AuxSym != "" {
					if IsLeafSuspendSym(fv.AuxSym) {
						return true
					}
					if IsNeverSuspendSym(fv.AuxSym) || isNoSuspendWrapper(fv.AuxSym) {
						return false
					}
					if maySuspend[fv.AuxSym] {
						return true
					}
					if ext != nil && ext.WholeProgram {
						return false
					}
				} else if fv.Op == mir.OpLoad {
					largs := fn.ValueArgs(fnVal)
					if len(largs) >= 1 {
						if sm := knownSlotClosure[fn.Name]; sm != nil {
							if csym, ok := sm[largs[0]]; ok {
								if IsLeafSuspendSym(csym) {
									return true
								}
								if IsNeverSuspendSym(csym) || isNoSuspendWrapper(csym) {
									return false
								}
								if maySuspend[csym] {
									return true
								}
								if ext != nil && ext.WholeProgram {
									return false
								}
							}
						}
					}
				}
			}
			if ext == nil || !ext.WholeProgram {
				return true
			}
			var argTypes []hir.TypeID
			if len(args) > 2 {
				argTypes = make([]hir.TypeID, len(args)-2)
				for k := 1; k < len(args)-1; k++ {
					if int(args[k]) < len(fn.Values) {
						argTypes[k-1] = fn.Values[args[k]].Type
					}
				}
			}
			key := CanonicalNamedSigTypeKey(pkg, hir.TypeID(v.AuxInt), argTypes, v.Type)
			return ext.ClosureSigs[key]
		default:
			return false
		}
	}

	// Intra-unit fixpoint to ensure all callers in this unit are marked MaySuspend.
	changed := true
	for changed {
		changed = false
		for _, fn := range funcs {
			if maySuspend[fn.Name] || isSkipLower(fn.Name) {
				continue
			}
			for bi := range fn.Blocks {
				for _, vid := range fn.Blocks[bi].Values {
					if isSuspendSite(fn, vid) {
						maySuspend[fn.Name] = true
						changed = true
						break
					}
				}
				if maySuspend[fn.Name] {
					break
				}
			}
		}
	}

	// Collect suspend sites per MaySuspend function; if a function marked in ext.Funcs
	// actually has 0 suspend sites in its post-optimization MIR (e.g. devirtualized or
	// strip-mined loop), we don't need to lower it!
	sitesByFunc := make(map[string][]mir.ValueID)
	for _, fn := range funcs {
		if !maySuspend[fn.Name] || isSkipLower(fn.Name) {
			continue
		}
		var sites []mir.ValueID
		for bi := range fn.Blocks {
			for _, vid := range fn.Blocks[bi].Values {
				if isSuspendSite(fn, vid) {
					sites = append(sites, vid)
				}
			}
		}
		if len(sites) > 0 {
			sites = promoteAsyncLoopPreemptSites(fn, sites)
			sitesByFunc[fn.Name] = sites
		}
	}

	// Wrap cold blocking ops inside Guard-1 nosuspend wrappers (hardcoded stdlib
	// wrappers and closed-world auto-detected pure-leaf short-mutex wrappers)
	// and in-memory fmt.Fprintf(&buf, ...) sites with __llgo2_coro_nosuspend_enter/exit
	// so their fast paths stay zero-overhead non-coro while rare contended blocking
	// parks safely on M without ever setting tls->susp_frame.
	isInMemFmtSite := func(f *mir.Func, vid mir.ValueID) bool {
		return isInMemoryFmtPrintMIRSite(f, pkg, vid)
	}
	for _, fn := range funcs {
		if isNoSuspendWrapper(fn.Name) {
			wrapBlockingOpsWithNoSuspend(fn, isSuspendSite)
		} else {
			wrapBlockingOpsWithNoSuspend(fn, isInMemFmtSite)
		}
	}

	// Guard 2: Compile-time soundness assertion — in whole-program mode:
	//  (a) Every function that MIR finds to have a suspend site MUST already be
	//      marked in HIR's `ext.Funcs` so cross-package callers never miss it!
	//  (b) NO non-lowered function may contain a direct blocking op or directly
	//      call any suspending leaf/coro function.
	// Catches any HIR/MIR MaySuspend drift at compile time immediately!
	if ext != nil && ext.WholeProgram {
		for _, fn := range funcs {
			if sites, lowered := sitesByFunc[fn.Name]; lowered && len(sites) > 0 {
				if !ext.Funcs[fn.Name] && !isSkipLower(fn.Name) && !IsNeverSuspendSym(fn.Name) {
					sv := &fn.Values[sites[0]]
					return nil, fmt.Errorf("mir/coro guard2: HIR/MIR drift — func %s has MIR suspend site (%v %s) but was NOT in HIR ext.Funcs", fn.Name, sv.Op, sv.AuxSym)
				}
				continue
			}
			if isLeafWrapperSkipSym(fn.Name) || isNoSuspendWrapper(fn.Name) {
				continue
			}
			for bi := range fn.Blocks {
				for _, vid := range fn.Blocks[bi].Values {
					v := &fn.Values[vid]
					switch v.Op {
					case mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect, mir.OpCoroSuspend:
						return nil, fmt.Errorf("mir/coro guard2: non-coro func %s contains direct suspend op %v", fn.Name, v.Op)
					case mir.OpForeignCall:
						if IsLeafSuspendSym(v.AuxSym) {
							return nil, fmt.Errorf("mir/coro guard2: non-coro func %s calls leaf suspend %s", fn.Name, v.AuxSym)
						}
					case mir.OpCall:
						if v.AuxSym != "" && !IsNeverSuspendSym(v.AuxSym) && !isInMemoryFmtPrintMIRSite(fn, pkg, vid) {
							if _, calleeLowered := sitesByFunc[v.AuxSym]; calleeLowered || IsLeafSuspendSym(v.AuxSym) {
								return nil, fmt.Errorf("mir/coro guard2: non-coro func %s calls suspending func %s", fn.Name, v.AuxSym)
							}
						}
					}
				}
			}
		}
	}

	// Guard 3 tail-call passthrough elimination: functions whose ONLY suspend
	// site(s) are pure tail calls (`return callee(...)` with identical return ABI
	// or void return, zero defers, zero escaping stack OpAllocs) don't need their
	// own coro frame or $resume trampoline. When `callee` suspends, `callee` sets
	// `tls->susp_frame` to its own frame (whose `resume_fn(frame, ret_out)` writes
	// directly to the caller's ret_out) and the passthrough immediately returns!
	// Note: `maySuspend[fn.Name]` remains TRUE so all callers still check
	// `tls->susp_frame != nil` after calling `fn`.
	var dbgPromoteOut io.Writer
	if ext != nil {
		dbgPromoteOut = ext.DebugPromote
	}
	for _, fn := range funcs {
		sites, ok := sitesByFunc[fn.Name]
		if !ok {
			continue
		}
		if isTailSuspendPassthrough(fn, pkg, sites, resultTypeBySym[fn.Name], isSkipLower) {
			promoteUnsafeAllocasForStackless(fn, pkg, sites, ptrSize, ext, dbgPromoteOut, false)
			delete(sitesByFunc, fn.Name)
		}
	}

	// Step 1: Lower OpGoSpawn sites (plus optional mainSym) into zero-alloc
	// F$gspawn + stackless F$gentry trampolines.
	spawns, err := buildStacklessSpawnTrampolines(funcs, pkg, paramTypesBySym, resultTypeBySym, ptrSize, mainSym, maySuspend)
	if err != nil {
		return nil, err
	}

	// Build exact direct-$coro target set: all intra-unit lowered coros plus
	// closed-world cross-package DirectCoroSyms (bypassing wrapper F & TLS get_susp).
	directCoroSet := make(map[string]bool, len(sitesByFunc)+64)
	for sym := range sitesByFunc {
		directCoroSet[sym] = true
	}
	if ext != nil && ext.WholeProgram && len(ext.DirectCoroSyms) > 0 {
		for sym := range ext.DirectCoroSyms {
			directCoroSet[sym] = true
		}
	}

	// Step 2: Lower each MaySuspend function with >= 1 suspend site into
	// Single-Body F$coro + 2-arg F$resume + thin public wrapper F.
	res := &NativeStacklessResult{
		Funcs:          make([]*mir.Func, 0, len(funcs)+len(sitesByFunc)*2+len(spawns)*2),
		Coros:          make([]*NativeCoroFunc, 0, len(sitesByFunc)),
		Spawns:         spawns,
		MaySuspend:     maySuspend,
		CalledExtCoros: make(map[string]bool),
	}
	for _, tr := range spawns {
		if tr.OrigName == mainSym && mainSym != "" {
			res.MainEntryFn = tr.EntryName
		}
	}

	for _, fn := range funcs {
		sites, needsLower := sitesByFunc[fn.Name]
		if !needsLower {
			res.Funcs = append(res.Funcs, fn)
			// If this non-lowered function (e.g. tail-passthrough or DCE'd 0-site)
			// is advertised in ext.DirectCoroSyms, emit a tiny F$coro bridge so
			// cross-package direct callers always resolve sym+"$coro".
			if ext != nil && ext.WholeProgram && ext.DirectCoroSyms[fn.Name] && !hasClosureEnv[fn.Name] {
				br, err := buildCoroBridge(fn, pkg, paramTypesBySym[fn.Name], resultTypeBySym[fn.Name], ptrSize, directCoroSet, sitesByFunc, res.CalledExtCoros)
				if err != nil {
					return nil, err
				}
				res.Coros = append(res.Coros, br)
				res.Funcs = append(res.Funcs, br.BodyFunc)
			}
			continue
		}

		// Promote any address-taken OpAlloc whose pointer can enter or survive a
		// suspend site (preferring Per-G LIFO data side-stack over GC heap alloc).
		dstackEHAnchor := promoteUnsafeAllocasForStackless(fn, pkg, sites, ptrSize, ext, dbgPromoteOut, true)

		pTypes := paramTypesBySym[fn.Name]
		rType := resultTypeBySym[fn.Name]
		hasEnv := hasClosureEnv[fn.Name]

		optSize := ext != nil && ext.OptSize
		nc, err := lowerSingleBodyNativeCoro(fn, pkg, sites, pTypes, rType, hasEnv, ptrSize, optSize, dstackEHAnchor, directCoroSet, sitesByFunc, res.CalledExtCoros)
		if err != nil {
			return nil, err
		}
		res.Coros = append(res.Coros, nc)
		res.Funcs = append(res.Funcs, nc.WrapperFunc, nc.BodyFunc)
		if nc.ResumeBodyFunc != nil {
			res.Funcs = append(res.Funcs, nc.ResumeBodyFunc)
		}
		if nc.ResumeFunc != nil {
			res.Funcs = append(res.Funcs, nc.ResumeFunc)
		}
	}

	for _, tr := range spawns {
		if tr.SpawnFunc != nil {
			res.Funcs = append(res.Funcs, tr.SpawnFunc)
		}
		if tr.EntryFunc != nil {
			res.Funcs = append(res.Funcs, tr.EntryFunc)
		}
	}
	return res, nil
}

// isTailSuspendPassthrough reports whether every suspend site in fn is a pure
// tail call (`return callee(...)` or void `callee(...); return`) with no defer,
// no recover, no escaping stack OpAlloc addresses, and matching return ABI.
// Such functions (e.g. $iface / $prom$iface / $thunk / forwarding wrappers)
// propagate `tls->susp_frame` straight from `callee` to `fn`'s caller with
// zero coro frame allocation and zero extra resume hop.
func isTailSuspendPassthrough(fn *mir.Func, pkg *hir.Package, sites []mir.ValueID, fnRet hir.TypeID, isSkipLowerSym func(string) bool) bool {
	if len(sites) == 0 || len(fn.Blocks) == 0 {
		return false
	}
	nVals := len(fn.Values)
	// Reject if any defer/recover exists in fn (cleanup must run after callee finishes).
	for i := range fn.Values {
		switch fn.Values[i].Op {
		case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover:
			return false
		}
	}
	// Verify no stack OpAlloc (or derived pointer) escapes into any call/store/return.
	rootAlloc := make([]mir.ValueID, nVals)
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	hasAlloc := false
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc {
			rootAlloc[i] = mir.ValueID(i)
			hasAlloc = true
		}
	}
	if hasAlloc {
		for changed := true; changed; {
			changed = false
			for i := range fn.Values {
				if rootAlloc[i] != mir.NoValue {
					continue
				}
				v := &fn.Values[i]
				switch v.Op {
				case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert:
					args := fn.ValueArgs(mir.ValueID(i))
					if len(args) >= 1 && int(args[0]) < nVals && rootAlloc[args[0]] != mir.NoValue {
						rootAlloc[i] = rootAlloc[args[0]]
						changed = true
					}
				case mir.OpPhi:
					if (v.Flags & mir.FlagIsMem) != 0 {
						continue
					}
					for _, a := range fn.ValueArgs(mir.ValueID(i)) {
						if int(a) < nVals && rootAlloc[a] != mir.NoValue {
							rootAlloc[i] = rootAlloc[a]
							changed = true
							break
						}
					}
				}
			}
		}
		for i := range fn.Values {
			vid := mir.ValueID(i)
			v := &fn.Values[i]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if int(a) >= nVals || rootAlloc[a] == mir.NoValue {
					continue
				}
				switch v.Op {
				case mir.OpLoad, mir.OpStore, mir.OpWriteBarrier,
					mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpNilCheck:
					if k == 0 {
						continue
					}
				}
				return false
			}
		}
		for bi := range fn.Blocks {
			rv := fn.Blocks[bi].RetVal
			if rv != mir.NoValue && int(rv) < nVals && rootAlloc[rv] != mir.NoValue {
				return false
			}
		}
	}

	fnVoid := isVoidType(pkg, fnRet)
	fnRetKey := ""
	if !fnVoid {
		fnRetKey = CanonicalTypeKey(pkg, fnRet)
	}

	for _, vid := range sites {
		sv := &fn.Values[vid]
		switch sv.Op {
		case mir.OpCall:
			if sv.AuxSym == "" || strings.HasPrefix(sv.AuxSym, "__llgo2_") || (isSkipLowerSym != nil && isSkipLowerSym(sv.AuxSym)) {
				return false
			}
		case mir.OpIfaceInvoke, mir.OpCallClosure:
			// All VTable / closure targets are Go functions that set a real
			// llgo2_coro_frame_hdr (never a raw C leaf sentinel).
		default:
			return false
		}
		if int(sv.Block) >= len(fn.Blocks) {
			return false
		}
		b := &fn.Blocks[sv.Block]
		if b.Term != mir.TermReturn || len(b.Values) == 0 {
			return false
		}
		// Check whether vid is the final instruction in b, or followed solely by
		// a trivial Store(retAlloca, vid) -> Load(retAlloca) for named returns.
		lastIdx := len(b.Values) - 1
		tailOK := false
		if b.Values[lastIdx] == vid {
			if fnVoid && b.RetVal == mir.NoValue {
				tailOK = true
			} else if !fnVoid && b.RetVal == vid && (sv.Type == fnRet || CanonicalTypeKey(pkg, sv.Type) == fnRetKey) {
				tailOK = true
			}
		} else if !fnVoid && lastIdx >= 2 && b.Values[lastIdx-2] == vid {
			st := &fn.Values[b.Values[lastIdx-1]]
			ld := &fn.Values[b.Values[lastIdx]]
			if st.Op == mir.OpStore && ld.Op == mir.OpLoad && b.RetVal == b.Values[lastIdx] {
				stArgs := fn.ValueArgs(b.Values[lastIdx-1])
				ldArgs := fn.ValueArgs(b.Values[lastIdx])
				if len(stArgs) >= 2 && len(ldArgs) >= 1 &&
					stArgs[1] == vid && stArgs[0] == ldArgs[0] &&
					int(stArgs[0]) < nVals && fn.Values[stArgs[0]].Op == mir.OpAlloc &&
					(sv.Type == fnRet || CanonicalTypeKey(pkg, sv.Type) == fnRetKey) {
					tailOK = true
				}
			}
		}
		if !tailOK {
			return false
		}
	}
	return true
}

// promoteUnsafeAllocasForStackless promotes any stack OpAlloc that cannot safely
// stay on M's OS stack across a stackless suspend site to OpHeapAlloc and sinks
// cold allocations off Block 0.
//
// Exception: `.sel_v_*` and `.sel_ok_*` scratch allocas generated by mir/builder
// strictly for OpChanSelect are kept on the stack because `__llgo2_coro_select_resume`
// copies the winning case result directly into the active activation's stack slots.
func wrapBlockingOpsWithNoSuspend(fn *mir.Func, isSite func(*mir.Func, mir.ValueID) bool) {
	if fn == nil || len(fn.Values) == 0 {
		return
	}
	emitDetached := func(b mir.BlockID, sym string, line uint32, memArg mir.ValueID) mir.ValueID {
		id := mir.ValueID(len(fn.Values))
		argOff := uint32(len(fn.Args))
		fn.Args = append(fn.Args, memArg)
		fn.Values = append(fn.Values, mir.Value{
			ID:     id,
			Block:  b,
			Op:     mir.OpForeignCall,
			AuxSym: sym,
			ArgOff: argOff,
			ArgLen: 1,
			Flags:  mir.FlagIsMem,
			Line:   line,
		})
		return id
	}
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		var wrapped []mir.ValueID
		changed := false
		for _, vid := range b.Values {
			if !isSite(fn, vid) {
				wrapped = append(wrapped, vid)
				continue
			}
			v := &fn.Values[vid]
			if !v.Op.RequiresMem() || v.ArgLen == 0 {
				wrapped = append(wrapped, vid)
				continue
			}
			memIdx := v.ArgOff + uint32(v.ArgLen) - 1
			origMem := fn.Args[memIdx]
			enterID := emitDetached(b.ID, "__llgo2_coro_nosuspend_enter", v.Line, origMem)
			fn.Args[memIdx] = enterID
			exitID := emitDetached(b.ID, "__llgo2_coro_nosuspend_exit", v.Line, vid)
			// Rewrite all downstream memory uses of vid (except exitID) to exitID.
			for u := range fn.Values {
				uid := mir.ValueID(u)
				if uid == exitID || uid == enterID {
					continue
				}
				uv := &fn.Values[u]
				if uv.ArgLen == 0 {
					continue
				}
				if uv.Op == mir.OpPhi && (uv.Flags&mir.FlagIsMem) != 0 {
					for k := uint32(0); k < uint32(uv.ArgLen); k++ {
						if fn.Args[uv.ArgOff+k] == vid {
							fn.Args[uv.ArgOff+k] = exitID
						}
					}
				} else if uv.Op.RequiresMem() {
					last := uv.ArgOff + uint32(uv.ArgLen) - 1
					if fn.Args[last] == vid {
						fn.Args[last] = exitID
					}
				}
			}
			for b2 := range fn.Blocks {
				if fn.Blocks[b2].TermMem == vid {
					fn.Blocks[b2].TermMem = exitID
				}
			}
			wrapped = append(wrapped, enterID, vid, exitID)
			changed = true
		}
		if changed {
			b.Values = wrapped
		}
	}
}

func canUseDStack(fn *mir.Func, ptrSize int64) bool {
	if fn == nil || fn.Target == nil || ptrSize != 8 || fn.Target.PointerSize != 8 {
		return false
	}
	if fn.Target.Embedded || fn.Target.WasmProfile != 0 ||
		fn.Target.GOOS == "wasip1" || fn.Target.GOOS == "js" || fn.Target.GOARCH == "wasm" {
		return false
	}
	return os.Getenv("LLGO2_NO_DSTACK") == ""
}

func fillDStackPtrBitmap(pkg *hir.Package, tid hir.TypeID, baseOff int64, ptrSize int64, uintptrEscapes bool, bm *uint64, depth int) bool {
	if depth > 16 || pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return false
	}
	td := &pkg.Types[tid]
	setBit := func(off int64) bool {
		if off < 0 || off%ptrSize != 0 {
			return false
		}
		w := off / ptrSize
		if w < 0 || w >= 64 {
			return false
		}
		*bm |= uint64(1) << uint(w)
		return true
	}
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature, hir.TypeString, hir.TypeSlice:
		return setBit(baseOff)
	case hir.TypeInterface:
		return setBit(baseOff) && setBit(baseOff+ptrSize)
	case hir.TypeStruct, hir.TypeTuple:
		for _, f := range td.Fields {
			if !fillDStackPtrBitmap(pkg, f.Type, baseOff+f.Offset, ptrSize, uintptrEscapes, bm, depth+1) {
				return false
			}
		}
		return true
	case hir.TypeArray:
		if td.Len <= 0 || !td.HasPointers {
			return true
		}
		if td.Elem == 0 || int(td.Elem) >= len(pkg.Types) {
			return false
		}
		esz := pkg.Types[td.Elem].Size
		if esz <= 0 {
			return false
		}
		for i := int64(0); i < td.Len; i++ {
			if !fillDStackPtrBitmap(pkg, td.Elem, baseOff+i*esz, ptrSize, uintptrEscapes, bm, depth+1) {
				return false
			}
		}
		return true
	case hir.TypeUintptr:
		if uintptrEscapes {
			return setBit(baseOff)
		}
		return true
	case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64,
		hir.TypeFloat32, hir.TypeFloat64, hir.TypeComplex64, hir.TypeComplex128:
		return true
	default:
		return !td.HasPointers
	}
}

func computeCycleBlocks(fn *mir.Func) []bool {
	nb := len(fn.Blocks)
	inCycle := make([]bool, nb)
	if nb == 0 {
		return inCycle
	}
	visited := make([]uint32, nb)
	var epoch uint32
	work := make([]int, 0, 16)
	for start := 0; start < nb; start++ {
		epoch++
		work = work[:0]
		for _, s := range fn.Blocks[start].Succs {
			si := int(s)
			if si == start {
				inCycle[start] = true
				break
			}
			if si >= 0 && si < nb && visited[si] != epoch {
				visited[si] = epoch
				work = append(work, si)
			}
		}
		if inCycle[start] {
			continue
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, s := range fn.Blocks[cur].Succs {
				si := int(s)
				if si == start {
					inCycle[start] = true
					work = work[:0]
					break
				}
				if si >= 0 && si < nb && visited[si] != epoch {
					visited[si] = epoch
					work = append(work, si)
				}
			}
		}
	}
	return inCycle
}

func isRematConstAddr(fn *mir.Func, vid mir.ValueID) bool {
	if int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.Op == mir.OpFieldAddr {
		return true
	}
	if v.Op == mir.OpUnsafeAdd {
		args := fn.ValueArgs(vid)
		return len(args) >= 2 && int(args[1]) < len(fn.Values) && fn.Values[args[1]].Op == mir.OpConstInt
	}
	return false
}

func promoteUnsafeAllocasForStackless(fn *mir.Func, pkg *hir.Package, sites []mir.ValueID, ptrSize int64, ext *ExternalMaySuspend, debugOut io.Writer, allowDStack bool) mir.ValueID {
	nVals := len(fn.Values)
	if nVals == 0 || len(sites) == 0 {
		return mir.NoValue
	}

	isSelScratch := func(v *mir.Value) bool {
		return strings.HasPrefix(v.AuxSym, ".sel_v_") || strings.HasPrefix(v.AuxSym, ".sel_ok_")
	}

	// Track which OpAlloc each pointer value is derived from.
	rootAlloc := make([]mir.ValueID, nVals)
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc && !isSelScratch(&fn.Values[i]) {
			rootAlloc[i] = mir.ValueID(i)
		}
	}
	// Propagate through pointer-derivation ops until fixpoint.
	for changed := true; changed; {
		changed = false
		for i := range fn.Values {
			if rootAlloc[i] != mir.NoValue {
				continue
			}
			v := &fn.Values[i]
			switch v.Op {
			case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpMakeClosure:
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) >= 1 && int(args[0]) < nVals && rootAlloc[args[0]] != mir.NoValue {
					rootAlloc[i] = rootAlloc[args[0]]
					changed = true
				}
			case mir.OpCall:
				if v.AuxSym == "internal/abi.NoEscape" || v.AuxSym == "runtime.noescape" {
					args := fn.ValueArgs(mir.ValueID(i))
					if len(args) >= 1 && int(args[0]) < nVals && rootAlloc[args[0]] != mir.NoValue {
						rootAlloc[i] = rootAlloc[args[0]]
						changed = true
					}
				}
			case mir.OpPhi:
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for _, a := range fn.ValueArgs(mir.ValueID(i)) {
					if int(a) < nVals && rootAlloc[a] != mir.NoValue {
						rootAlloc[i] = rootAlloc[a]
						changed = true
						break
					}
				}
			}
		}
	}

	liveAcross := computeLiveAcrossSuspends(fn, sites)
	liveSet := make(map[mir.ValueID]bool, len(liveAcross))
	for _, vid := range liveAcross {
		liveSet[vid] = true
	}
	unwindBlks := computeUnwindBlocks(fn)
	liveAllocSet := computeLiveAllocsAcrossSuspends(fn, sites, liveAcross, unwindBlks)
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, s := range sites {
		siteSet[s] = true
	}

	nBlks := len(fn.Blocks)
	hasUnwindSuspend := false
	preds := make([][]mir.BlockID, nBlks)
	for bi := range fn.Blocks {
		for _, succ := range fn.Blocks[bi].Succs {
			if int(succ) < nBlks {
				preds[succ] = append(preds[succ], mir.BlockID(bi))
			}
		}
	}
	blockCanReachSite := make([]bool, nBlks)
	lastSitePosInBlock := make([]int, nBlks)
	for i := range lastSitePosInBlock {
		lastSitePosInBlock[i] = -1
	}
	valPosInBlock := make([]int, nVals)
	for bi := range fn.Blocks {
		for pos, vid := range fn.Blocks[bi].Values {
			if int(vid) < nVals {
				valPosInBlock[vid] = pos
			}
		}
	}
	var siteQ []mir.BlockID
	for _, s := range sites {
		if int(s) >= nVals {
			continue
		}
		sb := fn.Values[s].Block
		if int(sb) < nBlks {
			if unwindBlks[sb] {
				hasUnwindSuspend = true
			}
			if valPosInBlock[s] > lastSitePosInBlock[sb] {
				lastSitePosInBlock[sb] = valPosInBlock[s]
			}
			if !blockCanReachSite[sb] {
				blockCanReachSite[sb] = true
				siteQ = append(siteQ, sb)
			}
		}
	}
	for head := 0; head < len(siteQ); head++ {
		cur := siteQ[head]
		for _, p := range preds[cur] {
			if !blockCanReachSite[p] {
				blockCanReachSite[p] = true
				siteQ = append(siteQ, p)
			}
		}
	}
	blockCanReachSiteAfter := make([]bool, nBlks)
	for bi := range fn.Blocks {
		for _, succ := range fn.Blocks[bi].Succs {
			if int(succ) < nBlks && blockCanReachSite[succ] {
				blockCanReachSiteAfter[bi] = true
				break
			}
		}
	}
	canReachSuspendAfter := func(uid mir.ValueID) bool {
		if hasUnwindSuspend || int(uid) >= nVals {
			return true
		}
		b := fn.Values[uid].Block
		if int(b) >= nBlks {
			return true
		}
		if blockCanReachSiteAfter[b] {
			return true
		}
		return lastSitePosInBlock[b] > valPosInBlock[uid]
	}

	// Build lightweight data-use index to recognize short-lived HIR multi-assign
	// temp pointer slots (`t0 = OpAlloc(*Field); OpStore(t0, &local.f); ...; OpStore(OpLoad(t0), val)`)
	// that never survive across a suspend site!
	dataUses := make([][]mir.ValueID, nVals)
	for i := range fn.Values {
		uv := &fn.Values[i]
		if uv.Op == mir.OpPhi && (uv.Flags&mir.FlagIsMem) != 0 {
			continue
		}
		uargs := fn.ValueArgs(mir.ValueID(i))
		nd := len(uargs)
		if uv.Op.RequiresMem() && nd > 0 {
			nd--
		}
		for k := 0; k < nd; k++ {
			if a := uargs[k]; int(a) < nVals {
				dataUses[a] = append(dataUses[a], mir.ValueID(i))
			}
		}
	}
	callArgProvenNoSelfPtr := func(uv *mir.Value, argIdx int, nData int) bool {
		if argIdx < 0 || argIdx >= 63 || ext == nil {
			return false
		}
		bit := uint64(1) << uint(argIdx)
		switch uv.Op {
		case mir.OpCall, mir.OpForeignCall:
			if ext.NoSelfPtrMask != nil && uv.AuxSym != "" {
				return (ext.NoSelfPtrMask(uv.AuxSym) & bit) != 0
			}
		case mir.OpIfaceInvoke:
			if ext.IfaceNoSelfPtrMask != nil && uv.AuxSym != "" && nData > 0 {
				return (ext.IfaceNoSelfPtrMask(stripPkgQualMethod(uv.AuxSym), nData) & bit) != 0
			}
		}
		return false
	}
	isSafeNonSuspendingCallUse := func(ra, uid mir.ValueID, uv *mir.Value, argIdx int, nData int) bool {
		if siteSet[uid] {
			return false
		}
		if uv.Op == mir.OpCall || uv.Op == mir.OpForeignCall {
			switch uv.AuxSym {
			case "runtime.mapaccess1", "runtime.mapaccess2",
				"runtime.mapaccess1_fast32", "runtime.mapaccess2_fast32",
				"runtime.mapaccess1_fast64", "runtime.mapaccess2_fast64",
				"runtime.mapaccess1_faststr", "runtime.mapaccess2_faststr",
				"__llgo2_str_eq", "__llgo2_str_concat", "__llgo2_str_cmp", "__llgo2_rtype_eq",
				"runtime.memequal", "runtime.strequal":
				return true
			}
		}
		isKnownNoSelfPtrHelper := func(op mir.Op, sym string) bool {
			if op != mir.OpCall && op != mir.OpForeignCall {
				return false
			}
			switch sym {
			case "reflect.(*abiSeq).stepsForValue",
				"reflect.storeRcvr",
				"reflect.intToReg", "reflect.intFromReg",
				"reflect.floatToReg", "reflect.floatFromReg",
				"reflect.call", "runtime.reflectcall",
				"internal/abi.(*RegArgs).Dump",
				"reflect.typedmemmove", "reflect.typedmemclr",
				"reflect.typedmemclrpartial", "reflect.memmove":
				return true
			}
			return false
		}
		provenNoSelfPtr := callArgProvenNoSelfPtr(uv, argIdx, nData)
		// If &ra (where ra is pointer-containing and live across a suspend site)
		// is passed to a mutating call BEFORE a reachable suspend site, that call
		// can initialize self-pointers inside ra which break on suspend/resume.
		// Whole-program NoSelfPtrMask (and known stdlib helpers) prove no self-pointer
		// can be installed and &ra cannot escape or alias into the return value.
		if int(ra) < nVals && liveAllocSet[ra] && canReachSuspendAfter(uid) &&
			!provenNoSelfPtr && !isKnownNoSelfPtrHelper(uv.Op, uv.AuxSym) {
			if _, _, raHasPtr := typeLayoutInfo(pkg, fn.Values[ra].Type, ptrSize); raHasPtr {
				return false
			}
		}
		if provenNoSelfPtr {
			return true
		}
		if !liveSet[uid] {
			return true
		}
		_, _, retHasPtr := typeLayoutInfo(pkg, uv.Type, ptrSize)
		if !retHasPtr {
			return true
		}
		if uv.Op == mir.OpCall || uv.Op == mir.OpForeignCall {
			switch uv.AuxSym {
			case "runtime.mapassign", "runtime.mapassign_fast32",
				"runtime.mapassign_fast64", "runtime.mapassign_faststr",
				"runtime.mapdelete", "runtime.mapdelete_fast32",
				"runtime.mapdelete_fast64", "runtime.mapdelete_faststr",
				"runtime.llgo2MapIterNext":
				return true
			}
		}
		return false
	}
	var isSafeTempSlot func(dst mir.ValueID, visiting map[mir.ValueID]bool) bool
	var checkAddrUses func(addr mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool
	var checkLoadedUses func(val mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool

	checkLoadedUses = func(val mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool {
		if int(val) >= nVals || liveSet[val] {
			return false
		}
		if visitedVal[val] {
			return true
		}
		visitedVal[val] = true
		for _, uid := range dataUses[val] {
			uv := &fn.Values[uid]
			uargs := fn.ValueArgs(uid)
			nd := len(uargs)
			if uv.Op.RequiresMem() && nd > 0 {
				nd--
			}
			for k := 0; k < nd; k++ {
				if uargs[k] != val {
					continue
				}
				switch uv.Op {
				case mir.OpLoad, mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpFieldExtract, mir.OpSliceIndex:
					if k != 0 || !checkLoadedUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpPhi:
					if (uv.Flags&mir.FlagIsMem) != 0 || !checkLoadedUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpStringLen, mir.OpSliceCap, mir.OpNilCheck:
					if k != 0 {
						return false
					}
				case mir.OpStore, mir.OpWriteBarrier:
					if k == 0 {
						if len(uargs) >= 2 && uargs[1] == val {
							return false
						}
						continue
					}
					if k == 1 && len(uargs) >= 2 && isSafeTempSlot(uargs[0], visiting) {
						continue
					}
					return false
				case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
					if !isSafeNonSuspendingCallUse(mir.NoValue, uid, uv, k, nd) {
						return false
					}
				default:
					return false
				}
			}
		}
		return true
	}

	checkAddrUses = func(addr mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool {
		if int(addr) >= nVals {
			return false
		}
		for _, uid := range dataUses[addr] {
			uv := &fn.Values[uid]
			uargs := fn.ValueArgs(uid)
			nd := len(uargs)
			if uv.Op.RequiresMem() && nd > 0 {
				nd--
			}
			for k := 0; k < nd; k++ {
				if uargs[k] != addr {
					continue
				}
				switch uv.Op {
				case mir.OpStore, mir.OpWriteBarrier:
					if k == 0 {
						if len(uargs) >= 2 && uargs[1] == addr {
							return false
						}
						continue
					}
					if k == 1 && len(uargs) >= 2 && isSafeTempSlot(uargs[0], visiting) {
						continue
					}
					return false
				case mir.OpLoad:
					if k != 0 || !checkLoadedUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert:
					if k != 0 || liveSet[uid] || !checkAddrUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpStringLen, mir.OpSliceCap, mir.OpNilCheck, mir.OpClear:
					if k != 0 {
						return false
					}
				case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
					if uv.Op == mir.OpCall && (uv.AuxSym == "internal/abi.NoEscape" || uv.AuxSym == "runtime.noescape") && k == 0 {
						if liveSet[uid] || !checkAddrUses(uid, visiting, visitedVal) {
							return false
						}
						continue
					}
					if !isSafeNonSuspendingCallUse(rootAlloc[addr], uid, uv, k, nd) {
						return false
					}
				default:
					return false
				}
			}
		}
		return true
	}

	isSafeTempSlot = func(dst mir.ValueID, visiting map[mir.ValueID]bool) bool {
		if int(dst) >= nVals || fn.Values[dst].Op != mir.OpAlloc || isSelScratch(&fn.Values[dst]) || liveAllocSet[dst] {
			return false
		}
		if visiting[dst] {
			return true
		}
		visiting[dst] = true
		defer delete(visiting, dst)
		return checkAddrUses(dst, visiting, make(map[mir.ValueID]bool))
	}

	safeTempSlotCache := make(map[mir.ValueID]bool)
	isSafeShortTempPtrSlot := func(dst mir.ValueID) bool {
		if res, ok := safeTempSlotCache[dst]; ok {
			return res
		}
		res := isSafeTempSlot(dst, make(map[mir.ValueID]bool))
		safeTempSlotCache[dst] = res
		return res
	}

	unsafeAlloc := make(map[mir.ValueID]bool)
	unsafeUseBlks := make(map[mir.ValueID][]mir.BlockID)
	dbgPromote := debugOut != nil
	unsafeWhy := make(map[mir.ValueID]string)
	markUnsafe := func(ra mir.ValueID, blk mir.BlockID, why string) {
		unsafeAlloc[ra] = true
		unsafeUseBlks[ra] = append(unsafeUseBlks[ra], blk)
		if dbgPromote && unsafeWhy[ra] == "" {
			unsafeWhy[ra] = why
		}
	}

	// Rule 1: Any derived pointer live across a suspend site forces promotion,
	// EXCEPT direct `OpFieldAddr(OpAlloc, idx)` (which is a pure constant-offset
	// address of a stack local that resolveVal re-materializes cheaply on demand!).
	for _, vid := range liveAcross {
		if int(vid) < nVals && rootAlloc[vid] != mir.NoValue {
			v := &fn.Values[vid]
			if v.Op == mir.OpAlloc {
				continue
			}
			if v.Op == mir.OpFieldAddr {
				fargs := fn.ValueArgs(vid)
				if len(fargs) >= 1 && int(fargs[0]) < nVals && fn.Values[fargs[0]].Op == mir.OpAlloc {
					continue
				}
			}
			markUnsafe(rootAlloc[vid], v.Block, fmt.Sprintf("rule1:live_v%d(%v)", vid, v.Op))
		}
	}

	// Rule 2: Any use of an OpAlloc or derived pointer other than direct OpLoad/OpStore dst
	// (or non-suspending call whose result does not live across a suspend).
	for i := range fn.Values {
		vid := mir.ValueID(i)
		v := &fn.Values[i]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
			continue
		}
		args := fn.ValueArgs(vid)
		nData := len(args)
		if v.Op.RequiresMem() && nData > 0 {
			nData--
		}
		for k := 0; k < nData; k++ {
			a := args[k]
			if int(a) >= nVals || rootAlloc[a] == mir.NoValue {
				continue
			}
			ra := rootAlloc[a]
			switch v.Op {
			case mir.OpLoad:
				if k == 0 {
					continue
				}
			case mir.OpStore, mir.OpWriteBarrier:
				if k == 0 {
					continue
				}
				if k == 1 && len(args) >= 2 && isSafeShortTempPtrSlot(args[0]) {
					continue
				}
			case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpNilCheck, mir.OpMakeClosure:
				if k == 0 {
					continue
				}
			case mir.OpMapGet, mir.OpMapSet, mir.OpMapDelete, mir.OpMapLen, mir.OpCopy, mir.OpClear:
				continue
			case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
				if v.Op == mir.OpCall && (v.AuxSym == "internal/abi.NoEscape" || v.AuxSym == "runtime.noescape") && k == 0 {
					continue
				}
				// Passing &local to a suspend site is unsafe; passing &local to a
				// non-suspending call is safe if its result does not survive a suspend,
				// OR its return type cannot carry a pointer, OR it is a known non-aliasing
				// runtime map/string/rtti lookup (never returns &key).
				if isSafeNonSuspendingCallUse(ra, vid, v, k, nData) {
					continue
				}
			}
			markUnsafe(ra, v.Block, fmt.Sprintf("rule2:use_v%d(%v,%s,k=%d,site=%v,live=%v)", vid, v.Op, v.AuxSym, k, siteSet[vid], liveSet[vid]))
		}
	}

	// Promote unsafe OpAllocs:
	// 1. Cold-exit-only allocas stay on stack via TrySplitColdPromotedAlloc.
	// 2. Remaining non-escaping <=512B allocas on native 64-bit targets pack into
	//    ONE Per-G LIFO data side-stack frame (`__llgo2_dstack_push` / `pop`) —
	//    0 GC heap allocations, 0 write barriers, exact 64-bit GC bitmap scanning,
	//    100% suspend/resume + thread-migration + panic/recover safe!
	// 3. Any remaining ineligible allocas (>512B, unaligned ptrs, wasm/embedded,
	//    or tail-suspend passthroughs) promote to OpHeapAlloc + SinkColdHeapAllocs.
	promotedIDs := make([]mir.ValueID, 0, len(unsafeAlloc))
	for aid := range unsafeAlloc {
		promotedIDs = append(promotedIDs, aid)
	}
	sort.Slice(promotedIDs, func(i, j int) bool { return promotedIDs[i] < promotedIDs[j] })

	useDStack := allowDStack && canUseDStack(fn, ptrSize)
	uintptrEscapes := false
	if useDStack && pkg != nil {
		for i := range pkg.Funcs {
			if pkg.Str(pkg.Funcs[i].Sym) == fn.Name && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
				uintptrEscapes = true
				break
			}
		}
	}

	var returnedRoot map[mir.ValueID]bool
	var inCycle []bool
	if useDStack {
		inCycle = computeCycleBlocks(fn)
		if len(promotedIDs) > 0 {
			for bi := range fn.Blocks {
				rv := fn.Blocks[bi].RetVal
				if rv != mir.NoValue && int(rv) < nVals && rootAlloc[rv] != mir.NoValue {
					if returnedRoot == nil {
						returnedRoot = make(map[mir.ValueID]bool)
					}
					returnedRoot[rootAlloc[rv]] = true
				}
			}
		}
	}

	type dstackItem struct {
		aid     mir.ValueID
		blk     mir.BlockID
		sz      int64
		slotOff int64
		offC    mir.ValueID
		inCycle bool
	}
	type dstackSliceItem struct {
		sid     mir.ValueID
		lenID   mir.ValueID
		capID   mir.ValueID
		elemSz  int64
		slotOff int64
		offC    mir.ValueID
		ptrV    mir.ValueID
	}
	var dstackItems []dstackItem
	var dstackSliceItems []dstackSliceItem
	var dstackSlabSize int64
	var dstackBitmap uint64
	inPlacePromoted := false

	for _, aid := range promotedIDs {
		v := &fn.Values[aid]
		sz, al, hasPtr := typeLayoutInfo(pkg, v.Type, ptrSize)

		// 1. Prefer Per-G LIFO data side-stack over GC heap promotion (including
		//    TrySplitColdPromotedAlloc, which still heap-allocates inside hot
		//    non-entry blocks such as post-guard function bodies!).
		if useDStack && !returnedRoot[aid] && v.Type != 0 && int(v.Type) < len(pkg.Types) {
			tdSz := pkg.Types[v.Type].Size
			if tdSz > 0 && tdSz <= 512 && al <= 16 {
				slotAlign := al
				if hasPtr && slotAlign < ptrSize {
					slotAlign = ptrSize
				}
				if slotAlign < 1 {
					slotAlign = 1
				}
				slotOff := alignUp(dstackSlabSize, slotAlign)
				if slotOff+tdSz <= 512 {
					candBM := dstackBitmap
					if fillDStackPtrBitmap(pkg, v.Type, slotOff, ptrSize, uintptrEscapes, &candBM, 0) {
						origBlk := v.Block
						cy := int(origBlk) < len(inCycle) && inCycle[origBlk]
						dstackItems = append(dstackItems, dstackItem{
							aid:     aid,
							blk:     origBlk,
							sz:      tdSz,
							slotOff: slotOff,
							inCycle: cy,
						})
						dstackSlabSize = slotOff + tdSz
						dstackBitmap = candBM
						if dbgPromote {
							fmt.Fprintf(debugOut, "[PROMOTE-DSTACK] %s: v%d (%s, sz=%d, off=%d, cy=%v) <= %s\n", fn.Name, aid, v.AuxSym, tdSz, slotOff, cy, unsafeWhy[aid])
						}
						continue
					}
				}
			}
		}

		// 2. Fallback for ineligible allocas (>512B, unaligned ptrs, wasm/embedded,
		//    or tail-suspend passthroughs): split cold-only exits first, else heap.
		if pass.TrySplitColdPromotedAlloc(fn, aid, sz, unsafeUseBlks[aid], rootAlloc) {
			if dbgPromote {
				fmt.Fprintf(debugOut, "[PROMOTE-SPLIT] %s: v%d (%s, sz=%d) <= %s\n", fn.Name, aid, v.AuxSym, sz, unsafeWhy[aid])
			}
			continue
		}

		if dbgPromote {
			fmt.Fprintf(debugOut, "[PROMOTE] %s: v%d (%s, sz=%d) <= %s\n", fn.Name, aid, v.AuxSym, sz, unsafeWhy[aid])
		}
		v = &fn.Values[aid]
		v.Op = mir.OpHeapAlloc
		v.AuxInt = sz
		v.Flags |= mir.FlagEscapes
		inPlacePromoted = true
	}

	// Exact per-instruction stack-buffer safety for $coro functions:
	// Short-lived stack-boxed interfaces (FlagStackBox), stack slices (FlagStackSlice),
	// stack appends (FlagStackAppend), stack maps (FlagStackMap), and stack map
	// iterators (OpMapIterInit) stay 0-alloc on M's OS stack UNLESS their value
	// (or any value derived from or stored into an alloca from them) can survive
	// across a suspend site!
	// When a non-loop constant-cap FlagStackSlice crosses a suspend site, pack its
	// backing array into the Per-G LIFO dstack slab (0 GC heap allocs!) instead of
	// falling back to GC heap allocation.
	nVals = len(fn.Values)
	hasStackProd := false
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpMapIterInit ||
			(v.Flags&(mir.FlagStackBox|mir.FlagStackSlice|mir.FlagStackAppend|mir.FlagStackMap)) != 0 {
			hasStackProd = true
			break
		}
	}
	if hasStackProd {
		for pid := range fn.Values {
			pv := &fn.Values[pid]
			isStackBuf := pv.Op == mir.OpMapIterInit ||
				(pv.Flags&(mir.FlagStackBox|mir.FlagStackSlice|mir.FlagStackAppend|mir.FlagStackMap)) != 0
			if !isStackBuf {
				continue
			}
			tainted := make([]bool, nVals)
			tainted[pid] = true
			crosses := liveSet[mir.ValueID(pid)]
			for changed := true; changed && !crosses; {
				changed = false
				for i := range fn.Values {
					v := &fn.Values[i]
					if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
						continue
					}
					vid := mir.ValueID(i)
					args := fn.ValueArgs(vid)
					nData := len(args)
					if v.Op.RequiresMem() && nData > 0 {
						nData--
					}
					usesTainted := false
					for k := 0; k < nData; k++ {
						if int(args[k]) < nVals && tainted[args[k]] {
							usesTainted = true
							break
						}
					}
					if !usesTainted {
						continue
					}
					if siteSet[vid] {
						crosses = true
						break
					}
					switch v.Op {
					case mir.OpStore, mir.OpWriteBarrier:
						if len(args) >= 2 && int(args[1]) < nVals && tainted[args[1]] {
							dst := args[0]
							if int(dst) < nVals && fn.Values[dst].Op == mir.OpAlloc && !unsafeAlloc[dst] {
								if !tainted[dst] {
									tainted[dst] = true
									changed = true
									if liveAllocSet[dst] {
										crosses = true
									}
								}
							} else {
								crosses = true
							}
						}
					case mir.OpLoad:
						if len(args) >= 1 && int(args[0]) < nVals && tainted[args[0]] {
							if !tainted[vid] {
								tainted[vid] = true
								changed = true
								if liveSet[vid] {
									crosses = true
								}
							}
						}
					case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpSliceSub, mir.OpSliceIndex,
						mir.OpUnsafeAdd, mir.OpUnsafeData, mir.OpUnsafeSlice, mir.OpUnsafeString,
						mir.OpConvert, mir.OpPackTuple, mir.OpExtractTuple, mir.OpFieldExtract,
						mir.OpMakeInterface, mir.OpTypeAssert, mir.OpSliceAppend, mir.OpSliceAppendSlice,
						mir.OpMapIterInit, mir.OpPhi:
						if !tainted[vid] {
							tainted[vid] = true
							changed = true
							if liveSet[vid] {
								crosses = true
							}
						}
					case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
						if liveSet[vid] {
							_, _, retHasPtr := typeLayoutInfo(pkg, v.Type, ptrSize)
							if retHasPtr {
								crosses = true
							}
						}
					}
				}
			}
			if !crosses {
				for aid := range fn.Values {
					if tainted[aid] && fn.Values[aid].Op == mir.OpAlloc {
						if liveAllocSet[mir.ValueID(aid)] || unsafeAlloc[mir.ValueID(aid)] {
							crosses = true
							break
						}
					}
				}
			}
			if !crosses {
				continue
			}
			// Try packing a non-loop constant-cap FlagStackSlice into the Per-G dstack slab!
			if useDStack && pkg != nil && pv.Op == mir.OpSliceMake && (pv.Flags&mir.FlagStackSlice) != 0 &&
				(int(pv.Block) >= len(inCycle) || !inCycle[pv.Block]) &&
				pv.Type != 0 && int(pv.Type) < len(pkg.Types) {
				sargs := fn.ValueArgs(mir.ValueID(pid))
				elemTid := pkg.Types[pv.Type].Elem
				if len(sargs) >= 3 && elemTid != 0 && int(elemTid) < len(pkg.Types) {
					lenID, capID := sargs[0], sargs[1]
					if int(lenID) < nVals && int(capID) < nVals &&
						fn.Values[lenID].Op == mir.OpConstInt && fn.Values[capID].Op == mir.OpConstInt &&
						fn.Values[lenID].AuxInt >= 0 && fn.Values[lenID].AuxInt <= fn.Values[capID].AuxInt &&
						fn.Values[capID].AuxInt > 0 {
						capVal := fn.Values[capID].AuxInt
						elemSz, elemAl, elemHasPtr := typeLayoutInfo(pkg, elemTid, ptrSize)
						if elemSz > 0 && elemAl <= 16 && capVal <= 64 && capVal*elemSz <= 256 {
							totalSz := capVal * elemSz
							slotAlign := elemAl
							if elemHasPtr && slotAlign < ptrSize {
								slotAlign = ptrSize
							}
							if slotAlign < 1 {
								slotAlign = 1
							}
							slotOff := alignUp(dstackSlabSize, slotAlign)
							if slotOff+totalSz <= 512 {
								candBM := dstackBitmap
								bmOK := true
								for k := int64(0); k < capVal; k++ {
									if !fillDStackPtrBitmap(pkg, elemTid, slotOff+k*elemSz, ptrSize, uintptrEscapes, &candBM, 0) {
										bmOK = false
										break
									}
								}
								if bmOK {
									dstackSliceItems = append(dstackSliceItems, dstackSliceItem{
										sid:     mir.ValueID(pid),
										lenID:   lenID,
										capID:   capID,
										elemSz:  elemSz,
										slotOff: slotOff,
									})
									dstackSlabSize = slotOff + totalSz
									dstackBitmap = candBM
									if dbgPromote {
										fmt.Fprintf(debugOut, "[PROMOTE-DSTACK-SLICE] %s: v%d (len=%d, cap=%d, elemSz=%d, off=%d)\n", fn.Name, pid, fn.Values[lenID].AuxInt, capVal, elemSz, slotOff)
									}
									continue
								}
							}
						}
					}
				}
			}
			pv.Flags &^= mir.FlagStackBox | mir.FlagStackSlice | mir.FlagStackAppend | mir.FlagStackMap
			if pv.Op == mir.OpMapIterInit {
				pv.Flags |= mir.FlagEscapes
			}
		}
	}

	// Emit Per-G data side-stack push/pop and rewrite packed OpAllocs + FlagStackSlices in-place.
	dstackEHAnchor := mir.NoValue
	if useDStack && (len(dstackItems) > 0 || len(dstackSliceItems) > 0 || len(unwindBlks) > 0) && len(fn.Blocks) > 0 {
		rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
		int64Tid := ensureBasicType(pkg, hir.TypeInt64, 8, 8)
		uint64Tid := ensureBasicType(pkg, hir.TypeUint64, 8, 8)

		emitDetached := func(blk mir.BlockID, op mir.Op, typ hir.TypeID, auxInt int64, auxSym string, flags mir.ValueFlags, line uint32, args ...mir.ValueID) mir.ValueID {
			if op.ProducesMem() {
				flags |= mir.FlagIsMem
			}
			id := mir.ValueID(len(fn.Values))
			argOff := uint32(len(fn.Args))
			if len(args) > 0 {
				fn.Args = append(fn.Args, args...)
			}
			fn.Values = append(fn.Values, mir.Value{
				ID:     id,
				Block:  blk,
				Op:     op,
				Type:   typ,
				AuxInt: auxInt,
				AuxSym: auxSym,
				ArgOff: argOff,
				ArgLen: uint16(len(args)),
				Flags:  flags,
				Line:   line,
			})
			return id
		}

		rewireMemUses := func(oldMem, newMem, skipID mir.ValueID) {
			for u := range fn.Values {
				uid := mir.ValueID(u)
				if uid == skipID || uid == newMem {
					continue
				}
				uv := &fn.Values[u]
				if uv.ArgLen == 0 {
					continue
				}
				if uv.Op == mir.OpPhi && (uv.Flags&mir.FlagIsMem) != 0 {
					for k := uint32(0); k < uint32(uv.ArgLen); k++ {
						if fn.Args[uv.ArgOff+k] == oldMem {
							fn.Args[uv.ArgOff+k] = newMem
						}
					}
				} else if uv.Op.RequiresMem() {
					last := uv.ArgOff + uint32(uv.ArgLen) - 1
					if fn.Args[last] == oldMem {
						fn.Args[last] = newMem
					}
				}
			}
			for b2 := range fn.Blocks {
				if fn.Blocks[b2].TermMem == oldMem {
					fn.Blocks[b2].TermMem = newMem
				}
			}
		}

		// Find splice point in Block 0 immediately after OpInitMem and leading OpParams.
		b0Vals := fn.Blocks[0].Values
		insertPos := 0
		for insertPos < len(b0Vals) {
			op := fn.Values[b0Vals[insertPos]].Op
			if op == mir.OpInitMem || op == mir.OpParam {
				insertPos++
				continue
			}
			break
		}

		if len(dstackItems) > 0 || len(dstackSliceItems) > 0 {
			const hdrSize = int64(32)
			payAligned := (dstackSlabSize + 7) &^ 7
			payC := emitDetached(0, mir.OpConstInt, int64Tid, payAligned, "", 0, 0)
			bmC := emitDetached(0, mir.OpConstInt, uint64Tid, int64(dstackBitmap), "", 0, 0)
			dsFrame := emitDetached(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_dstack_push", mir.FlagNonBlocking|mir.FlagNonNil, 0, payC, bmC, 0)
			curPrefixMem := dsFrame
			prefix := make([]mir.ValueID, 0, 4+len(dstackItems)+2*len(dstackSliceItems))
			prefix = append(prefix, payC, bmC, dsFrame)
			if len(unwindBlks) > 0 {
				dstackEHAnchor = dsFrame
				ehAncCall := emitDetached(0, mir.OpForeignCall, 0, 0, "__llgo2_dstack_eh_anchor", mir.FlagNonBlocking, 0, dsFrame, curPrefixMem)
				curPrefixMem = ehAncCall
				prefix = append(prefix, ehAncCall)
			}
			for i := range dstackItems {
				offC := emitDetached(0, mir.OpConstInt, int64Tid, hdrSize+dstackItems[i].slotOff, "", 0, 0)
				dstackItems[i].offC = offC
				prefix = append(prefix, offC)
			}
			for i := range dstackSliceItems {
				offC := emitDetached(0, mir.OpConstInt, int64Tid, hdrSize+dstackSliceItems[i].slotOff, "", 0, 0)
				ptrV := emitDetached(0, mir.OpUnsafeAdd, rawPtrTid, 0, "", mir.FlagNonNil, 0, dsFrame, offC)
				dstackSliceItems[i].offC = offC
				dstackSliceItems[i].ptrV = ptrV
				prefix = append(prefix, offC, ptrV)
			}
			rewireMemUses(0, curPrefixMem, dsFrame)
			newB0 := make([]mir.ValueID, 0, len(b0Vals)+len(prefix))
			newB0 = append(newB0, b0Vals[:insertPos]...)
			newB0 = append(newB0, prefix...)
			newB0 = append(newB0, b0Vals[insertPos:]...)
			fn.Blocks[0].Values = newB0

			// Rewrite each packed suspend-crossing FlagStackSlice in-place to
			// OpUnsafeSlice(ptrV, len, mem) (or 4-arg (ptrV, len, cap, mem) when len != cap).
			for i := range dstackSliceItems {
				it := dstackSliceItems[i]
				sv := &fn.Values[it.sid]
				oldMem := fn.Args[sv.ArgOff+uint32(sv.ArgLen)-1]
				argOff := uint32(len(fn.Args))
				if it.capID != mir.NoValue && it.capID != it.lenID && fn.Values[it.lenID].AuxInt != fn.Values[it.capID].AuxInt {
					fn.Args = append(fn.Args, it.ptrV, it.lenID, it.capID, oldMem)
					sv = &fn.Values[it.sid]
					sv.ArgLen = 4
				} else {
					fn.Args = append(fn.Args, it.ptrV, it.lenID, oldMem)
					sv = &fn.Values[it.sid]
					sv.ArgLen = 3
				}
				sv.Op = mir.OpUnsafeSlice
				sv.AuxInt = it.elemSz
				sv.ArgOff = argOff
				sv.Flags = mir.FlagInBounds | mir.FlagNonNil | mir.FlagIsMem
			}

			// Rewrite each packed OpAlloc in-place to OpUnsafeAdd(dsFrame, 32+slotOff).
			// For loop-body allocas, zero-clear the slot on each loop iteration via
			// inline __llgo2_memclr (LLVM DSE eliminates dead zero stores).
			type afterSplice struct {
				szC mir.ValueID
				clr mir.ValueID
			}
			var spliceAfter map[mir.ValueID]afterSplice
			for i := range dstackItems {
				it := dstackItems[i]
				av := &fn.Values[it.aid]
				oldMem := fn.Args[av.ArgOff+uint32(av.ArgLen)-1]
				origLine := av.Line
				argOff := uint32(len(fn.Args))
				fn.Args = append(fn.Args, dsFrame, it.offC)
				av = &fn.Values[it.aid]
				av.Op = mir.OpUnsafeAdd
				av.Type = rawPtrTid
				av.AuxInt = 0
				av.ArgOff = argOff
				av.ArgLen = 2
				av.Flags = mir.FlagNonNil
				if it.inCycle {
					szC := emitDetached(it.blk, mir.OpConstInt, int64Tid, it.sz, "", 0, origLine)
					clr := emitDetached(it.blk, mir.OpForeignCall, 0, 0, "__llgo2_memclr", mir.FlagNonBlocking, origLine, it.aid, szC, oldMem)
					rewireMemUses(it.aid, clr, mir.NoValue)
					if spliceAfter == nil {
						spliceAfter = make(map[mir.ValueID]afterSplice)
					}
					spliceAfter[it.aid] = afterSplice{szC: szC, clr: clr}
				} else {
					rewireMemUses(it.aid, oldMem, mir.NoValue)
				}
			}
			if len(spliceAfter) > 0 {
				for bi := range fn.Blocks {
					bv := fn.Blocks[bi].Values
					need := false
					for _, vid := range bv {
						if _, ok := spliceAfter[vid]; ok {
							need = true
							break
						}
					}
					if !need {
						continue
					}
					nbv := make([]mir.ValueID, 0, len(bv)+4)
					for _, vid := range bv {
						nbv = append(nbv, vid)
						if sp, ok := spliceAfter[vid]; ok {
							nbv = append(nbv, sp.szC, sp.clr)
						}
					}
					fn.Blocks[bi].Values = nbv
				}
			}

			// Emit __llgo2_dstack_pop(dsFrame) before TermReturn in every reachable return block.
			dt := mir.ComputeDomTree(fn)
			for bi := range fn.Blocks {
				if bi != 0 && dt.IDom[bi] == mir.NoBlock {
					continue
				}
				b := &fn.Blocks[bi]
				if b.Term == mir.TermReturn {
					popID := emitDetached(b.ID, mir.OpForeignCall, 0, 0, "__llgo2_dstack_pop", mir.FlagNonBlocking, 0, dsFrame, b.TermMem)
					b.Values = append(b.Values, popID)
					b.TermMem = popID
				}
			}
		} else if len(unwindBlks) > 0 {
			// No dstack slab in this function, but it has defer/unwind and may suspend
			// with a child's dstack frame on top: capture entry dstack_top so coro.dispatch
			// restores the exact EH unwind anchor before resuming any child!
			ehAnchor := emitDetached(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_dstack_get_top", mir.FlagNonBlocking, 0, 0)
			dstackEHAnchor = ehAnchor
			rewireMemUses(0, ehAnchor, ehAnchor)
			newB0 := make([]mir.ValueID, 0, len(b0Vals)+1)
			newB0 = append(newB0, b0Vals[:insertPos]...)
			newB0 = append(newB0, ehAnchor)
			newB0 = append(newB0, b0Vals[insertPos:]...)
			fn.Blocks[0].Values = newB0
		}
	}

	// Sink any promoted Block-0 OpHeapAlloc that is only used inside a cold/non-loop
	// branch (e.g. error cleanup or guest-event path) down to its LCA dominator block
	// so the hot fast path never allocates it!
	if inPlacePromoted {
		pass.SinkColdHeapAllocs(fn)
	}
	return dstackEHAnchor
}

// computeLiveAllocsAcrossSuspends determines the exact set of OpAlloc slots whose
// stored value can cross a suspend site or be read during defer panic unwind.
//
// For simple direct-Load/Store allocas (the common case for Go local variables
// that remain stack allocas), a backward search from each OpLoad stopping at
// dominating full overwrites (OpStore/OpWriteBarrier to the exact alloca) or the
// OpAlloc itself proves whether ANY stored value actually crosses a suspend.
// This eliminates false GC retention when a temporary pointer alloca is written
// and read strictly before runtime.GC() / a subsequent suspend site.
func computeLiveAllocsAcrossSuspends(
	fn *mir.Func,
	sites []mir.ValueID,
	liveAcross []mir.ValueID,
	unwindBlks map[mir.BlockID]bool,
) map[mir.ValueID]bool {
	nVals := len(fn.Values)
	nBlks := len(fn.Blocks)
	live := make(map[mir.ValueID]bool)
	if nVals == 0 || nBlks == 0 {
		return live
	}

	isSelScratch := func(v *mir.Value) bool {
		return strings.HasPrefix(v.AuxSym, ".sel_v_") || strings.HasPrefix(v.AuxSym, ".sel_ok_")
	}

	isAlloc := make([]bool, nVals)
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc && !isSelScratch(&fn.Values[i]) {
			isAlloc[i] = true
		}
	}

	liveAcrossSet := make(map[mir.ValueID]bool, len(liveAcross))
	for _, vid := range liveAcross {
		liveAcrossSet[vid] = true
	}

	isSuspend := make([]bool, nVals)
	for _, s := range sites {
		if int(s) < nVals {
			isSuspend[s] = true
		}
	}

	// Track predecessor CFG edges and classify every use of each OpAlloc.
	preds := make([][]int, nBlks)
	complexAlloc := make([]bool, nVals)
	type loadLoc struct {
		blk int
		pos int
	}
	allocLoads := make([][]loadLoc, nVals)

	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		inUnwind := unwindBlks[b.ID]
		for _, s := range b.Succs {
			si := int(s)
			if si >= 0 && si < nBlks {
				preds[si] = append(preds[si], bi)
			}
		}
		for pos, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if int(a) >= nVals || !isAlloc[a] {
					continue
				}
				if inUnwind {
					live[a] = true
				}
				if v.Op == mir.OpLoad && k == 0 {
					allocLoads[a] = append(allocLoads[a], loadLoc{blk: bi, pos: pos})
				} else if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && k == 0 {
					// Full overwrite of the alloca slot — tracked during backward scan.
				} else {
					complexAlloc[a] = true
				}
			}
		}
		if b.Cond != mir.NoValue && int(b.Cond) < nVals && isAlloc[b.Cond] {
			complexAlloc[b.Cond] = true
			if inUnwind {
				live[b.Cond] = true
			}
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && isAlloc[b.RetVal] {
			complexAlloc[b.RetVal] = true
			if inUnwind {
				live[b.RetVal] = true
			}
		}
	}

	visited := make([]uint32, nBlks)
	var epoch uint32
	work := make([]int, 0, 32)

	isFullStoreTo := func(vid, aid mir.ValueID) bool {
		v := &fn.Values[vid]
		if v.Op != mir.OpStore && v.Op != mir.OpWriteBarrier {
			return false
		}
		args := fn.ValueArgs(vid)
		return len(args) >= 2 && args[0] == aid
	}

	for i := 0; i < nVals; i++ {
		if !isAlloc[i] {
			continue
		}
		aid := mir.ValueID(i)
		if live[aid] {
			continue
		}
		if complexAlloc[i] {
			if liveAcrossSet[aid] {
				live[aid] = true
			}
			continue
		}
		loads := allocLoads[i]
		if len(loads) == 0 {
			continue
		}
		// Backward search from each direct OpLoad(aid) stopping at full stores or aid itself.
		epoch++
		if epoch == 0 {
			for k := range visited {
				visited[k] = 0
			}
			epoch = 1
		}
		work = work[:0]
		crossed := false
		for _, ld := range loads {
			b := &fn.Blocks[ld.blk]
			killed := false
			for p := ld.pos - 1; p >= 0; p-- {
				pvid := b.Values[p]
				if pvid == aid || isFullStoreTo(pvid, aid) {
					killed = true
					break
				}
				if isSuspend[pvid] {
					crossed = true
					break
				}
			}
			if crossed {
				break
			}
			if !killed {
				for _, pr := range preds[ld.blk] {
					if visited[pr] != epoch {
						visited[pr] = epoch
						work = append(work, pr)
					}
				}
			}
		}
		for !crossed && len(work) > 0 {
			bi := work[len(work)-1]
			work = work[:len(work)-1]
			b := &fn.Blocks[bi]
			killed := false
			for p := len(b.Values) - 1; p >= 0; p-- {
				pvid := b.Values[p]
				if pvid == aid || isFullStoreTo(pvid, aid) {
					killed = true
					break
				}
				if isSuspend[pvid] {
					crossed = true
					break
				}
			}
			if crossed {
				break
			}
			if !killed {
				for _, pr := range preds[bi] {
					if visited[pr] != epoch {
						visited[pr] = epoch
						work = append(work, pr)
					}
				}
			}
		}
		if crossed {
			live[aid] = true
		}
	}
	return live
}

// computeUnwindBlocks identifies blocks reachable from defer.unwind so any OpAlloc
// read or surviving across panic unwind can be tracked accurately.
func computeUnwindBlocks(fn *mir.Func) map[mir.BlockID]bool {
	unwindBlks := make(map[mir.BlockID]bool)
	if len(fn.Blocks) == 0 {
		return unwindBlks
	}
	hasDeferPush := false
	for _, vid := range fn.Blocks[0].Values {
		if fn.Values[vid].Op == mir.OpDeferPush {
			hasDeferPush = true
			break
		}
	}
	if hasDeferPush && fn.Blocks[0].Term == mir.TermBranch && len(fn.Blocks[0].Succs) >= 2 {
		uw := fn.Blocks[0].Succs[1]
		unwindBlks[uw] = true
		q := []mir.BlockID{uw}
		for len(q) > 0 {
			cur := q[len(q)-1]
			q = q[:len(q)-1]
			for _, s := range fn.Blocks[cur].Succs {
				if !unwindBlks[s] {
					unwindBlks[s] = true
					q = append(q, s)
				}
			}
		}
	}
	return unwindBlks
}

func buildNativeFrameLayout(
	fn *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	liveAcross []mir.ValueID,
	hasDynDefer bool,
	hasDStackEH bool,
	ptrSize int64,
) *nativeFrameLayout {
	fl := &nativeFrameLayout{
		ChildFieldIdx:  0,
		ResumeFieldIdx: 1,
		StateFieldIdx:  2,
		FlagsFieldIdx:  3,
		DynDeferField:  -1,
		DStackEHField:  -1,
		AllocField:     make(map[mir.ValueID]int32),
		SpillField:     make(map[mir.ValueID]int32),
		DeferAllocSet:  make(map[mir.ValueID]bool),
	}

	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
	uint64Tid := ensureBasicType(pkg, hir.TypeUint64, 8, 8)
	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	uint32Tid := ensureBasicType(pkg, hir.TypeUint32, 4, 4)

	uintptrEscapes := false
	for i := range pkg.Funcs {
		if pkg.Str(pkg.Funcs[i].Sym) == fn.Name && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
			uintptrEscapes = true
			break
		}
	}

	// Identify blocks reachable from defer.unwind so any OpAlloc read during
	// panic unwind is marked in DeferAllocSet (restored before child->resume_fn!).
	unwindBlks := computeUnwindBlocks(fn)
	if len(unwindBlks) > 0 {
		fl.DeferAllocSet[mir.NoValue] = true // sentinel: function has OpDeferPush
	}

	var ptrFields []pendingField
	var scalarFields []pendingField

	addField := func(name string, tid hir.TypeID, bind func(int32)) {
		sz, al, hasPtr := typeLayoutInfo(pkg, tid, ptrSize)
		if uintptrEscapes && int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypeUintptr {
			hasPtr = true
		}
		if sz == 0 {
			return
		}
		pf := pendingField{
			name:        name,
			tid:         tid,
			hasPointers: hasPtr,
			size:        sz,
			align:       al,
			bind:        bind,
		}
		if hasPtr {
			ptrFields = append(ptrFields, pf)
		} else {
			scalarFields = append(scalarFields, pf)
		}
	}

	// Optional dynamic defer save slot (GC pointer).
	if hasDynDefer {
		addField(".dyn_defers", rawPtrTid, func(fidx int32) {
			fl.DynDeferField = fidx
		})
	}
	// Optional Per-G data side-stack EH unwind anchor (non-GC malloc pointer stored as uint64/ptr).
	if hasDStackEH {
		addField(".dstack_eh", rawPtrTid, func(fidx int32) {
			fl.DStackEHField = fidx
		})
	}

	// Build exact value-liveness for OpAllocs so local allocas whose stored value
	// never crosses a suspend site (e.g. loop/block temporaries stored and loaded
	// within the same segment before runtime.GC()) are excluded from the frame.
	liveAllocSet := computeLiveAllocsAcrossSuspends(fn, sites, liveAcross, unwindBlks)

	// Remaining stack OpAllocs that actually live across a suspend or enter defer.unwind.
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpAlloc {
			continue
		}
		if strings.HasPrefix(v.AuxSym, ".sel_v_") || strings.HasPrefix(v.AuxSym, ".sel_ok_") {
			continue
		}
		vid := mir.ValueID(i)
		if !liveAllocSet[vid] {
			continue
		}
		tid := v.Type
		if tid == 0 {
			tid = ensureBasicType(pkg, hir.TypeInt, ptrSize, ptrSize)
		}
		fname := v.AuxSym
		if fname == "" {
			fname = fmt.Sprintf("slot_%d", i)
		}
		addField(fname, tid, func(fidx int32) {
			fl.AllocField[vid] = fidx
		})
	}

	// Live-across-suspend SSA values (including promoted OpHeapAlloc pointers & OpParams!).
	// Skip derived OpFieldAddr interior pointers (rematerialized in 1 instruction from
	// their base pointer) and ensure every skipped OpFieldAddr's root base is spilled.
	liveSet := make(map[mir.ValueID]bool, len(liveAcross)+8)
	for _, vid := range liveAcross {
		liveSet[vid] = true
	}
	var extraBases []mir.ValueID
	for _, vid := range liveAcross {
		cur := vid
		for depth := 0; depth < 16 && isRematConstAddr(fn, cur); depth++ {
			fargs := fn.ValueArgs(cur)
			if len(fargs) < 1 {
				break
			}
			cur = fargs[0]
		}
		if cur != vid && int(cur) < len(fn.Values) && !liveSet[cur] {
			liveSet[cur] = true
			extraBases = append(extraBases, cur)
		}
	}
	if len(extraBases) > 1 {
		sort.Slice(extraBases, func(i, j int) bool { return extraBases[i] < extraBases[j] })
	}
	allSpillCands := liveAcross
	if len(extraBases) > 0 {
		allSpillCands = make([]mir.ValueID, 0, len(liveAcross)+len(extraBases))
		allSpillCands = append(allSpillCands, liveAcross...)
		allSpillCands = append(allSpillCands, extraBases...)
	}
	type spillCand struct {
		vid mir.ValueID
		tid hir.TypeID
	}
	var cands []spillCand
	for _, vid := range allSpillCands {
		v := &fn.Values[vid]
		if v.Op == mir.OpAlloc || v.Op == mir.OpInitMem || ((v.Flags&mir.FlagIsMem) != 0 && v.Type == 0) {
			continue
		}
		if isRematConstAddr(fn, vid) {
			continue
		}
		if v.Op == mir.OpConstInt || v.Op == mir.OpConstBool || v.Op == mir.OpConstFloat ||
			v.Op == mir.OpConstNil || v.Op == mir.OpConstString || v.Op == mir.OpConstComplex ||
			v.Op == mir.OpGlobalAddr {
			continue
		}
		if isVoidType(pkg, v.Type) {
			continue
		}
		spillTid := v.Type
		if v.Op == mir.OpHeapAlloc || v.Op == mir.OpFieldAddr || v.Op == mir.OpSliceElemAddr || v.Op == mir.OpUnsafeAdd {
			spillTid = rawPtrTid
		}
		cands = append(cands, spillCand{vid: vid, tid: spillTid})
	}

	// Exact SSA interference-graph slot coloring: when two spill candidates share
	// the exact same HIR type (identical size, align, and GC pointer bitmap) and
	// have strictly non-overlapping live ranges, coalesce them into one frame slot.
	if len(cands) >= 2 && len(cands) <= 128 && len(unwindBlks) == 0 {
		candVids := make([]mir.ValueID, len(cands))
		for i, c := range cands {
			candVids[i] = c.vid
		}
		interf := computeSpillInterference(fn, candVids)
		type spillGroup struct {
			tid     hir.TypeID
			members [2]uint64
			vids    []mir.ValueID
		}
		var groups []spillGroup
		for ci, c := range cands {
			bitW, bitM := ci>>6, uint64(1)<<uint(ci&63)
			placed := false
			for gi := range groups {
				if groups[gi].tid != c.tid {
					continue
				}
				if (groups[gi].members[0]&interf[ci][0]) == 0 && (groups[gi].members[1]&interf[ci][1]) == 0 {
					groups[gi].members[bitW] |= bitM
					groups[gi].vids = append(groups[gi].vids, c.vid)
					placed = true
					break
				}
			}
			if !placed {
				var g spillGroup
				g.tid = c.tid
				g.members[bitW] = bitM
				g.vids = []mir.ValueID{c.vid}
				groups = append(groups, g)
			}
		}
		for gi := range groups {
			vids := groups[gi].vids
			addField(fmt.Sprintf("spill_v%d", vids[0]), groups[gi].tid, func(fidx int32) {
				for _, mv := range vids {
					fl.SpillField[mv] = fidx
				}
			})
		}
	} else {
		for _, c := range cands {
			id := c.vid
			addField(fmt.Sprintf("spill_v%d", id), c.tid, func(fidx int32) {
				fl.SpillField[id] = fidx
			})
		}
	}

	// Uniform 24-byte llgo2_coro_frame_hdr at offset 0:
	//   +0:  .hdr.child     (unsafe.Pointer — GC-traced, bit 0 = 1)
	//   +8:  .hdr.resume_fn (uint64         — non-GC code ptr, bit 1 = 0)
	//   +16: .hdr.state     (int32          — non-GC, bit 2 = 0)
	//   +20: .hdr.flags     (uint32         — non-GC, bit 2 = 0)
	// Followed by ALL pointer-bearing fields [24..PtrData), then scalar tail [PtrData..Size).
	hdrFields := []pendingField{
		{name: ".hdr.child", tid: rawPtrTid, hasPointers: true, size: ptrSize, align: ptrSize},
		{name: ".hdr.resume_fn", tid: uint64Tid, hasPointers: false, size: 8, align: 8},
		{name: ".hdr.state", tid: int32Tid, hasPointers: false, size: 4, align: 4},
		{name: ".hdr.flags", tid: uint32Tid, hasPointers: false, size: 4, align: 4},
	}

	ordered := make([]pendingField, 0, len(hdrFields)+len(ptrFields)+len(scalarFields))
	ordered = append(ordered, hdrFields...)
	ordered = append(ordered, ptrFields...)
	ordered = append(ordered, scalarFields...)

	packed := packCoroFrameStruct(pkg, fn.Name, ordered, ptrSize, ptrSize, 24, uintptrEscapes, true)
	fl.StructTypeID = packed.StructTypeID
	fl.PtrTypeID = packed.PtrTypeID
	fl.Size = packed.Size
	fl.Align = packed.Align
	fl.PtrData = packed.PtrData
	fl.PtrBitmap = packed.PtrBitmap
	fl.Fields = packed.Fields
	return fl
}

// computeSpillInterference builds the exact symmetric SSA interference matrix
// for up to 128 spill candidates (including rematerialized OpFieldAddr root
// bases and predecessor-edge OpPhi inputs).
func computeSpillInterference(fn *mir.Func, cands []mir.ValueID) [][2]uint64 {
	m := len(cands)
	interf := make([][2]uint64, m)
	nBlks := len(fn.Blocks)
	if m < 2 || nBlks == 0 {
		return interf
	}
	candIdx := make(map[mir.ValueID]int, m)
	for i, vid := range cands {
		candIdx[vid] = i
	}
	resolveBase := func(u mir.ValueID) mir.ValueID {
		cur := u
		for depth := 0; depth < 16 && isRematConstAddr(fn, cur); depth++ {
			fargs := fn.ValueArgs(cur)
			if len(fargs) < 1 {
				break
			}
			cur = fargs[0]
		}
		return cur
	}
	setBit := func(bs *[2]uint64, idx int) {
		bs[idx>>6] |= uint64(1) << uint(idx&63)
	}
	clrBit := func(bs *[2]uint64, idx int) {
		bs[idx>>6] &^= uint64(1) << uint(idx&63)
	}
	addInterf := func(a int, live [2]uint64) {
		aw, am := a>>6, uint64(1)<<uint(a&63)
		live[aw] &^= am
		interf[a][0] |= live[0]
		interf[a][1] |= live[1]
		for w := 0; w < 2; w++ {
			bits := live[w]
			for bits != 0 {
				low := bits & -bits
				b := w*64
				for tmp := low >> 1; tmp != 0; tmp >>= 1 {
					b++
				}
				interf[b][aw] |= am
				bits &^= low
			}
		}
	}

	// Precompute per-block def/use (non-phi) and per-predecessor phi uses.
	blkUse := make([][2]uint64, nBlks)
	blkDef := make([][2]uint64, nBlks)
	blkPhiDef := make([][2]uint64, nBlks)
	type phiEdge struct {
		pred int
		cidx int
	}
	var phiEdges []phiEdge

	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					setBit(&blkPhiDef[bi], ci)
				}
				args := fn.ValueArgs(vid)
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) >= 0 && int(pred) < nBlks {
						if ci, ok := candIdx[resolveBase(args[pi])]; ok {
							phiEdges = append(phiEdges, phiEdge{pred: int(pred), cidx: ci})
						}
					}
				}
				continue
			}
			for _, u := range fn.ValueArgs(vid) {
				if ci, ok := candIdx[resolveBase(u)]; ok {
					if (blkDef[bi][ci>>6] & (uint64(1) << uint(ci&63))) == 0 {
						setBit(&blkUse[bi], ci)
					}
				}
			}
			if ci, ok := candIdx[vid]; ok {
				setBit(&blkDef[bi], ci)
			}
		}
		if b.Cond != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.Cond)]; ok {
				if (blkDef[bi][ci>>6] & (uint64(1) << uint(ci&63))) == 0 {
					setBit(&blkUse[bi], ci)
				}
			}
		}
		if b.RetVal != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.RetVal)]; ok {
				if (blkDef[bi][ci>>6] & (uint64(1) << uint(ci&63))) == 0 {
					setBit(&blkUse[bi], ci)
				}
			}
		}
	}

	liveIn := make([][2]uint64, nBlks)
	liveOut := make([][2]uint64, nBlks)
	for _, pe := range phiEdges {
		setBit(&liveOut[pe.pred], pe.cidx)
	}
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			out := liveOut[bi]
			for _, s := range fn.Blocks[bi].Succs {
				si := int(s)
				if si >= 0 && si < nBlks {
					out[0] |= liveIn[si][0] &^ blkPhiDef[si][0]
					out[1] |= liveIn[si][1] &^ blkPhiDef[si][1]
				}
			}
			in0 := blkUse[bi][0] | (out[0] &^ blkDef[bi][0]) | blkPhiDef[bi][0]
			in1 := blkUse[bi][1] | (out[1] &^ blkDef[bi][1]) | blkPhiDef[bi][1]
			if out != liveOut[bi] || in0 != liveIn[bi][0] || in1 != liveIn[bi][1] {
				liveOut[bi] = out
				liveIn[bi] = [2]uint64{in0, in1}
				changed = true
			}
		}
	}

	// Backward pass per block to populate exact interference edges.
	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		live := liveOut[bi]
		if b.Cond != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.Cond)]; ok {
				setBit(&live, ci)
			}
		}
		if b.RetVal != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.RetVal)]; ok {
				setBit(&live, ci)
			}
		}
		for p := len(b.Values) - 1; p >= 0; p-- {
			vid := b.Values[p]
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if ci, ok := candIdx[vid]; ok {
				addInterf(ci, live)
				clrBit(&live, ci)
			}
			for _, u := range fn.ValueArgs(vid) {
				if ci, ok := candIdx[resolveBase(u)]; ok {
					setBit(&live, ci)
				}
			}
		}
		// All OpPhi defs at block entry execute in parallel and interfere with
		// each other and with all remaining live-in values.
		if blkPhiDef[bi][0] != 0 || blkPhiDef[bi][1] != 0 {
			allLive := [2]uint64{live[0] | blkPhiDef[bi][0], live[1] | blkPhiDef[bi][1]}
			for _, vid := range b.Values {
				v := &fn.Values[vid]
				if v.Op != mir.OpPhi || (v.Flags&mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					addInterf(ci, allLive)
				}
			}
		}
	}
	return interf
}

// computeLiveSpillsAtSites computes the exact list of spillable SSA values in
// fl.SpillField that are live-out strictly after each suspend site in sites, and
// verifies that every live value strictly dominates its site and no two live
// values at the same site collide on a colored frame field.
// Used by splitLoop fast bodies (omitResume == true) to eliminate all .spill_*
// stack allocas and hot-loop spill stores, saving live values directly from
// dominating SSA registers inside each site's cold coro.susp block.
func computeLiveSpillsAtSites(orig *mir.Func, fl *nativeFrameLayout, sites []mir.ValueID) (map[mir.ValueID][]mir.ValueID, bool) {
	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	if nBlks == 0 || nVals == 0 || len(sites) == 0 {
		return nil, false
	}
	if len(fl.SpillField) == 0 {
		out := make(map[mir.ValueID][]mir.ValueID, len(sites))
		for _, s := range sites {
			out[s] = nil
		}
		return out, true
	}

	cands := make([]mir.ValueID, 0, len(fl.SpillField))
	for vid := range fl.SpillField {
		cands = append(cands, vid)
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i] < cands[j] })
	m := len(cands)
	nWords := (m + 63) / 64
	candIdx := make(map[mir.ValueID]int, m)
	for i, vid := range cands {
		candIdx[vid] = i
	}
	resolveBase := func(u mir.ValueID) mir.ValueID {
		cur := u
		for depth := 0; depth < 16 && isRematConstAddr(orig, cur); depth++ {
			fargs := orig.ValueArgs(cur)
			if len(fargs) < 1 {
				break
			}
			cur = fargs[0]
		}
		return cur
	}
	setBit := func(bs []uint64, off, idx int) {
		bs[off+(idx>>6)] |= uint64(1) << uint(idx&63)
	}
	clrBit := func(bs []uint64, off, idx int) {
		bs[off+(idx>>6)] &^= uint64(1) << uint(idx&63)
	}
	hasBit := func(bs []uint64, off, idx int) bool {
		return (bs[off+(idx>>6)] & (uint64(1) << uint(idx&63))) != 0
	}

	blkUse := make([]uint64, nBlks*nWords)
	blkDef := make([]uint64, nBlks*nWords)
	blkPhiDef := make([]uint64, nBlks*nWords)
	defBlk := make([]mir.BlockID, nVals)
	defPos := make([]int, nVals)
	for i := range defBlk {
		defBlk[i] = mir.NoBlock
		defPos[i] = -1
	}

	type phiEdge struct {
		pred int
		cidx int
	}
	var phiEdges []phiEdge
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, s := range sites {
		siteSet[s] = true
	}
	siteBlks := make(map[int]bool, len(sites))

	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		off := bi * nWords
		for pos, vid := range b.Values {
			defBlk[vid] = mir.BlockID(bi)
			defPos[vid] = pos
			if siteSet[vid] {
				siteBlks[bi] = true
			}
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					setBit(blkPhiDef, off, ci)
				}
				args := orig.ValueArgs(vid)
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) >= 0 && int(pred) < nBlks {
						if ci, ok := candIdx[resolveBase(args[pi])]; ok {
							phiEdges = append(phiEdges, phiEdge{pred: int(pred), cidx: ci})
						}
					}
				}
				continue
			}
			for _, u := range orig.ValueArgs(vid) {
				if ci, ok := candIdx[resolveBase(u)]; ok && !hasBit(blkDef, off, ci) {
					setBit(blkUse, off, ci)
				}
			}
			if ci, ok := candIdx[vid]; ok {
				setBit(blkDef, off, ci)
			}
		}
		if b.Cond != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.Cond)]; ok && !hasBit(blkDef, off, ci) {
				setBit(blkUse, off, ci)
			}
		}
		if b.RetVal != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.RetVal)]; ok && !hasBit(blkDef, off, ci) {
				setBit(blkUse, off, ci)
			}
		}
	}

	liveIn := make([]uint64, nBlks*nWords)
	liveOut := make([]uint64, nBlks*nWords)
	for _, pe := range phiEdges {
		setBit(liveOut, pe.pred*nWords, pe.cidx)
	}
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			off := bi * nWords
			for _, succ := range orig.Blocks[bi].Succs {
				si := int(succ)
				if si < 0 || si >= nBlks {
					continue
				}
				soff := si * nWords
				for w := 0; w < nWords; w++ {
					nv := liveOut[off+w] | liveIn[soff+w]
					if nv != liveOut[off+w] {
						liveOut[off+w] = nv
						changed = true
					}
				}
			}
			for w := 0; w < nWords; w++ {
				inW := (blkUse[off+w] | (liveOut[off+w] &^ blkDef[off+w])) &^ blkPhiDef[off+w]
				if inW != liveIn[off+w] {
					liveIn[off+w] = inW
					changed = true
				}
			}
		}
	}

	dt := mir.ComputeDomTree(orig)
	out := make(map[mir.ValueID][]mir.ValueID, len(sites))
	live := make([]uint64, nWords)
	for bi := range siteBlks {
		b := &orig.Blocks[bi]
		copy(live, liveOut[bi*nWords:(bi+1)*nWords])
		if b.Cond != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.Cond)]; ok {
				setBit(live, 0, ci)
			}
		}
		if b.RetVal != mir.NoValue {
			if ci, ok := candIdx[resolveBase(b.RetVal)]; ok {
				setBit(live, 0, ci)
			}
		}
		for pos := len(b.Values) - 1; pos >= 0; pos-- {
			vid := b.Values[pos]
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if ci, ok := candIdx[vid]; ok {
				clrBit(live, 0, ci)
			}
			if siteSet[vid] {
				var list []mir.ValueID
				usedField := make(map[int32]bool)
				for w := 0; w < nWords; w++ {
					bits := live[w]
					for bits != 0 {
						low := bits & -bits
						bit := 0
						for tmp := low >> 1; tmp != 0; tmp >>= 1 {
							bit++
						}
						ci := w*64 + bit
						bits &^= low
						if ci >= m {
							continue
						}
						cvid := cands[ci]
						cv := &orig.Values[cvid]
						if cv.Op != mir.OpParam {
							db := defBlk[cvid]
							if db == mir.NoBlock || !dt.Dominates(db, mir.BlockID(bi)) {
								return nil, false
							}
							if db == mir.BlockID(bi) && defPos[cvid] >= pos {
								return nil, false
							}
						}
						fidx := fl.SpillField[cvid]
						if usedField[fidx] {
							return nil, false
						}
						usedField[fidx] = true
						list = append(list, cvid)
					}
				}
				out[vid] = list
			}
			for _, u := range orig.ValueArgs(vid) {
				if ci, ok := candIdx[resolveBase(u)]; ok {
					setBit(live, 0, ci)
				}
			}
		}
	}
	return out, true
}

// hasSuspendInLoop reports whether any suspend site lies inside a CFG cycle.
// When true, injecting resume dispatch edges into the hot loop body would create
// an irreducible CFG that disables LLVM LICM/LoopRotate and degrades RAGreedy.
func hasSuspendInLoop(orig *mir.Func, sites []mir.ValueID) bool {
	nBlks := len(orig.Blocks)
	if nBlks == 0 || len(sites) == 0 {
		return false
	}
	checked := make([]bool, nBlks)
	visited := make([]uint32, nBlks)
	var epoch uint32
	work := make([]int, 0, 16)
	for _, svid := range sites {
		if int(svid) >= len(orig.Values) {
			continue
		}
		sb := int(orig.Values[svid].Block)
		if sb < 0 || sb >= nBlks || checked[sb] {
			continue
		}
		checked[sb] = true
		epoch++
		work = work[:0]
		for _, succ := range orig.Blocks[sb].Succs {
			si := int(succ)
			if si == sb {
				return true
			}
			if si >= 0 && si < nBlks && visited[si] != epoch {
				visited[si] = epoch
				work = append(work, si)
			}
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, succ := range orig.Blocks[cur].Succs {
				si := int(succ)
				if si == sb {
					return true
				}
				if si >= 0 && si < nBlks && visited[si] != epoch {
					visited[si] = epoch
					work = append(work, si)
				}
			}
		}
	}
	return false
}

// lowerSingleBodyNativeCoro synthesizes F$coro (reducible fast-path body, or
// single shared body when no suspend lies in a loop), optional cold F$rescoro
// (full resume state machine for loop coroutines), F$resume (uniform 2-arg
// resume trampoline), and F (thin public entry wrapper).
func lowerSingleBodyNativeCoro(
	orig *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	paramTypes []hir.TypeID,
	resultType hir.TypeID,
	hasEnv bool,
	ptrSize int64,
	optSize bool,
	dstackEHAnchor mir.ValueID,
	directCoroSet map[string]bool,
	unitCoroSites map[string][]mir.ValueID,
	calledExtCoros map[string]bool,
) (*NativeCoroFunc, error) {
	hasDynDefer := false
	for i := range orig.Values {
		v := &orig.Values[i]
		if v.Op == mir.OpDeferRun && (v.AuxInt == 2 || v.AuxInt == 3 || v.AuxInt == 4 || v.AuxInt == 8) {
			hasDynDefer = true
			break
		}
	}

	liveAcross := computeLiveAcrossSuspends(orig, sites)
	fl := buildNativeFrameLayout(orig, pkg, sites, liveAcross, hasDynDefer, dstackEHAnchor != mir.NoValue, ptrSize)

	// Build deterministic sorted lists of AllocField / SpillField entries so IR is reproducible.
	type slotEntry struct {
		origVid mir.ValueID
		fidx    int32
	}
	allocEntries := make([]slotEntry, 0, len(fl.AllocField))
	for ov, fi := range fl.AllocField {
		allocEntries = append(allocEntries, slotEntry{ov, fi})
	}
	sort.Slice(allocEntries, func(i, j int) bool { return allocEntries[i].origVid < allocEntries[j].origVid })

	spillEntries := make([]slotEntry, 0, len(fl.SpillField))
	for ov, fi := range fl.SpillField {
		spillEntries = append(spillEntries, slotEntry{ov, fi})
	}
	sort.Slice(spillEntries, func(i, j int) bool { return spillEntries[i].origVid < spillEntries[j].origVid })

	bodyName := orig.Name + "$coro"
	resumeName := orig.Name + "$resume"
	// Split fast-path F$coro (omitResume=true) from cold resume state-machine F$rescoro
	// (MinSize+Cold) when suspend sites lie inside a loop so hot loop CFGs stay 100%
	// reducible (enabling LLVM LICM, LoopRotate, switch threading, and clean RAGreedy
	// allocation — critical for large bytecode interpreter & decoder loops!).
	splitLoop := !optSize && hasSuspendInLoop(orig, sites) &&
		((len(sites) <= 20 && len(orig.Values) <= 32000) || (len(sites) <= 8 && len(orig.Values) <= 48000))
	resumeBodyName := ""
	resumeTarget := bodyName
	if splitLoop {
		resumeBodyName = orig.Name + "$rescoro"
		resumeTarget = resumeBodyName
	}

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	int64Tid := ensureBasicType(pkg, hir.TypeInt64, 8, 8)
	uint64Tid := ensureBasicType(pkg, hir.TypeUint64, 8, 8)
	boolTid := ensureBasicType(pkg, hir.TypeBool, 1, 1)
	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
	hasRet := !isVoidType(pkg, resultType)
	useCFrame := canUseDStack(orig, ptrSize) && fl.Size > 0 && fl.Size <= 512 && fl.PtrData <= 512 && fl.Align <= 16
	var frameBM uint64
	if len(fl.PtrBitmap) > 0 {
		frameBM = fl.PtrBitmap[0]
	}

	// Visit original CFG blocks in Reverse Post-Order (RPO) from entry block 0 so
	// every dominating SSA definition (including promoted OpHeapAllocs) is lowered
	// into valMap strictly before any dominated use — even when pre-registered goto
	// label blocks have smaller block indices than their dominating predecessors.
	blockOrder := make([]int, 0, len(orig.Blocks))
	if len(orig.Blocks) > 0 {
		seenBlk := make([]bool, len(orig.Blocks))
		var postOrder []int
		var dfs func(bi int)
		dfs = func(bi int) {
			seenBlk[bi] = true
			for _, succ := range orig.Blocks[bi].Succs {
				si := int(succ)
				if si >= 0 && si < len(orig.Blocks) && !seenBlk[si] {
					dfs(si)
				}
			}
			postOrder = append(postOrder, bi)
		}
		dfs(0)
		for i := len(postOrder) - 1; i >= 0; i-- {
			blockOrder = append(blockOrder, postOrder[i])
		}
		for bi := range orig.Blocks {
			if !seenBlk[bi] {
				blockOrder = append(blockOrder, bi)
			}
		}
	}

	// Precompute deterministic 1-based stateIdx per suspend site in exact RPO order
	// so split F$coro (save-only) and F$rescoro (full-resume) share identical state IDs.
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, svid := range sites {
		siteSet[svid] = true
	}
	siteStateIdx := make(map[mir.ValueID]int64, len(sites))
	var nextStateIdx int64 = 1
	for _, bi := range blockOrder {
		for _, vid := range orig.Blocks[bi].Values {
			if siteSet[vid] {
				siteStateIdx[vid] = nextStateIdx
				nextStateIdx++
			}
		}
	}

	buildBody := func(fnName string, omitResume bool) (*mir.Func, error) {
		// Build body(tls *llgo2_tls_state, frame *Frame, p0..pN-1) -> R.
		// Passing tls in a register eliminates `_tlv_get_addr` across `$coro -> $coro`
		// calls, while returning R directly in CPU registers eliminates `retOut` stack
		// stores/loads/scrubs and frees a callee-saved register on every `$coro` frame!
		bf := mir.NewFunc(fnName, orig.Target)
		bf.Line = orig.Line
		bf.NoInline = orig.NoInline
		if splitLoop && !omitResume {
			// Cold resume body must never inline into wrapper F$resume (which is omitted from pclntab).
			bf.NoInline = true
		}
		bf.TargetFeatures = orig.TargetFeatures
		bf.IsCoro = true
		entryMem := mir.ValueID(0)

		tlsParam := bf.Emit(0, mir.OpParam, rawPtrTid, 0, ".tls", 0, orig.Line)
		frameParam := bf.Emit(0, mir.OpParam, fl.PtrTypeID, 1, ".frame", 0, orig.Line)
		origParams := make([]mir.ValueID, len(paramTypes))
		for pi, pt := range paramTypes {
			origParams[pi] = bf.Emit(0, mir.OpParam, pt, int64(pi+2), fmt.Sprintf("p%d", pi), 0, orig.Line)
		}

		// Keep every live local & spill as an independent, non-address-taken stack
		// OpAlloc so LLVM SROA/Mem2Reg promotes them to CPU registers on the 99.99%
		// synchronous fast path, and cshim_gc_precise emits lazy push_nz ONLY at real
		// safepoints (zero entry memset, zero entry __llgo2_gc_push_r1!).
		var localFrame mir.ValueID = mir.NoValue
		localAlloc := make(map[mir.ValueID]mir.ValueID, len(allocEntries)+8)
		for i := range orig.Values {
			ov := &orig.Values[i]
			if ov.Op != mir.OpAlloc {
				continue
			}
			vid := mir.ValueID(i)
			if fidx, inFrame := fl.AllocField[vid]; inFrame && localFrame != mir.NoValue {
				localAlloc[vid] = bf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), ov.AuxSym, 0, ov.Line, localFrame)
				continue
			}
			tid := ov.Type
			if tid == 0 {
				tid = ensureBasicType(pkg, hir.TypeInt, ptrSize, ptrSize)
			}
			la := bf.Emit(0, mir.OpAlloc, tid, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, entryMem)
			localAlloc[vid] = la
			entryMem = la
		}

		var localDStackEH mir.ValueID = mir.NoValue
		if fl.DStackEHField >= 0 {
			localDStackEH = bf.Emit(0, mir.OpAlloc, rawPtrTid, 0, ".dstack_eh", 0, orig.Line, entryMem)
			entryMem = localDStackEH
		}

		unwindBlks := computeUnwindBlocks(orig)

		// Direct per-site SSA save for fast-path splitLoop bodies (omitResume == true):
		// eliminates ALL .spill_* stack allocas, ALL hot-loop spill stores, and the
		// shared saveCommonBlk merge, leaving the hot loop with zero coroutine frame
		// overhead on non-suspending iterations!
		var directLiveAtSite map[mir.ValueID][]mir.ValueID
		useDirectSiteSave := false
		if omitResume && len(sites) <= 12 && len(unwindBlks) == 0 {
			if m, ok := computeLiveSpillsAtSites(orig, fl, sites); ok {
				directLiveAtSite = m
				useDirectSiteSave = true
			}
		}

		// Build deduplicated physical spill slots so colored disjoint-lifetime
		// SSA values share a single OpAlloc/OpFieldAddr and copy once per suspend.
		var uniqueSpillFields []int32
		localSpillByField := make(map[int32]mir.ValueID, len(spillEntries))
		localSpill := make(map[mir.ValueID]mir.ValueID, len(spillEntries))
		if !useDirectSiteSave {
			for _, se := range spillEntries {
				ls, ok := localSpillByField[se.fidx]
				if !ok {
					if localFrame != mir.NoValue {
						ls = bf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(se.fidx), "", 0, orig.Line, localFrame)
					} else {
						ff := fl.Fields[se.fidx]
						ls = bf.Emit(0, mir.OpAlloc, ff.Type, 0, fmt.Sprintf(".spill_%d", se.fidx), 0, orig.Line, entryMem)
						entryMem = ls
					}
					localSpillByField[se.fidx] = ls
					uniqueSpillFields = append(uniqueSpillFields, se.fidx)
				}
				localSpill[se.origVid] = ls
			}
			sort.Slice(uniqueSpillFields, func(i, j int) bool { return uniqueSpillFields[i] < uniqueSpillFields[j] })
		}

		// Pre-allocate ONE reusable resume return-buffer stack slot per distinct return type
		// (only needed in bodies that include resume dispatch).
		siteRetSlot := make(map[mir.ValueID]mir.ValueID)
		if !omitResume {
			retSlotByType := make(map[hir.TypeID]mir.ValueID)
			for _, svid := range sites {
				sv := &orig.Values[svid]
				var slotTy hir.TypeID
				if sv.Op == mir.OpChanSelect {
					slotTy = int64Tid
				} else if !isVoidType(pkg, sv.Type) {
					slotTy = sv.Type
				}
				if slotTy != 0 {
					rs, ok := retSlotByType[slotTy]
					if !ok {
						rs = bf.Emit(0, mir.OpAlloc, slotTy, 0, fmt.Sprintf(".coro.ret_t%d", slotTy), 0, sv.Line, entryMem)
						retSlotByType[slotTy] = rs
						entryMem = rs
					}
					siteRetSlot[svid] = rs
				}
			}
		}

		// Pre-allocate entry blocks for each original CFG block.
		origEntry := make([]mir.BlockID, len(orig.Blocks))
		origExit := make([]mir.BlockID, len(orig.Blocks))
		for bi := range orig.Blocks {
			nb := bf.NewBlock("coro." + orig.Blocks[bi].Label)
			origEntry[bi] = nb
			origExit[bi] = nb
		}
		var dispatchBlk mir.BlockID
		if omitResume {
			// Fresh-call fast body: jump straight into origEntry[0] with zero resume edges,
			// preserving 100% loop reducibility for LLVM LICM/LoopRotate/RAGreedy.
			bf.SetJump(0, origEntry[0])
		} else {
			dispatchBlk = bf.NewBlock("coro.dispatch")
			nilFrame := bf.Emit(0, mir.OpConstNil, fl.PtrTypeID, 0, "", 0, orig.Line)
			isResume := bf.Emit(0, mir.OpCmpNeq, boolTid, 0, "", 0, orig.Line, frameParam, nilFrame)
			bf.SetBranch(0, isResume, dispatchBlk, origEntry[0])
		}

		origDefBlk := make([]int, len(orig.Values))
		for i := range origDefBlk {
			origDefBlk[i] = -1
		}
		for bi := range orig.Blocks {
			for _, vid := range orig.Blocks[bi].Values {
				if int(vid) < len(origDefBlk) {
					origDefBlk[vid] = bi
				}
			}
		}
		curInUnwind := false

		// Map original values -> emitted values within the current segment.
		valMap := make([]mir.ValueID, len(orig.Values))
		for i := range valMap {
			valMap[i] = mir.NoValue
		}
		for ov, la := range localAlloc {
			valMap[ov] = la
		}

		segID := 0
		valSeg := make([]int, len(orig.Values))
		for i := range valSeg {
			valSeg[i] = -1
		}

		var resolveVal func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID) (mir.ValueID, mir.ValueID)
		resolveVal = func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID) (mir.ValueID, mir.ValueID) {
			if origVid == mir.NoValue || int(origVid) >= len(orig.Values) {
				return mir.NoValue, curMem
			}
			if la, ok := localAlloc[origVid]; ok {
				return la, curMem
			}
			ov := &orig.Values[origVid]
			switch ov.Op {
			case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString,
				mir.OpConstNil, mir.OpConstComplex, mir.OpGlobalAddr:
				c := bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
				return c, curMem
			case mir.OpFieldAddr:
				fargs := orig.ValueArgs(origVid)
				if len(fargs) >= 1 {
					if la, ok := localAlloc[fargs[0]]; ok {
						fa := bf.Emit(curBlk, mir.OpFieldAddr, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, la)
						return fa, curMem
					}
					if omitResume && valMap[origVid] != mir.NoValue {
						return valMap[origVid], curMem
					}
					if valSeg[origVid] == segID && valMap[origVid] != mir.NoValue {
						return valMap[origVid], curMem
					}
					baseV, cm := resolveVal(curBlk, curMem, fargs[0])
					curMem = cm
					if baseV != mir.NoValue {
						fa := bf.Emit(curBlk, mir.OpFieldAddr, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, baseV)
						return fa, curMem
					}
				}
			case mir.OpUnsafeAdd:
				uargs := orig.ValueArgs(origVid)
				if len(uargs) >= 2 && int(uargs[1]) < len(orig.Values) && orig.Values[uargs[1]].Op == mir.OpConstInt {
					if omitResume && valMap[origVid] != mir.NoValue {
						return valMap[origVid], curMem
					}
					if valSeg[origVid] == segID && valMap[origVid] != mir.NoValue {
						return valMap[origVid], curMem
					}
					baseV, cm := resolveVal(curBlk, curMem, uargs[0])
					curMem = cm
					if baseV != mir.NoValue {
						offOv := &orig.Values[uargs[1]]
						offC := bf.Emit(curBlk, mir.OpConstInt, offOv.Type, offOv.AuxInt, offOv.AuxSym, offOv.Flags, offOv.Line)
						ua := bf.Emit(curBlk, mir.OpUnsafeAdd, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, baseV, offC)
						return ua, curMem
					}
				}
			}
			// In full-resume bodies, values crossing a suspend site must reload from
			// localSpill because afterBlk (and coro.defer.unwind on SJLJ resume) can
			// be entered directly from coro.dispatch bypassing coro.entry.
			// In omitResume fast bodies, original SSA dominance holds everywhere!
			if !omitResume {
				if ls, hasSpill := localSpill[origVid]; hasSpill {
					dBlk := origDefBlk[origVid]
					crossesUnwind := curInUnwind && (dBlk < 0 || !unwindBlks[mir.BlockID(dBlk)])
					if valSeg[origVid] != segID || crossesUnwind {
						ff := fl.Fields[fl.SpillField[origVid]]
						ld := bf.Emit(curBlk, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, curMem)
						return ld, curMem
					}
				}
			}
			if ov.Op == mir.OpParam {
				pi := int(ov.AuxInt)
				if pi >= 0 && pi < len(origParams) {
					return origParams[pi], curMem
				}
			}
			if valMap[origVid] != mir.NoValue {
				return valMap[origVid], curMem
			}
			if ls, hasSpill := localSpill[origVid]; hasSpill {
				ff := fl.Fields[fl.SpillField[origVid]]
				ld := bf.Emit(curBlk, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, curMem)
				return ld, curMem
			}
			return mir.NoValue, curMem
		}

		// Emit frame save (stack locals & spills -> heap frame). Frame pointer fields
		// [0..PtrData) are guaranteed zero before save (fresh alloc or post-scrub),
		// so plain OpStore + a single trailing __llgo2_coro_set_susp_wb(frame, PtrData)
		// replaces O(N) inline write barriers with ONE cold call!
		emitStoreFrameField := func(blk mir.BlockID, mem mir.ValueID, fPtr mir.ValueID, fidx int32, val mir.ValueID, line uint32) mir.ValueID {
			fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, line, fPtr)
			return bf.Emit(blk, mir.OpStore, 0, 0, "", mir.FlagNoScan, line, fptr, val, mem)
		}

		emitSaveAllToFrame := func(blk mir.BlockID, mem mir.ValueID, fPtr mir.ValueID, line uint32) mir.ValueID {
			if localFrame != mir.NoValue && fl.Size > 24 {
				nbytes := bf.Emit(blk, mir.OpConstInt, int64Tid, fl.Size-24, "", 0, line)
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_coro_copy_payload", mir.FlagNonBlocking, line, fPtr, localFrame, nbytes, mem)
			} else {
				for _, ae := range allocEntries {
					ff := fl.Fields[ae.fidx]
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, localAlloc[ae.origVid], mem)
					mem = emitStoreFrameField(blk, mem, fPtr, ae.fidx, lv, line)
				}
				for _, fidx := range uniqueSpillFields {
					ff := fl.Fields[fidx]
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, localSpillByField[fidx], mem)
					mem = emitStoreFrameField(blk, mem, fPtr, fidx, lv, line)
				}
			}
			if fl.DynDeferField >= 0 {
				defPtr := bf.Emit(blk, mir.OpDeferRun, rawPtrTid, 4, "", 0, line, mem)
				mem = defPtr
				saved := bf.Emit(blk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_eh_dyn_defer_save", mir.FlagNonBlocking, line, defPtr, mem)
				mem = saved
				mem = emitStoreFrameField(blk, mem, fPtr, fl.DynDeferField, saved, line)
			}
			if fl.DStackEHField >= 0 && localDStackEH != mir.NoValue {
				lv := bf.Emit(blk, mir.OpLoad, rawPtrTid, 0, "", 0, line, localDStackEH, mem)
				mem = emitStoreFrameField(blk, mem, fPtr, fl.DStackEHField, lv, line)
			}
			return mem
		}

		emitRestoreAllFromFrame := func(blk mir.BlockID, mem mir.ValueID, fPtr mir.ValueID, line uint32) mir.ValueID {
			// Restore ALL locals, spills, and dynamic defers ONCE in coro.dispatch BEFORE
			// calling child->resume_fn!
			if localFrame != mir.NoValue && fl.Size > 24 {
				nbytes := bf.Emit(blk, mir.OpConstInt, int64Tid, fl.Size-24, "", 0, line)
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_coro_copy_payload", mir.FlagNonBlocking, line, localFrame, fPtr, nbytes, mem)
			} else {
				for _, ae := range allocEntries {
					ff := fl.Fields[ae.fidx]
					fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(ae.fidx), "", 0, line, fPtr)
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, fptr, mem)
					mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, localAlloc[ae.origVid], lv, mem)
				}
				for _, fidx := range uniqueSpillFields {
					ff := fl.Fields[fidx]
					fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, line, fPtr)
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, fptr, mem)
					mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, localSpillByField[fidx], lv, mem)
				}
			}
			if fl.DynDeferField >= 0 {
				fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.DynDeferField), "", 0, line, fPtr)
				saved := bf.Emit(blk, mir.OpLoad, rawPtrTid, 0, "", 0, line, fptr, mem)
				defPtr := bf.Emit(blk, mir.OpDeferRun, rawPtrTid, 4, "", 0, line, mem)
				mem = defPtr
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_eh_dyn_defer_restore", mir.FlagNonBlocking, line, defPtr, saved, mem)
			}
			if fl.DStackEHField >= 0 {
				fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.DStackEHField), "", 0, line, fPtr)
				savedAnchor := bf.Emit(blk, mir.OpLoad, rawPtrTid, 0, "", 0, line, fptr, mem)
				if localDStackEH != mir.NoValue {
					mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, localDStackEH, savedAnchor, mem)
				}
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_dstack_eh_anchor", mir.FlagNonBlocking, line, savedAnchor, mem)
			}
			return mem
		}

		// Shared cold suspend (and optional re-suspend/done-return) blocks emitted ONCE per body.
		var saveCommonBlk mir.BlockID = mir.NoBlock
		if !useDirectSiteSave {
			saveCommonBlk = bf.NewBlock("coro.save.common")
		}
		var allocCommonBlk, saveBodyBlk, reSuspCommonBlk, doneCommonBlk mir.BlockID
		if !omitResume {
			allocCommonBlk = bf.NewBlock("coro.alloc.common")
			saveBodyBlk = bf.NewBlock("coro.save.body")
			reSuspCommonBlk = bf.NewBlock("coro.resusp")
			if hasRet {
				rsRet := bf.Emit(reSuspCommonBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
				bf.SetReturn(reSuspCommonBlk, rsRet, entryMem)
			} else {
				bf.SetReturn(reSuspCommonBlk, mir.NoValue, entryMem)
			}
			doneCommonBlk = bf.NewBlock("coro.done.common")
			if hasRet {
				dnRet := bf.Emit(doneCommonBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
				bf.SetReturn(doneCommonBlk, dnRet, entryMem)
			} else {
				bf.SetReturn(doneCommonBlk, mir.NoValue, entryMem)
			}
		}
		type suspEdge struct {
			suspPtr mir.ValueID
			stateV  mir.ValueID
		}
		suspIncoming := make(map[mir.BlockID]suspEdge, len(sites))

		type resumeSiteInfo struct {
			stateIdx      int64
			isSelect      bool
			selResumeBlk  mir.BlockID
			retSlot       mir.ValueID
			postResumeBlk mir.BlockID
		}
		var resumeSites []resumeSiteInfo
		var pendingPhis []pendingResumePhi
		var deferredPhiSpills []mir.ValueID

		for _, bi := range blockOrder {
			ob := &orig.Blocks[bi]
			curBlk := origEntry[bi]
			curInUnwind = unwindBlks[mir.BlockID(bi)]
			curMem := entryMem
			segID++
			deferredPhiSpills = deferredPhiSpills[:0]
			flushedPhis := false

			flushPhiSpills := func() {
				if flushedPhis {
					return
				}
				flushedPhis = true
				for _, pvid := range deferredPhiSpills {
					if ls, ok := localSpill[pvid]; ok {
						curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, orig.Values[pvid].Line, ls, valMap[pvid], curMem)
					}
				}
			}

			// At start of origEntry[0], spill any OpParam that lives across a suspend point.
			if bi == 0 {
				for i := range orig.Values {
					ov := &orig.Values[i]
					if ov.Op == mir.OpParam {
						vid := mir.ValueID(i)
						pi := int(ov.AuxInt)
						if pi >= 0 && pi < len(origParams) {
							valMap[vid] = origParams[pi]
							valSeg[vid] = segID
							if ls, ok := localSpill[vid]; ok {
								curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, ls, origParams[pi], curMem)
							}
						}
					}
				}
			}

			for _, vid := range ob.Values {
				ov := &orig.Values[vid]
				switch ov.Op {
				case mir.OpInitMem, mir.OpAlloc, mir.OpParam:
					continue
				case mir.OpPhi:
					if (ov.Flags & mir.FlagIsMem) != 0 {
						continue
					}
					phiVid := bf.Emit(curBlk, mir.OpPhi, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
					valMap[vid] = phiVid
					valSeg[vid] = segID
					pendingPhis = append(pendingPhis, pendingResumePhi{origVid: vid, newVid: phiVid, origBlk: ob.ID})
					if _, ok := localSpill[vid]; ok {
						deferredPhiSpills = append(deferredPhiSpills, vid)
					}
					continue
				}
				flushPhiSpills()

				// Suspend site! Emit fast path + cold susp_k + optional resume/scrub dispatch.
				if siteSet[vid] {
					stateIdx := siteStateIdx[vid]
					origArgs := orig.ValueArgs(vid)
					nData := len(origArgs)
					if ov.Op.RequiresMem() && nData > 0 {
						nData--
					}

					suspBlk := bf.NewBlock(fmt.Sprintf("coro.susp.%d", stateIdx))
					afterBlk := bf.NewBlock(fmt.Sprintf("coro.after.%d", stateIdx))

					var fastRes mir.ValueID = mir.NoValue
					var fastPredBlk mir.BlockID
					var suspPtrFast mir.ValueID

					if ov.Op == mir.OpPreemptCheck {
						// Zero-overhead fast path: check __llgo2_preempt_flag == 0 first;
						// only enter cold preemptBlk when flag != 0!
						preemptBlk := bf.NewBlock(fmt.Sprintf("coro.preempt.%d", stateIdx))
						flagPtr := bf.Emit(curBlk, mir.OpGlobalAddr, int32Tid, 0, "__llgo2_preempt_flag", 0, 0)
						flagVal := bf.Emit(curBlk, mir.OpLoad, int32Tid, 0, "", 0, 0, flagPtr, curMem)
						zero32 := bf.Emit(curBlk, mir.OpConstInt, int32Tid, 0, "", 0, 0)
						needPoll := bf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, flagVal, zero32)
						bf.SetBranch(curBlk, needPoll, preemptBlk, afterBlk)

						pMem := curMem
						pMem = bf.Emit(preemptBlk, mir.OpForeignCall, 0, 0, "__llgo2_yield", mir.FlagNonBlocking, 0, pMem)
						suspPtrFast = bf.Emit(preemptBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, pMem)
						pMem = suspPtrFast
						nilP := bf.Emit(preemptBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						isSusp := bf.Emit(preemptBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, suspPtrFast, nilP)
						bf.SetBranch(preemptBlk, isSusp, suspBlk, afterBlk)
						fastPredBlk = curBlk
					} else if ov.Op == mir.OpCall && ov.AuxSym != "" && directCoroSet[ov.AuxSym] {
						// Direct intra-unit or closed-world cross-package MaySuspend -> MaySuspend call:
						// bypass wrapper B and call B$coro(tls, nil, args...) -> R directly in registers!
						// Check suspension via 1-insn L1 load [tlsParam + 8] (`__llgo2_coro_get_susp`).
						if unitCoroSites == nil || len(unitCoroSites[ov.AuxSym]) == 0 {
							if calledExtCoros != nil {
								calledExtCoros[ov.AuxSym] = true
							}
						}
						callArgs := make([]mir.ValueID, 0, 2+nData+1)
						callArgs = append(callArgs, tlsParam, bf.Emit(curBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0))
						for k := 0; k < nData; k++ {
							av, cm := resolveVal(curBlk, curMem, origArgs[k])
							curMem = cm
							callArgs = append(callArgs, av)
						}
						callArgs = append(callArgs, curMem)
						fastRes = bf.Emit(curBlk, mir.OpCall, ov.Type, 0, ov.AuxSym+"$coro", ov.Flags, ov.Line, callArgs...)
						curMem = fastRes
						suspPtrFast = bf.Emit(curBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, curMem)
						curMem = suspPtrFast
						nilP := bf.Emit(curBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						isSusp := bf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, suspPtrFast, nilP)
						bf.SetBranch(curBlk, isSusp, suspBlk, afterBlk)
						fastPredBlk = curBlk
					} else {
						// Resolve args and emit the exact original instruction on M's OS stack!
						newArgs := make([]mir.ValueID, 0, len(origArgs))
						for k := 0; k < nData; k++ {
							av, cm := resolveVal(curBlk, curMem, origArgs[k])
							curMem = cm
							newArgs = append(newArgs, av)
						}
						if ov.Op.RequiresMem() {
							newArgs = append(newArgs, curMem)
						}
						if ov.Op == mir.OpCoroSuspend {
							curMem = bf.Emit(curBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_select_park_blocking", mir.FlagNonBlocking, ov.Line, curMem)
						} else {
							fastRes = bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, newArgs...)
							if ov.Op.ProducesMem() {
								curMem = fastRes
							}
						}
						suspPtrFast = bf.Emit(curBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, curMem)
						curMem = suspPtrFast
						nilP := bf.Emit(curBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						isSusp := bf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, suspPtrFast, nilP)
						bf.SetBranch(curBlk, isSusp, suspBlk, afterBlk)
						fastPredBlk = curBlk
					}

					if useDirectSiteSave {
						// Direct cold per-site frame save directly from dominating SSA values:
						// zero .spill_* allocas and zero hot-loop spill stores!
						svMem := curMem
						var fPtr mir.ValueID
						nilEnv := bf.Emit(suspBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						resumeRef := bf.Emit(suspBlk, mir.OpMakeClosure, rawPtrTid, 0, resumeName, 0, 0, nilEnv)
						if useCFrame {
							szC := bf.Emit(suspBlk, mir.OpConstInt, int64Tid, fl.Size, "", 0, 0)
							pdC := bf.Emit(suspBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
							bmC := bf.Emit(suspBlk, mir.OpConstInt, uint64Tid, int64(frameBM), "", 0, 0)
							fPtr = bf.Emit(suspBlk, mir.OpForeignCall, fl.PtrTypeID, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 0, szC, pdC, bmC, resumeRef, svMem)
							svMem = fPtr
						} else {
							fPtr = bf.Emit(suspBlk, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".coro.frame", mir.FlagEscapes, 0, svMem)
							svMem = fPtr
							svMem = bf.Emit(suspBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_init_hdr", mir.FlagNonBlocking, 0, fPtr, resumeRef, svMem)
						}
						stC := bf.Emit(suspBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, 0)
						svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.ChildFieldIdx, suspPtrFast, 0)
						svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.StateFieldIdx, stC, 0)
						for _, ae := range allocEntries {
							ff := fl.Fields[ae.fidx]
							lv := bf.Emit(suspBlk, mir.OpLoad, ff.Type, 0, "", 0, 0, localAlloc[ae.origVid], svMem)
							svMem = emitStoreFrameField(suspBlk, svMem, fPtr, ae.fidx, lv, 0)
						}
						for _, lvOrig := range directLiveAtSite[vid] {
							sv, cm := resolveVal(suspBlk, svMem, lvOrig)
							svMem = cm
							svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.SpillField[lvOrig], sv, 0)
						}
						if fl.DynDeferField >= 0 {
							defPtr := bf.Emit(suspBlk, mir.OpDeferRun, rawPtrTid, 4, "", 0, 0, svMem)
							svMem = defPtr
							saved := bf.Emit(suspBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_eh_dyn_defer_save", mir.FlagNonBlocking, 0, defPtr, svMem)
							svMem = saved
							svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.DynDeferField, saved, 0)
						}
						ptrDataC := bf.Emit(suspBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
						svMem = bf.Emit(suspBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_set_susp_wb", mir.FlagNonBlocking, 0, fPtr, ptrDataC, svMem)
						if hasRet {
							sRet := bf.Emit(suspBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
							bf.SetReturn(suspBlk, sRet, svMem)
						} else {
							bf.SetReturn(suspBlk, mir.NoValue, svMem)
						}
					} else {
						// --- Tiny suspBlk: pass (suspPtrFast, stateIdx) to ONE shared coro.save.common! ---
						stC := bf.Emit(suspBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, 0)
						suspIncoming[suspBlk] = suspEdge{suspPtr: suspPtrFast, stateV: stC}
						bf.SetJump(suspBlk, saveCommonBlk)
					}

					var resFromResume mir.ValueID = mir.NoValue
					if !omitResume {
						if ov.Op == mir.OpChanSelect {
							// OpChanSelect uses its dedicated select-resume helper.
							selResumeBlk := bf.NewBlock(fmt.Sprintf("coro.resume.sel.%d", stateIdx))
							restoreBlk := bf.NewBlock(fmt.Sprintf("coro.restore.sel.%d", stateIdx))
							rMem := entryMem
							childSlot := bf.Emit(selResumeBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ChildFieldIdx), "", 0, 0, frameParam)
							childPtr := bf.Emit(selResumeBlk, mir.OpLoad, rawPtrTid, 0, "", 0, 0, childSlot, rMem)
							selArgs := make([]mir.ValueID, 0, 2+nData+1)
							selArgs = append(selArgs, childPtr, siteRetSlot[vid])
							for k := 0; k < nData; k++ {
								oa := origArgs[k]
								if la, ok := localAlloc[oa]; ok {
									selArgs = append(selArgs, la)
								} else {
									selArgs = append(selArgs, bf.Emit(selResumeBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0))
								}
							}
							selArgs = append(selArgs, rMem)
							stVal := bf.Emit(selResumeBlk, mir.OpForeignCall, int32Tid, ov.AuxInt, "__llgo2_coro_select_resume", mir.FlagNonBlocking, ov.Line, selArgs...)
							zero32 := bf.Emit(selResumeBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
							childDone := bf.Emit(selResumeBlk, mir.OpCmpEq, boolTid, 0, "", 0, 0, stVal, zero32)
							bf.SetBranch(selResumeBlk, childDone, restoreBlk, reSuspCommonBlk)

							rstMem := entryMem
							pdConst := bf.Emit(restoreBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
							rstMem = bf.Emit(restoreBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_scrub", mir.FlagNonBlocking, 0, frameParam, pdConst, rstMem)
							resFromResume = bf.Emit(restoreBlk, mir.OpLoad, int64Tid, 0, "", 0, 0, siteRetSlot[vid], rstMem)
							bf.SetJump(restoreBlk, afterBlk)
							resumeSites = append(resumeSites, resumeSiteInfo{
								stateIdx:     stateIdx,
								isSelect:     true,
								selResumeBlk: selResumeBlk,
							})
						} else if rs, ok := siteRetSlot[vid]; ok {
							// Non-void standard site: shared coro.resume.common + coro.scrub.common
							// jumps to this tiny 2-instruction loadret block before joining afterBlk.
							loadRetBlk := bf.NewBlock(fmt.Sprintf("coro.loadret.%d", stateIdx))
							lrMem := entryMem
							resTy := ov.Type
							resFromResume = bf.Emit(loadRetBlk, mir.OpLoad, resTy, 0, "", 0, 0, rs, lrMem)
							if _, _, retHasPtr := typeLayoutInfo(pkg, resTy, ptrSize); retHasPtr {
								zeroRet := bf.Emit(loadRetBlk, mir.OpConstNil, resTy, 0, "", 0, 0)
								lrMem = bf.Emit(loadRetBlk, mir.OpStore, 0, 0, "", 0, 0, rs, zeroRet, lrMem)
							}
							bf.SetJump(loadRetBlk, afterBlk)
							resumeSites = append(resumeSites, resumeSiteInfo{
								stateIdx:      stateIdx,
								retSlot:       rs,
								postResumeBlk: loadRetBlk,
							})
						} else {
							// Void standard site: shared coro.scrub.common jumps directly to afterBlk!
							resumeSites = append(resumeSites, resumeSiteInfo{
								stateIdx:      stateIdx,
								retSlot:       mir.NoValue,
								postResumeBlk: afterBlk,
							})
						}
					}

					// --- afterBlk: continue fast path (or rejoin fast + resume path) ---
					curBlk = afterBlk
					curMem = entryMem
					segID++
					_ = fastPredBlk
					if omitResume {
						if fastRes != mir.NoValue {
							valMap[vid] = fastRes
							valSeg[vid] = segID
							if ls, hasSpill := localSpill[vid]; hasSpill {
								curMem = bf.Emit(afterBlk, mir.OpStore, 0, 0, "", 0, 0, ls, fastRes, curMem)
							}
						}
					} else if _, ok := siteRetSlot[vid]; ok && fastRes != mir.NoValue && resFromResume != mir.NoValue {
						phiTy := ov.Type
						if ov.Op == mir.OpChanSelect {
							phiTy = int64Tid
						}
						// Predecessors of afterBlk are [fastPredBlk/fastTargetBlk, loadRetBlk/restoreBlk] in exact emission order.
						merged := bf.Emit(afterBlk, mir.OpPhi, phiTy, 0, "", 0, 0, fastRes, resFromResume)
						valMap[vid] = merged
						valSeg[vid] = segID
						if ls, hasSpill := localSpill[vid]; hasSpill {
							curMem = bf.Emit(afterBlk, mir.OpStore, 0, 0, "", 0, 0, ls, merged, curMem)
						}
					}
					continue
				}

				// Normal (non-suspending) instruction: translate args and emit into curBlk.
				origArgs := orig.ValueArgs(vid)
				nData := len(origArgs)
				if ov.Op.RequiresMem() && nData > 0 {
					nData--
				}
				newArgs := make([]mir.ValueID, 0, len(origArgs))
				for k := 0; k < nData; k++ {
					av, cm := resolveVal(curBlk, curMem, origArgs[k])
					curMem = cm
					newArgs = append(newArgs, av)
				}
				if ov.Op.RequiresMem() {
					newArgs = append(newArgs, curMem)
				}
				nvid := bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, newArgs...)
				if ov.Op.ProducesMem() {
					curMem = nvid
				}
				valMap[vid] = nvid
				valSeg[vid] = segID
				if ls, hasSpill := localSpill[vid]; hasSpill {
					curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, ls, nvid, curMem)
				}
				if dstackEHAnchor != mir.NoValue && vid == dstackEHAnchor && localDStackEH != mir.NoValue {
					curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, localDStackEH, nvid, curMem)
				}
			}
			flushPhiSpills()

			origExit[bi] = curBlk

			// Lower original block terminator.
			switch ob.Term {
			case mir.TermJump:
				bf.SetJump(curBlk, origEntry[ob.Succs[0]])
			case mir.TermBranch:
				cv, cm := resolveVal(curBlk, curMem, ob.Cond)
				curMem = cm
				bf.SetBranch(curBlk, cv, origEntry[ob.Succs[0]], origEntry[ob.Succs[1]])
			case mir.TermReturn:
				if hasRet && ob.RetVal != mir.NoValue {
					rv, cm := resolveVal(curBlk, curMem, ob.RetVal)
					curMem = cm
					bf.SetReturn(curBlk, rv, curMem)
				} else if hasRet {
					zr := bf.Emit(curBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
					bf.SetReturn(curBlk, zr, curMem)
				} else {
					bf.SetReturn(curBlk, mir.NoValue, curMem)
				}
			case mir.TermUnreachable:
				bf.Blocks[curBlk].Term = mir.TermUnreachable
			}
		}

		// Build ONE shared cold save block per body (when not using direct per-site SSA saves)!
		if !useDirectSiteSave {
			preds := bf.Blocks[saveCommonBlk].Preds
			suspArgs := make([]mir.ValueID, len(preds))
			stateArgs := make([]mir.ValueID, len(preds))
			for pi, pb := range preds {
				se := suspIncoming[pb]
				suspArgs[pi] = se.suspPtr
				stateArgs[pi] = se.stateV
			}
			suspPtrPhi := bf.Emit(saveCommonBlk, mir.OpPhi, rawPtrTid, 0, ".susp.child", 0, 0, suspArgs...)
			stateIdxPhi := bf.Emit(saveCommonBlk, mir.OpPhi, int32Tid, 0, ".susp.state", 0, 0, stateArgs...)

			var targetSaveBlk mir.BlockID
			var svMem, fPtr mir.ValueID
			if omitResume {
				// Fast body always enters with frame == nil, so unconditionally allocate a fresh frame.
				targetSaveBlk = saveCommonBlk
				svMem = entryMem
				nilEnv := bf.Emit(saveCommonBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
				resumeRef := bf.Emit(saveCommonBlk, mir.OpMakeClosure, rawPtrTid, 0, resumeName, 0, 0, nilEnv)
				if useCFrame {
					szC := bf.Emit(saveCommonBlk, mir.OpConstInt, int64Tid, fl.Size, "", 0, 0)
					pdC := bf.Emit(saveCommonBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
					bmC := bf.Emit(saveCommonBlk, mir.OpConstInt, uint64Tid, int64(frameBM), "", 0, 0)
					fPtr = bf.Emit(saveCommonBlk, mir.OpForeignCall, fl.PtrTypeID, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 0, szC, pdC, bmC, resumeRef, svMem)
					svMem = fPtr
				} else {
					fPtr = bf.Emit(saveCommonBlk, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".coro.frame", mir.FlagEscapes, 0, svMem)
					svMem = fPtr
					svMem = bf.Emit(saveCommonBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_init_hdr", mir.FlagNonBlocking, 0, fPtr, resumeRef, svMem)
				}
			} else {
				nilF := bf.Emit(saveCommonBlk, mir.OpConstNil, fl.PtrTypeID, 0, "", 0, 0)
				needAlloc := bf.Emit(saveCommonBlk, mir.OpCmpEq, boolTid, 0, "", 0, 0, frameParam, nilF)
				bf.SetBranch(saveCommonBlk, needAlloc, allocCommonBlk, saveBodyBlk)

				aMem := entryMem
				var newF mir.ValueID
				nilEnv := bf.Emit(allocCommonBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
				resumeRef := bf.Emit(allocCommonBlk, mir.OpMakeClosure, rawPtrTid, 0, resumeName, 0, 0, nilEnv)
				if useCFrame {
					szC := bf.Emit(allocCommonBlk, mir.OpConstInt, int64Tid, fl.Size, "", 0, 0)
					pdC := bf.Emit(allocCommonBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
					bmC := bf.Emit(allocCommonBlk, mir.OpConstInt, uint64Tid, int64(frameBM), "", 0, 0)
					newF = bf.Emit(allocCommonBlk, mir.OpForeignCall, fl.PtrTypeID, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 0, szC, pdC, bmC, resumeRef, aMem)
					aMem = newF
				} else {
					newF = bf.Emit(allocCommonBlk, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".coro.frame", mir.FlagEscapes, 0, aMem)
					aMem = newF
					aMem = bf.Emit(allocCommonBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_init_hdr", mir.FlagNonBlocking, 0, newF, resumeRef, aMem)
				}
				bf.SetJump(allocCommonBlk, saveBodyBlk)

				// Predecessors of saveBodyBlk are [saveCommonBlk, allocCommonBlk] in exact order.
				targetSaveBlk = saveBodyBlk
				svMem = bf.Emit(saveBodyBlk, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 0, entryMem, aMem)
				fPtr = bf.Emit(saveBodyBlk, mir.OpPhi, fl.PtrTypeID, 0, ".coro.f", 0, 0, frameParam, newF)
			}

			svMem = emitStoreFrameField(targetSaveBlk, svMem, fPtr, fl.ChildFieldIdx, suspPtrPhi, 0)
			svMem = emitStoreFrameField(targetSaveBlk, svMem, fPtr, fl.StateFieldIdx, stateIdxPhi, 0)
			if localFrame != mir.NoValue && fl.Size > 24 && fl.DynDeferField < 0 && fl.DStackEHField < 0 {
				// Single combined save_frame call: memcpy payload + bulk WB + set tls.susp_frame!
				nbytesC := bf.Emit(targetSaveBlk, mir.OpConstInt, int64Tid, fl.Size-24, "", 0, 0)
				ptrDataC := bf.Emit(targetSaveBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
				svMem = bf.Emit(targetSaveBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_save_frame", mir.FlagNonBlocking, 0, fPtr, localFrame, nbytesC, ptrDataC, svMem)
			} else {
				svMem = emitSaveAllToFrame(targetSaveBlk, svMem, fPtr, 0)
				ptrDataC := bf.Emit(targetSaveBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
				svMem = bf.Emit(targetSaveBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_set_susp_wb", mir.FlagNonBlocking, 0, fPtr, ptrDataC, svMem)
			}
			if hasRet {
				sRet := bf.Emit(targetSaveBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
				bf.SetReturn(targetSaveBlk, sRet, svMem)
			} else {
				bf.SetReturn(targetSaveBlk, mir.NoValue, svMem)
			}
		}

		// Build ONCE-per-function restore + single shared coro.resume.common + coro.scrub.common!
		if !omitResume {
			dispMem := emitRestoreAllFromFrame(dispatchBlk, entryMem, frameParam, 0)
			stPtr := bf.Emit(dispatchBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.StateFieldIdx), ".state", 0, 0, frameParam)
			curState := bf.Emit(dispatchBlk, mir.OpLoad, int32Tid, 0, "", 0, 0, stPtr, dispMem)

			var selSites, stdSites []resumeSiteInfo
			for _, rs := range resumeSites {
				if rs.isSelect {
					selSites = append(selSites, rs)
				} else {
					stdSites = append(stdSites, rs)
				}
			}

			curDisp := dispatchBlk
			for _, ss := range selSites {
				nextDisp := bf.NewBlock(fmt.Sprintf("coro.disp.sel.%d", ss.stateIdx))
				kConst := bf.Emit(curDisp, mir.OpConstInt, int32Tid, ss.stateIdx, "", 0, 0)
				eq := bf.Emit(curDisp, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
				bf.SetBranch(curDisp, eq, ss.selResumeBlk, nextDisp)
				curDisp = nextDisp
			}

			if len(stdSites) == 0 {
				bf.SetJump(curDisp, doneCommonBlk)
			} else {
				resumeCommonBlk := bf.NewBlock("coro.resume.common")
				scrubCommonBlk := bf.NewBlock("coro.scrub.common")

				// Collect unique non-nil return slots used across standard sites.
				var uniqueSlots []mir.ValueID
				seenSlot := make(map[mir.ValueID]bool)
				for _, ss := range stdSites {
					if ss.retSlot != mir.NoValue && !seenSlot[ss.retSlot] {
						seenSlot[ss.retSlot] = true
						uniqueSlots = append(uniqueSlots, ss.retSlot)
					}
				}

				var retBufArg mir.ValueID
				if len(uniqueSlots) == 0 {
					bf.SetJump(curDisp, resumeCommonBlk)
					retBufArg = bf.Emit(resumeCommonBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
				} else if len(uniqueSlots) == 1 {
					bf.SetJump(curDisp, resumeCommonBlk)
					retBufArg = uniqueSlots[0]
				} else {
					// Multiple return types: pick the matching slot for each state before resumeCommonBlk.
					defaultSlot := uniqueSlots[0]
					retBufByPred := make(map[mir.BlockID]mir.ValueID)
					for _, ss := range stdSites {
						if ss.retSlot == mir.NoValue || ss.retSlot == defaultSlot {
							continue
						}
						pickBlk := bf.NewBlock(fmt.Sprintf("coro.retbuf.%d", ss.stateIdx))
						nextDisp := bf.NewBlock(fmt.Sprintf("coro.disp.rb.%d", ss.stateIdx))
						kConst := bf.Emit(curDisp, mir.OpConstInt, int32Tid, ss.stateIdx, "", 0, 0)
						eq := bf.Emit(curDisp, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
						bf.SetBranch(curDisp, eq, pickBlk, nextDisp)
						bf.SetJump(pickBlk, resumeCommonBlk)
						retBufByPred[pickBlk] = ss.retSlot
						curDisp = nextDisp
					}
					bf.SetJump(curDisp, resumeCommonBlk)
					retBufByPred[curDisp] = defaultSlot
					rbPreds := bf.Blocks[resumeCommonBlk].Preds
					rbArgs := make([]mir.ValueID, len(rbPreds))
					for pi, pb := range rbPreds {
						rbArgs[pi] = retBufByPred[pb]
					}
					retBufArg = bf.Emit(resumeCommonBlk, mir.OpPhi, rawPtrTid, 0, ".coro.retbuf", 0, 0, rbArgs...)
				}

				// ONE child resume call per function (1 DWARF EH invoke, 1 branch!).
				rMem := entryMem
				childSlot := bf.Emit(resumeCommonBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ChildFieldIdx), "", 0, 0, frameParam)
				childPtr := bf.Emit(resumeCommonBlk, mir.OpLoad, rawPtrTid, 0, "", 0, 0, childSlot, rMem)
				stVal := bf.Emit(resumeCommonBlk, mir.OpForeignCall, int32Tid, 0, "__llgo2_coro_resume_child", mir.FlagNonBlocking, 0, childPtr, retBufArg, rMem)
				zero32 := bf.Emit(resumeCommonBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
				childDone := bf.Emit(resumeCommonBlk, mir.OpCmpEq, boolTid, 0, "", 0, 0, stVal, zero32)
				bf.SetBranch(resumeCommonBlk, childDone, scrubCommonBlk, reSuspCommonBlk)

				// ONE __llgo2_coro_scrub per function, then dispatch to postResumeBlk!
				scMem := entryMem
				pdConst := bf.Emit(scrubCommonBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
				scMem = bf.Emit(scrubCommonBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_scrub", mir.FlagNonBlocking, 0, frameParam, pdConst, scMem)
				if len(stdSites) == 1 {
					bf.SetJump(scrubCommonBlk, stdSites[0].postResumeBlk)
				} else {
					curScrub := scrubCommonBlk
					for k, ss := range stdSites {
						if k+1 == len(stdSites) {
							bf.SetJump(curScrub, ss.postResumeBlk)
						} else {
							nextScrub := bf.NewBlock(fmt.Sprintf("coro.after.disp.%d", ss.stateIdx))
							kConst := bf.Emit(curScrub, mir.OpConstInt, int32Tid, ss.stateIdx, "", 0, 0)
							eq := bf.Emit(curScrub, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
							bf.SetBranch(curScrub, eq, ss.postResumeBlk, nextScrub)
							curScrub = nextScrub
						}
					}
				}
			}
		}

		// Wire pending non-memory OpPhis matching exact predecessor order.
		// In full-resume bodies, reload spilled values at the end of predecessor blocks
		// so values crossing a suspend remain valid on resume.
		for _, pp := range pendingPhis {
			origPhiArgs := orig.ValueArgs(pp.origVid)
			origPreds := orig.Blocks[pp.origBlk].Preds
			newBlk := &bf.Blocks[bf.Values[pp.newVid].Block]
			argOff := uint32(len(bf.Args))
			for _, newPred := range newBlk.Preds {
				var origArg mir.ValueID = mir.NoValue
				for pi, op := range origPreds {
					if origExit[op] == newPred && pi < len(origPhiArgs) {
						origArg = origPhiArgs[pi]
						break
					}
				}
				if origArg == mir.NoValue && len(origPhiArgs) > 0 {
					origArg = origPhiArgs[0]
				}
				var matched mir.ValueID = mir.NoValue
				if origArg != mir.NoValue && int(origArg) < len(orig.Values) {
					ov := &orig.Values[origArg]
					switch ov.Op {
					case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString,
						mir.OpConstNil, mir.OpConstComplex, mir.OpGlobalAddr:
						matched = bf.Emit(newPred, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
					case mir.OpFieldAddr:
						if omitResume && valMap[origArg] != mir.NoValue {
							matched = valMap[origArg]
						} else {
							segID++
							matched, _ = resolveVal(newPred, entryMem, origArg)
						}
					case mir.OpUnsafeAdd:
						if isRematConstAddr(orig, origArg) {
							if omitResume && valMap[origArg] != mir.NoValue {
								matched = valMap[origArg]
							} else {
								segID++
								matched, _ = resolveVal(newPred, entryMem, origArg)
							}
						} else if !omitResume {
							if ls, hasSpill := localSpill[origArg]; hasSpill {
								ff := fl.Fields[fl.SpillField[origArg]]
								matched = bf.Emit(newPred, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, entryMem)
							} else if valMap[origArg] != mir.NoValue {
								matched = valMap[origArg]
							}
						} else if valMap[origArg] != mir.NoValue {
							matched = valMap[origArg]
						} else if ls, hasSpill := localSpill[origArg]; hasSpill {
							ff := fl.Fields[fl.SpillField[origArg]]
							matched = bf.Emit(newPred, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, entryMem)
						}
					default:
						if !omitResume {
							if ls, hasSpill := localSpill[origArg]; hasSpill {
								ff := fl.Fields[fl.SpillField[origArg]]
								matched = bf.Emit(newPred, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, entryMem)
							} else if la, ok := localAlloc[origArg]; ok {
								matched = la
							} else if valMap[origArg] != mir.NoValue {
								matched = valMap[origArg]
							}
						} else {
							if la, ok := localAlloc[origArg]; ok {
								matched = la
							} else if valMap[origArg] != mir.NoValue {
								matched = valMap[origArg]
							} else if ls, hasSpill := localSpill[origArg]; hasSpill {
								ff := fl.Fields[fl.SpillField[origArg]]
								matched = bf.Emit(newPred, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, entryMem)
							}
						}
					}
				}
				bf.Args = append(bf.Args, matched)
			}
			bf.Values[pp.newVid].ArgOff = argOff
			bf.Values[pp.newVid].ArgLen = uint16(len(newBlk.Preds))
		}

		if err := mir.Verify(bf); err != nil {
			return nil, fmt.Errorf("mir/coro: verify stackless body %s: %w\n%s", bf.Name, err, bf.Format())
		}
		return bf, nil
	}

	bf, err := buildBody(bodyName, splitLoop)
	if err != nil {
		return nil, err
	}
	var rbf *mir.Func
	if splitLoop {
		rbf, err = buildBody(resumeBodyName, false)
		if err != nil {
			return nil, err
		}
	}

	// Build 2-arg uniform resume trampoline `F$resume(frame *Frame, retOut unsafe.Pointer) -> int32`
	// forwarding `&__llgo2_tls` into `resumeTarget(tls, frame, zeroParams...) -> R` and storing R
	// into `*retOut` only on StatusDone (cold path).
	rf := mir.NewFunc(resumeName, orig.Target)
	rf.Line = orig.Line
	rf.IsCoroResume = true
	rMem := mir.ValueID(0)
	rFrame := rf.Emit(0, mir.OpParam, fl.PtrTypeID, 0, ".frame", 0, orig.Line)
	rRetOut := rf.Emit(0, mir.OpParam, rawPtrTid, 1, ".retout", 0, orig.Line)
	rTls := rf.Emit(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_tls_ptr", mir.FlagNonBlocking, orig.Line, rMem)
	rMem = rTls
	rcArgs := make([]mir.ValueID, 0, 2+len(paramTypes)+1)
	rcArgs = append(rcArgs, rTls, rFrame)
	for _, pt := range paramTypes {
		rcArgs = append(rcArgs, rf.Emit(0, mir.OpConstNil, pt, 0, "", 0, orig.Line))
	}
	rcArgs = append(rcArgs, rMem)
	var rRes mir.ValueID = mir.NoValue
	if hasRet {
		rRes = rf.Emit(0, mir.OpCall, resultType, 0, resumeTarget, 0, orig.Line, rcArgs...)
		rMem = rRes
	} else {
		rMem = rf.Emit(0, mir.OpCall, 0, 0, resumeTarget, 0, orig.Line, rcArgs...)
	}
	rSusp := rf.Emit(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, rMem)
	rMem = rSusp
	rNilP := rf.Emit(0, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
	rIsSusp := rf.Emit(0, mir.OpCmpNeq, boolTid, 0, "", 0, 0, rSusp, rNilP)
	rSuspBlk := rf.NewBlock("resume.susp")
	rDoneBlk := rf.NewBlock("resume.done")
	rf.SetBranch(0, rIsSusp, rSuspBlk, rDoneBlk)
	rSRet := rf.Emit(rSuspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, 0)
	rf.SetReturn(rSuspBlk, rSRet, rMem)
	if hasRet {
		rHasOut := rf.Emit(rDoneBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, rRetOut, rNilP)
		rStoreBlk := rf.NewBlock("resume.store")
		rFinBlk := rf.NewBlock("resume.fin")
		rf.SetBranch(rDoneBlk, rHasOut, rStoreBlk, rFinBlk)
		rStMem := rf.Emit(rStoreBlk, mir.OpStore, 0, 0, "", mir.FlagNoScan, 0, rRetOut, rRes, rMem)
		rf.SetJump(rStoreBlk, rFinBlk)
		rFinMem := rf.Emit(rFinBlk, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 0, rMem, rStMem)
		rDRet := rf.Emit(rFinBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
		rf.SetReturn(rFinBlk, rDRet, rFinMem)
	} else {
		rDRet := rf.Emit(rDoneBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
		rf.SetReturn(rDoneBlk, rDRet, rMem)
	}
	if err := mir.Verify(rf); err != nil {
		return nil, fmt.Errorf("mir/coro: verify stackless resume %s: %w\n%s", rf.Name, err, rf.Format())
	}

	// Build thin tail-call entry wrapper `F(p0..pN-1) -> R`:
	// zero stack frame, zero `.coro.ret` slot, returns R straight in CPU registers!
	wf := mir.NewFunc(orig.Name, orig.Target)
	wf.Line = orig.Line
	wMem := mir.ValueID(0)
	wcArgs := make([]mir.ValueID, 0, 2+len(paramTypes)+1)
	wTls := wf.Emit(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_tls_ptr", mir.FlagNonBlocking, orig.Line, wMem)
	wMem = wTls
	wNilFrame := wf.Emit(0, mir.OpConstNil, fl.PtrTypeID, 0, "", 0, orig.Line)
	wcArgs = append(wcArgs, wTls, wNilFrame)
	for pi, pt := range paramTypes {
		wcArgs = append(wcArgs, wf.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, orig.Line))
	}
	wcArgs = append(wcArgs, wMem)
	if hasRet {
		rv := wf.Emit(0, mir.OpCall, resultType, 0, bodyName, 0, orig.Line, wcArgs...)
		wf.SetReturn(0, rv, rv)
	} else {
		wMem = wf.Emit(0, mir.OpCall, 0, 0, bodyName, 0, orig.Line, wcArgs...)
		wf.SetReturn(0, mir.NoValue, wMem)
	}
	if err := mir.Verify(wf); err != nil {
		return nil, fmt.Errorf("mir/coro: verify stackless wrapper %s: %w\n%s", wf.Name, err, wf.Format())
	}

	return &NativeCoroFunc{
		OrigName:       orig.Name,
		BodyName:       bodyName,
		ResumeBodyName: resumeBodyName,
		ResumeName:     resumeName,
		HasClosureEnv:  hasEnv,
		ParamTypes:     paramTypes,
		ResultType:     resultType,
		FramePtrTid:    fl.PtrTypeID,
		FrameStructID:  fl.StructTypeID,
		WrapperFunc:    wf,
		BodyFunc:       bf,
		ResumeBodyFunc: rbf,
		ResumeFunc:     rf,
	}, nil
}

// LowerCrossPkgCoroBridge materializes an available_externally F$coro(tls, frame, args...) -> R
// fast-path body for a tiny cross-package tail-suspend passthrough (e.g. sync.(*Mutex).Lock)
// without mutating pkg.Types (caller passes rawPtrTid in unit.Types space or candidate pkg).
func LowerCrossPkgCoroBridge(
	orig *mir.Func,
	pkg *hir.Package,
	paramTypes []hir.TypeID,
	resultType hir.TypeID,
	rawPtrTid hir.TypeID,
	ext *ExternalMaySuspend,
) (*mir.Func, bool) {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Blocks) > 16 || len(orig.Values) > 96 {
		return nil, false
	}
	if ext == nil || !ext.WholeProgram {
		return nil, false
	}
	// Reject loops (keep bridge strictly acyclic and tiny for inline profitability).
	for bi := range orig.Blocks {
		for _, succ := range orig.Blocks[bi].Succs {
			if int(succ) <= bi {
				return nil, false
			}
		}
	}
	var sites []mir.ValueID
	for i := range orig.Values {
		v := &orig.Values[i]
		switch v.Op {
		case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover, mir.OpGoSpawn,
			mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect, mir.OpPreemptCheck,
			mir.OpCoroSuspend, mir.OpIfaceInvoke, mir.OpCallClosure:
			return nil, false
		case mir.OpCall:
			if v.AuxSym != "" && v.AuxSym != orig.Name {
				isLeaf := IsLeafSuspendSym(v.AuxSym)
				isExtMS := ext.Funcs[v.AuxSym]
				if (isLeaf || isExtMS) && !ext.DirectCoroSyms[v.AuxSym] {
					return nil, false
				}
				if (isLeaf || isExtMS) && !IsNeverSuspendSym(v.AuxSym) {
					sites = append(sites, mir.ValueID(i))
				}
			}
		case mir.OpForeignCall:
			if IsLeafSuspendSym(v.AuxSym) {
				return nil, false
			}
		}
	}
	isSkipLower := func(sym string) bool {
		return isSkipLowerSym(sym) || (ext != nil && ext.NoSuspendWrappers[sym])
	}
	if len(sites) > 0 && !isTailSuspendPassthrough(orig, pkg, sites, resultType, isSkipLower) {
		return nil, false
	}
	return cloneAsCoroBridge(orig, paramTypes, rawPtrTid, ext.DirectCoroSyms, nil)
}

// cloneAsCoroBridge clones orig directly into `F$coro(tls, frame, args...) -> R`,
// rewriting direct calls to symbols in directCoroSet to `$coro` tail-passing calls.
func cloneAsCoroBridge(
	orig *mir.Func,
	paramTypes []hir.TypeID,
	rawPtrTid hir.TypeID,
	directCoroSet map[string]bool,
	onDirectCoroCall func(sym string),
) (*mir.Func, bool) {
	bodyName := orig.Name + "$coro"
	bf := mir.NewFunc(bodyName, orig.Target)
	bf.Line = orig.Line
	bf.NoInline = orig.NoInline
	bf.TargetFeatures = orig.TargetFeatures
	bf.IsCoro = true
	for bi := 1; bi < len(orig.Blocks); bi++ {
		bf.NewBlock(orig.Blocks[bi].Label)
	}
	tlsP := bf.Emit(0, mir.OpParam, rawPtrTid, 0, ".tls", 0, orig.Line)
	_ = bf.Emit(0, mir.OpParam, rawPtrTid, 1, ".frame", 0, orig.Line)
	pMap := make(map[int]mir.ValueID, len(paramTypes))
	for pi, pt := range paramTypes {
		pMap[pi] = bf.Emit(0, mir.OpParam, pt, int64(pi+2), fmt.Sprintf("p%d", pi), 0, orig.Line)
	}
	vMap := make([]mir.ValueID, len(orig.Values))
	for i := range vMap {
		vMap[i] = mir.NoValue
	}
	type pendingPhi struct {
		origID mir.ValueID
		newID  mir.ValueID
	}
	var phis []pendingPhi
	for bi := range orig.Blocks {
		blk := mir.BlockID(bi)
		ob := &orig.Blocks[bi]
		for _, vid := range ob.Values {
			v := &orig.Values[vid]
			switch v.Op {
			case mir.OpInitMem:
				vMap[vid] = 0
			case mir.OpParam:
				pid, ok := pMap[int(v.AuxInt)]
				if !ok {
					return nil, false
				}
				vMap[vid] = pid
			case mir.OpPhi:
				oargs := orig.ValueArgs(vid)
				placeholder := make([]mir.ValueID, len(oargs))
				nv := bf.Emit(blk, mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, placeholder...)
				vMap[vid] = nv
				phis = append(phis, pendingPhi{origID: vid, newID: nv})
			default:
				oargs := orig.ValueArgs(vid)
				if v.Op == mir.OpCall && v.AuxSym != "" && v.AuxSym != orig.Name && directCoroSet[v.AuxSym] {
					if onDirectCoroCall != nil {
						onDirectCoroCall(v.AuxSym)
					}
					nd := len(oargs)
					var memArg mir.ValueID
					if v.Op.RequiresMem() && nd > 0 {
						nd--
						memArg = vMap[oargs[nd]]
					}
					cArgs := make([]mir.ValueID, 0, 2+nd+1)
					cArgs = append(cArgs, tlsP, bf.Emit(blk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0))
					for k := 0; k < nd; k++ {
						cArgs = append(cArgs, vMap[oargs[k]])
					}
					if v.Op.RequiresMem() {
						cArgs = append(cArgs, memArg)
					}
					vMap[vid] = bf.Emit(blk, mir.OpCall, v.Type, v.AuxInt, v.AuxSym+"$coro", v.Flags, v.Line, cArgs...)
				} else {
					nargs := make([]mir.ValueID, len(oargs))
					for k, a := range oargs {
						nargs[k] = vMap[a]
					}
					vMap[vid] = bf.Emit(blk, v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, nargs...)
				}
			}
		}
		switch ob.Term {
		case mir.TermJump:
			bf.SetJump(blk, ob.Succs[0])
		case mir.TermBranch:
			bf.SetBranch(blk, vMap[ob.Cond], ob.Succs[0], ob.Succs[1])
		case mir.TermReturn:
			rv := mir.NoValue
			if ob.RetVal != mir.NoValue {
				rv = vMap[ob.RetVal]
			}
			rm := mir.NoValue
			if ob.TermMem != mir.NoValue {
				rm = vMap[ob.TermMem]
			}
			bf.SetReturn(blk, rv, rm)
		case mir.TermUnreachable:
			bf.Blocks[blk].Term = mir.TermUnreachable
		default:
			return nil, false
		}
	}
	for _, pp := range phis {
		oargs := orig.ValueArgs(pp.origID)
		pv := &bf.Values[pp.newID]
		for k, a := range oargs {
			bf.Args[pv.ArgOff+uint32(k)] = vMap[a]
		}
	}
	if err := mir.Verify(bf); err != nil {
		return nil, false
	}
	return bf, true
}

// buildCoroBridge synthesizes a tiny tail-call F$coro(tls, frame, args...) -> R
// bridge for a DirectCoroSyms function that was skipped by tail-call passthrough
// or whose MIR suspend sites were DCE'd, with zero TLS get_susp overhead.
func buildCoroBridge(
	orig *mir.Func,
	pkg *hir.Package,
	paramTypes []hir.TypeID,
	resultType hir.TypeID,
	ptrSize int64,
	directCoroSet map[string]bool,
	unitCoroSites map[string][]mir.ValueID,
	calledExtCoros map[string]bool,
) (*NativeCoroFunc, error) {
	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
	hasRet := !isVoidType(pkg, resultType)

	// Clone orig directly into `F$coro(tls, frame, args...) -> R` so coro-to-coro
	// calls into tail-passthrough functions (single-block or multi-block, e.g.
	// slog.(*Logger).Info, sync.(*Mutex).Lock) execute directly with zero extra
	// bridge stack frame and zero redundant TLS lookup (and never double-count
	// runtime.Callers skip frames!).
	if len(orig.Blocks) <= 32 && len(orig.Values) <= 256 {
		var pendingExt []string
		if bf, ok := cloneAsCoroBridge(orig, paramTypes, rawPtrTid, directCoroSet, func(sym string) {
			if unitCoroSites == nil || len(unitCoroSites[sym]) == 0 {
				pendingExt = append(pendingExt, sym)
			}
		}); ok {
			if calledExtCoros != nil {
				for _, sym := range pendingExt {
					calledExtCoros[sym] = true
				}
			}
			return &NativeCoroFunc{
				OrigName:    orig.Name,
				BodyName:    bf.Name,
				ParamTypes:  paramTypes,
				ResultType:  resultType,
				FramePtrTid: rawPtrTid,
				WrapperFunc: orig,
				BodyFunc:    bf,
			}, nil
		}
	}

	bodyName := orig.Name + "$coro"
	bf := mir.NewFunc(bodyName, orig.Target)
	bf.Line = orig.Line
	bf.NoInline = orig.NoInline
	bf.TargetFeatures = orig.TargetFeatures
	bf.IsCoro = true
	mem := mir.ValueID(0)
	_ = bf.Emit(0, mir.OpParam, rawPtrTid, 0, ".tls", 0, orig.Line)
	_ = bf.Emit(0, mir.OpParam, rawPtrTid, 1, ".frame", 0, orig.Line)
	cArgs := make([]mir.ValueID, 0, len(paramTypes)+1)
	for pi, pt := range paramTypes {
		cArgs = append(cArgs, bf.Emit(0, mir.OpParam, pt, int64(pi+2), fmt.Sprintf("p%d", pi), 0, orig.Line))
	}
	cArgs = append(cArgs, mem)
	if hasRet {
		rv := bf.Emit(0, mir.OpCall, resultType, 0, orig.Name, 0, orig.Line, cArgs...)
		bf.SetReturn(0, rv, rv)
	} else {
		mem = bf.Emit(0, mir.OpCall, 0, 0, orig.Name, 0, orig.Line, cArgs...)
		bf.SetReturn(0, mir.NoValue, mem)
	}
	if err := mir.Verify(bf); err != nil {
		return nil, fmt.Errorf("mir/coro: verify bridge %s: %w", bodyName, err)
	}
	return &NativeCoroFunc{
		OrigName:    orig.Name,
		BodyName:    bodyName,
		ParamTypes:  paramTypes,
		ResultType:  resultType,
		FramePtrTid: rawPtrTid,
		WrapperFunc: orig,
		BodyFunc:    bf,
	}, nil
}

// buildStacklessSpawnTrampolines lowers OpGoSpawn sites (and mainSym if MaySuspend)
// into zero-alloc F$gspawn + stackless F$gentry(argPtr) -> int32 trampolines.
// Unlike stackful mode, F$gentry checks `__llgo2_coro_get_susp() != nil` after
// calling F(...) and returns StatusSuspended (1) if F suspended or StatusDone (0).
func buildStacklessSpawnTrampolines(
	funcs []*mir.Func,
	pkg *hir.Package,
	paramTypesBySym map[string][]hir.TypeID,
	resultTypeBySym map[string]hir.TypeID,
	ptrSize int64,
	mainSym string,
	maySuspend map[string]bool,
) ([]*StackfulTrampoline, error) {
	spawnTargets := make(map[string][]hir.TypeID)
	var targetOrder []string
	var sampleTarget *mir.Func

	for _, fn := range funcs {
		if sampleTarget == nil {
			sampleTarget = fn
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpGoSpawn || v.AuxSym == "" {
				continue
			}
			sym := v.AuxSym
			if _, seen := spawnTargets[sym]; seen {
				continue
			}
			var pTypes []hir.TypeID
			if known, ok := paramTypesBySym[sym]; ok {
				pTypes = known
			} else {
				args := fn.ValueArgs(mir.ValueID(i))
				nData := len(args)
				if nData > 0 {
					nData--
				}
				pTypes = make([]hir.TypeID, nData)
				for k := 0; k < nData; k++ {
					aid := args[k]
					if int(aid) < len(fn.Values) {
						pTypes[k] = fn.Values[aid].Type
					}
				}
			}
			spawnTargets[sym] = pTypes
			targetOrder = append(targetOrder, sym)
		}
	}

	// If mainSym exists in this unit and may suspend (or spawns goroutines),
	// synthesize main.main$gentry so M0 can suspend main and drive the scheduler!
	needMainEntry := false
	if mainSym != "" && sampleTarget != nil {
		for _, fn := range funcs {
			if fn.Name == mainSym {
				if maySuspend[mainSym] || len(targetOrder) > 0 {
					needMainEntry = true
				}
				break
			}
		}
		if needMainEntry {
			if _, seen := spawnTargets[mainSym]; !seen {
				spawnTargets[mainSym] = nil
				targetOrder = append(targetOrder, mainSym)
			}
		}
	}

	if len(targetOrder) == 0 || sampleTarget == nil {
		return nil, nil
	}
	sort.Strings(targetOrder)

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	boolTid := ensureBasicType(pkg, hir.TypeBool, 1, 1)
	unsafePtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)

	tramps := make([]*StackfulTrampoline, 0, len(targetOrder))
	spawnNameBySym := make(map[string]string, len(targetOrder))

	for _, sym := range targetOrder {
		pTypes := spawnTargets[sym]
		rType := resultTypeBySym[sym]

		// For //go:uintptrescapes goroutine targets (e.g. `go consumeUintptrEscapes(..., uintptr(p))`),
		// store uintptr arguments as unsafe.Pointer inside the heap-allocated `.gargs` box
		// so GC scans them even after the spawning caller has returned!
		isUintptrEsc := false
		for i := range pkg.Funcs {
			if pkg.Str(pkg.Funcs[i].Sym) == sym && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
				isUintptrEsc = true
				break
			}
		}
		if !isUintptrEsc {
			for i := range pkg.Externals {
				if pkg.Str(pkg.Externals[i].Sym) == sym && (pkg.Externals[i].Flags&hir.FlagUintptrEscapes) != 0 {
					isUintptrEsc = true
					break
				}
			}
		}
		boxTypes := pTypes
		if isUintptrEsc && len(pTypes) > 0 {
			boxTypes = make([]hir.TypeID, len(pTypes))
			for pi, pt := range pTypes {
				if int(pt) < len(pkg.Types) && pkg.Types[pt].Kind == hir.TypeUintptr {
					boxTypes[pi] = unsafePtrTid
				} else {
					boxTypes[pi] = pt
				}
			}
		}

		spawnName := sym + "$gspawn"
		entryName := sym + "$gentry"
		spawnNameBySym[sym] = spawnName

		directZero := len(pTypes) == 0
		directOnePtr := len(pTypes) == 1 && isDirectPointerParam(pkg, boxTypes[0])

		var boxStructTid, boxPtrTid hir.TypeID
		var boxSize int64
		var paramFieldIdx []int

		if !directZero && !directOnePtr {
			boxStructTid, boxPtrTid, boxSize, paramFieldIdx = buildStackfulArgBoxType(pkg, sym, boxTypes, ptrSize)
		} else if directOnePtr {
			boxPtrTid = boxTypes[0]
		} else {
			boxPtrTid = unsafePtrTid
		}

		// Build F$gspawn(p0, p1, ...):
		sf := mir.NewFunc(spawnName, sampleTarget.Target)
		curMem := mir.ValueID(0)
		var argPtr mir.ValueID
		switch {
		case directZero:
			argPtr = sf.Emit(0, mir.OpConstNil, unsafePtrTid, 0, "", 0, 0)
		case directOnePtr:
			pv := sf.Emit(0, mir.OpParam, pTypes[0], 0, "p0", 0, 0)
			if boxTypes[0] != pTypes[0] {
				argPtr = sf.Emit(0, mir.OpConvert, boxTypes[0], 0, "", 0, 0, pv)
			} else {
				argPtr = pv
			}
		default:
			boxPtr := sf.Emit(0, mir.OpHeapAlloc, boxStructTid, boxSize, ".gargs", mir.FlagEscapes, 0, curMem)
			curMem = boxPtr
			for pi, pt := range pTypes {
				pv := sf.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, 0)
				if boxTypes[pi] != pt {
					pv = sf.Emit(0, mir.OpConvert, boxTypes[pi], 0, "", 0, 0, pv)
				}
				fptr := sf.Emit(0, mir.OpFieldAddr, boxStructTid, int64(paramFieldIdx[pi]), "", 0, 0, boxPtr)
				curMem = sf.Emit(0, mir.OpStore, 0, 0, "", 0, 0, fptr, pv, curMem)
			}
			argPtr = boxPtr
		}
		nilEnv := sf.Emit(0, mir.OpConstNil, 0, 0, "", 0, 0)
		entryRef := sf.Emit(0, mir.OpMakeClosure, 0, 0, entryName, 0, 0, nilEnv)
		curMem = sf.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_g_spawn", mir.FlagNonBlocking, 0, entryRef, argPtr, curMem)
		sf.SetReturn(0, mir.NoValue, curMem)
		if err := mir.Verify(sf); err != nil {
			return nil, fmt.Errorf("mir/coro: verify stackless spawn %s: %w\n%s", spawnName, err, sf.Format())
		}

		// Build stackless F$gentry(argPtr) -> int32:
		// Calls F(args...) and returns StatusSuspended (1) iff __llgo2_coro_get_susp() != nil!
		ef := mir.NewFunc(entryName, sampleTarget.Target)
		eMem := mir.ValueID(0)
		eArg := ef.Emit(0, mir.OpParam, boxPtrTid, 0, "arg", 0, 0)
		callArgs := make([]mir.ValueID, 0, len(pTypes)+1)
		switch {
		case directZero:
		case directOnePtr:
			av := eArg
			if boxTypes[0] != pTypes[0] {
				av = ef.Emit(0, mir.OpConvert, pTypes[0], 0, "", 0, 0, av)
			}
			callArgs = append(callArgs, av)
		default:
			for pi, pt := range pTypes {
				fptr := ef.Emit(0, mir.OpFieldAddr, boxStructTid, int64(paramFieldIdx[pi]), "", 0, 0, eArg)
				lv := ef.Emit(0, mir.OpLoad, boxTypes[pi], 0, "", 0, 0, fptr, eMem)
				if boxTypes[pi] != pt {
					lv = ef.Emit(0, mir.OpConvert, pt, 0, "", 0, 0, lv)
				}
				callArgs = append(callArgs, lv)
			}
		}
		callArgs = append(callArgs, eMem)
		eMem = ef.Emit(0, mir.OpCall, rType, 0, sym, 0, 0, callArgs...)
		susp := ef.Emit(0, mir.OpForeignCall, unsafePtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, eMem)
		eMem = susp
		nilP := ef.Emit(0, mir.OpConstNil, unsafePtrTid, 0, "", 0, 0)
		isSusp := ef.Emit(0, mir.OpCmpNeq, boolTid, 0, "", 0, 0, susp, nilP)
		doneBlk := ef.NewBlock("gentry.done")
		suspBlk := ef.NewBlock("gentry.susp")
		ef.SetBranch(0, isSusp, suspBlk, doneBlk)
		zero32 := ef.Emit(doneBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
		ef.SetReturn(doneBlk, zero32, eMem)
		one32 := ef.Emit(suspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, 0)
		ef.SetReturn(suspBlk, one32, eMem)
		if err := mir.Verify(ef); err != nil {
			return nil, fmt.Errorf("mir/coro: verify stackless entry %s: %w\n%s", entryName, err, ef.Format())
		}

		tramps = append(tramps, &StackfulTrampoline{
			OrigName:   sym,
			SpawnName:  spawnName,
			EntryName:  entryName,
			ParamTypes: pTypes,
			ArgPtrType: boxPtrTid,
			SpawnFunc:  sf,
			EntryFunc:  ef,
		})
	}

	// Rewrite all OpGoSpawn sites to direct OpCall(F$gspawn).
	for _, fn := range funcs {
		changed := false
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpGoSpawn && v.AuxSym != "" {
				if sname, ok := spawnNameBySym[v.AuxSym]; ok {
					v.Op = mir.OpCall
					v.AuxSym = sname
					changed = true
				}
			}
		}
		if changed {
			if err := mir.Verify(fn); err != nil {
				return nil, fmt.Errorf("mir/coro: verify rewritten spawn in %s: %w", fn.Name, err)
			}
		}
	}

	return tramps, nil
}

// promoteAsyncLoopPreemptSites upgrades loop OpPreemptCheck sites inside an
// already-MaySuspend function from GC-only safepoints (`FlagBoundedLoop`) to
// cooperative preemption suspend sites (`__llgo2_yield`) whenever the enclosing
// natural loop (< 48 blocks) already contains another suspend site. This adds
// zero new `$coro` functions while ensuring busy-polling event loops (such as
// `for !ready() { stepTasks(); if !progress { select {...} } }`) still preempt
// fairly under `GOMAXPROCS=1` even when their inner suspend sites stay on their
// non-blocking fast paths.
func promoteAsyncLoopPreemptSites(fn *mir.Func, sites []mir.ValueID) []mir.ValueID {
	if fn == nil || len(sites) == 0 || len(fn.Blocks) == 0 {
		return sites
	}
	hasCandidate := false
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPreemptCheck &&
				(v.Flags&mir.FlagInLoop) != 0 &&
				(v.Flags&mir.FlagBoundedLoop) != 0 &&
				v.AuxInt <= 0 {
				hasCandidate = true
				break
			}
		}
		if hasCandidate {
			break
		}
	}
	if !hasCandidate {
		return sites
	}
	siteSet := make(map[mir.ValueID]bool, len(sites)+4)
	for _, s := range sites {
		siteSet[s] = true
	}
	dt := mir.ComputeDomTree(fn)
	nb := len(fn.Blocks)
	type natLoop struct {
		hdr    int
		blocks []int
	}
	var loops []natLoop
	for bi := range fn.Blocks {
		if !dt.Reachable(mir.BlockID(bi)) {
			continue
		}
		hdr := &fn.Blocks[bi]
		var work []int
		inLoop := make([]bool, nb)
		inLoop[bi] = true
		for _, p := range hdr.Preds {
			pi := int(p)
			if pi >= 0 && pi < nb && dt.Dominates(mir.BlockID(bi), p) && !inLoop[pi] {
				inLoop[pi] = true
				work = append(work, pi)
			}
		}
		if len(work) == 0 {
			continue
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, p := range fn.Blocks[cur].Preds {
				pi := int(p)
				if pi >= 0 && pi < nb && pi != bi && !inLoop[pi] && dt.Dominates(mir.BlockID(bi), p) {
					inLoop[pi] = true
					work = append(work, pi)
				}
			}
		}
		blocks := make([]int, 0, 16)
		for k := 0; k < nb; k++ {
			if inLoop[k] {
				blocks = append(blocks, k)
			}
		}
		loops = append(loops, natLoop{hdr: bi, blocks: blocks})
	}
	if len(loops) == 0 {
		return sites
	}
	innerLoop := make([]int, nb)
	for i := range innerLoop {
		innerLoop[i] = -1
	}
	for li := range loops {
		for _, k := range loops[li].blocks {
			prev := innerLoop[k]
			if prev == -1 || len(loops[li].blocks) < len(loops[prev].blocks) {
				innerLoop[k] = li
			}
		}
	}
	added := false
	for li := range loops {
		lp := &loops[li]
		if len(lp.blocks) >= 48 {
			continue
		}
		hasSuspend := false
		for _, k := range lp.blocks {
			for _, vid := range fn.Blocks[k].Values {
				if siteSet[vid] {
					hasSuspend = true
					break
				}
			}
			if hasSuspend {
				break
			}
		}
		if !hasSuspend {
			continue
		}
		preemptID := mir.NoValue
		for _, vid := range fn.Blocks[lp.hdr].Values {
			if fn.Values[vid].Op == mir.OpPreemptCheck {
				preemptID = vid
				break
			}
		}
		if preemptID == mir.NoValue {
			for _, k := range lp.blocks {
				if k == lp.hdr || innerLoop[k] != li {
					continue
				}
				for _, vid := range fn.Blocks[k].Values {
					if fn.Values[vid].Op == mir.OpPreemptCheck {
						preemptID = vid
						break
					}
				}
				if preemptID != mir.NoValue {
					break
				}
			}
		}
		if preemptID == mir.NoValue || siteSet[preemptID] {
			continue
		}
		pv := &fn.Values[preemptID]
		if (pv.Flags&mir.FlagInLoop) != 0 && pv.AuxInt <= 0 {
			siteSet[preemptID] = true
			added = true
		}
	}
	if !added {
		return sites
	}
	out := make([]mir.ValueID, 0, len(siteSet))
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			if siteSet[vid] {
				out = append(out, vid)
			}
		}
	}
	return out
}
