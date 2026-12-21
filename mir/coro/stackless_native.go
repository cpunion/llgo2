package coro

import (
	"fmt"
	"io"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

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
	Remat          *coroRematPlan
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
	knownSlotIface := make(map[string]map[mir.ValueID]FactoryIfaceInfo, len(funcs))
	makeVTableFactoryInfo := func(vtIdx int64) (FactoryIfaceInfo, bool) {
		if pkg == nil || vtIdx < 0 || int(vtIdx) >= len(pkg.VTables) {
			return FactoryIfaceInfo{}, false
		}
		vt := &pkg.VTables[vtIdx]
		if vt.IfaceType == 0 || int(vt.IfaceType) >= len(pkg.Types) {
			return FactoryIfaceInfo{}, false
		}
		itd := &pkg.Types[vt.IfaceType]
		if itd.Kind != hir.TypeInterface || len(itd.Fields) == 0 || len(vt.Methods) != len(itd.Fields) {
			return FactoryIfaceInfo{}, false
		}
		mnames := make([]string, len(vt.Methods))
		msyms := make([]string, len(vt.Methods))
		for k := range vt.Methods {
			mnames[k] = pkg.Str(itd.Fields[k].Name)
			msyms[k] = pkg.Str(vt.Methods[k])
			if mnames[k] == "" || msyms[k] == "" {
				return FactoryIfaceInfo{}, false
			}
		}
		return FactoryIfaceInfo{
			IfaceKey: CanonicalTypeKey(pkg, vt.IfaceType),
			MNames:   mnames,
			MSyms:    msyms,
		}, true
	}
	sameFactoryIface := func(a, b FactoryIfaceInfo) bool {
		if a.IfaceKey != b.IfaceKey || len(a.MSyms) != len(b.MSyms) {
			return false
		}
		for k := range a.MSyms {
			if a.MSyms[k] != b.MSyms[k] || a.MNames[k] != b.MNames[k] {
				return false
			}
		}
		return true
	}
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
		slotIface := make(map[mir.ValueID]FactoryIfaceInfo)
		slotIfaceMulti := make(map[mir.ValueID]bool)
		// Run a small fixpoint (up to 4 hops) so `f := func()...; defer f()`
		// and `h := md5.New(); h.Write(...)` resolve cleanly even at -O0 when devirt is disabled.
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
				if int(dst) >= len(fn.Values) || fn.Values[dst].Op != mir.OpAlloc || slotAddrEscapes[dst] {
					continue
				}
				if !slotMulti[dst] {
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
				if !slotIfaceMulti[dst] && int(src) < len(fn.Values) {
					sv := &fn.Values[src]
					if sv.Op == mir.OpConstNil {
						// Nil interface store cannot dispatch to any concrete method.
					} else {
						var fi FactoryIfaceInfo
						var hasFI bool
						waitNext := false
						if sv.Op == mir.OpMakeInterface && sv.AuxInt >= 0 {
							fi, hasFI = makeVTableFactoryInfo(sv.AuxInt)
						} else if sv.Op == mir.OpCall && ext != nil && len(ext.FactoryIfaces) > 0 {
							fi, hasFI = ext.FactoryIfaces[sv.AuxSym]
						} else if sv.Op == mir.OpLoad {
							largs := fn.ValueArgs(src)
							if len(largs) >= 1 && !slotIfaceMulti[largs[0]] && !slotAddrEscapes[largs[0]] {
								if prevFI, ok := slotIface[largs[0]]; ok {
									fi, hasFI = prevFI, true
								} else if iter < 3 && int(largs[0]) < len(fn.Values) && fn.Values[largs[0]].Op == mir.OpAlloc {
									waitNext = true
								}
							}
						}
						if !waitNext {
							if hasFI {
								if prev, ok := slotIface[dst]; ok {
									if !sameFactoryIface(prev, fi) {
										slotIfaceMulti[dst] = true
										delete(slotIface, dst)
										changed = true
									}
								} else {
									slotIface[dst] = fi
									changed = true
								}
							} else {
								slotIfaceMulti[dst] = true
								if _, had := slotIface[dst]; had {
									delete(slotIface, dst)
									changed = true
								}
							}
						}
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
		for s := range slotIfaceMulti {
			delete(slotIface, s)
		}
		if len(slotIface) > 0 {
			knownSlotIface[fn.Name] = slotIface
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
			// Mirror HIR BuildMaySuspendIndex factory/vtable concrete resolution so
			// MIR agrees with HIR ext.Funcs even at -O0 (when mir/pass/devirt is off).
			if int(args[0]) < len(fn.Values) {
				rv := &fn.Values[args[0]]
				var fi FactoryIfaceInfo
				var hasFI bool
				if rv.Op == mir.OpMakeInterface && rv.AuxInt >= 0 {
					fi, hasFI = makeVTableFactoryInfo(rv.AuxInt)
				} else if rv.Op == mir.OpCall && len(ext.FactoryIfaces) > 0 {
					fi, hasFI = ext.FactoryIfaces[rv.AuxSym]
				} else if rv.Op == mir.OpLoad {
					largs := fn.ValueArgs(args[0])
					if len(largs) >= 1 {
						if sm := knownSlotIface[fn.Name]; sm != nil {
							fi, hasFI = sm[largs[0]]
						}
					}
				}
				if hasFI {
					slot := int(v.AuxInt)
					if slot >= 0 && slot < len(fi.MSyms) && fi.MNames[slot] == v.AuxSym &&
						CanonicalTypeKey(pkg, ifaceTid) == fi.IfaceKey {
						msym := fi.MSyms[slot]
						if msym != "" {
							if IsLeafSuspendSym(msym) {
								return true
							}
							if IsNeverSuspendSym(msym) || isNoSuspendWrapper(msym) {
								return false
							}
							return maySuspend[msym]
						}
					}
				}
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

		// Pre-split lightweight frame compression (safe alloca forwarding/SSA
		// promotion + pure DCE + dominator-scoped pure CSE) before alloca promotion
		// and live-across-suspend frame layout.
		debugInfo := ext != nil && ext.DebugInfo
		fn, sites = compressFuncBeforeCoroSplit(fn, pkg, sites, debugInfo)

		// Snapshot original Go source variable identities (before alloca promotion
		// rewrites escaping/address-taken slots to OpHeapAlloc / Per-G dstack) so
		// C-2 DWARF emission maps every frame variable to its exact byte offset.
		var dbgSnap []origCoroDbgVar
		if debugInfo {
			dbgSnap = snapshotCoroDebugVars(fn)
		}

		// Promote any address-taken OpAlloc whose pointer can enter or survive a
		// suspend site (preferring Per-G LIFO data side-stack over GC heap alloc).
		dstackEHAnchor := promoteUnsafeAllocasForStackless(fn, pkg, sites, ptrSize, ext, dbgPromoteOut, true)

		pTypes := paramTypesBySym[fn.Name]
		rType := resultTypeBySym[fn.Name]
		hasEnv := hasClosureEnv[fn.Name]

		optSize := ext != nil && ext.OptSize
		nc, err := lowerSingleBodyNativeCoro(fn, pkg, sites, pTypes, rType, hasEnv, ptrSize, optSize, dstackEHAnchor, directCoroSet, sitesByFunc, res.CalledExtCoros, dbgSnap)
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
		v := &fn.Values[i]
		if v.Op == mir.OpAlloc ||
			(v.Op == mir.OpSliceMake && (v.Flags&mir.FlagStackSlice) != 0) ||
			(v.Op == mir.OpMakeInterface && (v.Flags&mir.FlagStackBox) != 0) {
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
