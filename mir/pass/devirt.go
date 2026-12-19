package pass

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// CanonicalIfaceSlotKey builds a canonical structural key for slot `slot` of
// non-empty interface type `ifaceTid` in `pkg`:
//
//	"M0(k0,k1,->r0,);M1(...)#<slot>"
//
// Returns "" for empty or invalid interfaces. Used by closed-world RTA
// devirtualization to match OpIfaceInvoke sites with their sole reachable
// concrete method symbol without mutating pkg.
func CanonicalIfaceSlotKey(pkg *hir.Package, ifaceTid hir.TypeID, slot int) string {
	if pkg == nil || ifaceTid == 0 || int(ifaceTid) >= len(pkg.Types) || slot < 0 {
		return ""
	}
	td := &pkg.Types[ifaceTid]
	if td.Kind != hir.TypeInterface || len(td.Fields) == 0 || slot >= len(td.Fields) {
		return ""
	}
	var b strings.Builder
	for mi, f := range td.Fields {
		if mi > 0 {
			b.WriteByte(';')
		}
		b.WriteString(pkg.Str(f.Name))
		b.WriteByte('(')
		if f.Type > 0 && int(f.Type) < len(pkg.Types) {
			firstOut := true
			for _, pfd := range pkg.Types[f.Type].Fields {
				var pk uint8
				if pfd.Type > 0 && int(pfd.Type) < len(pkg.Types) {
					pk = uint8(pkg.Types[pfd.Type].Kind)
				}
				if pfd.Offset == 0 {
					fmt.Fprintf(&b, "%d,", pk)
				} else {
					if firstOut {
						b.WriteString("->")
						firstOut = false
					}
					fmt.Fprintf(&b, "%d,", pk)
				}
			}
		}
		b.WriteByte(')')
	}
	fmt.Fprintf(&b, "#%d", slot)
	return b.String()
}

// findReadOnlyPtrType locates an existing pointer-like TypeID (preferring
// TypeUnsafePtr, fallback TypePointer) in pkg.Types without mutating pkg.
func findReadOnlyPtrType(pkg *hir.Package) hir.TypeID {
	if pkg == nil {
		return 0
	}
	var fallback hir.TypeID
	for i := 1; i < len(pkg.Types); i++ {
		k := pkg.Types[i].Kind
		if k == hir.TypeUnsafePtr {
			return hir.TypeID(i)
		}
		if fallback == 0 && k == hir.TypePointer {
			fallback = hir.TypeID(i)
		}
	}
	return fallback
}

// runDevirt rewrites dynamic OpIfaceInvoke calls into direct OpCall when:
//  1. Local devirt: the interface receiver originates from a known OpMakeInterface, OR
//  2. Modular factory devirt: the receiver originates from a call to a factory
//     function whose returns all wrap the exact same concrete pointer/direct-iface type, OR
//  3. Closed-world RTA devirt: uniqueIfaceImpl proves there is a single reachable
//     concrete method implementation across the entire program (preserving the
//     exact Go nil-interface check via OpNilCheck + data extraction via OpFieldExtract).
//
// Convention:
//
//	OpMakeInterface: AuxSym = "<pkg>.<ConcreteType>" (or "<pkg>.(*ConcreteType)"), AuxInt = vtableIdx, arg0 = concreteVal
//	OpIfaceInvoke:   AuxSym = "<MethodName>", AuxInt = slotIdx, arg0 = ifaceVal, arg1.. = call args, last = mem
func runDevirt(fn *mir.Func, pkg *hir.Package, uniqueIfaceImpl func(string) string, factoryIfaceMethod func(string, string) string, stats *Stats) {
	// Map local stack slots storing a single known OpMakeInterface, OpCall, or OpMakeClosure value.
	slotConcrete := make(map[mir.ValueID]mir.ValueID)
	slotMulti := make(map[mir.ValueID]bool)
	slotCallSym := make(map[mir.ValueID]string)
	slotCallMulti := make(map[mir.ValueID]bool)
	slotClosure := make(map[mir.ValueID]mir.ValueID)
	slotClosureMulti := make(map[mir.ValueID]bool)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpStore {
			continue
		}
		args := fn.ValueArgs(mir.ValueID(i))
		if len(args) < 2 {
			continue
		}
		dst, val := args[0], args[1]
		if int(val) < len(fn.Values) && fn.Values[val].Op == mir.OpMakeInterface {
			if _, exists := slotConcrete[dst]; exists {
				slotMulti[dst] = true
			} else {
				slotConcrete[dst] = val
			}
		} else {
			slotMulti[dst] = true
		}
		if int(val) < len(fn.Values) && fn.Values[val].Op == mir.OpCall && fn.Values[val].AuxSym != "" {
			if prev, exists := slotCallSym[dst]; exists && prev != fn.Values[val].AuxSym {
				slotCallMulti[dst] = true
			} else {
				slotCallSym[dst] = fn.Values[val].AuxSym
			}
		} else {
			slotCallMulti[dst] = true
		}
		if int(val) < len(fn.Values) && fn.Values[val].Op == mir.OpMakeClosure && fn.Values[val].AuxSym != "" {
			if _, exists := slotClosure[dst]; exists {
				slotClosureMulti[dst] = true
			} else {
				slotClosure[dst] = val
			}
		} else {
			slotClosureMulti[dst] = true
		}
	}

	type devirtPrefix struct {
		nilChk  mir.ValueID // mir.NoValue if skipped
		dataPtr mir.ValueID
	}
	var spliceBefore map[mir.ValueID]devirtPrefix
	var rawPtrTid hir.TypeID
	checkedRawPtr := false
	emitDetached := func(blk mir.BlockID, op mir.Op, typ hir.TypeID, auxInt int64, flags mir.ValueFlags, line uint32, arg mir.ValueID) mir.ValueID {
		id := mir.ValueID(len(fn.Values))
		argOff := uint32(len(fn.Args))
		fn.Args = append(fn.Args, arg)
		fn.Values = append(fn.Values, mir.Value{
			ID:     id,
			Block:  blk,
			Op:     op,
			Type:   typ,
			AuxInt: auxInt,
			ArgOff: argOff,
			ArgLen: 1,
			Flags:  flags,
			Line:   line,
		})
		return id
	}

	origNVals := len(fn.Values)
	for i := 0; i < origNVals; i++ {
		v := &fn.Values[i]
		if v.Op == mir.OpCallClosure && v.AuxSym == "" {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 {
				fv := args[0]
				mkID := mir.NoValue
				if int(fv) < len(fn.Values) {
					if fn.Values[fv].Op == mir.OpMakeClosure && fn.Values[fv].AuxSym != "" {
						mkID = fv
					} else if fn.Values[fv].Op == mir.OpLoad {
						ldArgs := fn.ValueArgs(fv)
						if len(ldArgs) >= 1 && !slotClosureMulti[ldArgs[0]] {
							if mk, ok := slotClosure[ldArgs[0]]; ok {
								mkID = mk
							}
						}
					}
				}
				if mkID != mir.NoValue {
					v.AuxSym = fn.Values[mkID].AuxSym
					stats.Devirtualized++
				}
			}
			continue
		}
		if v.Op != mir.OpIfaceInvoke {
			continue
		}
		vid := mir.ValueID(i)
		args := fn.ValueArgs(vid)
		if len(args) < 2 {
			continue
		}
		recv := args[0]
		mkID := resolveMakeInterface(fn, recv, slotConcrete, slotMulti)
		if mkID == mir.NoValue {
			// Modular factory devirt (e.g. h := sha256.New()) or closed-world RTA
			// monomorphic devirt: rewrite to direct OpCall while preserving the Go
			// nil-interface check (tab != nil) and extracting iface.data (field 1).
			if (factoryIfaceMethod != nil || uniqueIfaceImpl != nil) && pkg != nil && int(recv) < origNVals && v.AuxInt >= 0 {
				if key := CanonicalIfaceSlotKey(pkg, fn.Values[recv].Type, int(v.AuxInt)); key != "" {
					var targetSym string
					if factoryIfaceMethod != nil {
						if callSym := resolveCallSym(fn, recv, slotCallSym, slotCallMulti); callSym != "" {
							targetSym = factoryIfaceMethod(callSym, key)
						}
					}
					if targetSym == "" && uniqueIfaceImpl != nil {
						targetSym = uniqueIfaceImpl(key)
					}
					if targetSym != "" {
						if !checkedRawPtr {
							rawPtrTid = findReadOnlyPtrType(pkg)
							checkedRawPtr = true
						}
						if rawPtrTid != 0 {
							blk := v.Block
							line := v.Line
							flags := v.Flags
							nilChk := mir.NoValue
							if (flags & mir.FlagNonNil) == 0 {
								nilChk = emitDetached(blk, mir.OpNilCheck, 0, 0, 0, line, recv)
							}
							dataPtr := emitDetached(blk, mir.OpFieldExtract, rawPtrTid, 1, 0, line, recv)
							// Re-fetch v because emitDetached may reallocate fn.Values.
							v = &fn.Values[i]
							fn.Args[v.ArgOff] = dataPtr
							v.Op = mir.OpCall
							v.AuxSym = targetSym
							v.AuxInt = 0
							if spliceBefore == nil {
								spliceBefore = make(map[mir.ValueID]devirtPrefix)
							}
							spliceBefore[vid] = devirtPrefix{nilChk: nilChk, dataPtr: dataPtr}
							stats.Devirtualized++
						}
					}
				}
			}
			continue
		}
		mk := &fn.Values[mkID]
		mkArgs := fn.ValueArgs(mkID)
		if mk.AuxSym == "" || mk.AuxInt < 0 || len(mkArgs) == 0 {
			continue
		}
		if pkg != nil && int(mkArgs[0]) < len(fn.Values) {
			srcTid := fn.Values[mkArgs[0]].Type
			if int(srcTid) < len(pkg.Types) && pkg.Types[srcTid].Kind == hir.TypeInterface {
				continue
			}
		}
		// Rewrite OpIfaceInvoke(iface, a1, ..., mem) -> OpCall(concreteRecv, a1, ..., mem).
		directSym := mk.AuxSym + "." + v.AuxSym
		if pkg != nil && mk.AuxInt >= 0 && int(mk.AuxInt) < len(pkg.VTables) {
			vt := &pkg.VTables[mk.AuxInt]
			if v.AuxInt >= 0 && int(v.AuxInt) < len(vt.Methods) {
				mSym := pkg.Str(vt.Methods[v.AuxInt])
				if mSym != "" {
					// If vtable stores a value-receiver $iface wrapper and the original
					// concrete value is non-pointer, call the underlying value method directly!
					concreteArg := mkArgs[0]
					isPtrArg := false
					if int(concreteArg) < len(fn.Values) {
						ca := &fn.Values[concreteArg]
						if ca.Op == mir.OpAlloc || ca.Op == mir.OpHeapAlloc || ca.Op == mir.OpGlobalAddr || ca.Op == mir.OpFieldAddr || ca.Op == mir.OpSliceElemAddr {
							isPtrArg = true
						} else if int(ca.Type) < len(pkg.Types) && pkg.Types[ca.Type].Kind == hir.TypePointer {
							isPtrArg = true
						}
					}
					if !isPtrArg && (strings.HasPrefix(mk.AuxSym, "*") ||
						(int(vt.ConcreteType) < len(pkg.Types) && pkg.Types[vt.ConcreteType].Kind == hir.TypePointer)) {
						isPtrArg = true
					}
					// Promoted method wrappers ($prom$iface) always take a pointer to the
					// outer concrete type; skip devirt when concreteArg is a non-pointer value.
					if strings.Contains(mSym, "$prom") && !isPtrArg {
						continue
					}
					if strings.HasSuffix(mSym, "$direct$iface") && !isPtrArg {
						directSym = strings.TrimSuffix(mSym, "$direct$iface")
					} else if strings.HasSuffix(mSym, "$iface") && !isPtrArg {
						directSym = strings.TrimSuffix(mSym, "$iface")
					} else {
						directSym = mSym
					}
				}
			}
		}
		fn.Args[v.ArgOff] = mkArgs[0]
		v.Op = mir.OpCall
		v.AuxSym = directSym
		v.AuxInt = 0
		stats.Devirtualized++
	}
	if len(spliceBefore) > 0 {
		for bi := range fn.Blocks {
			bv := fn.Blocks[bi].Values
			need := false
			for _, vid := range bv {
				if _, ok := spliceBefore[vid]; ok {
					need = true
					break
				}
			}
			if !need {
				continue
			}
			nbv := make([]mir.ValueID, 0, len(bv)+len(spliceBefore)*2)
			for _, vid := range bv {
				if sp, ok := spliceBefore[vid]; ok {
					if sp.nilChk != mir.NoValue {
						nbv = append(nbv, sp.nilChk)
					}
					nbv = append(nbv, sp.dataPtr)
				}
				nbv = append(nbv, vid)
			}
			fn.Blocks[bi].Values = nbv
		}
	}
}

func resolveMakeInterface(fn *mir.Func, id mir.ValueID, slotConcrete map[mir.ValueID]mir.ValueID, slotMulti map[mir.ValueID]bool) mir.ValueID {
	if int(id) >= len(fn.Values) {
		return mir.NoValue
	}
	v := &fn.Values[id]
	if v.Op == mir.OpMakeInterface {
		return id
	}
	if v.Op == mir.OpLoad {
		args := fn.ValueArgs(id)
		if len(args) >= 1 {
			slot := args[0]
			if !slotMulti[slot] {
				if mk, ok := slotConcrete[slot]; ok {
					return mk
				}
			}
		}
	}
	return mir.NoValue
}

func resolveCallSym(fn *mir.Func, id mir.ValueID, slotCallSym map[mir.ValueID]string, slotCallMulti map[mir.ValueID]bool) string {
	if int(id) >= len(fn.Values) {
		return ""
	}
	v := &fn.Values[id]
	if v.Op == mir.OpCall && v.AuxSym != "" {
		return v.AuxSym
	}
	if v.Op == mir.OpLoad {
		args := fn.ValueArgs(id)
		if len(args) >= 1 {
			slot := args[0]
			if !slotCallMulti[slot] {
				return slotCallSym[slot]
			}
		}
	}
	return ""
}

// runIntrinsics recognizes portable standard-library math/bit operations and
// lowers direct OpCall nodes into hardware-mapped OpIntrinsic nodes so LLVM
// emits single native instructions (e.g. ARM64 fsqrt / clz / rbit / rev).
func runIntrinsics(fn *mir.Func, stats *Stats) {
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpCall {
			continue
		}
		if intrName, ok := matchHardwareIntrinsic(v.AuxSym); ok {
			v.Op = mir.OpIntrinsic
			v.AuxSym = intrName
			v.AuxInt = -1 // Negative AuxInt marks portable LLVM intrinsic (vs positive llgo.* BuiltinOp)
			stats.IntrinsicsFound++
		}
	}
}

func matchHardwareIntrinsic(sym string) (string, bool) {
	switch sym {
	case "math.Sqrt":
		return "llvm.sqrt", true
	case "math.Abs":
		return "llvm.fabs", true
	case "math.Floor":
		return "llvm.floor", true
	case "math.Ceil":
		return "llvm.ceil", true
	case "math.Trunc":
		return "llvm.trunc", true
	case "math/bits.OnesCount", "math/bits.OnesCount64", "math/bits.OnesCount32", "math/bits.OnesCount16", "math/bits.OnesCount8",
		"internal/runtime/sys.OnesCount64":
		return "llvm.ctpop", true
	case "math/bits.TrailingZeros", "math/bits.TrailingZeros64", "math/bits.TrailingZeros32", "math/bits.TrailingZeros16", "math/bits.TrailingZeros8",
		"internal/runtime/sys.TrailingZeros64", "internal/runtime/sys.TrailingZeros32", "internal/runtime/sys.TrailingZeros8":
		return "llvm.cttz", true
	case "math/bits.LeadingZeros", "math/bits.LeadingZeros64", "math/bits.LeadingZeros32", "math/bits.LeadingZeros16", "math/bits.LeadingZeros8",
		"internal/runtime/sys.LeadingZeros64", "internal/runtime/sys.LeadingZeros8":
		return "llvm.ctlz", true
	case "math/bits.ReverseBytes", "math/bits.ReverseBytes64", "math/bits.ReverseBytes32", "math/bits.ReverseBytes16",
		"internal/runtime/sys.Bswap64", "internal/runtime/sys.Bswap32":
		return "llvm.bswap", true
	case "math/bits.Reverse", "math/bits.Reverse64", "math/bits.Reverse32", "math/bits.Reverse16", "math/bits.Reverse8":
		return "llvm.bitreverse", true
	}
	return "", false
}

// PruneDeadFuncs performs whole-unit / closed-world reachability analysis from
// rootSyms (main, init, exported C/Wasm entries) and returns only reachable
// functions, drastically shrinking binary size for net/http and MCU targets.
func PruneDeadFuncs(funcs []*mir.Func, rootSyms []string, stats *Stats) []*mir.Func {
	byName := make(map[string]*mir.Func, len(funcs))
	for _, f := range funcs {
		byName[f.Name] = f
	}
	reachable := make(map[string]bool, len(rootSyms))
	queue := make([]string, 0, len(rootSyms))
	enqueue := func(sym string) {
		if sym == "" || reachable[sym] {
			return
		}
		reachable[sym] = true
		queue = append(queue, sym)
	}
	for _, r := range rootSyms {
		enqueue(r)
	}
	// Preserve any C/Wasm exported symbols automatically.
	for _, f := range funcs {
		if strings.HasSuffix(f.Name, ".init") {
			enqueue(f.Name)
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		fn := byName[cur]
		if fn == nil {
			continue
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpCall || v.Op == mir.OpGoSpawn || v.Op == mir.OpDeferPush || v.Op == mir.OpMakeClosure {
				if v.AuxSym != "" {
					enqueue(v.AuxSym)
				}
			}
		}
	}

	out := make([]*mir.Func, 0, len(funcs))
	for _, f := range funcs {
		if reachable[f.Name] {
			out = append(out, f)
		} else if stats != nil {
			stats.DeadFuncsPruned++
		}
	}
	return out
}
