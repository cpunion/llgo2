package pass

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// runDevirt rewrites dynamic OpIfaceInvoke calls into direct OpCall when the
// interface receiver is proven to originate from an OpMakeInterface of a known
// concrete type (local devirtualization).
//
// Convention:
//
//	OpMakeInterface: AuxSym = "<pkg>.<ConcreteType>" (or "<pkg>.(*ConcreteType)"), AuxInt = vtableIdx, arg0 = concreteVal
//	OpIfaceInvoke:   AuxSym = "<MethodName>", AuxInt = slotIdx, arg0 = ifaceVal, arg1.. = call args, last = mem
func runDevirt(fn *mir.Func, pkg *hir.Package, stats *Stats) {
	// Map local stack slots storing a single known OpMakeInterface or OpMakeClosure value.
	slotConcrete := make(map[mir.ValueID]mir.ValueID)
	slotMulti := make(map[mir.ValueID]bool)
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

	for i := range fn.Values {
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
		args := fn.ValueArgs(mir.ValueID(i))
		if len(args) < 2 {
			continue
		}
		recv := args[0]
		mkID := resolveMakeInterface(fn, recv, slotConcrete, slotMulti)
		if mkID == mir.NoValue {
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
	case "math/bits.OnesCount64", "math/bits.OnesCount32", "math/bits.OnesCount16", "math/bits.OnesCount8":
		return "llvm.ctpop", true
	case "math/bits.ReverseBytes64", "math/bits.ReverseBytes32", "math/bits.ReverseBytes16":
		return "llvm.bswap", true
	case "math/bits.Reverse64", "math/bits.Reverse32", "math/bits.Reverse16", "math/bits.Reverse8":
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
