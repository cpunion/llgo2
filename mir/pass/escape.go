package pass

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// runEscape performs intra-function escape analysis over Flat Arena Go-MIR:
//  1. Tags all allocations whose Go type contains no pointers with FlagNoScan.
//  2. Promotes non-escaping OpHeapAlloc (such as local &T{...} or new(expr)
//     whose address never leaves the function via return, store into escaping
//     memory, or unknown call) to stack OpAlloc, eliminating heap allocation.
func runEscape(fn *mir.Func, types []hir.TypeDesc, stats *Stats) {
	n := len(fn.Values)
	if n == 0 {
		return
	}

	// Tag NoScan on all stack/heap allocations whose Go type has no GC pointers.
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpAlloc && v.Op != mir.OpHeapAlloc {
			continue
		}
		if int(v.Type) < len(types) && v.Type != 0 && !types[v.Type].HasPointers {
			if v.Flags&mir.FlagNoScan == 0 {
				v.Flags |= mir.FlagNoScan
				stats.NoScanTagged++
			}
		}
	}

	// Build use lists over flat arena values.
	uses := make([][]mir.ValueID, n)
	for i := range fn.Values {
		vid := mir.ValueID(i)
		for _, a := range fn.ValueArgs(vid) {
			if int(a) < n {
				uses[a] = append(uses[a], vid)
			}
		}
	}

	// Track values returned directly from any block.
	returned := make([]bool, n)
	for i := range fn.Blocks {
		rv := fn.Blocks[i].RetVal
		if rv != mir.NoValue && int(rv) < n {
			returned[rv] = true
		}
	}

	// Track which OpHeapAlloc values escape.
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpHeapAlloc {
			continue
		}
		// Never promote heap allocations inside loops or already marked escaping (e.g. closure captures).
		if v.Flags&(mir.FlagInLoop|mir.FlagEscapes) != 0 {
			v.Flags |= mir.FlagEscapes
			continue
		}
		if valueEscapes(fn, mir.ValueID(i), uses, returned) {
			v.Flags |= mir.FlagEscapes
			continue
		}
		// Safe to promote to stack OpAlloc!
		v.Op = mir.OpAlloc
		v.Flags &^= mir.FlagEscapes
		v.Flags |= mir.FlagNonNil
		stats.StackPromoted++
	}
}

func valueEscapes(fn *mir.Func, root mir.ValueID, uses [][]mir.ValueID, returned []bool) bool {
	type node struct {
		id     mir.ValueID
		isSlot bool // true if node is a local stack slot holding the tracked pointer
	}
	visitedPtr := make([]bool, len(fn.Values))
	visitedSlot := make([]bool, len(fn.Values))
	stack := []node{{id: root, isSlot: false}}
	visitedPtr[root] = true

	push := func(id mir.ValueID, isSlot bool) {
		if isSlot {
			if !visitedSlot[id] {
				visitedSlot[id] = true
				stack = append(stack, node{id: id, isSlot: true})
			}
		} else {
			if !visitedPtr[id] {
				visitedPtr[id] = true
				stack = append(stack, node{id: id, isSlot: false})
			}
		}
	}

	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !cur.isSlot && returned[cur.id] {
			return true
		}
		for _, u := range uses[cur.id] {
			uv := &fn.Values[u]
			args := fn.ValueArgs(u)
			if cur.isSlot {
				// Any load from a slot holding our pointer yields a copy of the pointer!
				if uv.Op == mir.OpLoad && len(args) >= 1 && args[0] == cur.id {
					push(u, false)
					continue
				}
				// Storing into the slot overwrites it; does not escape our pointer.
				if uv.Op == mir.OpStore && len(args) >= 1 && args[0] == cur.id {
					continue
				}
				// Passing the slot's address anywhere else escapes whatever is stored in it.
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			}

			switch uv.Op {
			case mir.OpLoad, mir.OpNilCheck:
				// Reading contents through the pointer itself or nil-checking does not escape the pointer.
				continue
			case mir.OpStore:
				// Store(dst, val, mem): using cur as dst does NOT escape cur;
				// storing cur as val DOES escape cur unless dst is a known local stack slot.
				if len(args) >= 2 && args[1] == cur.id {
					dst := args[0]
					if int(dst) < len(fn.Values) && fn.Values[dst].Op == mir.OpAlloc {
						push(dst, true)
						continue
					}
					return true
				}
				continue
			case mir.OpFieldAddr:
				// Derived interior pointer: follow its uses transitively.
				push(u, false)
				continue
			case mir.OpPhi:
				if (uv.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				push(u, false)
				continue
			case mir.OpCall, mir.OpForeignCall, mir.OpGoSpawn, mir.OpIfaceInvoke, mir.OpMakeInterface, mir.OpDeferPush,
				mir.OpCallClosure, mir.OpMakeClosure, mir.OpPackTuple, mir.OpSliceAppend, mir.OpMapSet:
				// If cur is ONLY passed as the trailing Mem token, it does not escape!
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			default:
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			}
		}
	}
	return false
}
