package pass

import (
	"sort"

	"github.com/xgo-dev/llgo2/mir"
)

// HoistImmutableEnvLoads hoists loads of provably read-only closure `.env`
// fields that execute inside loops or multiple times into block 0 right after
// `OpParam(0) ".env"`. Because every Go closure `.env` is freshly allocated
// and non-nil at entry, hoisting immutable field reads:
//  1. Eliminates repeated `.env` field loads across hot loop iterations.
//  2. Prevents downstream GC shadow lowering from spilling captured pointer
//     cells on every loop iteration (the hoisted value lives once in block 0).
//  3. Runs after coroutine lowering (skipping IsCoro/IsCoroResume functions)
//     so resumable `$rescoro` entry-block splitting never violates SSA dominance.
func HoistImmutableEnvLoads(fn *mir.Func) {
	if fn == nil || fn.IsCoro || fn.IsCoroResume || len(fn.Blocks) == 0 || len(fn.Values) < 4 {
		return
	}
	nv := len(fn.Values)
	envParamID := mir.NoValue
	initMemID := mir.NoValue
	for _, vid := range fn.Blocks[0].Values {
		v := &fn.Values[vid]
		if v.Op == mir.OpInitMem && initMemID == mir.NoValue {
			initMemID = vid
		} else if v.Op == mir.OpParam && v.AuxInt == 0 && v.AuxSym == ".env" {
			envParamID = vid
		}
	}
	if envParamID == mir.NoValue || initMemID == mir.NoValue {
		return
	}

	// Find optional block-0 local copy slot holding .env (`envSlot = alloc; store envSlot, .env`).
	slotStores := make(map[mir.ValueID]int)
	slotVal := make(map[mir.ValueID]mir.ValueID)
	slotBlk0 := make(map[mir.ValueID]bool)
	slotEscapes := make(map[mir.ValueID]bool)
	for i := range fn.Values {
		v := &fn.Values[i]
		args := fn.ValueArgs(mir.ValueID(i))
		if v.Op == mir.OpStore && len(args) >= 2 {
			dst := args[0]
			if int(dst) < nv && fn.Values[dst].Op == mir.OpAlloc {
				slotStores[dst]++
				slotVal[dst] = args[1]
				if v.Block == 0 {
					slotBlk0[dst] = true
				}
			}
			// Check if any slot escapes as the stored value.
			if int(args[1]) < nv && fn.Values[args[1]].Op == mir.OpAlloc {
				slotEscapes[args[1]] = true
			}
			continue
		}
		if v.Op == mir.OpLoad && len(args) >= 1 {
			continue
		}
		scan := args
		if v.Op.RequiresMem() && len(scan) > 0 {
			scan = scan[:len(scan)-1]
		}
		for _, a := range scan {
			if int(a) < nv && fn.Values[a].Op == mir.OpAlloc {
				slotEscapes[a] = true
			}
		}
	}
	envSlot := mir.NoValue
	for slot, cnt := range slotStores {
		if cnt == 1 && !slotEscapes[slot] && slotBlk0[slot] && slotVal[slot] == envParamID {
			envSlot = slot
			break
		}
	}

	isEnvVal := make([]bool, nv)
	isEnvVal[envParamID] = true
	if envSlot != mir.NoValue {
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpLoad {
				a := fn.ValueArgs(mir.ValueID(i))
				if len(a) >= 1 && a[0] == envSlot {
					isEnvVal[i] = true
				}
			}
		}
	}
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpNilCheck {
			a := fn.ValueArgs(mir.ValueID(i))
			if len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
				isEnvVal[i] = true
			}
		}
	}

	// Ensure .env itself never escapes, and collect all OpFieldAddr(isEnvVal, fidx).
	envFieldIdx := make(map[mir.ValueID]int64)
	for i := range fn.Values {
		v := &fn.Values[i]
		a := fn.ValueArgs(mir.ValueID(i))
		if v.Op == mir.OpFieldAddr && len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
			if v.AuxInt >= 1 {
				envFieldIdx[mir.ValueID(i)] = v.AuxInt
			}
			continue
		}
		if v.Op == mir.OpNilCheck && len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
			continue
		}
		if v.Op == mir.OpStore && len(a) >= 2 && envSlot != mir.NoValue && a[0] == envSlot && a[1] == envParamID {
			continue
		}
		scan := a
		if v.Op.RequiresMem() && len(scan) > 0 {
			scan = scan[:len(scan)-1]
		}
		for _, arg := range scan {
			if int(arg) < nv && isEnvVal[arg] {
				return
			}
		}
	}
	if len(envFieldIdx) == 0 {
		return
	}

	// Determine which .env fields are strictly read-only (every use of OpFieldAddr
	// is a non-volatile OpLoad with consistent TypeID).
	badField := make(map[int64]bool)
	type fieldLoadInfo struct {
		faTyp    mir.Value
		ldTyp    mir.Value
		loads    []mir.ValueID
		inNonBB0 bool
	}
	fields := make(map[int64]*fieldLoadInfo)
	for i := range fn.Values {
		vid := mir.ValueID(i)
		v := &fn.Values[i]
		a := fn.ValueArgs(vid)
		if v.Op == mir.OpLoad && len(a) >= 1 {
			if fidx, ok := envFieldIdx[a[0]]; ok {
				if (v.Flags & mir.FlagVolatile) != 0 {
					badField[fidx] = true
					continue
				}
				info := fields[fidx]
				if info == nil {
					info = &fieldLoadInfo{faTyp: fn.Values[a[0]], ldTyp: *v}
					fields[fidx] = info
				} else if info.ldTyp.Type != v.Type || info.faTyp.Type != fn.Values[a[0]].Type {
					badField[fidx] = true
					continue
				}
				info.loads = append(info.loads, vid)
				if v.Block != 0 {
					info.inNonBB0 = true
				}
				continue
			}
		}
		scan := a
		if v.Op.RequiresMem() && len(scan) > 0 {
			scan = scan[:len(scan)-1]
		}
		for _, arg := range scan {
			if fidx, ok := envFieldIdx[arg]; ok {
				badField[fidx] = true
			}
		}
	}

	// Mark blocks inside natural loops so we hoist single-load fields only when
	// inside a loop (or when loaded >= 2 times across the function).
	inLoop := computeNaturalLoopBlocks(fn)
	var hoistOrder []int64
	for fidx, info := range fields {
		if badField[fidx] || len(info.loads) == 0 {
			continue
		}
		shouldHoist := len(info.loads) >= 2
		if !shouldHoist && info.inNonBB0 {
			for _, lvid := range info.loads {
				bi := int(fn.Values[lvid].Block)
				if bi >= 0 && bi < len(inLoop) && inLoop[bi] {
					shouldHoist = true
					break
				}
			}
		}
		if shouldHoist {
			hoistOrder = append(hoistOrder, fidx)
		}
	}
	if len(hoistOrder) == 0 {
		return
	}
	sort.Slice(hoistOrder, func(i, j int) bool { return hoistOrder[i] < hoistOrder[j] })

	// Emit hoisted (OpFieldAddr + OpLoad) pairs at the top of block 0 right after
	// both initMemID and envParamID, and replace all redundant loads.
	insertPos := 0
	for idx, vid := range fn.Blocks[0].Values {
		if vid == initMemID || vid == envParamID {
			if idx+1 > insertPos {
				insertPos = idx + 1
			}
		}
	}
	repl := make(map[mir.ValueID]mir.ValueID, len(hoistOrder)*2)
	hoisted := make([]mir.ValueID, 0, len(hoistOrder)*2)
	for _, fidx := range hoistOrder {
		info := fields[fidx]
		faID := mir.ValueID(len(fn.Values))
		faArgOff := uint32(len(fn.Args))
		fn.Args = append(fn.Args, envParamID)
		fn.Values = append(fn.Values, mir.Value{
			ID:     faID,
			Block:  0,
			Op:     mir.OpFieldAddr,
			Type:   info.faTyp.Type,
			AuxInt: fidx,
			ArgOff: faArgOff,
			ArgLen: 1,
			Flags:  mir.FlagNonNil,
			Line:   info.faTyp.Line,
		})
		ldID := mir.ValueID(len(fn.Values))
		ldArgOff := uint32(len(fn.Args))
		fn.Args = append(fn.Args, faID, initMemID)
		fn.Values = append(fn.Values, mir.Value{
			ID:     ldID,
			Block:  0,
			Op:     mir.OpLoad,
			Type:   info.ldTyp.Type,
			ArgOff: ldArgOff,
			ArgLen: 2,
			Line:   info.ldTyp.Line,
		})
		hoisted = append(hoisted, faID, ldID)
		for _, oldLd := range info.loads {
			repl[oldLd] = ldID
		}
	}

	// Splice hoisted instructions into block 0.
	b0v := fn.Blocks[0].Values
	nb0 := make([]mir.ValueID, 0, len(b0v)+len(hoisted))
	nb0 = append(nb0, b0v[:insertPos]...)
	nb0 = append(nb0, hoisted...)
	nb0 = append(nb0, b0v[insertPos:]...)
	fn.Blocks[0].Values = nb0

	// Rewrite all value args, block Conds/RetVals, and remove replaced loads.
	for i := range fn.Args {
		if nw, ok := repl[fn.Args[i]]; ok {
			fn.Args[i] = nw
		}
	}
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if nw, ok := repl[b.Cond]; ok {
			b.Cond = nw
		}
		if nw, ok := repl[b.RetVal]; ok {
			b.RetVal = nw
		}
		dst := b.Values[:0]
		for _, vid := range b.Values {
			if _, removed := repl[vid]; removed {
				continue
			}
			dst = append(dst, vid)
		}
		b.Values = dst
	}
}

// computeNaturalLoopBlocks marks blocks belonging to any natural loop in fn
// using simple DFS back-edge detection + reverse reachability from latches.
func computeNaturalLoopBlocks(fn *mir.Func) []bool {
	nb := len(fn.Blocks)
	inLoop := make([]bool, nb)
	if nb <= 1 {
		return inLoop
	}
	// Compute RPO + immediate dominators (Cooper-Harvey-Kennedy).
	vis := make([]bool, nb)
	post := make([]int, 0, nb)
	var dfs func(bi int)
	dfs = func(bi int) {
		vis[bi] = true
		for _, s := range fn.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < nb && !vis[si] {
				dfs(si)
			}
		}
		post = append(post, bi)
	}
	dfs(0)
	rpo := make([]int, len(post))
	rpoNum := make([]int, nb)
	for i := range rpoNum {
		rpoNum[i] = -1
	}
	for i, bi := range post {
		ri := len(post) - 1 - i
		rpo[ri] = bi
		rpoNum[bi] = ri
	}
	idom := make([]int, nb)
	for i := range idom {
		idom[i] = -1
	}
	idom[0] = 0
	intersect := func(a, b int) int {
		for a != b {
			for rpoNum[a] > rpoNum[b] {
				a = idom[a]
			}
			for rpoNum[b] > rpoNum[a] {
				b = idom[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for _, bi := range rpo {
			if bi == 0 {
				continue
			}
			newIdom := -1
			for _, p := range fn.Blocks[bi].Preds {
				pi := int(p)
				if pi >= 0 && pi < nb && idom[pi] != -1 {
					if newIdom == -1 {
						newIdom = pi
					} else {
						newIdom = intersect(pi, newIdom)
					}
				}
			}
			if newIdom != -1 && idom[bi] != newIdom {
				idom[bi] = newIdom
				changed = true
			}
		}
	}
	dom := func(a, b int) bool {
		for cur := b; cur >= 0; cur = idom[cur] {
			if cur == a {
				return true
			}
			if cur == 0 {
				break
			}
		}
		return false
	}
	for _, bi := range rpo {
		for _, s := range fn.Blocks[bi].Succs {
			hdr := int(s)
			if hdr >= 0 && hdr < nb && dom(hdr, bi) {
				inLoop[hdr] = true
				if !inLoop[bi] {
					inLoop[bi] = true
					wl := []int{bi}
					for len(wl) > 0 {
						cur := wl[len(wl)-1]
						wl = wl[:len(wl)-1]
						for _, p := range fn.Blocks[cur].Preds {
							pi := int(p)
							if pi >= 0 && pi < nb && !inLoop[pi] && dom(hdr, pi) {
								inLoop[pi] = true
								wl = append(wl, pi)
							}
						}
					}
				}
			}
		}
	}
	return inLoop
}

// DevirtCapturedClosures performs a sound unit-level analysis across all
// functions in a package: when a closure function `C` (with `.env` parameter)
// is only constructed via `OpMakeClosure` inside the unit, and EVERY
// construction initializes immutable `.env` field `k` to the exact same
// stateless function `F` (`OpMakeClosure(F, nil)` where `F` has no `.env`
// parameter), all `OpCallClosure` invocations of `load(.env.k)` inside `C`
// are rewritten to direct `OpCall F`.
//
// Running this before coroutine analysis and backend lowering lifts BOTH LLVM
// and Kova (eliminating indirect calls AND preventing spurious coroutine
// infection for closures that capture local helper functions such as `evalA`).
func DevirtCapturedClosures(funcs []*mir.Func, stats *Stats) int {
	if len(funcs) < 2 {
		return 0
	}
	byName := make(map[string]*mir.Func, len(funcs))
	hasEnv := make(map[string]bool, len(funcs))
	paramCount := make(map[string]int, len(funcs))
	for _, fn := range funcs {
		if fn == nil || fn.Name == "" || len(fn.Blocks) == 0 {
			continue
		}
		byName[fn.Name] = fn
		maxP := -1
		for _, vid := range fn.Blocks[0].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpParam {
				if v.AuxInt == 0 && v.AuxSym == ".env" {
					hasEnv[fn.Name] = true
				}
				if int(v.AuxInt) > maxP {
					maxP = int(v.AuxInt)
				}
			}
		}
		paramCount[fn.Name] = maxP + 1
	}

	type fieldKey struct {
		child string
		fidx  int64
	}
	// Track candidate stateless target per (childClosure, envFieldIdx).
	candTarget := make(map[fieldKey]string)
	poisonField := make(map[fieldKey]bool)
	poisonChild := make(map[string]bool)
	seenChild := make(map[string]bool)

	for _, fn := range funcs {
		if fn == nil || len(fn.Values) == 0 {
			continue
		}
		nv := len(fn.Values)

		// Map single-store local slots holding a stateless OpMakeClosure(target, nil),
		// ignoring a block-0 zero-init OpConstNil store that is overwritten in block 0
		// before any load of that slot (standard mir/builder local-var prologue).
		slotStateless := make(map[mir.ValueID]string)
		slotMulti := make(map[mir.ValueID]bool)
		slotRealStoreBB0 := make(map[mir.ValueID]bool)
		slotLoadedBeforeReal := make(map[mir.ValueID]bool)
		if len(fn.Blocks) > 0 {
			for _, vid := range fn.Blocks[0].Values {
				v := &fn.Values[vid]
				a := fn.ValueArgs(vid)
				if v.Op == mir.OpLoad && len(a) >= 1 && !slotRealStoreBB0[a[0]] {
					slotLoadedBeforeReal[a[0]] = true
				} else if v.Op == mir.OpStore && len(a) >= 2 && int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpAlloc {
					if int(a[1]) < nv && fn.Values[a[1]].Op != mir.OpConstNil {
						slotRealStoreBB0[a[0]] = true
					}
				}
			}
		}
		// Map envPtr -> (fidx -> stored ValueID) and detect unexpected writes/escapes.
		envFieldVal := make(map[mir.ValueID]map[int64]mir.ValueID)
		envBad := make(map[mir.ValueID]bool)
		faToEnv := make(map[mir.ValueID]struct {
			env  mir.ValueID
			fidx int64
		})

		isKnownMake := func(id mir.ValueID) (string, bool) {
			if int(id) >= nv {
				return "", false
			}
			v := &fn.Values[id]
			if v.Op != mir.OpMakeClosure || v.AuxSym == "" {
				return "", false
			}
			tf := byName[v.AuxSym]
			if tf == nil || tf.IsCoro || tf.IsCoroResume {
				return "", false
			}
			return v.AuxSym, true
		}

		for i := range fn.Values {
			vid := mir.ValueID(i)
			v := &fn.Values[i]
			a := fn.ValueArgs(vid)
			switch v.Op {
			case mir.OpCall, mir.OpGoSpawn, mir.OpDeferPush, mir.OpGlobalAddr:
				if v.AuxSym != "" && hasEnv[v.AuxSym] {
					poisonChild[v.AuxSym] = true
				}
			case mir.OpFieldAddr:
				if len(a) >= 1 && int(a[0]) < nv {
					base := fn.Values[a[0]]
					if (base.Op == mir.OpHeapAlloc || base.Op == mir.OpAlloc) && base.AuxSym == ".env" {
						faToEnv[vid] = struct {
							env  mir.ValueID
							fidx int64
						}{env: a[0], fidx: v.AuxInt}
					}
				}
			case mir.OpStore:
				if len(a) >= 2 {
					dst, val := a[0], a[1]
					if int(dst) < nv && fn.Values[dst].Op == mir.OpAlloc {
						if int(val) < nv && fn.Values[val].Op == mir.OpConstNil && v.Block == 0 && slotRealStoreBB0[dst] && !slotLoadedBeforeReal[dst] {
							// Dead block-0 zero-init overwritten before first load.
						} else if sym, ok := isKnownMake(val); ok {
							if prev, exists := slotStateless[dst]; exists && prev != sym {
								slotMulti[dst] = true
							} else {
								slotStateless[dst] = sym
							}
						} else {
							slotMulti[dst] = true
						}
					}
					if fe, ok := faToEnv[dst]; ok {
						m := envFieldVal[fe.env]
						if m == nil {
							m = make(map[int64]mir.ValueID)
							envFieldVal[fe.env] = m
						}
						if _, dup := m[fe.fidx]; dup {
							envBad[fe.env] = true
						} else {
							m[fe.fidx] = val
						}
					}
				}
			}
		}

		// Ensure no envPtr escapes to anything other than OpFieldAddr + single OpMakeClosure.
		envMakeCount := make(map[mir.ValueID]int)
		for i := range fn.Values {
			vid := mir.ValueID(i)
			v := &fn.Values[i]
			a := fn.ValueArgs(vid)
			if v.Op == mir.OpMakeClosure && len(a) >= 1 {
				envMakeCount[a[0]]++
				continue
			}
			if v.Op == mir.OpFieldAddr || v.Op == mir.OpNilCheck {
				continue
			}
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			scan := a
			if v.Op.RequiresMem() && len(scan) > 0 {
				scan = scan[:len(scan)-1]
			}
			for _, arg := range scan {
				if int(arg) < nv {
					av := &fn.Values[arg]
					if (av.Op == mir.OpHeapAlloc || av.Op == mir.OpAlloc) && av.AuxSym == ".env" {
						envBad[arg] = true
					}
				}
			}
		}

		resolveStateless := func(val mir.ValueID) (string, bool) {
			if sym, ok := isKnownMake(val); ok {
				return sym, true
			}
			if int(val) < nv && fn.Values[val].Op == mir.OpLoad {
				la := fn.ValueArgs(val)
				if len(la) >= 1 && !slotMulti[la[0]] {
					if sym, ok := slotStateless[la[0]]; ok {
						return sym, true
					}
				}
			}
			return "", false
		}

		for i := range fn.Values {
			vid := mir.ValueID(i)
			v := &fn.Values[i]
			if v.Op != mir.OpMakeClosure || v.AuxSym == "" || !hasEnv[v.AuxSym] {
				continue
			}
			childSym := v.AuxSym
			a := fn.ValueArgs(vid)
			if len(a) < 1 || int(a[0]) >= nv {
				poisonChild[childSym] = true
				continue
			}
			envPtr := a[0]
			ev := &fn.Values[envPtr]
			if !((ev.Op == mir.OpHeapAlloc || ev.Op == mir.OpAlloc) && ev.AuxSym == ".env") ||
				envBad[envPtr] || envMakeCount[envPtr] != 1 {
				poisonChild[childSym] = true
				continue
			}
			fmap := envFieldVal[envPtr]
			if !seenChild[childSym] {
				seenChild[childSym] = true
				for fidx, val := range fmap {
					fk := fieldKey{child: childSym, fidx: fidx}
					if target, ok := resolveStateless(val); ok {
						candTarget[fk] = target
					} else {
						poisonField[fk] = true
					}
				}
			} else {
				// Intersect with existing candidates for childSym.
				for fk, prev := range candTarget {
					if fk.child != childSym {
						continue
					}
					val, ok := fmap[fk.fidx]
					if !ok {
						poisonField[fk] = true
						continue
					}
					if target, ok2 := resolveStateless(val); !ok2 || target != prev {
						poisonField[fk] = true
					}
				}
			}
		}
	}

	// Group surviving provably constant stateless closure fields per child closure.
	byChild := make(map[string]map[int64]string)
	for fk, target := range candTarget {
		if poisonChild[fk.child] || poisonField[fk] {
			continue
		}
		m := byChild[fk.child]
		if m == nil {
			m = make(map[int64]string)
			byChild[fk.child] = m
		}
		m[fk.fidx] = target
	}
	if len(byChild) == 0 {
		return 0
	}

	devirtCount := 0
	for childSym, fTargets := range byChild {
		fn := byName[childSym]
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		nv := len(fn.Values)
		envParamID := mir.NoValue
		for _, vid := range fn.Blocks[0].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpParam && v.AuxInt == 0 && v.AuxSym == ".env" {
				envParamID = vid
				break
			}
		}
		if envParamID == mir.NoValue {
			continue
		}
		// Identify read-only .env field loads inside childSym (same soundness check as hoistImmutableEnvLoads).
		envSlot := mir.NoValue
		slotStores := make(map[mir.ValueID]int)
		slotVal := make(map[mir.ValueID]mir.ValueID)
		slotEsc := make(map[mir.ValueID]bool)
		for i := range fn.Values {
			v := &fn.Values[i]
			a := fn.ValueArgs(mir.ValueID(i))
			if v.Op == mir.OpStore && len(a) >= 2 {
				if int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpAlloc {
					slotStores[a[0]]++
					slotVal[a[0]] = a[1]
				}
				if int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpAlloc {
					slotEsc[a[1]] = true
				}
				continue
			}
			if v.Op == mir.OpLoad {
				continue
			}
			scan := a
			if v.Op.RequiresMem() && len(scan) > 0 {
				scan = scan[:len(scan)-1]
			}
			for _, arg := range scan {
				if int(arg) < nv && fn.Values[arg].Op == mir.OpAlloc {
					slotEsc[arg] = true
				}
			}
		}
		for s, cnt := range slotStores {
			if cnt == 1 && !slotEsc[s] && slotVal[s] == envParamID {
				envSlot = s
				break
			}
		}
		isEnvVal := make([]bool, nv)
		isEnvVal[envParamID] = true
		if envSlot != mir.NoValue {
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpLoad {
					a := fn.ValueArgs(mir.ValueID(i))
					if len(a) >= 1 && a[0] == envSlot {
						isEnvVal[i] = true
					}
				}
			}
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpNilCheck {
				a := fn.ValueArgs(mir.ValueID(i))
				if len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
					isEnvVal[i] = true
				}
			}
		}
		envEscapes := false
		envFieldIdx := make(map[mir.ValueID]int64)
		for i := range fn.Values {
			v := &fn.Values[i]
			a := fn.ValueArgs(mir.ValueID(i))
			if v.Op == mir.OpFieldAddr && len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
				envFieldIdx[mir.ValueID(i)] = v.AuxInt
				continue
			}
			if v.Op == mir.OpNilCheck && len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
				continue
			}
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			if v.Op == mir.OpStore && len(a) >= 2 && envSlot != mir.NoValue && a[0] == envSlot && a[1] == envParamID {
				continue
			}
			scan := a
			if v.Op.RequiresMem() && len(scan) > 0 {
				scan = scan[:len(scan)-1]
			}
			for _, arg := range scan {
				if int(arg) < nv && isEnvVal[arg] {
					envEscapes = true
					break
				}
			}
			if envEscapes {
				break
			}
		}
		if envEscapes {
			continue
		}
		badField := make(map[int64]bool)
		loadField := make(map[mir.ValueID]int64)
		for i := range fn.Values {
			vid := mir.ValueID(i)
			v := &fn.Values[i]
			a := fn.ValueArgs(vid)
			if v.Op == mir.OpLoad && len(a) >= 1 {
				if fidx, ok := envFieldIdx[a[0]]; ok {
					loadField[vid] = fidx
					continue
				}
			}
			scan := a
			if v.Op.RequiresMem() && len(scan) > 0 {
				scan = scan[:len(scan)-1]
			}
			for _, arg := range scan {
				if fidx, ok := envFieldIdx[arg]; ok {
					badField[fidx] = true
				}
			}
		}

		// Devirtualize OpCallClosure(loadField[fv] == fidx, args..., mem):
		// - If targetSym has no .env parameter, rewrite directly to OpCall(targetSym, args..., mem).
		// - If targetSym has .env parameter (standard Go anonymous closure ABI), stamp
		//   v.AuxSym = targetSym and FlagNonNil so both LLVM and Kova's small inliner
		//   inline/devirtualize it directly without indirect dispatch or nil checks.
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpCallClosure {
				continue
			}
			a := fn.ValueArgs(mir.ValueID(i))
			if len(a) < 2 {
				continue
			}
			fidx, ok := loadField[a[0]]
			if !ok || badField[fidx] {
				continue
			}
			targetSym := fTargets[fidx]
			if targetSym == "" {
				continue
			}
			if !hasEnv[targetSym] {
				nCallArgs := len(a) - 2 // drop fv (a[0]) and trailing mem
				if nCallArgs != paramCount[targetSym] {
					continue
				}
				v.Op = mir.OpCall
				v.AuxSym = targetSym
				v.AuxInt = 0
				v.ArgOff++
				v.ArgLen--
			} else {
				nDataArgs := len(a) - 1 // [fv (.env), userArgs...]
				if nDataArgs != paramCount[targetSym] {
					continue
				}
				v.AuxSym = targetSym
				v.Flags |= mir.FlagNonNil
			}
			devirtCount++
			if stats != nil {
				stats.Devirtualized++
			}
		}
	}
	return devirtCount
}
