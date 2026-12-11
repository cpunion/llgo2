package backend

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/mir"
)

// stripCoroSuffix strips a compiler-synthesized coroutine suffix from name,
// returning the owning Go function's base symbol so coroutine families
// ({F, F$coro, F$rescoro, F$resume, F$alloc, F$spawn, F$gspawn, F$gentry})
// always stay together in the same CGU shard (preserving per-.o PCLN wrapper
// detection and intra-module wrapper/body tail-call attributes).
func stripCoroSuffix(name string) string {
	switch {
	case strings.HasSuffix(name, "$rescoro"):
		return name[:len(name)-8]
	case strings.HasSuffix(name, "$coro"):
		return name[:len(name)-5]
	case strings.HasSuffix(name, "$resume"):
		return name[:len(name)-7]
	case strings.HasSuffix(name, "$alloc"):
		return name[:len(name)-6]
	case strings.HasSuffix(name, "$spawn"):
		return name[:len(name)-6]
	case strings.HasSuffix(name, "$gspawn"):
		return name[:len(name)-7]
	case strings.HasSuffix(name, "$gentry"):
		return name[:len(name)-7]
	default:
		return name
	}
}

// isLinkOnceODRSym matches the synthesized wrapper/generic symbols that
// backend/llvm emits with LinkOnceODRLinkage (eligible for LLVM GlobalDCE if
// unreferenced inside their own compilation unit).
func isLinkOnceODRSym(name string) bool {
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

// ShardUnit partitions a large Low-MIR compilation unit (e.g. reflect,
// math/big, syscall, runtime) into 2-4 balanced codegen units (CGUs) so LLVM
// optimization and code generation execute concurrently across CPU cores on
// cold builds.
//
// Invariants preserved across shards:
//   - Every non-linkonce Go function and package global uses ExternalLinkage.
//   - Shard 0 owns all non-external Globals (and their GC root registrations)
//     and the full VTables table (preserving typelink/method RTTI registrations).
//   - Shards 1..K-1 mark all Globals as IsExternal=true (zero duplicate defs or
//     GC root registrations) and include only VTables entries actually indexed
//     by OpMakeInterface inside that shard.
//   - AvailableExternally inline helpers and LinkOnceODR wrapper/generic funcs
//     ($iface, $tfn, $cl, $bound, [...]) are included in every shard that
//     transitively references them (via MIR values or VTables), so LLVM never
//     GlobalDCEs a linkonce_odr symbol needed by another shard and the linker
//     deduplicates any shared copies.
func ShardUnit(unit *Unit) []*Unit {
	if unit == nil || unit.EntryMain != "" || len(unit.Funcs) < 100 {
		return []*Unit{unit}
	}

	declBySym := make(map[string]*FuncDecl, len(unit.Decls))
	availExtDecl := make(map[string]bool)
	for i := range unit.Decls {
		d := &unit.Decls[i]
		declBySym[d.Sym] = d
		if d.AvailableExternally {
			availExtDecl[d.Sym] = true
		}
	}

	var localFuncs []*mir.Func
	seenLocal := make(map[string]bool, len(unit.Funcs))
	sharedBySym := make(map[string]*mir.Func)      // AvailableExternally or LinkOnceODR
	smallLocalBySym := make(map[string]*mir.Func)  // Small same-package helpers shareable as AvailableExternally across shards
	for _, fn := range unit.Funcs {
		if fn == nil {
			continue
		}
		if availExtDecl[fn.Name] || isLinkOnceODRSym(fn.Name) {
			if _, exists := sharedBySym[fn.Name]; !exists {
				sharedBySym[fn.Name] = fn
			}
			continue
		}
		if seenLocal[fn.Name] {
			continue
		}
		seenLocal[fn.Name] = true
		localFuncs = append(localFuncs, fn)
		if isShardInlineableLocal(fn, declBySym[fn.Name]) {
			smallLocalBySym[fn.Name] = fn
		}
	}

	if len(localFuncs) < 220 {
		return []*Unit{unit}
	}

	numShards := (len(localFuncs) + 179) / 180
	if numShards > 4 {
		numShards = 4
	}
	if maxByCount := len(localFuncs) / 60; numShards > maxByCount {
		numShards = maxByCount
	}
	if numShards < 2 {
		return []*Unit{unit}
	}

	// LPT bin-packing by MIR value count so every shard compiles in balanced time.
	// Group coroutine families ({F, F$coro, F$rescoro, F$resume}) together so
	// per-.o PCLN wrapper detection and backend coro-wrapper attributes always
	// observe the complete family in one object file. Keep package init() pinned
	// to shard 0.
	type funcGroup struct {
		base   string
		funcs  []*mir.Func
		values int
	}
	localBaseSet := make(map[string]bool, len(localFuncs))
	for _, fn := range localFuncs {
		localBaseSet[stripCoroSuffix(fn.Name)] = true
	}
	shardGroupKey := func(name string) string {
		base := stripCoroSuffix(name)
		// Group nested anonymous closures and defer helpers (`F.func1`, `F.func1.2`,
		// `F.defer$1`) into the same CGU shard as their parent function `F` so -O3
		// can inline and optimize them together without ThinLTO.
		cur := base
		for {
			dot := strings.LastIndexByte(cur, '.')
			if dot <= 0 || dot+1 >= len(cur) {
				break
			}
			tail := cur[dot+1:]
			isChild := false
			if strings.HasPrefix(tail, "func") && len(tail) > 4 {
				isChild = true
				for i := 4; i < len(tail); i++ {
					if tail[i] < '0' || tail[i] > '9' {
						isChild = false
						break
					}
				}
			} else if strings.HasPrefix(tail, "defer$") || strings.HasPrefix(tail, "defer_rec$") {
				isChild = true
			} else {
				isChild = true
				for i := 0; i < len(tail); i++ {
					if tail[i] < '0' || tail[i] > '9' {
						isChild = false
						break
					}
				}
			}
			if !isChild {
				break
			}
			parent := cur[:dot]
			if localBaseSet[parent] {
				cur = parent
				continue
			}
			// Handle multi-level nesting (e.g. F.func1.1 where F.func1 exists or F exists).
			cur = parent
		}
		if localBaseSet[cur] {
			return cur
		}
		return base
	}
	groupByBase := make(map[string]*funcGroup, len(localFuncs))
	var groups []*funcGroup
	for _, fn := range localFuncs {
		base := shardGroupKey(fn.Name)
		g := groupByBase[base]
		if g == nil {
			g = &funcGroup{base: base}
			groupByBase[base] = g
			groups = append(groups, g)
		}
		g.funcs = append(g.funcs, fn)
		g.values += len(fn.Values)
	}

	initSym := unit.PkgPath + ".init"
	buckets := make([][]*mir.Func, numShards)
	bucketVals := make([]int, numShards)
	rest := make([]*funcGroup, 0, len(groups))
	for _, g := range groups {
		if g.base == initSym {
			buckets[0] = append(buckets[0], g.funcs...)
			bucketVals[0] += g.values
		} else {
			rest = append(rest, g)
		}
	}
	// Extract receiver type prefix (`pkg.(*Type)` or `pkg.Type`) and direct same-package
	// call affinity between groups so tightly-coupled methods (including $coro methods)
	// land in the same CGU shard and inline at -O2/-O3 without ThinLTO.
	recvKeyOf := func(base string) string {
		if lp := strings.Index(base, ".("); lp >= 0 {
			if rp := strings.IndexByte(base[lp+2:], ')'); rp > 0 {
				return base[:lp+2+rp+1]
			}
		}
		return ""
	}
	symToGroup := make(map[string]*funcGroup, len(localFuncs))
	for _, g := range groups {
		for _, fn := range g.funcs {
			symToGroup[fn.Name] = g
		}
	}
	callAdj := make(map[*funcGroup]map[*funcGroup]int, len(groups))
	addEdge := func(a, b *funcGroup) {
		if a == nil || b == nil || a == b {
			return
		}
		m := callAdj[a]
		if m == nil {
			m = make(map[*funcGroup]int, 4)
			callAdj[a] = m
		}
		m[b]++
		mb := callAdj[b]
		if mb == nil {
			mb = make(map[*funcGroup]int, 4)
			callAdj[b] = mb
		}
		mb[a]++
	}
	for _, g := range groups {
		for _, fn := range g.funcs {
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpCall && v.AuxSym != "" {
					if tgt := symToGroup[v.AuxSym]; tgt != nil {
						addEdge(g, tgt)
					}
				}
			}
		}
	}
	groupBucket := make(map[*funcGroup]int, len(groups))
	recvBucket := make(map[string]int, 32)
	for _, g := range groups {
		if g.base == initSym {
			groupBucket[g] = 0
		}
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if rest[i].values != rest[j].values {
			return rest[i].values > rest[j].values
		}
		return rest[i].base < rest[j].base
	})
	for _, g := range rest {
		minVal := bucketVals[0]
		minIdx := 0
		for b := 1; b < numShards; b++ {
			if bucketVals[b] < minVal {
				minVal = bucketVals[b]
				minIdx = b
			}
		}
		// Allow modest balance slack (~33% + 800 values) to keep strongly connected
		// same-package callers/callees and same-receiver methods together in one shard.
		capVal := minVal + minVal/3 + 800
		rk := recvKeyOf(g.base)
		best := minIdx
		bestScore := -1
		for b := 0; b < numShards; b++ {
			if bucketVals[b] > capVal {
				continue
			}
			score := 0
			for nb, w := range callAdj[g] {
				if nbB, placed := groupBucket[nb]; placed && nbB == b {
					score += w * 4
				}
			}
			if rk != "" {
				if rb, ok := recvBucket[rk]; ok && rb == b {
					score += 3
				}
			}
			if score > bestScore || (score == bestScore && bucketVals[b] < bucketVals[best]) {
				bestScore = score
				best = b
			}
		}
		buckets[best] = append(buckets[best], g.funcs...)
		bucketVals[best] += g.values
		groupBucket[g] = best
		if rk != "" {
			if _, exists := recvBucket[rk]; !exists {
				recvBucket[rk] = best
			}
		}
	}

	// Prebuild external-only global declarations for shards 1..K-1.
	extGlobals := make([]GlobalDecl, len(unit.Globals))
	for i, g := range unit.Globals {
		g.IsExternal = true
		g.CoalesceLink = false
		g.InitBytes = nil
		g.InitRelocs = nil
		extGlobals[i] = g
	}

	shards := make([]*Unit, numShards)
	for s := 0; s < numShards; s++ {
		owned := make(map[string]bool, len(buckets[s]))
		for _, fn := range buckets[s] {
			owned[fn.Name] = true
		}

		includedShared := make(map[string]bool)
		includedAvailLocal := make(map[string]bool)
		var sharedWork []*mir.Func
		var availLocalWork []*mir.Func
		usedVT := make(map[int]bool)

		addShared := func(sym string) {
			if sym == "" || includedShared[sym] {
				return
			}
			if sf := sharedBySym[sym]; sf != nil {
				includedShared[sym] = true
				sharedWork = append(sharedWork, sf)
			}
		}
		addAvailLocal := func(sym string) {
			if sym == "" || owned[sym] || includedShared[sym] || includedAvailLocal[sym] {
				return
			}
			if lf := smallLocalBySym[sym]; lf != nil {
				includedAvailLocal[sym] = true
				availLocalWork = append(availLocalWork, lf)
			}
		}
		scanFunc := func(fn *mir.Func, allowLocalClone bool) {
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpMakeInterface && v.AuxInt >= 0 {
					usedVT[int(v.AuxInt)] = true
				}
				if v.AuxSym != "" {
					addShared(v.AuxSym)
					if allowLocalClone && v.Op == mir.OpCall {
						addAvailLocal(v.AuxSym)
					}
				}
			}
		}
		scanVT := func(vt VTableDecl) {
			for _, m := range vt.Methods {
				addShared(m)
			}
			for _, m := range vt.AllMethodSyms {
				addShared(m)
			}
			for _, m := range vt.AllMethodDirectSyms {
				addShared(m)
			}
		}

		for _, fn := range buckets[s] {
			scanFunc(fn, true)
		}

		var shardGlobals []GlobalDecl
		var shardVTables []VTableDecl
		if s == 0 {
			shardGlobals = unit.Globals
			shardVTables = unit.VTables
			for _, vt := range unit.VTables {
				scanVT(vt)
			}
		} else {
			shardGlobals = extGlobals
		}

		// Transitive closure: scan newly added shared funcs, cloned small local
		// helpers (up to 1 hop of local helpers so shard size stays bounded), and VTables.
		scannedVTs := make(map[int]bool)
		if s == 0 {
			for vi := range unit.VTables {
				scannedVTs[vi] = true
			}
		}
		head := 0
		availHead := 0
		availSeedEnd := len(availLocalWork)
		for {
			progressed := false
			if s > 0 {
				for vi := range usedVT {
					if !scannedVTs[vi] && vi >= 0 && vi < len(unit.VTables) {
						scannedVTs[vi] = true
						scanVT(unit.VTables[vi])
						progressed = true
					}
				}
			}
			for head < len(sharedWork) {
				scanFunc(sharedWork[head], true)
				head++
				progressed = true
			}
			for availHead < len(availLocalWork) {
				// Allow direct callees of primary shard functions to pull 1 more hop of
				// tiny local helpers (e.g. heapObject -> heapSlot), then stop expanding.
				scanFunc(availLocalWork[availHead], availHead < availSeedEnd)
				availHead++
				progressed = true
			}
			if !progressed {
				break
			}
		}
		if s > 0 && len(usedVT) > 0 && len(unit.VTables) > 0 {
			shardVTables = make([]VTableDecl, len(unit.VTables))
			for vi := range usedVT {
				if vi >= 0 && vi < len(unit.VTables) {
					shardVTables[vi] = unit.VTables[vi]
				}
			}
		}

		shardFuncs := make([]*mir.Func, 0, len(buckets[s])+len(sharedWork)+len(availLocalWork))
		shardFuncs = append(shardFuncs, buckets[s]...)
		shardFuncs = append(shardFuncs, sharedWork...)
		shardFuncs = append(shardFuncs, availLocalWork...)

		shardDecls := make([]FuncDecl, len(unit.Decls))
		for i, d := range unit.Decls {
			if d.AvailableExternally {
				if !includedShared[d.Sym] {
					d.AvailableExternally = false
					d.IsExternal = true
				}
			} else if isLinkOnceODRSym(d.Sym) {
				if !includedShared[d.Sym] {
					d.IsExternal = true
				}
			} else if !d.IsExternal && !owned[d.Sym] {
				if includedAvailLocal[d.Sym] {
					d.AvailableExternally = true
					d.IsExternal = false
				} else {
					d.IsExternal = true
				}
			}
			shardDecls[i] = d
		}

		shards[s] = &Unit{
			PkgPath: unit.PkgPath,
			Target:  unit.Target,
			Types:   unit.Types,
			Strings: unit.Strings,
			Files:   unit.Files,
			TypeGC:  unit.TypeGC,
			Globals: shardGlobals,
			Decls:   shardDecls,
			VTables: shardVTables,
			Funcs:   shardFuncs,
		}
	}
	return shards
}

// isShardInlineableLocal reports whether a package-local MIR function is small
// and self-contained enough to be cloned into sibling CGU shards with
// AvailableExternallyLinkage so -O1/-O2/-O3 preserve intra-package inlining
// (e.g. Store.heapSlot, heapLayout.payloadSize) without requiring ThinLTO.
func isShardInlineableLocal(fn *mir.Func, decl *FuncDecl) bool {
	if fn == nil || fn.NoInline || fn.IsCoro || len(fn.Values) == 0 || len(fn.Values) > 360 {
		return false
	}
	if strings.HasSuffix(fn.Name, "$coro") || strings.HasSuffix(fn.Name, "$rescoro") ||
		strings.HasSuffix(fn.Name, "$resume") || strings.HasSuffix(fn.Name, "$spawn") ||
		strings.HasSuffix(fn.Name, "$gspawn") || strings.HasSuffix(fn.Name, "$gentry") ||
		strings.HasSuffix(fn.Name, ".init") {
		return false
	}
	if decl != nil && (decl.NoInline || decl.IsCoro || decl.IsCoroResume || decl.IsCoroCold || decl.VariadicC) {
		return false
	}
	for i := range fn.Values {
		v := &fn.Values[i]
		switch v.Op {
		case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover, mir.OpGoSpawn,
			mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect, mir.OpCoroSuspend,
			mir.OpMakeClosure:
			return false
		case mir.OpForeignCall:
			if (v.Flags & mir.FlagNonBlocking) == 0 {
				return false
			}
		}
	}
	return true
}
