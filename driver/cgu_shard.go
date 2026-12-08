package driver

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/mir"
)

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
		strings.HasSuffix(base, "$tfn") ||
		strings.HasSuffix(base, "$cl") ||
		strings.HasSuffix(base, "$gspawn") ||
		strings.HasSuffix(base, "$gentry") ||
		strings.Contains(base, "$bound") ||
		strings.Contains(base, "[")
}

// shardBackendUnit partitions a large Low-MIR compilation unit (e.g. reflect,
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
func shardBackendUnit(unit *backend.Unit) []*backend.Unit {
	if unit == nil || unit.EntryMain != "" || len(unit.Funcs) < 100 {
		return []*backend.Unit{unit}
	}

	availExtDecl := make(map[string]bool)
	for _, d := range unit.Decls {
		if d.AvailableExternally {
			availExtDecl[d.Sym] = true
		}
	}

	var localFuncs []*mir.Func
	seenLocal := make(map[string]bool, len(unit.Funcs))
	sharedBySym := make(map[string]*mir.Func) // AvailableExternally or LinkOnceODR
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
	}

	if len(localFuncs) < 220 {
		return []*backend.Unit{unit}
	}

	numShards := (len(localFuncs) + 179) / 180
	if numShards > 4 {
		numShards = 4
	}
	if maxByCount := len(localFuncs) / 60; numShards > maxByCount {
		numShards = maxByCount
	}
	if numShards < 2 {
		return []*backend.Unit{unit}
	}

	// LPT bin-packing by MIR value count so every shard compiles in balanced time.
	// Keep package init() pinned to shard 0.
	initSym := unit.PkgPath + ".init"
	buckets := make([][]*mir.Func, numShards)
	bucketVals := make([]int, numShards)
	rest := make([]*mir.Func, 0, len(localFuncs))
	for _, fn := range localFuncs {
		if fn.Name == initSym {
			buckets[0] = append(buckets[0], fn)
			bucketVals[0] += len(fn.Values)
		} else {
			rest = append(rest, fn)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if len(rest[i].Values) != len(rest[j].Values) {
			return len(rest[i].Values) > len(rest[j].Values)
		}
		return rest[i].Name < rest[j].Name
	})
	for _, fn := range rest {
		best := 0
		for b := 1; b < numShards; b++ {
			if bucketVals[b] < bucketVals[best] {
				best = b
			}
		}
		buckets[best] = append(buckets[best], fn)
		bucketVals[best] += len(fn.Values)
	}

	// Prebuild external-only global declarations for shards 1..K-1.
	extGlobals := make([]backend.GlobalDecl, len(unit.Globals))
	for i, g := range unit.Globals {
		g.IsExternal = true
		g.InitBytes = nil
		g.InitRelocs = nil
		extGlobals[i] = g
	}

	shards := make([]*backend.Unit, numShards)
	for s := 0; s < numShards; s++ {
		owned := make(map[string]bool, len(buckets[s]))
		for _, fn := range buckets[s] {
			owned[fn.Name] = true
		}

		includedShared := make(map[string]bool)
		var sharedWork []*mir.Func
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
		scanFunc := func(fn *mir.Func) {
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpMakeInterface && v.AuxInt >= 0 {
					usedVT[int(v.AuxInt)] = true
				}
				if v.AuxSym != "" {
					addShared(v.AuxSym)
				}
			}
		}
		scanVT := func(vt backend.VTableDecl) {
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
			scanFunc(fn)
		}

		var shardGlobals []backend.GlobalDecl
		var shardVTables []backend.VTableDecl
		if s == 0 {
			shardGlobals = unit.Globals
			shardVTables = unit.VTables
			for _, vt := range unit.VTables {
				scanVT(vt)
			}
		} else {
			shardGlobals = extGlobals
		}

		// Transitive closure: scan newly added shared funcs and any VTables they touch.
		scannedVTs := make(map[int]bool)
		if s == 0 {
			for vi := range unit.VTables {
				scannedVTs[vi] = true
			}
		}
		head := 0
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
				scanFunc(sharedWork[head])
				head++
				progressed = true
			}
			if !progressed {
				break
			}
		}
		if s > 0 && len(usedVT) > 0 && len(unit.VTables) > 0 {
			shardVTables = make([]backend.VTableDecl, len(unit.VTables))
			for vi := range usedVT {
				if vi >= 0 && vi < len(unit.VTables) {
					shardVTables[vi] = unit.VTables[vi]
				}
			}
		}

		shardFuncs := make([]*mir.Func, 0, len(buckets[s])+len(sharedWork))
		shardFuncs = append(shardFuncs, buckets[s]...)
		shardFuncs = append(shardFuncs, sharedWork...)

		shardDecls := make([]backend.FuncDecl, len(unit.Decls))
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
				d.IsExternal = true
			}
			shardDecls[i] = d
		}

		shards[s] = &backend.Unit{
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
