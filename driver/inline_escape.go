package driver

import (
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir/pass"
)

func seedStdlibNoEscapeMasks(m map[string]uint64) {
	pass.SeedBuiltinNoEscapeMasks(m)
}

func seedStdlibReadOnlyMasks(m map[string]uint64) {
	allRO := []string{
		"bytes.Equal", "bytes.Compare", "bytes.Index", "bytes.IndexByte",
		"bytes.LastIndex", "bytes.LastIndexByte", "bytes.Contains", "bytes.Count",
		"bytes.HasPrefix", "bytes.HasSuffix", "bytes.IndexAny", "bytes.IndexRune",
		"unicode/utf8.Valid", "unicode/utf8.DecodeRune", "unicode/utf8.DecodeLastRune",
		"unicode/utf8.RuneCount", "unicode/utf8.FullRune",
		"hash/crc32.ChecksumIEEE", "hash/crc32.Checksum", "hash/crc32.Update",
		"crypto/sha256.Sum256", "crypto/sha256.Sum224",
		"internal/bytealg.Equal", "internal/bytealg.Compare", "internal/bytealg.IndexByte",
		"internal/bytealg.Index", "internal/bytealg.Count",
		"syscall.Write", "syscall.write",
	}
	for _, sym := range allRO {
		if _, exists := m[sym]; !exists {
			m[sym] = ^uint64(0)
		}
	}
	// dst=param0 (written), src=param1 (read-only)
	arg1RO := []string{
		"encoding/hex.Encode", "encoding/base64.(*Encoding).Encode",
		"bytes.(*Buffer).Write", "bufio.(*Writer).Write", "strings.(*Builder).Write",
	}
	for _, sym := range arg1RO {
		if _, exists := m[sym]; !exists {
			m[sym] = 1 << 1
		}
	}
}

func seedStdlibPtrNoEscapeMasks(m map[string]uint64) {
	// reflect.call / runtime.reflectcall never retain &frametype, &stackArgs, or &regArgs
	// past return (only pointers stored inside *stackArgs / *regArgs may escape).
	const callMask = (1 << 0) | (1 << 2) | (1 << 6)
	for _, sym := range []string{"reflect.call", "runtime.reflectcall"} {
		if _, exists := m[sym]; !exists {
			m[sym] = callMask
		}
	}
	// reflect.{int,float}{To,From}Reg read/write regArgs (param 0) and caller addr (param 3)
	// via IntRegArgAddr uintptr arithmetic without ever retaining either pointer past return.
	const regMask = (1 << 0) | (1 << 3)
	for _, sym := range []string{"reflect.intToReg", "reflect.intFromReg", "reflect.floatToReg", "reflect.floatFromReg"} {
		if _, exists := m[sym]; !exists {
			m[sym] = regMask
		}
	}
	// reflect.storeRcvr(v, p): p (param 1) is only dereferenced to write receiver word.
	if _, exists := m["reflect.storeRcvr"]; !exists {
		m["reflect.storeRcvr"] = 1 << 1
	}
	// reflect.typedmemmove(t, dst, src) and reflect.memmove(dst, src, n): pointers never escape.
	if _, exists := m["reflect.typedmemmove"]; !exists {
		m["reflect.typedmemmove"] = (1 << 0) | (1 << 1) | (1 << 2)
	}
	if _, exists := m["reflect.memmove"]; !exists {
		m["reflect.memmove"] = (1 << 0) | (1 << 1)
	}
	// encoding/binary.Write(w, order, data): matches cmd/compile `leaking param content: data`
	// (reflect.ValueOf uses unsafe.Pointer(&data) internally, never retaining the interface box
	// itself; only slice content like []byte passed to w.Write may leak).
	if _, exists := m["encoding/binary.Write"]; !exists {
		m["encoding/binary.Write"] = 1 << 2
	}
}

func seedStdlibRetainedNoEscapeMasks(m map[string]uint64) {
	// encoding/binary.{Read,Decode,Encode,Append,Size} only inspect data via reflect.ValueOf
	// (whose internal unpackEface uses unsafe.Pointer) and never retain data or its contents
	// past return — matching Go cmd/compile's `data does not escape`.
	for _, sym := range []string{
		"encoding/binary.Read",
		"encoding/binary.Decode",
		"encoding/binary.Encode",
		"encoding/binary.Append",
	} {
		if _, exists := m[sym]; !exists {
			m[sym] = 1 << 2
		}
	}
	if _, exists := m["encoding/binary.Size"]; !exists {
		m["encoding/binary.Size"] = 1 << 0
	}
}

func solveEscCandsNoEscape(escCands []escCandidate, out map[string]uint64, outRetAlias map[string]uint64, outEnvFields map[string]uint64, outSummaries map[string]pass.FuncEscapeSummary) {
	if len(escCands) == 0 {
		return
	}
	// Monotonic multi-level Go/LLGo-style escape lattice per parameter:
	//   optMasks[sym]        (bit k = 1): param k escapes to NEITHER heap NOR return.
	//   optNonHeapMasks[sym] (bit k = 1): param k does NOT escape to heap (may alias return).
	//   optRetSlots[sym][r]  (bit k = 1): param k may flow to return tuple slot r (0..3) [grows 0->1].
	//   optPtrNoEsc[sym]     (bit k = 1): param k pointer itself never escapes (only *param may; derefs >= 1).
	//   optReadOnly[sym]     (bit k = 1): param k is never mutated and never escapes (enables roconv).
	optMasks := make(map[string]uint64, len(out)+len(escCands)+64)
	optNonHeapMasks := make(map[string]uint64, len(out)+len(escCands)+64)
	optRetSlots := make(map[string][4]uint64, len(escCands)/4+16)
	optPtrNoEsc := make(map[string]uint64, len(out)+len(escCands)+64)
	optNoSelfPtr := make(map[string]uint64, len(out)+len(escCands)+64)
	optReadOnly := make(map[string]uint64, len(escCands)+64)
	optEnvFields := make(map[string]uint64, len(escCands)/4+16)
	optEnvValFields := make(map[string]uint64, len(escCands)/4+16)
	seedStdlibNoEscapeMasks(optMasks)
	seedStdlibReadOnlyMasks(optReadOnly)
	for sym, m := range optMasks {
		optNonHeapMasks[sym] = m
		optPtrNoEsc[sym] = m
		if sym != "internal/abi.NoEscape" && sym != "runtime.noescape" {
			optNoSelfPtr[sym] = m
		}
	}
	seededNoEsc := make(map[string]uint64, 8)
	seedStdlibRetainedNoEscapeMasks(seededNoEsc)
	for sym, m := range seededNoEsc {
		optMasks[sym] |= m
		optNonHeapMasks[sym] |= m
		optPtrNoEsc[sym] |= m
		optNoSelfPtr[sym] |= m
	}
	seededPtrNoEsc := make(map[string]uint64, 8)
	seedStdlibPtrNoEscapeMasks(seededPtrNoEsc)
	for sym, m := range seededPtrNoEsc {
		optPtrNoEsc[sym] |= m
		optNoSelfPtr[sym] |= m
	}
	for sym, m := range out {
		optMasks[sym] = m
		optNonHeapMasks[sym] |= m
		optPtrNoEsc[sym] |= m
		if sym != "internal/abi.NoEscape" && sym != "runtime.noescape" {
			optNoSelfPtr[sym] |= m
		}
	}
	callers := make(map[string][]int, len(escCands))
	worklist := make([]int, 0, len(escCands))
	inWork := make([]bool, len(escCands))
	funcParamMasks := make([]uint64, len(escCands))
	for i, ec := range escCands {
		if _, pinned := out[ec.sym]; pinned {
			continue
		}
		nParams := len(ec.fs.ParamTypes)
		if nParams == 0 || nParams > 64 {
			continue
		}
		allMask := (uint64(1) << uint(nParams)) - 1
		if nParams == 64 {
			allMask = ^uint64(0)
		} else if len(ec.fs.ParamNames) > 0 && ec.pkg.Str(ec.fs.ParamNames[0]) == ".env" {
			allMask |= uint64(1) << 63
			optEnvFields[ec.sym] = ^uint64(1)
			optEnvValFields[ec.sym] = ^uint64(1)
		}
		var fpMask uint64
		for pi, ptid := range ec.fs.ParamTypes {
			if pi < 64 && int(ptid) < len(ec.pkg.Types) && ec.pkg.Types[ptid].Kind == hir.TypeSignature {
				fpMask |= uint64(1) << uint(pi)
			}
		}
		funcParamMasks[i] = fpMask
		optMasks[ec.sym] = allMask
		optNonHeapMasks[ec.sym] = allMask
		optPtrNoEsc[ec.sym] = allMask &^ (uint64(1) << 63)
		optNoSelfPtr[ec.sym] = allMask &^ (uint64(1) << 63)
		optReadOnly[ec.sym] = allMask &^ (uint64(1) << 63)
		body := ec.decodeBody()
		if body == nil {
			continue
		}
		for _, callee := range collectHIRDirectCallees(ec.pkg, body) {
			callers[callee] = append(callers[callee], i)
		}
		worklist = append(worklist, i)
		inWork[i] = true
	}
	for head := 0; head < len(worklist); head++ {
		ci := worklist[head]
		inWork[ci] = false
		ec := escCands[ci]
		cur := optMasks[ec.sym]
		curNH := optNonHeapMasks[ec.sym]
		curRS := optRetSlots[ec.sym]
		curPtr := optPtrNoEsc[ec.sym]
		curNSP := optNoSelfPtr[ec.sym]
		curRO := optReadOnly[ec.sym]
		curEF, hasEF := optEnvFields[ec.sym]
		curEV := optEnvValFields[ec.sym]
		if cur == 0 && curNH == 0 && curPtr == 0 && curNSP == 0 && curRO == 0 && (!hasEF || (curEF == 0 && curEV == 0)) {
			continue
		}
		body := ec.decodeBody()
		if body == nil {
			continue
		}
		res := computeHIRNoEscapeMask(ec.pkg, ec.fs, body, optMasks, optNonHeapMasks, optRetSlots, optPtrNoEsc, optNoSelfPtr, optReadOnly, optEnvFields, optEnvValFields)
		sNoEsc := seededNoEsc[ec.sym]
		next := (cur & res.noEsc) | sNoEsc
		nextNH := (curNH & res.nonHeap) | sNoEsc
		var nextRS [4]uint64
		rsChanged := false
		for r := 0; r < 4; r++ {
			nextRS[r] = curRS[r] | res.retSlots[r]
			if nextRS[r] != curRS[r] {
				rsChanged = true
			}
		}
		nextPtr := (curPtr & res.ptrNoEsc) | seededPtrNoEsc[ec.sym] | sNoEsc
		nextNSP := (curNSP & res.noSelfPtr) | seededPtrNoEsc[ec.sym] | sNoEsc
		nextRO := curRO & res.readOnly
		changed := next != cur || nextNH != curNH || rsChanged || nextPtr != curPtr || nextNSP != curNSP || nextRO != curRO
		if changed {
			optMasks[ec.sym] = next
			optNonHeapMasks[ec.sym] = nextNH
			if rsChanged {
				optRetSlots[ec.sym] = nextRS
			}
			optPtrNoEsc[ec.sym] = nextPtr
			optNoSelfPtr[ec.sym] = nextNSP
			optReadOnly[ec.sym] = nextRO
		}
		if hasEF {
			nextEF := curEF & res.envField
			nextEV := curEV & res.envVal
			if nextEF != curEF {
				optEnvFields[ec.sym] = nextEF
				changed = true
			}
			if nextEV != curEV {
				optEnvValFields[ec.sym] = nextEV
				changed = true
			}
		}
		if changed {
			for _, callerIdx := range callers[ec.sym] {
				if !inWork[callerIdx] {
					inWork[callerIdx] = true
					worklist = append(worklist, callerIdx)
				}
			}
		}
	}
	for i, ec := range escCands {
		m := optMasks[ec.sym]
		if m != 0 {
			out[ec.sym] |= m
		}
		rm := (optNonHeapMasks[ec.sym] &^ m) &^ (uint64(1) << 63)
		if outRetAlias != nil && rm != 0 {
			outRetAlias[ec.sym] |= rm
		}
		var efm uint64
		if len(ec.fs.ParamNames) > 0 && ec.pkg.Str(ec.fs.ParamNames[0]) == ".env" {
			efm = optEnvFields[ec.sym]
			if outEnvFields != nil && efm != 0 {
				outEnvFields[ec.sym] |= efm
			}
		}
		if outSummaries != nil {
			var slots [4]uint64
			if rm != 0 {
				rs := optRetSlots[ec.sym]
				anySlot := rs[0] | rs[1] | rs[2] | rs[3]
				if anySlot == 0 {
					slots[0] = rm
				} else {
					for r := 0; r < 4; r++ {
						slots[r] = rs[r] & rm
					}
					// Any ret-aliasing param not explicitly assigned to a slot conservatively aliases slot 0.
					if unmapped := rm &^ (slots[0] | slots[1] | slots[2] | slots[3]); unmapped != 0 {
						slots[0] |= unmapped
					}
				}
			}
			sum := pass.FuncEscapeSummary{
				NoEscapeMask:    m,
				RetAliasMask:    rm,
				RetSlotMask:     slots,
				PtrNoEscapeMask: optPtrNoEsc[ec.sym] | seededPtrNoEsc[ec.sym] | (m &^ (uint64(1) << 63)),
				NoSelfPtrMask:   optNoSelfPtr[ec.sym] | seededPtrNoEsc[ec.sym],
				CalleeOnlyMask:  m & funcParamMasks[i],
				ReadOnlyMask:    optReadOnly[ec.sym] & m,
				EnvFieldMask:    efm,
			}
			if sum.NoEscapeMask != 0 || sum.RetAliasMask != 0 || sum.PtrNoEscapeMask != 0 ||
				sum.NoSelfPtrMask != 0 || sum.CalleeOnlyMask != 0 || sum.ReadOnlyMask != 0 || sum.EnvFieldMask != 0 {
				outSummaries[ec.sym] = sum
			}
		}
	}
	if outSummaries != nil {
		for sym, ro := range optReadOnly {
			if _, exists := outSummaries[sym]; !exists && ro != 0 {
				ne := optMasks[sym]
				outSummaries[sym] = pass.FuncEscapeSummary{
					NoEscapeMask:    ne,
					PtrNoEscapeMask: optPtrNoEsc[sym] | ne,
					NoSelfPtrMask:   optNoSelfPtr[sym],
					ReadOnlyMask:    ro,
				}
			}
		}
		for sym, pne := range optPtrNoEsc {
			if _, exists := outSummaries[sym]; !exists && pne != 0 {
				ne := optMasks[sym]
				outSummaries[sym] = pass.FuncEscapeSummary{
					NoEscapeMask:    ne,
					PtrNoEscapeMask: pne | ne,
					NoSelfPtrMask:   optNoSelfPtr[sym],
					ReadOnlyMask:    optReadOnly[sym] & ne,
				}
			}
		}
	}
}

// computePackageNoEscapeMasks computes intra-package parameter escape summaries
// (including local closures, per-field .env capture masks, return slots,
// ptr-only no-escape, read-only slice params, and mutually recursive functions).
func computePackageNoEscapeMasks(reader *hir.Reader, keepFuncs map[hir.FuncID]bool) (map[string]uint64, map[string]uint64, map[string]uint64, map[string]pass.FuncEscapeSummary) {
	if reader == nil || reader.Pkg == nil || hir.SkipCrossPkgInline(reader.Pkg.Path) {
		return nil, nil, nil, nil
	}
	out := make(map[string]uint64)
	outRet := make(map[string]uint64)
	outEnv := make(map[string]uint64)
	outSum := make(map[string]pass.FuncEscapeSummary)
	var escCands []escCandidate
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		if keepFuncs != nil && !keepFuncs[fs.ID] {
			continue
		}
		sym := reader.Pkg.Str(fs.Sym)
		if sym == "" {
			continue
		}
		if (fs.Flags & hir.FlagNoEscape) != 0 {
			out[sym] = ^uint64(0)
			if linkSym := reader.Pkg.Str(fs.LinkSymbol); linkSym != "" {
				out[linkSym] = ^uint64(0)
			}
		}
		if (fs.Flags & hir.FlagHasBody) == 0 {
			continue
		}
		if (fs.Flags & (hir.FlagIsInit | hir.FlagGeneric | hir.FlagVariadicC)) != 0 {
			continue
		}
		if fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
			continue
		}
		escCands = append(escCands, escCandidate{sym: sym, pkg: reader.Pkg, reader: reader, fs: fs})
	}
	solveEscCandsNoEscape(escCands, out, outRet, outEnv, outSum)
	return out, outRet, outEnv, outSum
}
