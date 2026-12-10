package driver

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
	"github.com/xgo-dev/llgo2/mir/coro"
)

const reachCacheMagic = "LREACH02"

type cachedPkgReachMeta struct {
	impPath       string
	pkgPath       string
	pkgName       string
	reachable     bool
	reachableInit bool
	hasInit       bool
	objKeySuffix  string
	pkgWeight     int
	hasLLGoFiles  bool
	pkgKind       directive.PackageKind
	pkgArg        string
}

type cachedReachPlan struct {
	pruneReflect     bool
	runtimeInitFlags uint8
	maySuspendFP     string
	allInitSyms      []string
	pkgs             map[string]cachedPkgReachMeta
	entryKeepFuncs   map[hir.FuncID]bool
	entryKeepVTs     map[int]bool
	entryPrunedInit  map[int]bool
}

// computeReachCacheKey computes an exact content-addressed key for closed-world
// reachability given unchanged dependency ActionIDs and the entry package's
// full interprocedural reference signature (calls, globals, vtables, interfaces,
// and init statements). Editing constants/literals/expressions inside main
// without changing its external/vtable/call graph hits this cache in ~0.1 ms,
// skipping HIR decoding and reach.Analyze for all ~95 cached stdlib packages.
func computeReachCacheKey(targetFP string, optLevel uint8, sharedStd bool, pkgs []*PackageFiles, actionIDs map[string]string, entryPath string, entryReader *hir.Reader, asmRefs map[string][]string) string {
	h := sha256.New()
	writeStr := func(s string) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	writeU32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		h.Write(b[:])
	}

	writeStr(reachCacheMagic)
	writeStr(compilerBinarySalt())
	writeStr(targetFP)
	writeU32(uint32(optLevel))
	if sharedStd {
		writeU32(1)
	} else {
		writeU32(0)
	}
	writeStr(entryPath)

	// 1. All dependency ActionIDs (exact content hashes of every non-entry package).
	for _, pf := range pkgs {
		writeStr(pf.ImportPath)
		if pf.ImportPath != entryPath {
			writeStr(actionIDs[pf.ImportPath])
		}
		if pf.HasAsmFiles() {
			writeU32(1)
		} else {
			writeU32(0)
		}
	}

	// 2. Asm references map (sorted).
	if len(asmRefs) > 0 {
		keys := make([]string, 0, len(asmRefs))
		for k := range asmRefs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		writeU32(uint32(len(keys)))
		for _, k := range keys {
			writeStr(k)
			deps := append([]string(nil), asmRefs[k]...)
			sort.Strings(deps)
			writeU32(uint32(len(deps)))
			for _, d := range deps {
				writeStr(d)
			}
		}
	} else {
		writeU32(0)
	}

	// 3. Entry package's exact reachability-relevant summary (types, vtables,
	//    globals, externals, defined funcs, and per-func call/global/vtable edges).
	pkg := entryReader.Pkg
	writeStr(pkg.Path)
	writeStr(pkg.Name)
	if pkg.HasInit {
		writeU32(1)
	} else {
		writeU32(0)
	}
	writeU32(uint32(pkg.PkgKind))
	writeStr(pkg.PkgArg)
	if pkg.LLGoFiles != nil {
		writeU32(1)
	} else {
		writeU32(0)
	}

	writeU32(uint32(len(pkg.Globals)))
	for i := range pkg.Globals {
		g := &pkg.Globals[i]
		writeStr(pkg.Str(g.Sym))
		if g.Extern {
			writeU32(1)
		} else {
			writeU32(0)
		}
	}
	writeU32(uint32(len(pkg.Externals)))
	for i := range pkg.Externals {
		ex := &pkg.Externals[i]
		writeStr(pkg.Str(ex.Sym))
		if ex.IsGlobal {
			writeU32(1)
		} else {
			writeU32(0)
		}
	}
	writeU32(uint32(len(pkg.VTables)))
	for i := range pkg.VTables {
		vt := &pkg.VTables[i]
		writeStr(pkg.Str(vt.Sym))
		writeStr(pkg.Str(vt.ConcreteSym))
		writeU32(uint32(len(vt.Methods)))
		for _, m := range vt.Methods {
			writeStr(pkg.Str(m))
		}
		writeU32(uint32(len(vt.AllMethodSyms)))
		for _, m := range vt.AllMethodSyms {
			writeStr(pkg.Str(m))
		}
		writeU32(uint32(len(vt.AllMethodDirectSyms)))
		for _, m := range vt.AllMethodDirectSyms {
			writeStr(pkg.Str(m))
		}
	}

	writeU32(uint32(len(pkg.Funcs)))
	var hashExpr func(e *hir.Expr)
	hashExpr = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprCall, hir.ExprClosure:
			writeU32(uint32(e.Kind))
			writeU32(uint32(e.FuncRef))
		case hir.ExprExtCall, hir.ExprForeignCall, hir.ExprGlobal:
			writeU32(uint32(e.Kind))
			writeStr(pkg.Str(e.ExtSym))
		case hir.ExprMakeIface:
			writeU32(uint32(e.Kind))
			writeStr(pkg.Str(e.ExtSym))
			writeU32(uint32(e.IntVal))
		case hir.ExprIfaceCall:
			writeU32(uint32(e.Kind))
			writeStr(pkg.Str(e.StrVal))
			writeU32(uint32(e.FieldIdx))
		case hir.ExprTypeAssert:
			writeU32(uint32(e.Kind))
			writeU32(uint32(e.IntVal))
		case hir.ExprChanRecv, hir.ExprChanRecvOk, hir.ExprClose, hir.ExprChanTrySend, hir.ExprChanTryRecv,
			hir.ExprMake, hir.ExprNew, hir.ExprAppend, hir.ExprAppendSpread, hir.ExprMapIndexOk,
			hir.ExprMapIterInit, hir.ExprDelete, hir.ExprAddr, hir.ExprPanic, hir.ExprRecover,
			hir.ExprIndex, hir.ExprSlice, hir.ExprDeref, hir.ExprCallClosure,
			hir.ExprUnsafeSlice, hir.ExprUnsafeString, hir.ExprComposite, hir.ExprConvert:
			writeU32(uint32(e.Kind))
			writeU32(uint32(e.Type))
		case hir.ExprBinary:
			if e.Op == hir.BinDiv || e.Op == hir.BinRem || e.Op == hir.BinAdd {
				writeU32(uint32(e.Kind))
				writeU32(uint32(e.Op))
				writeU32(uint32(e.Type))
			}
		}
		for i := range e.Args {
			hashExpr(&e.Args[i])
		}
	}
	var hashStmts func(stmts []hir.Stmt)
	hashStmts = func(stmts []hir.Stmt) {
		for i := range stmts {
			s := &stmts[i]
			switch s.Kind {
			case hir.StmtGo, hir.StmtChanSend, hir.StmtYield, hir.StmtFor, hir.StmtDefer, hir.StmtReallocLocal:
				writeU32(uint32(s.Kind))
			}
			hashExpr(&s.Target)
			hashExpr(&s.Expr)
			hashExpr(&s.Cond)
			if len(s.Body) > 0 {
				hashStmts(s.Body)
			}
			if len(s.ElseBody) > 0 {
				hashStmts(s.ElseBody)
			}
			if len(s.Post) > 0 {
				hashStmts(s.Post)
			}
		}
	}

	for i := range pkg.Funcs {
		fs := &pkg.Funcs[i]
		writeU32(uint32(fs.ID))
		writeStr(pkg.Str(fs.Sym))
		writeStr(pkg.Str(fs.Name))
		writeU32(uint32(fs.Flags))
		if (fs.Flags & hir.FlagHasBody) != 0 {
			if body, err := entryReader.DecodeBody(fs.ID); err == nil && body != nil {
				if (fs.Flags & hir.FlagIsInit) != 0 {
					// Include exact statement count for init pruning indices.
					writeU32(uint32(len(body.Stmts)))
				}
				hashStmts(body.Stmts)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func buildReachPlanFromReport(pkgs []*PackageFiles, hirReaders map[string]*hir.Reader, reachRep *reach.Report, pruneReflect bool, maySuspendIdx *coro.MaySuspendIndex, ifaceEscFP map[string]string, allInitSyms []string, entryPath string) *cachedReachPlan {
	plan := &cachedReachPlan{
		pruneReflect:     pruneReflect,
		runtimeInitFlags: reachRep.RuntimeInitFlags(),
		maySuspendFP:     "",
		allInitSyms:      append([]string(nil), allInitSyms...),
		pkgs:             make(map[string]cachedPkgReachMeta, len(pkgs)),
	}
	for _, pf := range pkgs {
		impPath := pf.ImportPath
		r := hirReaders[impPath]
		m := cachedPkgReachMeta{
			impPath:       impPath,
			reachable:     reachRep.ReachablePkgs[impPath],
			reachableInit: reachRep.ReachableInits[impPath],
		}
		if r != nil && r.Pkg != nil {
			m.pkgPath = r.Pkg.Path
			m.pkgName = r.Pkg.Name
			m.hasInit = r.Pkg.HasInit
			m.hasLLGoFiles = r.Pkg.LLGoFiles != nil
			m.pkgKind = r.Pkg.PkgKind
			m.pkgArg = r.Pkg.PkgArg
		}
		if m.reachable {
			keepFuncs := reachRep.ReachableFuncs[impPath]
			keepVTs := reachRep.ReachableVTables[impPath]
			prunedInit := reachRep.PrunedInitStmts[impPath]
			m.objKeySuffix = "_f" + hashReachKey(keepFuncs, keepVTs, prunedInit, pruneReflect)
			if msFP := maySuspendIdx.PkgFingerprint(impPath); msFP != "" {
				m.objKeySuffix += "_ms_" + msFP
			}
			if ieFP := ifaceEscFP[impPath]; ieFP != "" {
				m.objKeySuffix += "_ie_" + ieFP
			}
			if keepFuncs != nil {
				m.pkgWeight = len(keepFuncs)
			} else if r != nil && r.Pkg != nil {
				m.pkgWeight = len(r.Pkg.Funcs)
			}
			if impPath == entryPath {
				plan.entryKeepFuncs = keepFuncs
				plan.entryKeepVTs = keepVTs
				plan.entryPrunedInit = prunedInit
			}
		}
		plan.pkgs[impPath] = m
	}
	return plan
}

func encodeReachPlan(p *cachedReachPlan) []byte {
	var buf bytes.Buffer
	buf.WriteString(reachCacheMagic)
	writeU32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		buf.Write(b[:])
	}
	writeStr := func(s string) {
		writeU32(uint32(len(s)))
		buf.WriteString(s)
	}
	if p.pruneReflect {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	buf.WriteByte(p.runtimeInitFlags)
	writeStr(p.maySuspendFP)
	writeU32(uint32(len(p.allInitSyms)))
	for _, s := range p.allInitSyms {
		writeStr(s)
	}

	keys := make([]string, 0, len(p.pkgs))
	for k := range p.pkgs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeU32(uint32(len(keys)))
	for _, k := range keys {
		m := p.pkgs[k]
		writeStr(m.impPath)
		writeStr(m.pkgPath)
		writeStr(m.pkgName)
		var flags byte
		if m.reachable {
			flags |= 1
		}
		if m.reachableInit {
			flags |= 2
		}
		if m.hasInit {
			flags |= 4
		}
		if m.hasLLGoFiles {
			flags |= 8
		}
		buf.WriteByte(flags)
		writeStr(m.objKeySuffix)
		writeU32(uint32(m.pkgWeight))
		writeU32(uint32(m.pkgKind))
		writeStr(m.pkgArg)
	}

	writeU32(uint32(len(p.entryKeepFuncs)))
	for fid := range p.entryKeepFuncs {
		writeU32(uint32(fid))
	}
	writeU32(uint32(len(p.entryKeepVTs)))
	for vi := range p.entryKeepVTs {
		writeU32(uint32(vi))
	}
	writeU32(uint32(len(p.entryPrunedInit)))
	for si := range p.entryPrunedInit {
		writeU32(uint32(si))
	}
	return buf.Bytes()
}

func decodeReachPlan(data []byte) (*cachedReachPlan, bool) {
	if len(data) < len(reachCacheMagic)+1 || string(data[:len(reachCacheMagic)]) != reachCacheMagic {
		return nil, false
	}
	pos := len(reachCacheMagic)
	readByte := func() (byte, bool) {
		if pos >= len(data) {
			return 0, false
		}
		b := data[pos]
		pos++
		return b, true
	}
	readU32 := func() (uint32, bool) {
		if pos+4 > len(data) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(data[pos:])
		pos += 4
		return v, true
	}
	readStr := func() (string, bool) {
		n, ok := readU32()
		if !ok || pos+int(n) > len(data) {
			return "", false
		}
		s := string(data[pos : pos+int(n)])
		pos += int(n)
		return s, true
	}

	pr, ok := readByte()
	if !ok {
		return nil, false
	}
	rtFlags, ok := readByte()
	if !ok {
		return nil, false
	}
	msFP, ok := readStr()
	if !ok {
		return nil, false
	}
	nInit, ok := readU32()
	if !ok {
		return nil, false
	}
	allInit := make([]string, nInit)
	for i := uint32(0); i < nInit; i++ {
		s, ok := readStr()
		if !ok {
			return nil, false
		}
		allInit[i] = s
	}

	nPkgs, ok := readU32()
	if !ok {
		return nil, false
	}
	pkgs := make(map[string]cachedPkgReachMeta, nPkgs)
	for i := uint32(0); i < nPkgs; i++ {
		impPath, ok1 := readStr()
		pkgPath, ok2 := readStr()
		pkgName, ok3 := readStr()
		flags, ok4 := readByte()
		suffix, ok5 := readStr()
		wt, ok6 := readU32()
		pk, ok8 := readU32()
		pa, ok9 := readStr()
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok8 || !ok9 {
			return nil, false
		}
		pkgs[impPath] = cachedPkgReachMeta{
			impPath:       impPath,
			pkgPath:       pkgPath,
			pkgName:       pkgName,
			reachable:     (flags & 1) != 0,
			reachableInit: (flags & 2) != 0,
			hasInit:       (flags & 4) != 0,
			hasLLGoFiles:  (flags & 8) != 0,
			objKeySuffix:  suffix,
			pkgWeight:     int(wt),
			pkgKind:       directive.PackageKind(pk),
			pkgArg:        pa,
		}
	}

	nKF, ok := readU32()
	if !ok {
		return nil, false
	}
	kf := make(map[hir.FuncID]bool, nKF)
	for i := uint32(0); i < nKF; i++ {
		v, ok := readU32()
		if !ok {
			return nil, false
		}
		kf[hir.FuncID(v)] = true
	}
	nKV, ok := readU32()
	if !ok {
		return nil, false
	}
	kv := make(map[int]bool, nKV)
	for i := uint32(0); i < nKV; i++ {
		v, ok := readU32()
		if !ok {
			return nil, false
		}
		kv[int(v)] = true
	}
	nPI, ok := readU32()
	if !ok {
		return nil, false
	}
	var pi map[int]bool
	if nPI > 0 {
		pi = make(map[int]bool, nPI)
		for i := uint32(0); i < nPI; i++ {
			v, ok := readU32()
			if !ok {
				return nil, false
			}
			pi[int(v)] = true
		}
	}

	return &cachedReachPlan{
		pruneReflect:     pr != 0,
		runtimeInitFlags: rtFlags,
		maySuspendFP:     msFP,
		allInitSyms:      allInit,
		pkgs:             pkgs,
		entryKeepFuncs:   kf,
		entryKeepVTs:     kv,
		entryPrunedInit:  pi,
	}, true
}
