package hir

import (
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

func isDirectIfaceValueType(t types2.Type) bool {
	if t == nil {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types2.Map, *types2.Chan, *types2.Signature:
		return true
	case *types2.Basic:
		return u.Kind() == types2.UnsafePointer
	}
	return false
}

func isDirectIfaceAggregate(t types2.Type, depth int) bool {
	if t == nil || depth > 16 {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types2.Array:
		return u.Len() == 1 && (isDirectIfacePtrLeaf(u.Elem()) || isDirectIfaceAggregate(u.Elem(), depth+1))
	case *types2.Struct:
		return u.NumFields() == 1 && (isDirectIfacePtrLeaf(u.Field(0).Type()) || isDirectIfaceAggregate(u.Field(0).Type(), depth+1))
	}
	return false
}

func isDirectIfacePtrLeaf(t types2.Type) bool {
	if t == nil {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types2.Pointer, *types2.Map, *types2.Chan, *types2.Signature:
		return true
	case *types2.Basic:
		return u.Kind() == types2.UnsafePointer
	}
	return false
}

func (b *builder) wrapDirectIfaceExpr(t types2.Type, ptrExpr Expr) Expr {
	t = types2.Unalias(t)
	switch u := t.Underlying().(type) {
	case *types2.Array:
		if u.Len() == 1 {
			elem := b.wrapDirectIfaceExpr(u.Elem(), ptrExpr)
			return Expr{Kind: ExprComposite, Type: b.internType(t), Args: []Expr{elem}, FieldInits: []int32{0}}
		}
	case *types2.Struct:
		if u.NumFields() == 1 {
			elem := b.wrapDirectIfaceExpr(u.Field(0).Type(), ptrExpr)
			return Expr{Kind: ExprComposite, Type: b.internType(t), Args: []Expr{elem}, FieldInits: []int32{0}}
		}
	}
	return Expr{Kind: ExprConvert, Type: b.internType(t), Args: []Expr{ptrExpr}}
}

func methodPkgPath(m *types2.Func) string {
	if m == nil || m.Exported() || m.Pkg() == nil {
		return ""
	}
	return m.Pkg().Path()
}

func sortedInterfaceMethods(iface *types2.Interface) []*types2.Func {
	n := iface.NumMethods()
	if n == 0 {
		return nil
	}
	methods := make([]*types2.Func, n)
	for i := 0; i < n; i++ {
		methods[i] = iface.Method(i)
	}
	sort.Slice(methods, func(i, j int) bool {
		if methods[i].Name() != methods[j].Name() {
			return methods[i].Name() < methods[j].Name()
		}
		return methodPkgPath(methods[i]) < methodPkgPath(methods[j])
	})
	return methods
}

func findInterfaceMethodSlot(iface *types2.Interface, fn *types2.Func) int {
	methods := sortedInterfaceMethods(iface)
	if fn != nil {
		wantID := fn.Id()
		for i, m := range methods {
			if m.Id() == wantID {
				return i
			}
		}
		for i, m := range methods {
			if m.Name() == fn.Name() {
				return i
			}
		}
	}
	return 0
}

func (b *builder) internTupleTypes(elemTypes []TypeID) TypeID {
	id := TypeID(len(b.pkg.Types))
	fields := make([]FieldDesc, len(elemTypes))
	var off int64
	var maxAlign int64 = 1
	var ptrEnd int64
	hasPtrs := false
	for i, et := range elemTypes {
		var fsz, fal int64 = 0, 1
		var fptr bool
		var fptrBytes int64
		if int(et) < len(b.pkg.Types) {
			ftd := b.pkg.Types[et]
			fsz = ftd.Size
			fal = ftd.Align
			fptr = ftd.HasPointers
			fptrBytes = ftd.PtrBytes
		}
		if fal <= 0 {
			fal = 1
		}
		if fal > maxAlign {
			maxAlign = fal
		}
		off = (off + fal - 1) &^ (fal - 1)
		fields[i] = FieldDesc{Type: et, Offset: off}
		if fptr {
			hasPtrs = true
			end := off + fptrBytes
			if fptrBytes <= 0 {
				end = off + fsz
			}
			if end > ptrEnd {
				ptrEnd = end
			}
		}
		off += fsz
	}
	b.pkg.Types = append(b.pkg.Types, TypeDesc{
		Kind:        TypeTuple,
		Size:        (off + maxAlign - 1) &^ (maxAlign - 1),
		Align:       maxAlign,
		PtrBytes:    ptrEnd,
		HasPointers: hasPtrs,
		Fields:      fields,
	})
	return id
}

func (b *builder) internPointerTo(elem TypeID) TypeID {
	id := TypeID(len(b.pkg.Types))
	ptrSz := int64(b.cp.Target.PointerSize)
	b.pkg.Types = append(b.pkg.Types, TypeDesc{
		Kind:        TypePointer,
		Size:        ptrSz,
		Align:       ptrSz,
		PtrBytes:    ptrSz,
		HasPointers: true,
		Elem:        elem,
	})
	return id
}

func formatNamedSym(named *types2.Named, defaultPkg string) string {
	obj := named.Obj()
	if obj == nil {
		return named.String()
	}
	pp := defaultPkg
	if obj.Pkg() != nil && obj.Pkg().Path() != "" {
		pp = obj.Pkg().Path()
	}
	name := obj.Name()
	if pp != "" {
		name = pp + "." + name
	}
	if ta := named.TypeArgs(); ta != nil && ta.Len() > 0 {
		parts := make([]string, ta.Len())
		for i := 0; i < ta.Len(); i++ {
			parts[i] = canonicalTypeKey(ta.At(i))
		}
		name += "[" + strings.Join(parts, ";") + "]"
	}
	if obj.Pkg() != nil && obj.Parent() != obj.Pkg().Scope() {
		pos := obj.Pos()
		name = fmt.Sprintf("%s#$%d_%d", name, pos.Line(), pos.Col())
	}
	return name
}

func concreteTypeSym(t types2.Type, defaultPkg string) string {
	t = types2.Unalias(t)
	if ptr, ok := t.(*types2.Pointer); ok {
		if named, ok := types2.Unalias(ptr.Elem()).(*types2.Named); ok && named.Obj() != nil {
			return "*" + formatNamedSym(named, defaultPkg)
		}
	}
	if named, ok := t.(*types2.Named); ok && named.Obj() != nil {
		return formatNamedSym(named, defaultPkg)
	}
	// Basic, slice, array, map, chan, struct, and pointer-to-basic types have
	// package-independent canonical names so LinkOnceODR rtypes share identical hashes.
	return canonicalTypeKey(t)
}

func (b *builder) concreteTypeSym(t types2.Type) string {
	t = types2.Unalias(t)
	if ptr, ok := t.(*types2.Pointer); ok {
		if named, ok := types2.Unalias(ptr.Elem()).(*types2.Named); ok && named.Obj() != nil {
			return "*" + stripPkgNameSep(b.formatTypeName(named, false, make(map[types2.Type]bool)))
		}
	}
	if named, ok := t.(*types2.Named); ok && named.Obj() != nil {
		return stripPkgNameSep(b.formatTypeName(named, false, make(map[types2.Type]bool)))
	}
	if b.curGenericScope != nil && b.typeContainsLocalInCurGeneric(t, make(map[types2.Type]bool)) {
		return stripPkgNameSep(b.formatTypeName(t, false, make(map[types2.Type]bool)))
	}
	return canonicalTypeKey(t)
}

func (fb *funcBuilder) maybeBoxInterface(e Expr, srcType, dstType types2.Type, line uint32) Expr {
	srcType = fb.resolveType(srcType)
	dstType = fb.resolveType(dstType)
	if e.Kind == ExprConstNil && dstType != nil {
		e.Type = fb.b.internType(dstType)
		return e
	}
	if srcType == nil || dstType == nil || e.Kind == ExprInvalid || e.Kind == ExprConstNil {
		return e
	}
	if _, isTP := types2.Unalias(dstType).(*types2.TypeParam); isTP {
		return e
	}
	iface, dstIsIface := dstType.Underlying().(*types2.Interface)
	if !dstIsIface {
		return e
	}
	dstTid := fb.b.internType(dstType)
	if srcIface, srcIsIface := srcType.Underlying().(*types2.Interface); srcIsIface {
		if srcIface.NumMethods() > 0 && iface.NumMethods() == 0 {
			// Non-empty interface -> empty interface (any): unwrap vtable[0] -> *abi.Type.
			return Expr{
				Kind:   ExprMakeIface,
				Type:   dstTid,
				IntVal: -2,
				Args:   []Expr{e},
				Line:   line,
			}
		}
		if srcIface.NumMethods() > 0 && iface.NumMethods() > 0 && !types2.Identical(srcIface, iface) {
			// Non-empty interface -> narrower non-empty interface (e.g. ReadCloser -> Reader).
			methods := sortedInterfaceMethods(iface)
			names := make([]string, len(methods))
			for i, m := range methods {
				names[i] = canonicalMethodKey(m)
			}
			return Expr{
				Kind:   ExprMakeIface,
				Type:   dstTid,
				IntVal: -3,
				ExtSym: fb.b.pkg.Intern(strings.Join(names, ",")),
				Args:   []Expr{e},
				Line:   line,
			}
		}
		return e
	}
	cSym := fb.b.concreteTypeSym(srcType)
	vtIdx := fb.b.getOrCreateVTable(srcType, iface, dstTid, cSym)
	return Expr{
		Kind:   ExprMakeIface,
		Type:   dstTid,
		ExtSym: fb.b.pkg.Intern(cSym),
		IntVal: int64(vtIdx),
		Args:   []Expr{e},
		Line:   line,
	}
}

func (b *builder) getOrCreateVTable(srcType types2.Type, iface *types2.Interface, ifaceTid TypeID, cSym string) int32 {
	key := fmt.Sprintf("%s->%d", cSym, ifaceTid)
	if iface == nil {
		key = cSym + "->reflect"
	}
	if idx, ok := b.vtableMap[key]; ok {
		return idx
	}
	var mSyms []StrID
	if iface != nil {
		methods := sortedInterfaceMethods(iface)
		mSyms = make([]StrID, len(methods))
		for i, m := range methods {
			lookupPkg := m.Pkg()
			if lookupPkg == nil {
				lookupPkg = b.cp.Pkg
			}
			obj, index, _ := types2.LookupFieldOrMethod(srcType, true, lookupPkg, m.Name())
			fn, _ := obj.(*types2.Func)
			if fn == nil {
				continue
			}
			sym := FuncSymbol(fn)
			isIfaceMethod := false
			if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
				if _, ok := sig.Recv().Type().Underlying().(*types2.Interface); ok {
					isIfaceMethod = true
				}
			}
			if !isIfaceMethod {
				origFn := fn.Origin()
				if fd, isGen := b.genericFuncs[origFn]; isGen {
					ownerT := srcType
					if len(index) > 1 {
						ownerT = walkFieldChainType(srcType, index[:len(index)-1])
					}
					if targs := extractRecvTypeArgs(ownerT); len(targs) > 0 {
						fid := b.instantiateGenericFunc(origFn, fd, targs)
						sym = b.pkg.Str(b.pkg.Funcs[fid].Sym)
					}
				} else if fid, ok := b.funcMap[fn]; ok {
					sym = b.pkg.Str(b.pkg.Funcs[fid].Sym)
				} else {
					sym = b.pkg.Str(b.recordExternalFunc(fn))
				}
			}
			// Synthesize a pointer-receiver wrapper thunk if promoted through embedded
			// fields (len(index) > 1) or if concrete method takes a value receiver T
			// (unless T is a DirectIface pointer-shaped value like func/map/chan boxed
			// directly without an outer pointer).
			if len(index) > 1 {
				sym = b.getOrCreatePromotedWrapper(srcType, cSym, fn, index, sym, false)
			} else if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
				if _, recvIsPtr := sig.Recv().Type().(*types2.Pointer); !recvIsPtr {
					_, srcIsPtr := types2.Unalias(srcType).(*types2.Pointer)
					if srcIsPtr || !isDirectIfaceValueType(sig.Recv().Type()) {
						sym = b.getOrCreateValRecvWrapper(fn, sym, !srcIsPtr && isDirectIfaceAggregate(sig.Recv().Type(), 0))
					}
				}
			}
			mSyms[i] = b.pkg.Intern(sym)
		}
	}
	// Collect full concrete method set for dynamic interface-to-interface assertions (%llgo2.rtype)
	// and reflect Method/MethodByName (Ifn + Tfn).
	var allMNames, allMSyms, allMDirectSyms []StrID
	seenM := make(map[string]bool)
	for _, fn := range collectTypeMethods(srcType) {
		if fn == nil || seenM[fn.Id()] {
			continue
		}
		if b.isNoInterfaceFunc(fn) {
			continue
		}
		seenM[fn.Id()] = true
		lookupPkg := fn.Pkg()
		if lookupPkg == nil {
			lookupPkg = b.cp.Pkg
		}
		_, index, _ := types2.LookupFieldOrMethod(srcType, true, lookupPkg, fn.Name())
		sym := FuncSymbol(fn)
		isIfaceMethod := false
		if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
			if _, ok := sig.Recv().Type().Underlying().(*types2.Interface); ok {
				isIfaceMethod = true
			}
		}
		if !isIfaceMethod {
			origFn := fn.Origin()
			if fd, isGen := b.genericFuncs[origFn]; isGen {
				ownerT := srcType
				if len(index) > 1 {
					ownerT = walkFieldChainType(srcType, index[:len(index)-1])
				}
				if targs := extractRecvTypeArgs(ownerT); len(targs) > 0 {
					fid := b.instantiateGenericFunc(origFn, fd, targs)
					sym = b.pkg.Str(b.pkg.Funcs[fid].Sym)
				}
			} else if fid, ok := b.funcMap[fn]; ok {
				sym = b.pkg.Str(b.pkg.Funcs[fid].Sym)
			} else {
				sym = b.pkg.Str(b.recordExternalFunc(fn))
			}
		}
		origSym := sym
		directSym := sym
		if len(index) > 1 {
			_, srcIsPtr := types2.Unalias(srcType).(*types2.Pointer)
			sym = b.getOrCreatePromotedWrapper(srcType, cSym, fn, index, origSym, false)
			if srcIsPtr {
				directSym = sym
			} else {
				directSym = b.getOrCreatePromotedWrapper(srcType, cSym, fn, index, origSym, true)
			}
		} else if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
			if _, recvIsPtr := sig.Recv().Type().(*types2.Pointer); !recvIsPtr {
				_, srcIsPtr := types2.Unalias(srcType).(*types2.Pointer)
				if srcIsPtr || !isDirectIfaceValueType(sig.Recv().Type()) {
					sym = b.getOrCreateValRecvWrapper(fn, origSym, !srcIsPtr && isDirectIfaceAggregate(sig.Recv().Type(), 0))
				}
				if srcIsPtr {
					directSym = sym
				} else if strings.HasPrefix(origSym, "simd/archsimd.") || strings.HasPrefix(origSym, "simd.") {
					directSym = b.getOrCreateValDirectWrapper(fn, origSym)
				} else {
					directSym = origSym
				}
			}
		}
		allMNames = append(allMNames, b.pkg.Intern(canonicalMethodKey(fn)))
		allMSyms = append(allMSyms, b.pkg.Intern(sym))
		allMDirectSyms = append(allMDirectSyms, b.pkg.Intern(directSym))
	}
	idx := int32(len(b.pkg.VTables))
	vtSym := fmt.Sprintf("%s$vt$%d", cSym, idx)
	b.pkg.VTables = append(b.pkg.VTables, VTableDesc{
		Sym:                 b.pkg.Intern(vtSym),
		ConcreteSym:         b.pkg.Intern(cSym),
		ConcreteType:        b.internType(srcType),
		TypeHash:            typeIDHash(cSym),
		IfaceType:           ifaceTid,
		Methods:             mSyms,
		AllMethodNames:      allMNames,
		AllMethodSyms:       allMSyms,
		AllMethodDirectSyms: allMDirectSyms,
	})
	b.vtableMap[key] = idx
	if iface != nil && iface.NumMethods() == 0 {
		b.ensureReflectVTables(srcType, 0)
	}
	return idx
}

func (b *builder) ensureReflectVTables(t types2.Type, depth int) {
	if t == nil || depth > 10 {
		return
	}
	t = types2.Unalias(t)
	if _, isTP := t.(*types2.TypeParam); isTP {
		return
	}
	// Unwrap pointers without consuming depth so deep struct chains like
	// serviceArray -> debugService -> []debugMethod -> debugMethod -> *methodType
	// always reach the underlying named type.
	if ptr, ok := t.(*types2.Pointer); ok {
		b.ensureReflectVTables(ptr.Elem(), depth)
		return
	}
	cSym := b.concreteTypeSym(t)
	if cSym == "" || b.reflectVTVisited[cSym] {
		return
	}
	b.reflectVTVisited[cSym] = true

	// If this is a non-interface named type, create reflect-only vtables for T and *T
	// (when they have methods) so reflect.Value.Addr().Interface().(Iface) and
	// html/template method dispatch work (e.g. *time.Time.UnmarshalJSON, *rpc.methodType.NumCalls).
	if named, ok := t.(*types2.Named); ok {
		if _, isIface := named.Underlying().(*types2.Interface); isIface {
			return
		}
		// Skip cross-package instantiated generics whose method templates aren't loaded here.
		if ta := named.TypeArgs(); ta != nil && ta.Len() > 0 {
			if named.Obj() == nil || named.Obj().Pkg() != b.cp.Pkg {
				return
			}
		}
		if len(collectTypeMethods(t)) > 0 {
			b.getOrCreateVTable(t, nil, 0, cSym)
		}
		ptrT := types2.NewPointer(t)
		if len(collectTypeMethods(ptrT)) > 0 {
			ptrSym := b.concreteTypeSym(ptrT)
			b.getOrCreateVTable(ptrT, nil, 0, ptrSym)
		}
	}

	switch u := t.Underlying().(type) {
	case *types2.Pointer:
		b.ensureReflectVTables(u.Elem(), depth)
	case *types2.Slice:
		b.ensureReflectVTables(u.Elem(), depth+1)
	case *types2.Array:
		b.ensureReflectVTables(u.Elem(), depth+1)
	case *types2.Map:
		b.ensureReflectVTables(u.Key(), depth+1)
		b.ensureReflectVTables(u.Elem(), depth+1)
	case *types2.Chan:
		b.ensureReflectVTables(u.Elem(), depth+1)
	case *types2.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			// Only exported (or embedded) struct fields can be converted to interfaces
			// via reflect.Value.Interface() / Addr().Interface() without panicking.
			if !f.Exported() && !f.Embedded() {
				continue
			}
			b.ensureReflectVTables(f.Type(), depth+1)
		}
	}
}

func (b *builder) isNoInterfaceFunc(fn *types2.Func) bool {
	if fn == nil {
		return false
	}
	orig := fn.Origin()
	if fm := b.cp.Meta.FuncByObj[orig]; fm != nil && fm.NoInterface {
		return true
	}
	if orig.Pkg() != nil && b.deps != nil {
		if depPkg := b.deps[orig.Pkg().Path()]; depPkg != nil {
			sym := FuncSymbol(orig)
			for i := range depPkg.Funcs {
				if (depPkg.Funcs[i].Flags&FlagNoInterface) != 0 && depPkg.Str(depPkg.Funcs[i].Sym) == sym {
					return true
				}
			}
		}
	}
	return false
}

func collectTypeMethods(t types2.Type) []*types2.Func {
	raw := collectTypeMethodsRec(t, make(map[types2.Type]bool))
	if len(raw) == 0 {
		return nil
	}
	// Filter out ambiguous or shadowed embedded methods (e.g. os.fileWithoutReadFrom
	// embedding both noReadFrom and *File to hide ReadFrom per Go's promotion rules).
	_, isPtr := types2.Unalias(t).(*types2.Pointer)
	seen := make(map[string]bool, len(raw))
	out := make([]*types2.Func, 0, len(raw))
	for _, fn := range raw {
		if fn == nil || seen[fn.Id()] {
			continue
		}
		obj, _, _ := types2.LookupFieldOrMethod(t, isPtr, fn.Pkg(), fn.Name())
		ofn, ok := obj.(*types2.Func)
		if !ok || ofn == nil {
			continue
		}
		seen[fn.Id()] = true
		out = append(out, ofn)
	}
	return out
}

func collectTypeMethodsRec(t types2.Type, visited map[types2.Type]bool) []*types2.Func {
	t = types2.Unalias(t)
	if visited[t] {
		return nil
	}
	visited[t] = true
	isPtr := false
	if p, ok := t.(*types2.Pointer); ok {
		isPtr = true
		t = types2.Unalias(p.Elem())
	}
	var out []*types2.Func
	if named, ok := t.(*types2.Named); ok {
		if named.TypeParams() != nil && named.TypeParams().Len() > 0 {
			// Skip uninstantiated generic types or types still containing unbound TypeParams;
			// fully instantiated generic types (e.g. Option[int], X[int]) expose their concrete methods.
			if named.TypeArgs() == nil || named.TypeArgs().Len() == 0 || typeContainsParam(named, nil, make(map[types2.Type]bool)) {
				return out
			}
		}
		for i := 0; i < named.NumMethods(); i++ {
			m := named.Method(i)
			if sig, ok := m.Type().(*types2.Signature); ok {
				if sig.TypeParams() != nil && sig.TypeParams().Len() > 0 {
					continue
				}
				if sig.Recv() != nil {
					_, recvPtr := sig.Recv().Type().(*types2.Pointer)
					if recvPtr && !isPtr {
						continue
					}
				}
			}
			out = append(out, m)
		}
	}
	if iface, ok := t.Underlying().(*types2.Interface); ok {
		for i := 0; i < iface.NumMethods(); i++ {
			out = append(out, iface.Method(i))
		}
	}
	if st, ok := t.Underlying().(*types2.Struct); ok {
		for i := 0; i < st.NumFields(); i++ {
			f := st.Field(i)
			if f.Embedded() {
				ft := f.Type()
				if isPtr {
					if _, fp := types2.Unalias(ft).(*types2.Pointer); !fp {
						ft = types2.NewPointer(ft)
					}
				}
				out = append(out, collectTypeMethodsRec(ft, visited)...)
			}
		}
	}
	return out
}

func canonicalTypeKey(t types2.Type) string {
	if t == nil {
		return ""
	}
	t = types2.Unalias(t)
	switch tt := t.(type) {
	case *types2.Basic:
		switch tt.Kind() {
		case types2.Byte:
			return "uint8"
		case types2.Rune:
			return "int32"
		default:
			return tt.Name()
		}
	case *types2.Named:
		if tt.Obj() == nil {
			return tt.String()
		}
		return formatNamedSym(tt, "")
	case *types2.Struct:
		if tt.NumFields() == 0 {
			return "struct{}"
		}
		parts := make([]string, tt.NumFields())
		for i := 0; i < tt.NumFields(); i++ {
			f := tt.Field(i)
			fn := f.Name()
			if !f.Exported() && f.Pkg() != nil && f.Pkg().Path() != "" {
				fn = f.Pkg().Path() + "." + fn
			}
			emb := ""
			if f.Embedded() {
				emb = "@E"
			}
			tag := tt.Tag(i)
			if tag != "" {
				tag = "`" + strings.ReplaceAll(tag, ",", ";") + "`"
			}
			parts[i] = fn + emb + ":" + canonicalTypeKey(f.Type()) + tag
		}
		return "struct{" + strings.Join(parts, ";") + "}"
	case *types2.Pointer:
		return "*" + canonicalTypeKey(tt.Elem())
	case *types2.Slice:
		return "[]" + canonicalTypeKey(tt.Elem())
	case *types2.Array:
		return fmt.Sprintf("[%d]%s", tt.Len(), canonicalTypeKey(tt.Elem()))
	case *types2.Map:
		return "map[" + canonicalTypeKey(tt.Key()) + "]" + canonicalTypeKey(tt.Elem())
	case *types2.Chan:
		return fmt.Sprintf("chan%d(%s)", tt.Dir(), canonicalTypeKey(tt.Elem()))
	case *types2.Interface:
		ms := sortedInterfaceMethods(tt)
		if len(ms) == 0 {
			return "interface{}"
		}
		parts := make([]string, len(ms))
		for i, m := range ms {
			parts[i] = canonicalMethodKey(m)
		}
		return "interface{" + strings.Join(parts, ";") + "}"
	case *types2.Signature:
		var ps, rs []string
		for i := 0; i < tt.Params().Len(); i++ {
			pt := canonicalTypeKey(tt.Params().At(i).Type())
			if tt.Variadic() && i == tt.Params().Len()-1 {
				pt = "..." + strings.TrimPrefix(pt, "[]")
			}
			ps = append(ps, pt)
		}
		for i := 0; i < tt.Results().Len(); i++ {
			rs = append(rs, canonicalTypeKey(tt.Results().At(i).Type()))
		}
		return "func(" + strings.Join(ps, ";") + ")(" + strings.Join(rs, ";") + ")"
	default:
		return strings.ReplaceAll(tt.String(), ",", ";")
	}
}

func canonicalMethodKey(fn *types2.Func) string {
	if fn == nil {
		return ""
	}
	name := fn.Name()
	if !fn.Exported() && fn.Pkg() != nil && fn.Pkg().Path() != "" {
		name = fn.Pkg().Path() + "." + name
	}
	sig, ok := fn.Type().(*types2.Signature)
	if !ok || sig == nil {
		return name
	}
	var ps, rs []string
	for i := 0; i < sig.Params().Len(); i++ {
		pt := canonicalTypeKey(sig.Params().At(i).Type())
		if sig.Variadic() && i == sig.Params().Len()-1 {
			pt = "..." + strings.TrimPrefix(pt, "[]")
		}
		ps = append(ps, pt)
	}
	for i := 0; i < sig.Results().Len(); i++ {
		rs = append(rs, canonicalTypeKey(sig.Results().At(i).Type()))
	}
	return name + "(" + strings.Join(ps, ";") + ")(" + strings.Join(rs, ";") + ")"
}

func (fb *funcBuilder) makeTypeAssertExpr(targetT types2.Type, xExpr Expr, resTid TypeID, commaOk bool, line uint32) Expr {
	if iface, isIface := targetT.Underlying().(*types2.Interface); isIface {
		methods := sortedInterfaceMethods(iface)
		names := make([]string, len(methods))
		for i, m := range methods {
			names[i] = canonicalMethodKey(m)
		}
		return Expr{
			Kind:    ExprTypeAssert,
			Type:    resTid,
			IntVal:  -1,
			ExtSym:  fb.b.pkg.Intern(strings.Join(names, ",")),
			BoolVal: commaOk,
			Args:    []Expr{xExpr},
			Line:    line,
		}
	}
	cSym := fb.b.concreteTypeSym(targetT)
	return Expr{
		Kind:    ExprTypeAssert,
		Type:    resTid,
		IntVal:  int64(typeIDHash(cSym)),
		BoolVal: commaOk,
		Args:    []Expr{xExpr},
		Line:    line,
	}
}

func (b *builder) getOrCreateValRecvWrapper(fn *types2.Func, origSym string, directIface bool) string {
	key := origSym
	wrapSym := origSym + "$iface"
	if directIface {
		key = origSym + "$direct"
		wrapSym = origSym + "$direct$iface"
	}
	if existing, ok := b.valWrapMap[key]; ok {
		return existing
	}
	b.valWrapMap[key] = wrapSym
	sig, _ := fn.Type().(*types2.Signature)
	recvValTid := b.internType(sig.Recv().Type())
	recvPtrTid := b.internPointerTo(recvValTid)

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".recv")}
	pTypes := []TypeID{recvPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".recv"), Type: recvPtrTid, IsParam: true},
		},
	}
	recvLocal := Expr{Kind: ExprLocal, Type: recvPtrTid, LocalIdx: 0}
	var recvArg Expr
	if directIface {
		recvArg = b.wrapDirectIfaceExpr(sig.Recv().Type(), recvLocal)
	} else {
		recvArg = Expr{
			Kind: ExprDeref,
			Type: recvValTid,
			Args: []Expr{recvLocal},
		}
	}
	callArgs := []Expr{recvArg}
	for i := 0; i < sig.Params().Len(); i++ {
		p := sig.Params().At(i)
		pt := b.internType(p.Type())
		pn := b.pkg.Intern(p.Name())
		pNames = append(pNames, pn)
		pTypes = append(pTypes, pt)
		idx := int32(len(body.Locals))
		body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
		callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
	}
	var rTypes []TypeID
	for i := 0; i < sig.Results().Len(); i++ {
		rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := findInterfaceMethodSlot(recvIface, fn)
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if monoFID, ok := b.monoMap[origSym]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: monoFID, Args: callArgs}
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: b.pkg.Intern(origSym), Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(wrapSym),
		Sym:         b.pkg.Intern(wrapSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = body
	return wrapSym
}

// getOrCreateValDirectWrapper synthesizes a direct value-receiver callable wrapper
// for bodyless compiler-intrinsic methods (simd/archsimd.*) so abi.Method.Tfn
// and reflect.Type.MethodByName("Add").Func work without undefined symbols.
func (b *builder) getOrCreateValDirectWrapper(fn *types2.Func, origSym string) string {
	key := "dir$" + origSym
	if wrapSym, ok := b.valWrapMap[key]; ok {
		return wrapSym
	}
	wrapSym := origSym + "$tfn"
	b.valWrapMap[key] = wrapSym
	sig, _ := fn.Type().(*types2.Signature)
	recvValTid := b.internType(sig.Recv().Type())

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".recv")}
	pTypes := []TypeID{recvValTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".recv"), Type: recvValTid, IsParam: true},
		},
	}
	callArgs := []Expr{{Kind: ExprLocal, Type: recvValTid, LocalIdx: 0}}
	for i := 0; i < sig.Params().Len(); i++ {
		p := sig.Params().At(i)
		pt := b.internType(p.Type())
		pn := b.pkg.Intern(p.Name())
		pNames = append(pNames, pn)
		pTypes = append(pTypes, pt)
		idx := int32(len(body.Locals))
		body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
		callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
	}
	var rTypes []TypeID
	for i := 0; i < sig.Results().Len(); i++ {
		rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	callExpr := Expr{Kind: ExprExtCall, Type: retTid, ExtSym: b.pkg.Intern(origSym), Args: callArgs}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(wrapSym),
		Sym:         b.pkg.Intern(wrapSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = body
	return wrapSym
}

// getOrCreatePromotedWrapper synthesizes a vtable/Tfn thunk for a method promoted
// through embedded struct/pointer/interface fields (len(index) > 1).
func (b *builder) getOrCreatePromotedWrapper(srcType types2.Type, cSym string, fn *types2.Func, index []int, origSym string, byValue bool) string {
	key := fmt.Sprintf("prom$%s$%s$%v", cSym, fn.Name(), index)
	wrapSym := fmt.Sprintf("%s.%s$prom$iface", cSym, fn.Name())
	if byValue {
		key = fmt.Sprintf("promv$%s$%s$%v", cSym, fn.Name(), index)
		wrapSym = fmt.Sprintf("%s.%s$prom$tfn", cSym, fn.Name())
	}
	if existing, ok := b.valWrapMap[key]; ok {
		return existing
	}
	if _, dup := b.valWrapMap["sym$"+wrapSym]; dup {
		if byValue {
			wrapSym = fmt.Sprintf("%s.%s$prom$%d$tfn", cSym, fn.Name(), len(b.valWrapMap))
		} else {
			wrapSym = fmt.Sprintf("%s.%s$prom$%d$iface", cSym, fn.Name(), len(b.valWrapMap))
		}
	}
	b.valWrapMap[key] = wrapSym
	b.valWrapMap["sym$"+wrapSym] = wrapSym

	sig, _ := fn.Type().(*types2.Signature)
	recvParamType := srcType
	if !byValue {
		if _, isPtr := types2.Unalias(srcType).(*types2.Pointer); !isPtr {
			recvParamType = types2.NewPointer(srcType)
		}
	}
	recvParamTid := b.internType(recvParamType)

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".recv")}
	pTypes := []TypeID{recvParamTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".recv"), Type: recvParamTid, IsParam: true},
		},
	}

	directUnwrap := !byValue && isDirectIfaceAggregate(srcType, 0)
	curExpr := Expr{Kind: ExprLocal, Type: recvParamTid, LocalIdx: 0}
	curT := recvParamType
	if directUnwrap {
		curT = srcType
	}
	for _, fIdx := range index[:len(index)-1] {
		if directUnwrap {
			if st, ok := types2.Unalias(curT).Underlying().(*types2.Struct); ok && fIdx == 0 && st.NumFields() == 1 {
				ft := st.Field(0).Type()
				curT = ft
				if !isDirectIfaceAggregate(ft, 0) {
					curExpr = Expr{Kind: ExprConvert, Type: b.internType(ft), Args: []Expr{curExpr}}
					directUnwrap = false
				}
				continue
			}
			directUnwrap = false
			curExpr = b.wrapDirectIfaceExpr(curT, curExpr)
		}
		baseT := types2.Unalias(curT)
		p, curIsPtr := baseT.(*types2.Pointer)
		if curIsPtr {
			baseT = types2.Unalias(p.Elem())
		}
		st, ok := baseT.Underlying().(*types2.Struct)
		if !ok || fIdx >= st.NumFields() {
			break
		}
		ft := st.Field(fIdx).Type()
		fTid := b.internType(ft)
		fieldExpr := Expr{Kind: ExprField, Type: fTid, FieldIdx: int32(fIdx), Args: []Expr{curExpr}}
		if _, isPtr := types2.Unalias(ft).(*types2.Pointer); isPtr {
			curExpr = fieldExpr
			curT = ft
		} else if _, isIface := ft.Underlying().(*types2.Interface); isIface {
			curExpr = fieldExpr
			curT = ft
		} else if byValue && !curIsPtr {
			curExpr = fieldExpr
			curT = ft
		} else {
			curExpr = Expr{Kind: ExprAddr, Type: b.internPointerTo(fTid), Args: []Expr{fieldExpr}}
			curT = types2.NewPointer(ft)
		}
	}

	// Adapt curExpr to match fn's receiver (pointer vs value vs interface).
	if sig != nil && sig.Recv() != nil {
		recvT := sig.Recv().Type()
		_, recvIsPtr := types2.Unalias(recvT).(*types2.Pointer)
		_, recvIsIface := recvT.Underlying().(*types2.Interface)
		_, curIsPtr := types2.Unalias(curT).(*types2.Pointer)
		if directUnwrap && !recvIsPtr && !recvIsIface {
			curExpr = b.wrapDirectIfaceExpr(recvT, curExpr)
		} else if !recvIsPtr && !recvIsIface && curIsPtr {
			curExpr = Expr{Kind: ExprDeref, Type: b.internType(recvT), Args: []Expr{curExpr}}
		}
	}

	callArgs := []Expr{curExpr}
	for i := 0; i < sig.Params().Len(); i++ {
		p := sig.Params().At(i)
		pt := b.internType(p.Type())
		pn := b.pkg.Intern(p.Name())
		pNames = append(pNames, pn)
		pTypes = append(pTypes, pt)
		idx := int32(len(body.Locals))
		body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
		callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
	}
	var rTypes []TypeID
	for i := 0; i < sig.Results().Len(); i++ {
		rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if recvIface, isIface := curT.Underlying().(*types2.Interface); isIface {
		mIdx := 0
		for i, im := range sortedInterfaceMethods(recvIface) {
			if im.Name() == fn.Name() {
				mIdx = i
				break
			}
		}
		callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
	} else if sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := findInterfaceMethodSlot(recvIface, fn)
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if monoFID, ok := b.monoMap[origSym]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: monoFID, Args: callArgs}
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: b.pkg.Intern(origSym), Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(wrapSym),
		Sym:         b.pkg.Intern(wrapSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = body
	return wrapSym
}

func (b *builder) getOrCreateMethodExprThunk(fn *types2.Func, recvT types2.Type, selIndex []int, extraTArgs []types2.Type, resolve func(types2.Type) types2.Type) FuncID {
	if resolve == nil {
		resolve = func(t types2.Type) types2.Type { return t }
	}
	sig, _ := fn.Type().(*types2.Signature)
	// Walk embedded fields first to find the actual method owner type.
	ownerT := recvT
	if recvT != nil && len(selIndex) > 1 {
		ownerT = walkFieldChainType(recvT, selIndex[:len(selIndex)-1])
	}
	var monoFID FuncID
	hasMono := false
	origFn := fn.Origin()
	if fd, isGen := b.genericFuncs[origFn]; isGen && ownerT != nil {
		targs := extractRecvTypeArgs(ownerT)
		targs = append(targs, extraTArgs...)
		if len(targs) > 0 {
			monoFID = b.instantiateGenericFunc(origFn, fd, targs)
			hasMono = true
		}
	}
	needsAdapt := len(selIndex) > 1
	if !needsAdapt && sig != nil && sig.Recv() != nil && recvT != nil {
		wantRecvT := resolve(sig.Recv().Type())
		_, wantPtr := wantRecvT.(*types2.Pointer)
		_, havePtr := recvT.Underlying().(*types2.Pointer)
		if wantPtr != havePtr {
			needsAdapt = true
		}
		if _, isIface := recvT.Underlying().(*types2.Interface); isIface {
			needsAdapt = true
		}
	}
	if !needsAdapt || recvT == nil {
		if hasMono {
			return b.getOrCreateLocalFuncValueThunk(monoFID)
		}
		return b.getOrCreateFuncValueThunk(fn)
	}
	recvKey := types2.TypeString(recvT, func(p *types2.Package) string { return p.Path() })
	cacheKey := "mexpr$" + recvKey + "$" + fn.Name()
	if hasMono {
		cacheKey += "$" + b.pkg.Str(b.pkg.Funcs[monoFID].Sym)
	} else if len(extraTArgs) > 0 {
		for _, ta := range extraTArgs {
			cacheKey += "$" + canonicalTypeKey(ta)
		}
	}
	if fid, ok := b.thunkMap[cacheKey]; ok {
		return fid
	}
	fid := FuncID(len(b.pkg.Funcs))
	thunkSym := fmt.Sprintf("%s$mexpr$%d$%s$thunk", b.pkg.Path, fid, fn.Name())
	envPtrTid := b.internType(types2.Typ[types2.UnsafePointer])
	recvTid := b.internType(recvT)
	pNames := []StrID{b.pkg.Intern(".env"), b.pkg.Intern(".recv")}
	pTypes := []TypeID{envPtrTid, recvTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
			{Name: b.pkg.Intern(".recv"), Type: recvTid, IsParam: true},
		},
	}
	recvExpr := Expr{Kind: ExprLocal, Type: recvTid, LocalIdx: 1}
	curT := recvT
	if len(selIndex) > 1 {
		for _, fi := range selIndex[:len(selIndex)-1] {
			st := unwrapStruct(curT)
			if st == nil || fi >= st.NumFields() {
				break
			}
			ft := resolve(st.Field(fi).Type())
			recvExpr = Expr{Kind: ExprField, Type: b.internType(ft), FieldIdx: int32(fi), Args: []Expr{recvExpr}}
			curT = ft
		}
	}
	var restArgs []Expr
	var rTypes []TypeID
	if hasMono {
		monoFS := b.pkg.Funcs[monoFID]
		for i := 1; i < len(monoFS.ParamTypes); i++ {
			pt := monoFS.ParamTypes[i]
			pn := b.pkg.Intern(fmt.Sprintf("p%d", i-1))
			if i < len(monoFS.ParamNames) && monoFS.ParamNames[i] != 0 {
				pn = monoFS.ParamNames[i]
			}
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			restArgs = append(restArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
		rTypes = append(rTypes, monoFS.ResultTypes...)
	} else if sig != nil {
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pt := b.internType(resolve(p.Type()))
			pn := b.pkg.Intern(p.Name())
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			restArgs = append(restArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(resolve(sig.Results().At(i).Type())))
		}
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}

	var callExpr Expr
	if recvIface, isIface := curT.Underlying().(*types2.Interface); isIface {
		mIdx := findInterfaceMethodSlot(recvIface, fn)
		callArgs := append([]Expr{recvExpr}, restArgs...)
		callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
	} else {
		if sig != nil && sig.Recv() != nil {
			wantRecvT := resolve(sig.Recv().Type())
			if _, wantPtr := wantRecvT.(*types2.Pointer); wantPtr {
				if _, havePtr := curT.Underlying().(*types2.Pointer); !havePtr {
					body.Locals[1].Escapes = true
					recvExpr = Expr{Kind: ExprAddr, Type: b.internPointerTo(recvExpr.Type), Args: []Expr{recvExpr}}
				}
			} else if _, havePtr := curT.Underlying().(*types2.Pointer); havePtr {
				recvExpr = Expr{Kind: ExprDeref, Type: b.pkg.Types[recvExpr.Type].Elem, Args: []Expr{recvExpr}}
			}
		}
		callArgs := append([]Expr{recvExpr}, restArgs...)
		if hasMono {
			callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: monoFID, Args: callArgs}
		} else if origFID, ok := b.funcMap[fn]; ok {
			callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
		} else {
			symID := b.recordExternalFunc(fn)
			callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: symID, Args: callArgs}
		}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	var targetLine uint32
	thunkFlags := FlagHasBody | FlagExportableBody
	if monoFID != 0 && int(monoFID) < len(b.pkg.Funcs) {
		targetLine = b.pkg.Funcs[monoFID].Line
		if (b.pkg.Funcs[monoFID].Flags & FlagUintptrEscapes) != 0 {
			thunkFlags |= FlagUintptrEscapes
		}
	} else if origFID, ok := b.funcMap[fn]; ok && int(origFID) < len(b.pkg.Funcs) {
		targetLine = b.pkg.Funcs[origFID].Line
		if (b.pkg.Funcs[origFID].Flags & FlagUintptrEscapes) != 0 {
			thunkFlags |= FlagUintptrEscapes
		}
	} else if fn != nil {
		targetLine = b.encodePos(fn.Pos())
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(thunkSym),
		Sym:         b.pkg.Intern(thunkSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       thunkFlags,
		Line:        targetLine,
	})
	b.pkg.Bodies[fid] = body
	b.thunkMap[cacheKey] = fid
	return fid
}

func (b *builder) getOrCreateFuncValueThunk(fn *types2.Func) FuncID {
	origSym := FuncSymbol(fn)
	if origFID, ok := b.funcMap[fn]; ok {
		origSym = b.pkg.Str(b.pkg.Funcs[origFID].Sym)
	}
	if fid, ok := b.thunkMap[origSym]; ok {
		return fid
	}
	thunkSym := origSym + "$thunk"
	if _, isLocal := b.funcMap[fn]; !isLocal {
		thunkSym = b.pkg.Path + "$" + origSym + "$thunk"
	}
	sig, _ := fn.Type().(*types2.Signature)
	envPtrTid := b.internType(types2.Typ[types2.UnsafePointer])

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
	}
	var callArgs []Expr
	if sig != nil {
		if sig.Recv() != nil {
			pt := b.internType(sig.Recv().Type())
			pn := b.pkg.Intern(".recv")
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pt := b.internType(p.Type())
			pn := b.pkg.Intern(p.Name())
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
	}
	var rTypes []TypeID
	if sig != nil {
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
		}
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := findInterfaceMethodSlot(recvIface, fn)
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		symID := b.recordExternalFunc(fn)
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: symID, Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	var targetLine uint32
	if origFID, ok := b.funcMap[fn]; ok && int(origFID) < len(b.pkg.Funcs) {
		targetLine = b.pkg.Funcs[origFID].Line
	} else if fn != nil {
		targetLine = b.encodePos(fn.Pos())
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(thunkSym),
		Sym:         b.pkg.Intern(thunkSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
		Line:        targetLine,
	})
	b.pkg.Bodies[fid] = body
	b.thunkMap[origSym] = fid
	return fid
}

// getOrCreateLocalFuncValueThunk builds a swiftself-compatible $thunk wrapper
// for an already-instantiated local FuncID (such as a monomorphized generic
// function used as a first-class function value, e.g. `slices.Compare`).
func (b *builder) getOrCreateLocalFuncValueThunk(origFID FuncID) FuncID {
	origFS := b.pkg.Funcs[origFID]
	origSym := b.pkg.Str(origFS.Sym)
	if fid, ok := b.thunkMap[origSym]; ok {
		return fid
	}
	thunkSym := origSym + "$thunk"
	envPtrTid := b.internType(types2.Typ[types2.UnsafePointer])

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
	}
	var callArgs []Expr
	for i, pt := range origFS.ParamTypes {
		pn := b.pkg.Intern(fmt.Sprintf("p%d", i))
		if i < len(origFS.ParamNames) && origFS.ParamNames[i] != 0 {
			pn = origFS.ParamNames[i]
		}
		pNames = append(pNames, pn)
		pTypes = append(pTypes, pt)
		idx := int32(len(body.Locals))
		body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
		callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
	}
	rTypes := append([]TypeID(nil), origFS.ResultTypes...)
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	callExpr := Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(thunkSym),
		Sym:         b.pkg.Intern(thunkSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
		Line:        origFS.Line,
	})
	b.pkg.Bodies[fid] = body
	b.thunkMap[origSym] = fid
	return fid
}

func (b *builder) getOrCreateBoundMethodThunk(fn *types2.Func, recvType types2.Type, recvTid TypeID, extraTArgs []types2.Type, resolve func(types2.Type) types2.Type) (FuncID, TypeID) {
	if resolve == nil {
		resolve = func(t types2.Type) types2.Type { return t }
	}
	origSym := FuncSymbol(fn)
	var monoFID FuncID
	hasMono := false
	origFn := fn.Origin()
	if fd, isGen := b.genericFuncs[origFn]; isGen && recvType != nil {
		targs := extractRecvTypeArgs(recvType)
		targs = append(targs, extraTArgs...)
		if len(targs) > 0 {
			monoFID = b.instantiateGenericFunc(origFn, fd, targs)
			origSym = b.pkg.Str(b.pkg.Funcs[monoFID].Sym)
			hasMono = true
		}
	}
	if !hasMono {
		if origFID, ok := b.funcMap[fn]; ok {
			origSym = b.pkg.Str(b.pkg.Funcs[origFID].Sym)
		}
	}
	key := "bound$" + origSym
	if !hasMono && recvType != nil {
		if _, isIface := recvType.Underlying().(*types2.Interface); isIface {
			key += "$" + canonicalTypeKey(recvType)
		}
	}
	ptrSz := int64(b.cp.Target.PointerSize)
	fnPtrTid := b.internType(types2.Typ[types2.UnsafePointer])
	envStructTid := TypeID(len(b.pkg.Types))
	recvTD := b.pkg.Types[recvTid]
	recvAlign := recvTD.Align
	if recvAlign < 1 {
		recvAlign = 1
	}
	recvOff := (ptrSz + recvAlign - 1) &^ (recvAlign - 1)
	structAlign := ptrSz
	if recvAlign > structAlign {
		structAlign = recvAlign
	}
	structSize := (recvOff + recvTD.Size + structAlign - 1) &^ (structAlign - 1)
	b.pkg.Types = append(b.pkg.Types, TypeDesc{
		Kind:        TypeStruct,
		Size:        structSize,
		Align:       structAlign,
		HasPointers: recvTD.HasPointers || recvTD.Kind == TypePointer || recvTD.Kind == TypeUnsafePtr || recvTD.Kind == TypeSlice || recvTD.Kind == TypeString || recvTD.Kind == TypeInterface || recvTD.Kind == TypeSignature || recvTD.Kind == TypeMap || recvTD.Kind == TypeChan,
		Fields: []FieldDesc{
			{Name: b.pkg.Intern(".fn"), Type: fnPtrTid, Offset: 0},
			{Name: b.pkg.Intern("recv"), Type: recvTid, Offset: recvOff},
		},
	})
	if fid, ok := b.thunkMap[key]; ok {
		return fid, envStructTid
	}
	thunkSym := b.pkg.Path + "$" + origSym + "$bound"
	sig, _ := fn.Type().(*types2.Signature)
	envPtrTid := b.internPointerTo(envStructTid)

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
	}
	envLoad := Expr{Kind: ExprLocal, Type: envPtrTid, LocalIdx: 0}
	recvField := Expr{Kind: ExprField, Type: recvTid, FieldIdx: 1, Args: []Expr{envLoad}}
	callArgs := []Expr{recvField}
	var rTypes []TypeID
	if hasMono {
		monoFS := b.pkg.Funcs[monoFID]
		for i := 1; i < len(monoFS.ParamTypes); i++ {
			pt := monoFS.ParamTypes[i]
			pn := b.pkg.Intern(fmt.Sprintf("p%d", i-1))
			if i < len(monoFS.ParamNames) && monoFS.ParamNames[i] != 0 {
				pn = monoFS.ParamNames[i]
			}
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
		rTypes = append(rTypes, monoFS.ResultTypes...)
	} else if sig != nil {
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pt := b.internType(resolve(p.Type()))
			pn := b.pkg.Intern(p.Name())
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(resolve(sig.Results().At(i).Type())))
		}
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if recvType != nil {
		if recvIface, isIface := recvType.Underlying().(*types2.Interface); isIface {
			mIdx := 0
			for i, im := range sortedInterfaceMethods(recvIface) {
				if im.Name() == fn.Name() {
					mIdx = i
					break
				}
			}
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind == ExprInvalid && sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := findInterfaceMethodSlot(recvIface, fn)
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if hasMono {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: monoFID, Args: callArgs}
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		symID := b.recordExternalFunc(fn)
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: symID, Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	var targetLine uint32
	thunkFlags := FlagHasBody | FlagExportableBody
	if monoFID != 0 && int(monoFID) < len(b.pkg.Funcs) {
		targetLine = b.pkg.Funcs[monoFID].Line
		if (b.pkg.Funcs[monoFID].Flags & FlagUintptrEscapes) != 0 {
			thunkFlags |= FlagUintptrEscapes
		}
	} else if origFID, ok := b.funcMap[fn]; ok && int(origFID) < len(b.pkg.Funcs) {
		targetLine = b.pkg.Funcs[origFID].Line
		if (b.pkg.Funcs[origFID].Flags & FlagUintptrEscapes) != 0 {
			thunkFlags |= FlagUintptrEscapes
		}
	} else if fn != nil {
		targetLine = b.encodePos(fn.Pos())
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(thunkSym),
		Sym:         b.pkg.Intern(thunkSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       thunkFlags,
		Line:        targetLine,
	})
	b.pkg.Bodies[fid] = body
	b.thunkMap[key] = fid
	return fid, envStructTid
}

func (fb *funcBuilder) lowerFuncLit(fl *syntax.FuncLit, sigTid TypeID, line uint32) Expr {
	// 1. Collect free outer variables referenced inside the closure body.
	var capVars []*types2.Var
	capSeen := make(map[*types2.Var]bool)
	syntax.Inspect(fl.Body, func(n syntax.Node) bool {
		if nm, ok := n.(*syntax.Name); ok {
			if v, ok := fb.b.cp.Info.Uses[nm].(*types2.Var); ok {
				if _, isOuter := fb.locals[v]; isOuter {
					if !capSeen[v] {
						capSeen[v] = true
						capVars = append(capVars, v)
					}
				} else if _, isOuterCap := fb.captured[v]; isOuterCap {
					if !capSeen[v] {
						capSeen[v] = true
						capVars = append(capVars, v)
					}
				}
			}
		}
		return true
	})

	// 2. Build inline *funcval env struct type { .fn unsafe.Pointer, *T0, *T1, ... }
	// and gather pointer expressions to captured cells.
	ptrSz := int64(fb.b.cp.Target.PointerSize)
	fnPtrTid := fb.b.internType(types2.Typ[types2.UnsafePointer])
	envStructTid := TypeID(len(fb.b.pkg.Types))
	fb.b.pkg.Types = append(fb.b.pkg.Types, TypeDesc{}) // Reserve slot before interning field pointer types!
	envFields := make([]FieldDesc, len(capVars)+1)
	envFields[0] = FieldDesc{
		Name:   fb.b.pkg.Intern(".fn"),
		Type:   fnPtrTid,
		Offset: 0,
	}
	capMap := make(map[*types2.Var]int32, len(capVars))
	capByVal := make(map[*types2.Var]bool)
	capPtrExprs := make([]Expr, len(capVars))

	for i, cv := range capVars {
		vTid := fb.b.internType(fb.resolveType(cv.Type()))
		pTid := fb.b.internPointerTo(vTid)
		capMap[cv] = int32(i + 1)

		var byVal bool
		if lidx, isLocal := fb.locals[cv]; isLocal {
			vSz := int64(0)
			if int(vTid) < len(fb.b.pkg.Types) {
				vSz = fb.b.pkg.Types[vTid].Size
			}
			// Capture read-only outer locals (never reassigned, never address-taken,
			// not named results, <= 128B) directly by value in `.env`, avoiding
			// eager Block-0 heap cell allocations (matching Go cmd/compile).
			if fb.mutatedOrAddr != nil && !fb.mutatedOrAddr[cv] && !fb.body.Locals[lidx].IsResult && vSz > 0 && vSz <= 128 {
				byVal = true
			}
			if byVal {
				capByVal[cv] = true
				envFields[i+1] = FieldDesc{
					Name: fb.b.pkg.Intern(cv.Name()),
					Type: vTid,
				}
				capPtrExprs[i] = Expr{Kind: ExprLocal, Type: vTid, LocalIdx: lidx, Line: line}
			} else {
				// Mark outer local as escaping so its storage cell is heap-allocated!
				fb.body.Locals[lidx].Escapes = true
				envFields[i+1] = FieldDesc{
					Name: fb.b.pkg.Intern(cv.Name()),
					Type: pTid,
				}
				capPtrExprs[i] = Expr{
					Kind: ExprAddr,
					Type: pTid,
					Args: []Expr{{Kind: ExprLocal, Type: vTid, LocalIdx: lidx, Line: line}},
					Line: line,
				}
			}
		} else if outerFieldIdx, isOuterCap := fb.captured[cv]; isOuterCap {
			envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
			if fb.capturedByVal[cv] {
				capByVal[cv] = true
				envFields[i+1] = FieldDesc{
					Name: fb.b.pkg.Intern(cv.Name()),
					Type: vTid,
				}
				capPtrExprs[i] = Expr{Kind: ExprField, Type: vTid, FieldIdx: outerFieldIdx, Args: []Expr{envLoad}, Line: line}
			} else {
				envFields[i+1] = FieldDesc{
					Name: fb.b.pkg.Intern(cv.Name()),
					Type: pTid,
				}
				capPtrExprs[i] = Expr{Kind: ExprField, Type: pTid, FieldIdx: outerFieldIdx, Args: []Expr{envLoad}, Line: line}
			}
		}
	}
	fb.b.pkg.Types[envStructTid] = layoutEnvStructDesc(fb.b.pkg, envFields, ptrSz)
	envPtrTid := fb.b.internPointerTo(envStructTid)

	// 3. Register synthesized closure function `<enclosing>.funcN` (or `<enclosing>.N` if nested).
	var fnName, fnSym string
	if fb.enclosingSym != "" {
		fb.closureSeq++
		if fb.isClosure {
			fnName = fmt.Sprintf("%d", fb.closureSeq)
		} else {
			fnName = fmt.Sprintf("func%d", fb.closureSeq)
		}
		fnSym = fb.enclosingSym + "." + fnName
	} else {
		fb.b.anonSeq++
		fnName = fmt.Sprintf("func%d", fb.b.anonSeq)
		fnSym = fb.b.pkg.Path + "." + fnName
	}
	fid := FuncID(len(fb.b.pkg.Funcs))

	origSig, _ := fb.b.cp.Info.Types[fl].Type.(*types2.Signature)
	sig, _ := fb.resolveType(origSig).(*types2.Signature)
	pNames := []StrID{fb.b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	var rTypes []TypeID
	if sig != nil {
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pNames = append(pNames, fb.b.pkg.Intern(p.Name()))
			pTypes = append(pTypes, fb.b.internType(fb.resolveType(p.Type())))
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, fb.b.internType(fb.resolveType(sig.Results().At(i).Type())))
		}
	}

	flLine := fb.b.encodePos(fl.Pos())
	if flLine == 0 {
		flLine = line
	}
	fb.b.pkg.Funcs = append(fb.b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        fb.b.pkg.Intern(fnName),
		Sym:         fb.b.pkg.Intern(fnSym),
		SigType:     sigTid,
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
		Line:        flLine,
	})

	// 4. Lower closure body with captured-var redirection through param 0 (.env).
	cfb := &funcBuilder{
		b:              fb.b,
		sig:            sig,
		enclosingSym:   fnSym,
		isClosure:      true,
		typeSubst:      fb.typeSubst,
		localTypeSubst: fb.localTypeSubst,
		body:        &FuncBody{Func: fid},
		locals:         make(map[*types2.Var]int32),
		captured:       capMap,
		capturedByVal:  capByVal,
		mutatedOrAddr:  fb.mutatedOrAddr,
		envLocalIdx:    0,
		envPtrType:     envPtrTid,
	}
	cfb.body.Locals = append(cfb.body.Locals, LocalVar{
		Name:    fb.b.pkg.Intern(".env"),
		Type:    envPtrTid,
		IsParam: true,
	})
	if origSig != nil {
		for i := 0; i < origSig.Params().Len(); i++ {
			cfb.addLocal(origSig.Params().At(i), true)
		}
		for i := 0; i < origSig.Results().Len(); i++ {
			rv := origSig.Results().At(i)
			if rv.Name() != "" {
				idx := cfb.addLocal(rv, false)
				cfb.body.Locals[idx].IsResult = true
				cfb.namedResults = append(cfb.namedResults, idx)
			}
		}
	}
	cfb.hasLoopDefer = astHasLoopDefer(fl.Body.List)
	cfb.body.Stmts = cfb.lowerStmts(fl.Body.List)
	if (sig == nil || sig.Results().Len() == 0) && fl.Body != nil && fl.Body.Rbrace.IsKnown() &&
		(len(cfb.body.Stmts) == 0 || cfb.body.Stmts[len(cfb.body.Stmts)-1].Kind != StmtReturn) {
		cfb.body.Stmts = append(cfb.body.Stmts, Stmt{
			Kind: StmtReturn,
			Line: fb.b.encodePos(fl.Body.Rbrace),
		})
	}
	fb.b.pkg.Bodies[fid] = cfb.body
	if cfb.hasLoop {
		fb.b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}

	return Expr{
		Kind:     ExprClosure,
		Type:     sigTid,
		FuncRef:  fid,
		FieldIdx: int32(envStructTid),
		Args:     capPtrExprs,
		Line:     line,
	}
}

// layoutEnvStructDesc computes exact natural-aligned field offsets, total size,
// alignment, and GC pointer prefix (PtrBytes/HasPointers) for a closure `.env`
// struct whose fields may mix pointer cells and read-only by-value captures.
func layoutEnvStructDesc(pkg *Package, fields []FieldDesc, ptrSz int64) TypeDesc {
	var off int64
	maxAlign := ptrSz
	if maxAlign <= 0 {
		maxAlign = 8
	}
	var ptrEnd int64
	hasPtrs := false
	for i := range fields {
		fSz := ptrSz
		fAl := ptrSz
		fHasPtr := false
		fPtrBytes := int64(0)
		if tid := fields[i].Type; int(tid) < len(pkg.Types) && tid != 0 {
			td := pkg.Types[tid]
			if td.Size > 0 {
				fSz = td.Size
			} else if td.Kind == TypeStruct || td.Kind == TypeArray {
				fSz = 0
			}
			if td.Align > 0 {
				fAl = td.Align
			} else {
				fAl = 1
			}
			fHasPtr = td.HasPointers
			fPtrBytes = td.PtrBytes
		}
		if fAl <= 0 {
			fAl = 1
		}
		if fAl > maxAlign {
			maxAlign = fAl
		}
		off = (off + fAl - 1) &^ (fAl - 1)
		fields[i].Offset = off
		if i > 0 && (fHasPtr || fPtrBytes > 0) {
			hasPtrs = true
			pb := fPtrBytes
			if pb <= 0 {
				pb = fSz
			}
			if off+pb > ptrEnd {
				ptrEnd = off + pb
			}
		}
		off += fSz
	}
	totalSz := (off + maxAlign - 1) &^ (maxAlign - 1)
	if totalSz < ptrSz {
		totalSz = ptrSz
	}
	return TypeDesc{
		Kind:        TypeStruct,
		Size:        totalSz,
		Align:       maxAlign,
		PtrBytes:    ptrEnd,
		HasPointers: hasPtrs,
		Fields:      fields,
	}
}

// computeMutatedOrAddrVars scans a function body AST (including all nested
// closures) and returns the set of variables that are reassigned after initial
// definition, address-taken (`&v` or `&v.f` on value types), or used as the
// non-pointer receiver of a method value/call. Variables NOT in this set are
// immutable after initialization and safe for closures to capture by value.
// Returns nil if the function uses `goto` (forcing conservative pointer capture).
func computeMutatedOrAddrVars(info *types2.Info, root syntax.Node) map[*types2.Var]bool {
	if info == nil || root == nil {
		return nil
	}
	mutated := make(map[*types2.Var]bool)
	hasGoto := false

	isIndirectType := func(e syntax.Expr) bool {
		if tv, ok := info.Types[e]; ok && tv.Type != nil {
			switch tv.Type.Underlying().(type) {
			case *types2.Pointer, *types2.Slice, *types2.Map, *types2.Interface:
				return true
			}
		}
		return false
	}

	var markBaseVar func(e syntax.Expr)
	markBaseVar = func(e syntax.Expr) {
		for e != nil {
			switch x := e.(type) {
			case *syntax.ParenExpr:
				e = x.X
			case *syntax.SelectorExpr:
				if isIndirectType(x.X) {
					return
				}
				e = x.X
			case *syntax.IndexExpr:
				if isIndirectType(x.X) {
					return
				}
				e = x.X
			case *syntax.Name:
				if obj := info.Uses[x]; obj != nil {
					if v, ok := obj.(*types2.Var); ok {
						mutated[v] = true
					}
				}
				if obj := info.Defs[x]; obj != nil {
					if v, ok := obj.(*types2.Var); ok {
						mutated[v] = true
					}
				}
				return
			default:
				return
			}
		}
	}

	unpackLHS := func(e syntax.Expr) []syntax.Expr {
		if le, ok := e.(*syntax.ListExpr); ok {
			return le.ElemList
		}
		if e == nil {
			return nil
		}
		return []syntax.Expr{e}
	}

	syntax.Inspect(root, func(n syntax.Node) bool {
		if n == nil || hasGoto {
			return false
		}
		switch s := n.(type) {
		case *syntax.BranchStmt:
			if s.Tok == syntax.Goto {
				hasGoto = true
				return false
			}
		case *syntax.AssignStmt:
			for _, le := range unpackLHS(s.Lhs) {
				if s.Op == syntax.Def {
					if nm, ok := le.(*syntax.Name); ok {
						if info.Defs[nm] == nil {
							if v, ok := info.Uses[nm].(*types2.Var); ok {
								mutated[v] = true
							}
						}
					} else {
						markBaseVar(le)
					}
				} else {
					markBaseVar(le)
				}
			}
		case *syntax.RangeClause:
			if !s.Def {
				for _, le := range unpackLHS(s.Lhs) {
					markBaseVar(le)
				}
			}
		case *syntax.VarDecl:
			if s.Values == nil {
				for _, nm := range s.NameList {
					if v, ok := info.Defs[nm].(*types2.Var); ok {
						mutated[v] = true
					}
				}
			}
		case *syntax.Operation:
			if s.Op == syntax.And && s.Y == nil {
				markBaseVar(s.X)
			}
		case *syntax.SelectorExpr:
			if sel := info.Selections[s]; sel != nil && sel.Kind() == types2.MethodVal {
				if !isIndirectType(s.X) {
					markBaseVar(s.X)
				}
			}
		}
		return true
	})

	if hasGoto {
		return nil
	}
	return mutated
}
