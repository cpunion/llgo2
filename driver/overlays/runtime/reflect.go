//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

// Runtime hooks pushed to internal/reflectlite, reflect, and internal/runtime/maps.

func init() {
	rtRttiMaterialize()
}

type rtSliceHdr struct {
	Data unsafe.Pointer
	Len  int
	Cap  int
}

type rtSelectCase struct {
	dir int // 1=SelectSend, 2=SelectRecv, 3=SelectDefault
	typ unsafe.Pointer
	ch  unsafe.Pointer
	val unsafe.Pointer
}

func rtTypeKind(t unsafe.Pointer) abi.Kind {
	if t == nil {
		return abi.Invalid
	}
	return (*abi.Type)(t).Kind()
}

func rtTypeSize(t unsafe.Pointer) int64 {
	if t == nil {
		return 8
	}
	sz := int64((*abi.Type)(t).Size_)
	if sz <= 0 {
		return 0
	}
	return sz
}

//go:linkname reflectliteResolveNameOff internal/reflectlite.resolveNameOff
func reflectliteResolveNameOff(ptrInModule unsafe.Pointer, off int32) unsafe.Pointer {
	return rtReflectResolveOff(ptrInModule, off)
}

//go:linkname reflectliteResolveTypeOff internal/reflectlite.resolveTypeOff
func reflectliteResolveTypeOff(rtype unsafe.Pointer, off int32) unsafe.Pointer {
	return rtReflectResolveOff(rtype, off)
}

//go:linkname reflectliteChanlen internal/reflectlite.chanlen
func reflectliteChanlen(p unsafe.Pointer) int {
	if p == nil {
		return 0
	}
	return int(rtChanLen(p))
}

func rtAllocTyped(elemT unsafe.Pointer, n int64) unsafe.Pointer {
	if n <= 0 {
		n = 1
	}
	if elemT != nil {
		if (*abi.Type)(elemT).Size_ == 0 {
			return rtAlloc(0, 0, 0)
		}
		return rtAllocGCTyped(elemT, n)
	}
	return rtAlloc(8*n, 0, 0)
}

type rtIfaceTabKey struct {
	concreteT    unsafe.Pointer
	ifaceT       unsafe.Pointer
	allowPartial bool
}

type rtIfaceTabVal struct {
	tab unsafe.Pointer
	ok  bool
}

var (
	rtIfaceTabLock  int64
	rtIfaceTabCache map[rtIfaceTabKey]rtIfaceTabVal
	rtIfaceTabRoots [][]unsafe.Pointer
)

func rtBuildIfaceTab(concreteT, ifaceT unsafe.Pointer, allowPartial bool) (unsafe.Pointer, bool) {
	if concreteT == nil || ifaceT == nil {
		return nil, false
	}
	key := rtIfaceTabKey{concreteT: concreteT, ifaceT: ifaceT, allowPartial: allowPartial}
	for !rtMutexTryLock(&rtIfaceTabLock) {
		rtProcyield(10)
	}
	if rtIfaceTabCache != nil {
		if cached, found := rtIfaceTabCache[key]; found {
			rtMutexUnlock(&rtIfaceTabLock)
			return cached.tab, cached.ok
		}
	}
	rtMutexUnlock(&rtIfaceTabLock)

	rtRttiMaterialize()
	it := (*abi.InterfaceType)(ifaceT)
	if len(it.Methods) == 0 {
		return concreteT, true
	}
	meta := (*rtRTypeMeta)(unsafe.Add(concreteT, -48))
	isRelMethods := meta.NumMethods < 0
	numMethods := meta.NumMethods
	if isRelMethods {
		numMethods = -numMethods
	}
	hasMethods := meta.Magic == 0x4C4C474F32525459 && meta.Methods != nil && numMethods > 0
	if !hasMethods && !allowPartial {
		return nil, false
	}
	// Layout matches Go internal/abi.ITab: [Inter, Type, Hash, Fun[0], ...].
	vtab := make([]unsafe.Pointer, 3+len(it.Methods))
	vtab[0] = ifaceT
	vtab[1] = concreteT
	vtab[2] = unsafe.Pointer(uintptr((*abi.Type)(concreteT).Hash))
	allFound := hasMethods
	if hasMethods {
		var rms []rtRMethod
		var rmsRel []rtRMethodRel
		if isRelMethods {
			rmsRel = unsafe.Slice((*rtRMethodRel)(meta.Methods), numMethods)
		} else {
			rms = unsafe.Slice((*rtRMethod)(meta.Methods), numMethods)
		}
		ifacePkg := it.PkgPath.Name()
		for i, im := range it.Methods {
			np := rtReflectResolveOff(ifaceT, int32(im.Name))
			mname := abi.Name{Bytes: (*byte)(np)}.Name()
			wantName := mname
			if len(mname) > 0 && !(mname[0] >= 'A' && mname[0] <= 'Z') && ifacePkg != "" {
				wantName = ifacePkg + "." + mname
			}
			found := false
			for j := int64(0); j < numMethods; j++ {
				var namePtr *byte
				var nameLen int64
				var fnPtr unsafe.Pointer
				if isRelMethods {
					if rmsRel[j].NameOff == 0 || rmsRel[j].NameLen <= 0 {
						continue
					}
					namePtr = (*byte)(unsafe.Add(meta.Methods, int(rmsRel[j].NameOff)))
					nameLen = int64(rmsRel[j].NameLen)
					if rmsRel[j].FnOff != 0 {
						fnPtr = unsafe.Add(meta.Methods, int(rmsRel[j].FnOff))
					}
				} else {
					if rms[j].Name == nil || rms[j].NameLen <= 0 {
						continue
					}
					namePtr = rms[j].Name
					nameLen = rms[j].NameLen
					fnPtr = rms[j].Fn
				}
				rmFull := unsafe.String(namePtr, nameLen)
				rmBase := rmFull
				for k := 0; k < len(rmFull); k++ {
					if rmFull[k] == '(' {
						rmBase = rmFull[:k]
						break
					}
				}
				if rmBase == wantName || (ifacePkg == "" && rmBase == mname) {
					vtab[3+i] = fnPtr
					found = true
					break
				}
			}
			if !found {
				allFound = false
				if !allowPartial {
					return nil, false
				}
			}
		}
	}
	tabPtr := unsafe.Pointer(&vtab[0])
	for !rtMutexTryLock(&rtIfaceTabLock) {
		rtProcyield(10)
	}
	if rtIfaceTabCache == nil {
		rtIfaceTabCache = make(map[rtIfaceTabKey]rtIfaceTabVal)
	}
	if cached, found := rtIfaceTabCache[key]; found {
		rtMutexUnlock(&rtIfaceTabLock)
		return cached.tab, cached.ok
	}
	rtIfaceTabRoots = append(rtIfaceTabRoots, vtab)
	rtIfaceTabCache[key] = rtIfaceTabVal{tab: tabPtr, ok: allFound}
	rtMutexUnlock(&rtIfaceTabLock)
	return tabPtr, allFound
}

//go:linkname reflectliteUnsafeNew internal/reflectlite.unsafe_New
func reflectliteUnsafeNew(t unsafe.Pointer) unsafe.Pointer {
	return rtAllocTyped(t, 1)
}

type rtRTypeMeta struct {
	Magic      uint64
	Hash       uint64
	Name       *byte
	NameLen    int64
	Methods    unsafe.Pointer
	NumMethods int64
}

type rtRMethod struct {
	Name    *byte
	NameLen int64
	Fn      unsafe.Pointer
	TFn     unsafe.Pointer
}

type rtRMethodRel struct {
	NameOff int32
	NameLen int32
	FnOff   int32
	TFnOff  int32
}

// rtIfaceE2IImpl converts an empty interface value src into a (possibly non-empty)
// interface of type t and stores {tab, data} at dst.
func rtIfaceE2IImpl(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	srcPair := *(*[2]unsafe.Pointer)(unsafe.Pointer(&src))
	if srcPair[0] == nil || t == nil {
		*(*[2]unsafe.Pointer)(dst) = srcPair
		return
	}
	if tab, _ := rtBuildIfaceTab(srcPair[0], t, true); tab != nil {
		*(*[2]unsafe.Pointer)(dst) = [2]unsafe.Pointer{tab, srcPair[1]}
		return
	}
	*(*[2]unsafe.Pointer)(dst) = srcPair
}

//go:linkname reflectliteIfaceE2I internal/reflectlite.ifaceE2I
func reflectliteIfaceE2I(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	rtIfaceE2IImpl(t, src, dst)
}

//go:linkname reflectliteTypedmemmove internal/reflectlite.typedmemmove
func reflectliteTypedmemmove(t unsafe.Pointer, dst, src unsafe.Pointer) {
	at := (*abi.Type)(t)
	if at == nil || at.Size_ == 0 {
		return
	}
	if at.PtrBytes == 0 {
		rtMemmove(dst, src, int64(at.Size_), false)
		return
	}
	rtWBMemmove(dst, src, int64(at.Size_))
}

//go:linkname reflectResolveNameOff reflect.resolveNameOff
func reflectResolveNameOff(ptrInModule unsafe.Pointer, off int32) unsafe.Pointer {
	return rtReflectResolveOff(ptrInModule, off)
}

//go:linkname reflectResolveTypeOff reflect.resolveTypeOff
func reflectResolveTypeOff(rtype unsafe.Pointer, off int32) unsafe.Pointer {
	return rtReflectResolveOff(rtype, off)
}

//go:linkname reflectResolveTextOff reflect.resolveTextOff
func reflectResolveTextOff(rtype unsafe.Pointer, off int32) unsafe.Pointer {
	if off == 0 {
		rtRttiMaterialize()
	}
	return rtReflectResolveOff(rtype, off)
}

//go:linkname reflectAddReflectOff reflect.addReflectOff
func reflectAddReflectOff(ptr unsafe.Pointer) int32 {
	return rtReflectAddOff(ptr)
}

func rtAbiTypeString(rt unsafe.Pointer) string {
	if rt == nil {
		return ""
	}
	t := (*abi.Type)(rt)
	s := abi.Name{Bytes: (*byte)(rtReflectResolveOff(rt, int32(t.Str)))}.Name()
	if t.TFlag&abi.TFlagExtraStar != 0 && len(s) > 0 {
		return s[1:]
	}
	return s
}

var (
	rtTypelinksMu      unsafe.Pointer
	rtTypelinksLockVal int
	rtTypelinksCachedN int64
	rtTypelinksCache   []unsafe.Pointer
)

//go:linkname reflectCompiledTypelinks reflect.compiledTypelinks
func reflectCompiledTypelinks() ([]unsafe.Pointer, [][]unsafe.Pointer) {
	for !rtAtomicCASPtr(&rtTypelinksMu, nil, unsafe.Pointer(&rtTypelinksLockVal)) {
		rtGosched()
	}
	n := rtTypelinksCount()
	if n <= 0 {
		rtAtomicStorePtr(&rtTypelinksMu, nil)
		return nil, nil
	}
	if rtTypelinksCachedN == n && len(rtTypelinksCache) == int(n) {
		out := rtTypelinksCache
		rtAtomicStorePtr(&rtTypelinksMu, nil)
		return out, nil
	}
	out := make([]unsafe.Pointer, 0, int(n))
	keys := make([]string, 0, int(n))
	for i := int64(0); i < n; i++ {
		if p := rtTypelinksGet(i); p != nil {
			out = append(out, p)
			keys = append(keys, rtAbiTypeString(p))
		}
	}
	// Heapsort out+keys in ascending lexicographical order by type string
	// (required by reflect.typesByString binary search).
	m := len(out)
	siftDown := func(lo, hi int) {
		root := lo
		for {
			child := 2*root + 1
			if child >= hi {
				break
			}
			if child+1 < hi && keys[child] < keys[child+1] {
				child++
			}
			if !(keys[root] < keys[child]) {
				break
			}
			out[root], out[child] = out[child], out[root]
			keys[root], keys[child] = keys[child], keys[root]
			root = child
		}
	}
	for i := (m - 1) / 2; i >= 0; i-- {
		siftDown(i, m)
	}
	for i := m - 1; i > 0; i-- {
		out[0], out[i] = out[i], out[0]
		keys[0], keys[i] = keys[i], keys[0]
		siftDown(0, i)
	}
	rtTypelinksCachedN = n
	rtTypelinksCache = out
	rtAtomicStorePtr(&rtTypelinksMu, nil)
	return out, nil
}

// Go 1.22-1.26 reflect.typelinks (replaced by reflect.compiledTypelinks in Go 1.27).
// reflect.typesByString computes (*abi.Type)(add(sections[i], uintptr(offset[i][j]))),
// so each type is returned as its own 1-entry section with offset 0 (safe across ASLR/heap).
//
//go:linkname reflectTypelinks reflect.typelinks
func reflectTypelinks() (sections []unsafe.Pointer, offset [][]int32) {
	out, _ := reflectCompiledTypelinks()
	if len(out) == 0 {
		return nil, nil
	}
	zeroOff := []int32{0}
	offsets := make([][]int32, len(out))
	for i := range out {
		offsets[i] = zeroOff
	}
	return out, offsets
}

//go:linkname reflectAdjustAIXGCData reflect.adjustAIXGCDataForRuntime
func reflectAdjustAIXGCData(p *byte) *byte { return p }

//go:linkname reflectUnsafeNew reflect.unsafe_New
func reflectUnsafeNew(t unsafe.Pointer) unsafe.Pointer {
	return rtAllocTyped(t, 1)
}

//go:linkname reflectUnsafeNewArray reflect.unsafe_NewArray
func reflectUnsafeNewArray(t unsafe.Pointer, n int) unsafe.Pointer {
	return rtAllocTyped(t, int64(n))
}

//go:linkname reflectMemmove reflect.memmove
func reflectMemmove(dst, src unsafe.Pointer, size uintptr) {
	rtMemmove(dst, src, int64(size), false)
}

//go:linkname reflectTypedmemmove reflect.typedmemmove
func reflectTypedmemmove(t, dst, src unsafe.Pointer) {
	at := (*abi.Type)(t)
	if at == nil || at.Size_ == 0 {
		return
	}
	if at.PtrBytes == 0 {
		rtMemmove(dst, src, int64(at.Size_), false)
		return
	}
	rtWBMemmove(dst, src, int64(at.Size_))
}

//go:linkname reflectTypedmemclr reflect.typedmemclr
func reflectTypedmemclr(t, ptr unsafe.Pointer) {
	at := (*abi.Type)(t)
	if at == nil || at.Size_ == 0 {
		return
	}
	if at.PtrBytes == 0 {
		rtMemset(ptr, 0, int64(at.Size_), false)
		return
	}
	rtWBMemclr(ptr, int64(at.Size_))
}

//go:linkname reflectTypedmemclrpartial reflect.typedmemclrpartial
func reflectTypedmemclrpartial(t, ptr unsafe.Pointer, off, size uintptr) {
	if size == 0 {
		return
	}
	at := (*abi.Type)(t)
	if at != nil && at.PtrBytes == 0 {
		rtMemset(unsafe.Add(ptr, off), 0, int64(size), false)
		return
	}
	rtWBMemclr(unsafe.Add(ptr, off), int64(size))
}

//go:linkname reflectTypedarrayclear reflect.typedarrayclear
func reflectTypedarrayclear(elemT, ptr unsafe.Pointer, n int) {
	at := (*abi.Type)(elemT)
	if at == nil || at.Size_ == 0 || n <= 0 {
		return
	}
	total := int64(at.Size_) * int64(n)
	if at.PtrBytes == 0 {
		rtMemset(ptr, 0, total, false)
		return
	}
	rtWBMemclr(ptr, total)
}

//go:linkname reflectTypedslicecopy reflect.typedslicecopy
func reflectTypedslicecopy(elemT unsafe.Pointer, dst, src rtSliceHdr) int {
	n := dst.Len
	if src.Len < n {
		n = src.Len
	}
	if n > 0 {
		at := (*abi.Type)(elemT)
		if at != nil && at.Size_ > 0 {
			total := int64(at.Size_) * int64(n)
			if at.PtrBytes == 0 {
				rtMemmove(dst.Data, src.Data, total, false)
			} else {
				rtWBMemmove(dst.Data, src.Data, total)
			}
		}
	}
	return n
}

// nextSliceCap mirrors GOROOT src/runtime/slice.go nextslicecap (2x below 256,
// smooth transition to 1.25x above 256).
func nextSliceCap(newLen, oldCap int) int {
	newcap := oldCap
	doublecap := newcap + newcap
	if newLen > doublecap {
		return newLen
	}
	const threshold = 256
	if oldCap < threshold {
		return doublecap
	}
	for {
		newcap += (newcap + 3*threshold) >> 2
		if uint(newcap) >= uint(newLen) {
			break
		}
	}
	if newcap <= 0 {
		return newLen
	}
	return newcap
}

//go:linkname reflectGrowslice reflect.growslice
func reflectGrowslice(elemT unsafe.Pointer, old rtSliceHdr, num int) rtSliceHdr {
	esz := rtTypeSize(elemT)
	need := old.Len + num
	ncap := nextSliceCap(need, old.Cap)
	if ncap < 4 {
		ncap = 4
	}
	nd := rtAllocTyped(elemT, int64(ncap))
	if old.Len > 0 && old.Data != nil && esz > 0 {
		rtWBMemmove(nd, old.Data, esz*int64(old.Len))
	}
	return rtSliceHdr{Data: nd, Len: old.Len, Cap: ncap}
}

//go:linkname reflectUnsafeslice reflect.unsafeslice
func reflectUnsafeslice(elemT, ptr unsafe.Pointer, n int) {}

//go:linkname reflectVerifyNotInHeapPtr reflect.verifyNotInHeapPtr
func reflectVerifyNotInHeapPtr(p uintptr) bool { return true }

//go:linkname reflectIfaceE2I reflect.ifaceE2I
func reflectIfaceE2I(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	rtIfaceE2IImpl(t, src, dst)
}

//go:linkname reflectMakechan reflect.makechan
func reflectMakechan(t unsafe.Pointer, size int) unsafe.Pointer {
	ct := (*abi.ChanType)(t)
	elemPtr := unsafe.Pointer(ct.Elem)
	elemSz := rtTypeSize(elemPtr)
	elemHasPtr := int64(0)
	if ct.Elem != nil && ct.Elem.PtrBytes > 0 {
		elemHasPtr = 1
	}
	return rtChanMake(elemSz, int64(size), elemHasPtr)
}

//go:linkname reflectChancap reflect.chancap
func reflectChancap(ch unsafe.Pointer) int {
	if ch == nil {
		return 0
	}
	return int(rtChanCap(ch))
}

//go:linkname reflectChanlen reflect.chanlen
func reflectChanlen(ch unsafe.Pointer) int {
	if ch == nil {
		return 0
	}
	return int(rtChanLen(ch))
}

//go:linkname reflectChanclose reflect.chanclose
func reflectChanclose(ch unsafe.Pointer) {
	rtChanClose(ch)
}

//go:linkname reflectChanrecv reflect.chanrecv
func reflectChanrecv(ch unsafe.Pointer, nb bool, val unsafe.Pointer) (bool, bool) {
	var ok bool
	if nb {
		if ch == nil {
			return false, false
		}
		if rtChanTryRecvPoll(ch, val, &ok) {
			return true, ok
		}
		return false, false
	}
	for {
		if ch != nil && rtChanTryRecvNB(ch, val, &ok) {
			return true, ok
		}
		Gosched()
		rtSleepNs(100000) // 100us backoff while blocked on reflect.Recv
	}
}

//go:linkname reflectChansend0 reflect.chansend0
func reflectChansend0(ch, val unsafe.Pointer, nb bool) bool {
	if nb {
		if ch == nil {
			return false
		}
		return rtChanTrySendNB(ch, val)
	}
	for {
		if ch != nil && rtChanTrySendNB(ch, val) {
			return true
		}
		Gosched()
		rtSleepNs(100000) // 100us backoff while blocked on reflect.Send
	}
}

//go:linkname reflectRselect reflect.rselect
func reflectRselect(cases []rtSelectCase) (int, bool) {
	n := len(cases)
	defIdx := -1
	for i := 0; i < n; i++ {
		if cases[i].dir == 3 {
			defIdx = i
		}
	}
	for {
		start := 0
		if n > 1 {
			start = int(runtimeRandn(uint32(n)))
		}
		for k := 0; k < n; k++ {
			i := (start + k) % n
			c := &cases[i]
			switch c.dir {
			case 1: // SelectSend
				if c.ch != nil && rtChanTrySendNB(c.ch, c.val) {
					return i, false
				}
			case 2: // SelectRecv
				if c.ch != nil {
					var ok bool
					if defIdx >= 0 {
						if rtChanTryRecvPoll(c.ch, c.val, &ok) {
							return i, ok
						}
					} else {
						if rtChanTryRecvNB(c.ch, c.val, &ok) {
							return i, ok
						}
					}
				}
			}
		}
		if defIdx >= 0 {
			return defIdx, false
		}
		Gosched()
		rtSleepNs(100000)
	}
}
