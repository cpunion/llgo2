//go:build llgo2

package runtime

import "unsafe"

var zeroVal [1024]byte

// Runtime hooks pushed to internal/reflectlite, reflect, and internal/runtime/maps.

type rtSliceHdr struct {
	Data unsafe.Pointer
	Len  int
	Cap  int
}

// ADR-08 Trap 3: Exact typed mirror of Go 1.27 internal/abi.*Type structs.
// Using typed Go structs (instead of hardcoded 56/64 byte offsets) guarantees
// automatic layout parity both before and after Option 2 (1-word *funcval -> 48B abi.Type).
type rtAbiType struct {
	Size_       uintptr
	PtrBytes    uintptr
	Hash        uint32
	TFlag       uint8
	Align_      uint8
	FieldAlign_ uint8
	Kind_       uint8
	Equal       func(unsafe.Pointer, unsafe.Pointer) bool
	GCData      *byte
	Str         int32
	PtrToThis   int32
}

type rtAbiInterfaceType struct {
	rtAbiType
	PkgPath *byte
	Methods []rtImethod
}

type rtAbiMapType struct {
	rtAbiType
	Key  unsafe.Pointer
	Elem unsafe.Pointer
}

type rtAbiChanType struct {
	rtAbiType
	Elem unsafe.Pointer
	Dir  uintptr
}

type rtSelectCase struct {
	dir int // 1=SelectSend, 2=SelectRecv, 3=SelectDefault
	typ unsafe.Pointer
	ch  unsafe.Pointer
	val unsafe.Pointer
}

func rtTypeSize(t unsafe.Pointer) int64 {
	if t == nil {
		return 8
	}
	sz := int64((*rtAbiType)(t).Size_)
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

//go:linkname reflectliteMaplen internal/reflectlite.maplen
func reflectliteMaplen(p unsafe.Pointer) int {
	if p == nil {
		return 0
	}
	return int(rtMapLen(p))
}

//go:linkname reflectliteUnsafeNew internal/reflectlite.unsafe_New
func reflectliteUnsafeNew(t unsafe.Pointer) unsafe.Pointer {
	sz := rtTypeSize(t)
	if sz <= 0 {
		sz = 8
	}
	return rtAlloc(sz, 0, 0)
}

// rtDecodeAbiName reads the name string from an abi.Name byte sequence:
// [flags:1B][uvarint len][name bytes...].
func rtDecodeAbiName(p unsafe.Pointer) string {
	if p == nil {
		return ""
	}
	b := unsafe.Slice((*byte)(p), 256)
	n := 0
	shift := uint(0)
	idx := 1
	for idx < len(b) {
		c := b[idx]
		idx++
		n |= int(c&0x7f) << shift
		if c&0x80 == 0 {
			break
		}
		shift += 7
	}
	if n <= 0 || idx+n > len(b) {
		return ""
	}
	return unsafe.String(&b[idx], n)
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

type rtImethod struct {
	Name int32
	Typ  int32
}

// rtIfaceE2IImpl converts an empty interface value src into a (possibly non-empty)
// interface of type t and stores {tab, data} at dst.
func rtIfaceE2IImpl(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	srcPair := *(*[2]unsafe.Pointer)(unsafe.Pointer(&src))
	if srcPair[0] == nil || t == nil {
		*(*[2]unsafe.Pointer)(dst) = srcPair
		return
	}
	it := (*rtAbiInterfaceType)(t)
	if len(it.Methods) == 0 {
		*(*[2]unsafe.Pointer)(dst) = srcPair
		return
	}
	// Build a runtime vtable [rtype, fn0, fn1, ...] from src's llgo2_rtype_meta.
	meta := (*rtRTypeMeta)(unsafe.Add(srcPair[0], -48))
	vtab := make([]unsafe.Pointer, 1+len(it.Methods))
	vtab[0] = srcPair[0]
	ifacePkg := rtDecodeAbiName(unsafe.Pointer(it.PkgPath))
	if meta.Magic == 0x4C4C474F32525459 && meta.Methods != nil && meta.NumMethods > 0 {
		rms := unsafe.Slice((*rtRMethod)(meta.Methods), meta.NumMethods)
		for i, im := range it.Methods {
			np := rtReflectResolveOff(t, im.Name)
			mname := rtDecodeAbiName(np)
			wantName := mname
			if len(mname) > 0 && !(mname[0] >= 'A' && mname[0] <= 'Z') && ifacePkg != "" {
				wantName = ifacePkg + "." + mname
			}
			for j := int64(0); j < meta.NumMethods; j++ {
				if rms[j].Name == nil || rms[j].NameLen <= 0 {
					continue
				}
				rmFull := unsafe.String(rms[j].Name, rms[j].NameLen)
				// Match canonical "Name(params)(results)" or "pkg.name(params)(results)" key.
				rmBase := rmFull
				for k := 0; k < len(rmFull); k++ {
					if rmFull[k] == '(' {
						rmBase = rmFull[:k]
						break
					}
				}
				if rmBase == wantName || (ifacePkg == "" && rmBase == mname) {
					vtab[1+i] = rms[j].Fn
					break
				}
			}
		}
	}
	*(*[2]unsafe.Pointer)(dst) = [2]unsafe.Pointer{unsafe.Pointer(&vtab[0]), srcPair[1]}
}

//go:linkname reflectliteIfaceE2I internal/reflectlite.ifaceE2I
func reflectliteIfaceE2I(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	rtIfaceE2IImpl(t, src, dst)
}

//go:linkname reflectliteTypedmemmove internal/reflectlite.typedmemmove
func reflectliteTypedmemmove(t unsafe.Pointer, dst, src unsafe.Pointer) {
	rtMemmove(dst, src, rtTypeSize(t), false)
}

//go:linkname mapsFatal internal/runtime/maps.fatal
func mapsFatal(s string) { panic(s) }

//go:linkname mapsRand internal/runtime/maps.rand
func mapsRand() uint64 { return runtimeRand() }

//go:linkname mapsNewobject internal/runtime/maps.newobject
func mapsNewobject(t unsafe.Pointer) unsafe.Pointer {
	sz := rtTypeSize(t)
	if sz <= 0 {
		sz = 8
	}
	return rtAlloc(sz, 0, 0)
}

//go:linkname mapsNewarray internal/runtime/maps.newarray
func mapsNewarray(t unsafe.Pointer, n int) unsafe.Pointer {
	sz := rtTypeSize(t) * int64(n)
	if sz <= 0 {
		sz = 8
	}
	return rtAlloc(sz, 0, 0)
}

//go:linkname mapsTypedmemmove internal/runtime/maps.typedmemmove
func mapsTypedmemmove(t, dst, src unsafe.Pointer) {
	rtMemmove(dst, src, rtTypeSize(t), false)
}

//go:linkname mapsTypedmemclr internal/runtime/maps.typedmemclr
func mapsTypedmemclr(t, ptr unsafe.Pointer) {
	rtMemclr(ptr, rtTypeSize(t))
}

//go:linkname mapsTypeString internal/runtime/maps.typeString
func mapsTypeString(t unsafe.Pointer) string { return "map" }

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
	return rtReflectResolveOff(rtype, off)
}

//go:linkname reflectAddReflectOff reflect.addReflectOff
func reflectAddReflectOff(ptr unsafe.Pointer) int32 {
	return rtReflectAddOff(ptr)
}

//go:linkname reflectCompiledTypelinks reflect.compiledTypelinks
func reflectCompiledTypelinks() ([]unsafe.Pointer, [][]unsafe.Pointer) {
	return nil, nil
}

//go:linkname reflectAdjustAIXGCData reflect.adjustAIXGCDataForRuntime
func reflectAdjustAIXGCData(p *byte) *byte { return p }

//go:linkname reflectUnsafeNew reflect.unsafe_New
func reflectUnsafeNew(t unsafe.Pointer) unsafe.Pointer {
	sz := rtTypeSize(t)
	if sz <= 0 {
		sz = 8
	}
	return rtAlloc(sz, 0, 0)
}

//go:linkname reflectUnsafeNewArray reflect.unsafe_NewArray
func reflectUnsafeNewArray(t unsafe.Pointer, n int) unsafe.Pointer {
	sz := rtTypeSize(t) * int64(n)
	if sz <= 0 {
		sz = 8
	}
	return rtAlloc(sz, 0, 0)
}

//go:linkname reflectMemmove reflect.memmove
func reflectMemmove(dst, src unsafe.Pointer, size uintptr) {
	rtMemmove(dst, src, int64(size), false)
}

//go:linkname reflectTypedmemmove reflect.typedmemmove
func reflectTypedmemmove(t, dst, src unsafe.Pointer) {
	rtMemmove(dst, src, rtTypeSize(t), false)
}

//go:linkname reflectTypedmemclr reflect.typedmemclr
func reflectTypedmemclr(t, ptr unsafe.Pointer) {
	rtMemclr(ptr, rtTypeSize(t))
}

//go:linkname reflectTypedmemclrpartial reflect.typedmemclrpartial
func reflectTypedmemclrpartial(t, ptr unsafe.Pointer, off, size uintptr) {
	rtMemclr(unsafe.Add(ptr, off), int64(size))
}

//go:linkname reflectTypedarrayclear reflect.typedarrayclear
func reflectTypedarrayclear(elemT, ptr unsafe.Pointer, n int) {
	rtMemclr(ptr, rtTypeSize(elemT)*int64(n))
}

//go:linkname reflectTypedslicecopy reflect.typedslicecopy
func reflectTypedslicecopy(elemT unsafe.Pointer, dst, src rtSliceHdr) int {
	n := dst.Len
	if src.Len < n {
		n = src.Len
	}
	if n > 0 {
		rtMemmove(dst.Data, src.Data, rtTypeSize(elemT)*int64(n), false)
	}
	return n
}

//go:linkname reflectGrowslice reflect.growslice
func reflectGrowslice(elemT unsafe.Pointer, old rtSliceHdr, num int) rtSliceHdr {
	esz := rtTypeSize(elemT)
	need := old.Len + num
	ncap := old.Cap * 2
	if ncap < need {
		ncap = need
	}
	if ncap < 4 {
		ncap = 4
	}
	byteSz := esz * int64(ncap)
	if byteSz <= 0 {
		byteSz = 8
	}
	nd := rtAlloc(byteSz, 0, 0)
	if old.Len > 0 && old.Data != nil && esz > 0 {
		rtMemmove(nd, old.Data, esz*int64(old.Len), false)
	}
	return rtSliceHdr{Data: nd, Len: old.Len, Cap: ncap}
}

//go:linkname reflectUnsafeslice reflect.unsafeslice
func reflectUnsafeslice(elemT, ptr unsafe.Pointer, n int) {}

//go:linkname reflectVerifyNotInHeapPtr reflect.verifyNotInHeapPtr
func reflectVerifyNotInHeapPtr(p uintptr) bool { return true }

//go:linkname reflectTypehash reflect.typehash
func reflectTypehash(t, p unsafe.Pointer, h uintptr) uintptr {
	return rtTypeHash(t, p, h)
}

//go:linkname reflectIfaceE2I reflect.ifaceE2I
func reflectIfaceE2I(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	rtIfaceE2IImpl(t, src, dst)
}

//go:linkname reflectMaplen reflect.maplen
func reflectMaplen(m unsafe.Pointer) int {
	if m == nil {
		return 0
	}
	return int(rtMapLen(m))
}

func rtTypeKind(t unsafe.Pointer) uint8 {
	if t == nil {
		return 0
	}
	return (*rtAbiType)(t).Kind_ & 0x1f
}

func rtMapKeyKind(keyT unsafe.Pointer) int64 {
	k := rtTypeKind(keyT)
	if k == 24 { // abi.String (immutable Go string)
		return 1
	}
	// Struct=25, Array=17, Interface=20, Complex64=15, Complex128=16
	if k == 25 || k == 17 || k == 20 || k == 15 || k == 16 {
		return 2
	}
	return 0
}

func rtLoadScalarKey(keyT, key unsafe.Pointer) int64 {
	sz := rtTypeSize(keyT)
	switch sz {
	case 1:
		return int64(*(*uint8)(key))
	case 2:
		return int64(*(*uint16)(key))
	case 4:
		return int64(*(*uint32)(key))
	default:
		return *(*int64)(key)
	}
}

//go:linkname reflectMakemap reflect.makemap
func reflectMakemap(t unsafe.Pointer, cap int) unsafe.Pointer {
	mt := (*rtAbiMapType)(t)
	valSz := rtTypeSize(mt.Elem)
	if valSz <= 0 {
		valSz = 8
	}
	return rtMapMake(rtMapKeyKind(mt.Key), valSz)
}

//go:linkname reflectMapaccess reflect.mapaccess
func reflectMapaccess(t, m, key unsafe.Pointer) unsafe.Pointer {
	keyT := (*rtAbiMapType)(t).Key
	if rtTypeKind(keyT) == 24 { // abi.String
		s := *(*string)(key)
		return rtMapGetStr(m, unsafe.StringData(s), int64(len(s)))
	}
	if rtMapKeyKind(keyT) != 0 {
		return rtMapGetStr(m, (*byte)(key), rtTypeSize(keyT))
	}
	return rtMapGetInt(m, rtLoadScalarKey(keyT, key))
}

//go:linkname reflectMapaccessFaststr reflect.mapaccess_faststr
func reflectMapaccessFaststr(t, m unsafe.Pointer, key string) unsafe.Pointer {
	return rtMapGetStr(m, unsafe.StringData(key), int64(len(key)))
}

//go:linkname reflectMapassign0 reflect.mapassign0
func reflectMapassign0(t, m, key, val unsafe.Pointer) {
	mt := (*rtAbiMapType)(t)
	keyT := mt.Key
	elemT := mt.Elem
	var slot unsafe.Pointer
	if rtTypeKind(keyT) == 24 {
		s := *(*string)(key)
		slot = rtMapSetStr(m, unsafe.StringData(s), int64(len(s)))
	} else if rtMapKeyKind(keyT) != 0 {
		slot = rtMapSetStr(m, (*byte)(key), rtTypeSize(keyT))
	} else {
		slot = rtMapSetInt(m, rtLoadScalarKey(keyT, key))
	}
	if slot != nil {
		rtMemmove(slot, val, rtTypeSize(elemT), false)
	}
}

//go:linkname reflectMapassignFaststr0 reflect.mapassign_faststr0
func reflectMapassignFaststr0(t, m unsafe.Pointer, key string, val unsafe.Pointer) {
	elemT := (*rtAbiMapType)(t).Elem
	slot := rtMapSetStr(m, unsafe.StringData(key), int64(len(key)))
	if slot != nil {
		rtMemmove(slot, val, rtTypeSize(elemT), false)
	}
}

//go:linkname reflectMapdelete reflect.mapdelete
func reflectMapdelete(t, m, key unsafe.Pointer) {
	keyT := (*rtAbiMapType)(t).Key
	if rtTypeKind(keyT) == 24 {
		s := *(*string)(key)
		rtMapDelStr(m, unsafe.StringData(s), int64(len(s)))
		return
	}
	if rtMapKeyKind(keyT) != 0 {
		rtMapDelStr(m, (*byte)(key), rtTypeSize(keyT))
		return
	}
	rtMapDelInt(m, rtLoadScalarKey(keyT, key))
}

//go:linkname reflectMapdeleteFaststr reflect.mapdelete_faststr
func reflectMapdeleteFaststr(t, m unsafe.Pointer, key string) {
	rtMapDelStr(m, unsafe.StringData(key), int64(len(key)))
}

//go:linkname reflectMapclear reflect.mapclear
func reflectMapclear(t, m unsafe.Pointer) {
	rtMapClear(m)
}

type rtLinknameMapIter struct {
	key  unsafe.Pointer
	elem unsafe.Pointer
	t    unsafe.Pointer
	h    unsafe.Pointer
	it   unsafe.Pointer
}

//go:linkname reflectMapiterinit reflect.mapiterinit
func reflectMapiterinit(t, m, it unsafe.Pointer) {
	if it == nil {
		return
	}
	li := (*rtLinknameMapIter)(it)
	li.key = nil
	li.elem = nil
	li.t = t
	li.h = m
	li.it = nil
	if m == nil {
		return
	}
	li.it = rtMapIterInit(m)
	reflectMapiternext(it)
}

//go:linkname reflectMapiternext reflect.mapiternext
func reflectMapiternext(it unsafe.Pointer) {
	if it == nil {
		return
	}
	li := (*rtLinknameMapIter)(it)
	if li.it == nil || li.t == nil {
		li.key = nil
		li.elem = nil
		return
	}
	mt := (*rtAbiMapType)(li.t)
	keySz := rtTypeSize(mt.Key)
	if keySz <= 0 {
		keySz = 8
	}
	valSz := rtTypeSize(mt.Elem)
	if valSz <= 0 {
		valSz = 8
	}
	kbuf := rtAlloc(keySz, keySz, ^uint64(0))
	vbuf := rtAlloc(valSz, valSz, ^uint64(0))
	var ok bool
	if rtMapKeyKind(mt.Key) != 0 {
		if rtTypeKind(mt.Key) == 24 { // string
			ok = rtMapIterNextStr(li.it, kbuf, vbuf, valSz)
		} else {
			var ks string
			ok = rtMapIterNextStr(li.it, unsafe.Pointer(&ks), vbuf, valSz)
			if ok && unsafe.StringData(ks) != nil {
				n := int64(len(ks))
				if n > keySz {
					n = keySz
				}
				rtMemmove(kbuf, unsafe.Pointer(unsafe.StringData(ks)), n, false)
			}
		}
	} else {
		var kv int64
		ok = rtMapIterNextInt(li.it, unsafe.Pointer(&kv), vbuf, valSz)
		if ok {
			rtMemmove(kbuf, unsafe.Pointer(&kv), keySz, false)
		}
	}
	if !ok {
		li.key = nil
		li.elem = nil
		return
	}
	li.key = kbuf
	li.elem = vbuf
}

//go:linkname reflectMakechan reflect.makechan
func reflectMakechan(t unsafe.Pointer, size int) unsafe.Pointer {
	ct := (*rtAbiChanType)(t)
	elemSz := rtTypeSize(ct.Elem)
	elemHasPtr := int64(0)
	if ct.Elem != nil && (*rtAbiType)(ct.Elem).PtrBytes > 0 {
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
