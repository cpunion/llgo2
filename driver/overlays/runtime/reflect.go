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

func rtTypeSize(t unsafe.Pointer) int64 {
	if t == nil {
		return 8
	}
	sz := *(*int64)(t)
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
	return 0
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

//go:linkname reflectliteIfaceE2I internal/reflectlite.ifaceE2I
func reflectliteIfaceE2I(t unsafe.Pointer, src any, dst unsafe.Pointer) {
	*(*any)(dst) = src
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

//go:linkname reflectMakeFuncStub reflect.makeFuncStub
func reflectMakeFuncStub() {}

//go:linkname reflectMethodValueCall reflect.methodValueCall
func reflectMethodValueCall() {}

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
	*(*any)(dst) = src
}

//go:linkname reflectMaplen reflect.maplen
func reflectMaplen(m unsafe.Pointer) int {
	if m == nil {
		return 0
	}
	return int(rtMapLen(m))
}

//go:linkname reflectMakemap reflect.makemap
func reflectMakemap(t unsafe.Pointer, cap int) unsafe.Pointer {
	// abi.MapType has Key at off 56, Elem at off 64.
	elemT := *(*unsafe.Pointer)(unsafe.Add(t, 64))
	valSz := rtTypeSize(elemT)
	if valSz <= 0 {
		valSz = 8
	}
	return rtMapMake(1, valSz)
}

//go:linkname reflectMapaccess reflect.mapaccess
func reflectMapaccess(t, m, key unsafe.Pointer) unsafe.Pointer {
	keyT := *(*unsafe.Pointer)(unsafe.Add(t, 56))
	return rtMapGetStr(m, (*byte)(key), rtTypeSize(keyT))
}

//go:linkname reflectMapaccessFaststr reflect.mapaccess_faststr
func reflectMapaccessFaststr(t, m unsafe.Pointer, key string) unsafe.Pointer {
	return rtMapGetStr(m, unsafe.StringData(key), int64(len(key)))
}

//go:linkname reflectMapassign0 reflect.mapassign0
func reflectMapassign0(t, m, key, val unsafe.Pointer) {
	keyT := *(*unsafe.Pointer)(unsafe.Add(t, 56))
	elemT := *(*unsafe.Pointer)(unsafe.Add(t, 64))
	slot := rtMapSetStr(m, (*byte)(key), rtTypeSize(keyT))
	if slot != nil {
		rtMemmove(slot, val, rtTypeSize(elemT), false)
	}
}

//go:linkname reflectMapassignFaststr0 reflect.mapassign_faststr0
func reflectMapassignFaststr0(t, m unsafe.Pointer, key string, val unsafe.Pointer) {
	elemT := *(*unsafe.Pointer)(unsafe.Add(t, 64))
	slot := rtMapSetStr(m, unsafe.StringData(key), int64(len(key)))
	if slot != nil {
		rtMemmove(slot, val, rtTypeSize(elemT), false)
	}
}

//go:linkname reflectMapdelete reflect.mapdelete
func reflectMapdelete(t, m, key unsafe.Pointer) {
	keyT := *(*unsafe.Pointer)(unsafe.Add(t, 56))
	rtMapDelStr(m, (*byte)(key), rtTypeSize(keyT))
}

//go:linkname reflectMapdeleteFaststr reflect.mapdelete_faststr
func reflectMapdeleteFaststr(t, m unsafe.Pointer, key string) {
	rtMapDelStr(m, unsafe.StringData(key), int64(len(key)))
}

//go:linkname reflectMapclear reflect.mapclear
func reflectMapclear(t, m unsafe.Pointer) {}

//go:linkname reflectMakechan reflect.makechan
func reflectMakechan(t unsafe.Pointer, size int) unsafe.Pointer { return nil }

//go:linkname reflectChancap reflect.chancap
func reflectChancap(ch unsafe.Pointer) int { return 0 }

//go:linkname reflectChanlen reflect.chanlen
func reflectChanlen(ch unsafe.Pointer) int { return 0 }

//go:linkname reflectChanclose reflect.chanclose
func reflectChanclose(ch unsafe.Pointer) {}

//go:linkname reflectChanrecv reflect.chanrecv
func reflectChanrecv(ch unsafe.Pointer, nb bool, val unsafe.Pointer) (bool, bool) {
	return false, false
}

//go:linkname reflectChansend0 reflect.chansend0
func reflectChansend0(ch, val unsafe.Pointer, nb bool) bool { return false }

//go:linkname reflectRselect reflect.rselect
func reflectRselect(cases []byte) (int, bool) { return 0, false }
