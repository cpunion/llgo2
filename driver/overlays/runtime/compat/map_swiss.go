//go:build llgo2

package runtime

import (
	"internal/abi"
	"internal/runtime/maps"
	"unsafe"
)

// Native Go map runtime bridge delegating 100% of SwissTable map storage,
// probing, growth, fast32/fast64/faststr paths, iteration, cloning, and
// hardware AES/fallback hashing directly to unmodified GOROOT
// internal/runtime/maps (supports Go 1.24, 1.25, 1.26, and 1.27+).

type plainError string

func (e plainError) RuntimeError() {}
func (e plainError) Error() string { return string(e) }

// zeroVal is the shared zero buffer returned by runtime.mapaccess1* on miss.
// Referenced from internal/runtime/maps via //go:linkname zeroVal runtime.zeroVal.
var zeroVal [abi.ZeroValSize]byte

// errNilAssign is defined in internal/runtime/maps and initialized here so
// assignment to a nil map panics with the exact Go plainError value.
//
//go:linkname mapsErrNilAssign internal/runtime/maps.errNilAssign
var mapsErrNilAssign error

func init() {
	mapsErrNilAssign = plainError("assignment to entry in nil map")
	ensureMapsAlgInit()
}

// --- Runtime hooks pushed into unmodified GOROOT internal/runtime/maps ---

//go:linkname mapsFatal internal/runtime/maps.fatal
func mapsFatal(s string) { panic(s) }

//go:linkname mapsRand internal/runtime/maps.rand
func mapsRand() uint64 { return rand() }

//go:linkname mapsNewobject internal/runtime/maps.newobject
func mapsNewobject(t *abi.Type) unsafe.Pointer {
	return rtAllocTyped(unsafe.Pointer(t), 1)
}

//go:linkname mapsNewarray internal/runtime/maps.newarray
func mapsNewarray(t *abi.Type, n int) unsafe.Pointer {
	return rtAllocTyped(unsafe.Pointer(t), int64(n))
}

//go:linkname mapsTypedmemmove internal/runtime/maps.typedmemmove
func mapsTypedmemmove(t *abi.Type, dst, src unsafe.Pointer) {
	if t == nil || t.Size_ == 0 {
		return
	}
	if t.PtrBytes == 0 {
		rtMemmove(dst, src, int64(t.Size_), false)
		return
	}
	rtWBMemmove(dst, src, int64(t.Size_))
}

//go:linkname mapsTypedmemclr internal/runtime/maps.typedmemclr
func mapsTypedmemclr(t *abi.Type, ptr unsafe.Pointer) {
	if t == nil || t.Size_ == 0 {
		return
	}
	if t.PtrBytes == 0 {
		rtMemset(ptr, 0, int64(t.Size_), false)
		return
	}
	rtWBMemclr(ptr, int64(t.Size_))
}

//go:linkname mapsTypeString internal/runtime/maps.typeString
func mapsTypeString(t *abi.Type) string {
	return rtAbiTypeString(unsafe.Pointer(t))
}

// --- Lazy one-time map hash algorithm initialization ---

var (
	mapsAlgLock int64
	mapsAlgDone int64
)

func ensureMapsAlgInit() {
	if rtAtomicLoad64(&mapsAlgDone) != 0 {
		return
	}
	ensureMapsAlgInitSlow()
}

func ensureMapsAlgInitSlow() {
	for !rtMutexTryLock(&mapsAlgLock) {
		rtProcyield(10)
	}
	if rtAtomicLoad64(&mapsAlgDone) == 0 {
		initMapAlg()
		mapsAlgDone = 1
	}
	rtMutexUnlock(&mapsAlgLock)
}

// --- Core map entrypoints called by compiler codegen ---

const maxMapAlloc = uintptr(1) << (unsafe.Sizeof(uintptr(0))*6 - 2)

//go:linkname makemap_small
func makemap_small() *maps.Map {
	ensureMapsAlgInit()
	return maps.NewEmptyMap()
}

//go:linkname makemap
func makemap(t *abiMapType, hint int, m *maps.Map) *maps.Map {
	ensureMapsAlgInit()
	if hint < 0 {
		hint = 0
	}
	return maps.NewMap(t, uintptr(hint), m, maxMapAlloc)
}

func makemap64(t *abiMapType, hint int64, m *maps.Map) *maps.Map {
	if int64(int(hint)) != hint {
		hint = 0
	}
	return makemap(t, int(hint), m)
}

//go:linkname makemap_stack
func makemap_stack(t *abiMapType, hint int64, m *maps.Map, grp unsafe.Pointer) *maps.Map {
	ensureMapsAlgInit()
	if hint < 0 || int64(int(hint)) != hint {
		hint = 0
	}
	const stackMapGroupSlots = 8
	if unsafe.Sizeof(maps.Map{}) == 48 && unsafe.Sizeof(uintptr(0)) == 8 && m != nil {
		*m = maps.Map{}
		if uintptr(hint) <= stackMapGroupSlots && grp != nil {
			*(*uint64)(grp) = 0x8080808080808080 // ctrlEmpty × 8
			*(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(m), 16)) = grp
		}
		return maps.NewMap(t, uintptr(hint), m, maxMapAlloc)
	}
	return maps.NewMap(t, uintptr(hint), nil, maxMapAlloc)
}

// Pushed from internal/runtime/maps via //go:linkname.
//
//go:linkname mapaccess1
func mapaccess1(t *abiMapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapaccess2
func mapaccess2(t *abiMapType, m *maps.Map, key unsafe.Pointer) (unsafe.Pointer, bool)

//go:linkname mapassign
func mapassign(t *abiMapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapaccess1_fast32
func mapaccess1_fast32(t *abiMapType, m *maps.Map, key uint32) unsafe.Pointer

//go:linkname mapaccess2_fast32
func mapaccess2_fast32(t *abiMapType, m *maps.Map, key uint32) (unsafe.Pointer, bool)

//go:linkname mapassign_fast32
func mapassign_fast32(t *abiMapType, m *maps.Map, key uint32) unsafe.Pointer

//go:linkname mapassign_fast32ptr
func mapassign_fast32ptr(t *abiMapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapdelete_fast32
func mapdelete_fast32(t *abiMapType, m *maps.Map, key uint32)

//go:linkname mapaccess1_fast64
func mapaccess1_fast64(t *abiMapType, m *maps.Map, key uint64) unsafe.Pointer

//go:linkname mapaccess2_fast64
func mapaccess2_fast64(t *abiMapType, m *maps.Map, key uint64) (unsafe.Pointer, bool)

//go:linkname mapassign_fast64
func mapassign_fast64(t *abiMapType, m *maps.Map, key uint64) unsafe.Pointer

//go:linkname mapassign_fast64ptr
func mapassign_fast64ptr(t *abiMapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapdelete_fast64
func mapdelete_fast64(t *abiMapType, m *maps.Map, key uint64)

//go:linkname mapaccess1_faststr
func mapaccess1_faststr(t *abiMapType, m *maps.Map, ky string) unsafe.Pointer

//go:linkname mapaccess2_faststr
func mapaccess2_faststr(t *abiMapType, m *maps.Map, ky string) (unsafe.Pointer, bool)

//go:linkname mapassign_faststr
func mapassign_faststr(t *abiMapType, m *maps.Map, s string) unsafe.Pointer

//go:linkname mapdelete_faststr
func mapdelete_faststr(t *abiMapType, m *maps.Map, ky string)

//go:linkname mapdelete
func mapdelete(t *abiMapType, m *maps.Map, key unsafe.Pointer) {
	m.Delete(t, key)
}

func mapclear(t *abiMapType, m *maps.Map) {
	m.Clear(t)
}

func mapIterStart(t *abiMapType, m *maps.Map, it *maps.Iter) {
	it.Init(t, m)
	it.Next()
}

func mapIterNext(it *maps.Iter) {
	it.Next()
}

func llgo2MapIterInit(t *abiMapType, m *maps.Map) *maps.Iter {
	if m == nil || m.Used() == 0 {
		return nil
	}
	it := new(maps.Iter)
	it.Init(t, m)
	return it
}

func llgo2MapIterInitInPlace(t *abiMapType, m *maps.Map, buf unsafe.Pointer) *maps.Iter {
	if m == nil || m.Used() == 0 {
		return nil
	}
	if buf != nil && unsafe.Sizeof(maps.Iter{}) <= 192 {
		it := (*maps.Iter)(buf)
		*it = maps.Iter{}
		it.Init(t, m)
		return it
	}
	it := new(maps.Iter)
	it.Init(t, m)
	return it
}

func llgo2MapIterNext(it *maps.Iter) (unsafe.Pointer, unsafe.Pointer) {
	if it == nil {
		return nil, nil
	}
	it.Next()
	return it.Key(), it.Elem()
}

// --- Reflect, reflectlite, and maps.Clone runtime bridges ---

//go:linkname llgo2GoTypeHash __llgo2_go_type_hash
func llgo2GoTypeHash(tRaw, p unsafe.Pointer, seed uintptr) uintptr {
	if tRaw == nil || p == nil {
		return seed
	}
	ensureMapsAlgInit()
	t := (*abi.Type)(tRaw)
	if t.Equal == nil {
		panic(errorString("hash of unhashable type " + toRType(t).string()))
	}
	return typehash(t, p, seed)
}

//go:linkname reflectliteMaplen internal/reflectlite.maplen
func reflectliteMaplen(m *maps.Map) int {
	if m == nil {
		return 0
	}
	return int(m.Used())
}

//go:linkname reflectMaplen reflect.maplen
func reflectMaplen(m *maps.Map) int {
	if m == nil {
		return 0
	}
	return int(m.Used())
}

//go:linkname reflectMakemap reflect.makemap
func reflectMakemap(t *abiMapType, cap int) *maps.Map {
	if t.Key.Equal == nil {
		panic("runtime.reflect_makemap: unsupported map key type")
	}
	return makemap(t, cap, nil)
}

//go:linkname reflectMapaccess reflect.mapaccess
func reflectMapaccess(t *abiMapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer {
	elem, ok := mapaccess2(t, m, key)
	if !ok {
		return nil
	}
	return elem
}

//go:linkname reflectMapaccessFaststr reflect.mapaccess_faststr
func reflectMapaccessFaststr(t *abiMapType, m *maps.Map, key string) unsafe.Pointer {
	elem, ok := mapaccess2_faststr(t, m, key)
	if !ok {
		return nil
	}
	return elem
}

//go:linkname reflectMapassign0 reflect.mapassign0
func reflectMapassign0(t *abiMapType, m *maps.Map, key, elem unsafe.Pointer) {
	p := mapassign(t, m, key)
	mapsTypedmemmove(t.Elem, p, elem)
}

//go:linkname reflectMapassignFaststr0 reflect.mapassign_faststr0
func reflectMapassignFaststr0(t *abiMapType, m *maps.Map, key string, elem unsafe.Pointer) {
	p := mapassign_faststr(t, m, key)
	mapsTypedmemmove(t.Elem, p, elem)
}

//go:linkname reflectMapdelete reflect.mapdelete
func reflectMapdelete(t *abiMapType, m *maps.Map, key unsafe.Pointer) {
	mapdelete(t, m, key)
}

//go:linkname reflectMapdeleteFaststr reflect.mapdelete_faststr
func reflectMapdeleteFaststr(t *abiMapType, m *maps.Map, key string) {
	mapdelete_faststr(t, m, key)
}

//go:linkname reflectMapclear reflect.mapclear
func reflectMapclear(t *abiMapType, m *maps.Map) {
	mapclear(t, m)
}

//go:linkname reflectMapiterinit reflect.mapiterinit
func reflectMapiterinit(t *abiMapType, m *maps.Map, it *maps.Iter) {
	mapIterStart(t, m, it)
}

//go:linkname runtimeMapiterinit runtime.mapiterinit
func runtimeMapiterinit(t *abiMapType, m *maps.Map, it *maps.Iter) {
	mapIterStart(t, m, it)
}

//go:linkname reflectMapiternext reflect.mapiternext
func reflectMapiternext(it *maps.Iter) {
	mapIterNext(it)
}

//go:linkname reflectMapiterkey reflect.mapiterkey
func reflectMapiterkey(it *maps.Iter) unsafe.Pointer {
	if it == nil {
		return nil
	}
	return it.Key()
}

//go:linkname reflectMapiterelem reflect.mapiterelem
func reflectMapiterelem(it *maps.Iter) unsafe.Pointer {
	if it == nil {
		return nil
	}
	return it.Elem()
}

//go:linkname mapsClone maps.clone
func mapsClone(m any) any {
	ef := *(*efaceWord)(unsafe.Pointer(&m))
	if ef.data == nil {
		return m
	}
	ensureMapsAlgInit()
	typ := (*abiMapType)(ef.typ)
	cloned := cloneSwissMap(typ, (*maps.Map)(ef.data))
	out := efaceWord{typ: ef.typ, data: unsafe.Pointer(cloned)}
	return *(*any)(unsafe.Pointer(&out))
}
