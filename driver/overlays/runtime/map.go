//go:build llgo2

package runtime

import (
	"internal/abi"
	"internal/runtime/atomic"
	"internal/runtime/maps"
	"unsafe"
)

// Native Go map runtime bridge delegating 100% of SwissTable map storage,
// probing, growth, fast32/fast64/faststr paths, iteration, cloning, and
// hardware AES/fallback hashing directly to unmodified GOROOT
// internal/runtime/maps (mirrors GOROOT src/runtime/map.go).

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
}

// --- Runtime hooks pushed into unmodified GOROOT internal/runtime/maps ---

//go:linkname mapsFatal internal/runtime/maps.fatal
func mapsFatal(s string) { panic(s) }

//go:linkname mapsRand internal/runtime/maps.rand
func mapsRand() uint64 { return runtimeRand() }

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
	rtMemmove(dst, src, rtTypeSize(unsafe.Pointer(t)), false)
}

//go:linkname mapsTypedmemclr internal/runtime/maps.typedmemclr
func mapsTypedmemclr(t *abi.Type, ptr unsafe.Pointer) {
	rtMemclr(ptr, rtTypeSize(unsafe.Pointer(t)))
}

//go:linkname mapsTypeString internal/runtime/maps.typeString
func mapsTypeString(t *abi.Type) string {
	return rtAbiTypeString(unsafe.Pointer(t))
}

// --- Lazy one-time map hash algorithm initialization ---
// Kept out of runtime.init() so programs without maps dead-strip all of
// internal/runtime/maps completely.

var (
	mapsAlgState atomic.Uint32 // 0 = uninit, 1 = initializing, 2 = done
)

func ensureMapsAlgInit() {
	if mapsAlgState.Load() == 2 {
		return
	}
	ensureMapsAlgInitSlow()
}

func ensureMapsAlgInitSlow() {
	for {
		if mapsAlgState.Load() == 2 {
			return
		}
		if mapsAlgState.CompareAndSwap(0, 1) {
			maps.AlgInit()
			mapsAlgState.Store(2)
			return
		}
		rtProcyield(10)
	}
}

// --- Pure-Go stdlib-compatible typehash (mirrors GOROOT runtime/alg.go) ---
// Uses internal/runtime/maps.MemHash{,32,64} and StrHash so general map
// rehashing, reflect.MapIndex, and compiler fast32/fast64/faststr paths all
// produce 100% bit-identical hashes (with hardware AES when available).

func llgo2TypeHash(tRaw, p unsafe.Pointer, seed uintptr) uintptr {
	if tRaw == nil || p == nil {
		return seed
	}
	t := (*abi.Type)(tRaw)
	if t.TFlag&abi.TFlagRegularMemory != 0 {
		switch t.Size_ {
		case 4:
			return maps.MemHash32(*(*uint32)(p), seed)
		case 8:
			return maps.MemHash64(*(*uint64)(p), seed)
		default:
			return maps.MemHash(p, seed, t.Size_)
		}
	}
	switch t.Kind() {
	case abi.Bool, abi.Int8, abi.Uint8, abi.Int16, abi.Uint16:
		return maps.MemHash(p, seed, t.Size_)
	case abi.Int32, abi.Uint32:
		return maps.MemHash32(*(*uint32)(p), seed)
	case abi.Int64, abi.Uint64:
		return maps.MemHash64(*(*uint64)(p), seed)
	case abi.Int, abi.Uint, abi.Uintptr, abi.Pointer, abi.UnsafePointer, abi.Chan:
		if unsafe.Sizeof(uintptr(0)) == 8 {
			return maps.MemHash64(*(*uint64)(p), seed)
		}
		return maps.MemHash32(*(*uint32)(p), seed)
	case abi.String:
		return maps.StrHash(*(*string)(p), seed)
	case abi.Float32:
		f := *(*float32)(p)
		if f == 0 {
			return maps.MemHash32(0, seed)
		}
		if f != f {
			return maps.MemHash64(runtimeRand(), seed)
		}
		return maps.MemHash32(*(*uint32)(p), seed)
	case abi.Float64:
		d := *(*float64)(p)
		if d == 0 {
			return maps.MemHash64(0, seed)
		}
		if d != d {
			return maps.MemHash64(runtimeRand(), seed)
		}
		return maps.MemHash64(*(*uint64)(p), seed)
	case abi.Complex64:
		c := (*[2]float32)(p)
		var h uintptr
		if c[0] == 0 {
			h = maps.MemHash32(0, seed)
		} else if c[0] != c[0] {
			h = maps.MemHash64(runtimeRand(), seed)
		} else {
			h = maps.MemHash32(*(*uint32)(unsafe.Pointer(&c[0])), seed)
		}
		if c[1] == 0 {
			return maps.MemHash32(0, h)
		}
		if c[1] != c[1] {
			return maps.MemHash64(runtimeRand(), h)
		}
		return maps.MemHash32(*(*uint32)(unsafe.Pointer(&c[1])), h)
	case abi.Complex128:
		c := (*[2]float64)(p)
		var h uintptr
		if c[0] == 0 {
			h = maps.MemHash64(0, seed)
		} else if c[0] != c[0] {
			h = maps.MemHash64(runtimeRand(), seed)
		} else {
			h = maps.MemHash64(*(*uint64)(unsafe.Pointer(&c[0])), seed)
		}
		if c[1] == 0 {
			return maps.MemHash64(0, h)
		}
		if c[1] != c[1] {
			return maps.MemHash64(runtimeRand(), h)
		}
		return maps.MemHash64(*(*uint64)(unsafe.Pointer(&c[1])), h)
	case abi.Interface:
		it := (*abi.InterfaceType)(tRaw)
		var dyn *abi.Type
		var pdata *unsafe.Pointer
		if len(it.Methods) == 0 {
			a := (*abi.EmptyInterface)(p)
			dyn = a.Type
			pdata = &a.Data
		} else {
			a := (*abi.NonEmptyInterface)(p)
			if a.ITab == nil {
				return seed
			}
			dyn = a.ITab.Type
			pdata = &a.Data
		}
		if dyn == nil {
			return seed
		}
		if dyn.Equal == nil {
			panic(errorString("hash of unhashable type " + rtAbiTypeString(unsafe.Pointer(dyn))))
		}
		h := maps.MemHash64(uint64(dyn.Hash), seed)
		if dyn.IsDirectIface() {
			return llgo2TypeHash(unsafe.Pointer(dyn), unsafe.Pointer(pdata), h)
		}
		return llgo2TypeHash(unsafe.Pointer(dyn), *pdata, h)
	case abi.Array:
		a := (*abi.ArrayType)(tRaw)
		h := seed
		for i := uintptr(0); i < a.Len; i++ {
			h = llgo2TypeHash(unsafe.Pointer(a.Elem), unsafe.Add(p, i*a.Elem.Size_), h)
		}
		return h
	case abi.Struct:
		s := (*abi.StructType)(tRaw)
		h := seed
		for _, f := range s.Fields {
			if f.Name.IsBlank() {
				continue
			}
			h = llgo2TypeHash(unsafe.Pointer(f.Typ), unsafe.Add(p, f.Offset), h)
		}
		return h
	default:
		panic(errorString("hash of unhashable type " + rtAbiTypeString(tRaw)))
	}
}

// --- Core map entrypoints called by compiler codegen (mirrors GOROOT runtime/map.go) ---

const maxMapAlloc = uintptr(1) << (unsafe.Sizeof(uintptr(0))*6 - 2) // 64 TiB on 64-bit, 4 MiB*64 on 32-bit

//go:linkname makemap_small
func makemap_small() *maps.Map {
	ensureMapsAlgInit()
	return maps.NewEmptyMap()
}

//go:linkname makemap
func makemap(t *abi.MapType, hint int, m *maps.Map) *maps.Map {
	ensureMapsAlgInit()
	if hint < 0 {
		hint = 0
	}
	return maps.NewMap(t, uintptr(hint), m, maxMapAlloc)
}

func makemap64(t *abi.MapType, hint int64, m *maps.Map) *maps.Map {
	if int64(int(hint)) != hint {
		hint = 0
	}
	return makemap(t, int(hint), m)
}

// Pushed from internal/runtime/maps via //go:linkname.
//
//go:linkname mapaccess1
func mapaccess1(t *abi.MapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapaccess2
func mapaccess2(t *abi.MapType, m *maps.Map, key unsafe.Pointer) (unsafe.Pointer, bool)

//go:linkname mapassign
func mapassign(t *abi.MapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapaccess1_fast32
func mapaccess1_fast32(t *abi.MapType, m *maps.Map, key uint32) unsafe.Pointer

//go:linkname mapaccess2_fast32
func mapaccess2_fast32(t *abi.MapType, m *maps.Map, key uint32) (unsafe.Pointer, bool)

//go:linkname mapassign_fast32
func mapassign_fast32(t *abi.MapType, m *maps.Map, key uint32) unsafe.Pointer

//go:linkname mapassign_fast32ptr
func mapassign_fast32ptr(t *abi.MapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapdelete_fast32
func mapdelete_fast32(t *abi.MapType, m *maps.Map, key uint32)

//go:linkname mapaccess1_fast64
func mapaccess1_fast64(t *abi.MapType, m *maps.Map, key uint64) unsafe.Pointer

//go:linkname mapaccess2_fast64
func mapaccess2_fast64(t *abi.MapType, m *maps.Map, key uint64) (unsafe.Pointer, bool)

//go:linkname mapassign_fast64
func mapassign_fast64(t *abi.MapType, m *maps.Map, key uint64) unsafe.Pointer

//go:linkname mapassign_fast64ptr
func mapassign_fast64ptr(t *abi.MapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer

//go:linkname mapdelete_fast64
func mapdelete_fast64(t *abi.MapType, m *maps.Map, key uint64)

//go:linkname mapaccess1_faststr
func mapaccess1_faststr(t *abi.MapType, m *maps.Map, ky string) unsafe.Pointer

//go:linkname mapaccess2_faststr
func mapaccess2_faststr(t *abi.MapType, m *maps.Map, ky string) (unsafe.Pointer, bool)

//go:linkname mapassign_faststr
func mapassign_faststr(t *abi.MapType, m *maps.Map, s string) unsafe.Pointer

//go:linkname mapdelete_faststr
func mapdelete_faststr(t *abi.MapType, m *maps.Map, ky string)

//go:linkname mapdelete
func mapdelete(t *abi.MapType, m *maps.Map, key unsafe.Pointer) {
	m.Delete(t, key)
}

func mapclear(t *abi.MapType, m *maps.Map) {
	m.Clear(t)
}

func mapIterStart(t *abi.MapType, m *maps.Map, it *maps.Iter) {
	it.Init(t, m)
	it.Next()
}

func mapIterNext(it *maps.Iter) {
	it.Next()
}

func llgo2MapIterInit(t *abi.MapType, m *maps.Map) *maps.Iter {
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
	ensureMapsAlgInit()
	return llgo2TypeHash(tRaw, p, seed)
}

//go:linkname runtimeMemhash runtime.memhash
func runtimeMemhash(p unsafe.Pointer, seed, s uintptr) uintptr {
	ensureMapsAlgInit()
	return maps.MemHash(p, seed, s)
}

//go:linkname runtimeMemhash32 runtime.memhash32
func runtimeMemhash32(p unsafe.Pointer, seed uintptr) uintptr {
	if p == nil {
		return seed
	}
	ensureMapsAlgInit()
	return maps.MemHash32(*(*uint32)(p), seed)
}

//go:linkname runtimeMemhash64 runtime.memhash64
func runtimeMemhash64(p unsafe.Pointer, seed uintptr) uintptr {
	if p == nil {
		return seed
	}
	ensureMapsAlgInit()
	return maps.MemHash64(*(*uint64)(p), seed)
}

//go:linkname reflectTypehash reflect.typehash
func reflectTypehash(t, p unsafe.Pointer, h uintptr) uintptr {
	ensureMapsAlgInit()
	return llgo2TypeHash(t, p, h)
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
func reflectMakemap(t *abi.MapType, cap int) *maps.Map {
	if t.Key.Equal == nil {
		panic("runtime.reflect_makemap: unsupported map key type")
	}
	return makemap(t, cap, nil)
}

//go:linkname reflectMapaccess reflect.mapaccess
func reflectMapaccess(t *abi.MapType, m *maps.Map, key unsafe.Pointer) unsafe.Pointer {
	elem, ok := mapaccess2(t, m, key)
	if !ok {
		return nil
	}
	return elem
}

//go:linkname reflectMapaccessFaststr reflect.mapaccess_faststr
func reflectMapaccessFaststr(t *abi.MapType, m *maps.Map, key string) unsafe.Pointer {
	elem, ok := mapaccess2_faststr(t, m, key)
	if !ok {
		return nil
	}
	return elem
}

//go:linkname reflectMapassign0 reflect.mapassign0
func reflectMapassign0(t *abi.MapType, m *maps.Map, key, elem unsafe.Pointer) {
	p := mapassign(t, m, key)
	mapsTypedmemmove(t.Elem, p, elem)
}

//go:linkname reflectMapassignFaststr0 reflect.mapassign_faststr0
func reflectMapassignFaststr0(t *abi.MapType, m *maps.Map, key string, elem unsafe.Pointer) {
	p := mapassign_faststr(t, m, key)
	mapsTypedmemmove(t.Elem, p, elem)
}

//go:linkname reflectMapdelete reflect.mapdelete
func reflectMapdelete(t *abi.MapType, m *maps.Map, key unsafe.Pointer) {
	mapdelete(t, m, key)
}

//go:linkname reflectMapdeleteFaststr reflect.mapdelete_faststr
func reflectMapdeleteFaststr(t *abi.MapType, m *maps.Map, key string) {
	mapdelete_faststr(t, m, key)
}

//go:linkname reflectMapclear reflect.mapclear
func reflectMapclear(t *abi.MapType, m *maps.Map) {
	mapclear(t, m)
}

//go:linkname reflectMapiterinit reflect.mapiterinit
func reflectMapiterinit(t *abi.MapType, m *maps.Map, it *maps.Iter) {
	mapIterStart(t, m, it)
}

//go:linkname reflectMapiternext reflect.mapiternext
func reflectMapiternext(it *maps.Iter) {
	mapIterNext(it)
}

//go:linkname mapsClone maps.clone
func mapsClone(m any) any {
	ef := *(*efaceWord)(unsafe.Pointer(&m))
	if ef.data == nil {
		return m
	}
	ensureMapsAlgInit()
	typ := (*abi.MapType)(ef.typ)
	cloned := (*maps.Map)(ef.data).Clone(typ)
	out := efaceWord{typ: ef.typ, data: unsafe.Pointer(cloned)}
	return *(*any)(unsafe.Pointer(&out))
}
