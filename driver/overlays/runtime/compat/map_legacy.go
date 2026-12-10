//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

// Pure-Go legacy runtime hash & map implementation for Go 1.22-1.23 GOROOTs
// (before internal/runtime/maps and internal/byteorder were introduced in Go 1.24).
// Zero source patches to GOROOT; implements the exact compiler & reflect contracts.

type plainError string

func (e plainError) RuntimeError() {}
func (e plainError) Error() string { return string(e) }

var zeroVal [abi.ZeroValSize]byte

func fnv64a(p unsafe.Pointer, n uintptr, seed uintptr) uintptr {
	h := uint64(seed) ^ 14695981039346656037
	bs := unsafe.Slice((*byte)(p), int(n))
	for _, b := range bs {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return uintptr(h)
}

func memhash(p unsafe.Pointer, h, s uintptr) uintptr { return fnv64a(p, s, h) }
func memhash32(p unsafe.Pointer, h uintptr) uintptr  { return fnv64a(p, 4, h) }
func memhash64(p unsafe.Pointer, h uintptr) uintptr  { return fnv64a(p, 8, h) }

func strhash(a unsafe.Pointer, h uintptr) uintptr {
	s := *(*string)(a)
	if len(s) == 0 {
		return h ^ 0x9e3779b97f4a7c15
	}
	return fnv64a(unsafe.Pointer(unsafe.StringData(s)), uintptr(len(s)), h)
}

func hashFloat32(p unsafe.Pointer, h uintptr) uintptr {
	f := *(*float32)(p)
	if f == 0 {
		return fnv64a(unsafe.Pointer(&zeroVal[0]), 4, h)
	}
	if f != f {
		return uintptr(rand())
	}
	return fnv64a(p, 4, h)
}

func hashFloat64(p unsafe.Pointer, h uintptr) uintptr {
	f := *(*float64)(p)
	if f == 0 {
		return fnv64a(unsafe.Pointer(&zeroVal[0]), 8, h)
	}
	if f != f {
		return uintptr(rand())
	}
	return fnv64a(p, 8, h)
}

func typehash(t *abi.Type, p unsafe.Pointer, h uintptr) uintptr {
	if t == nil || p == nil {
		return h
	}
	switch t.Kind() {
	case abi.String:
		return strhash(p, h)
	case abi.Float32:
		return hashFloat32(p, h)
	case abi.Float64:
		return hashFloat64(p, h)
	case abi.Complex64:
		h = hashFloat32(p, h)
		return hashFloat32(unsafe.Add(p, 4), h)
	case abi.Complex128:
		h = hashFloat64(p, h)
		return hashFloat64(unsafe.Add(p, 8), h)
	case abi.Interface:
		it := (*abi.InterfaceType)(unsafe.Pointer(t))
		if len(it.Methods) == 0 {
			ef := (*eface)(p)
			if ef._type == nil {
				return h
			}
			if ef._type.Equal == nil {
				panic(errorString("hash of unhashable type " + rtAbiTypeString(unsafe.Pointer(ef._type))))
			}
			if ef._type.IsDirectIface() {
				return typehash(ef._type, unsafe.Pointer(&ef.data), h^uintptr(ef._type.Hash))
			}
			return typehash(ef._type, ef.data, h^uintptr(ef._type.Hash))
		}
		ifc := (*iface)(p)
		if ifc.tab == nil {
			return h
		}
		dt := ifc.tab.Type
		if dt.Equal == nil {
			panic(errorString("hash of unhashable type " + rtAbiTypeString(unsafe.Pointer(dt))))
		}
		if dt.IsDirectIface() {
			return typehash(dt, unsafe.Pointer(&ifc.data), h^uintptr(dt.Hash))
		}
		return typehash(dt, ifc.data, h^uintptr(dt.Hash))
	case abi.Array:
		at := (*abi.ArrayType)(unsafe.Pointer(t))
		for i := uintptr(0); i < at.Len; i++ {
			h = typehash(at.Elem, unsafe.Add(p, i*at.Elem.Size_), h)
		}
		return h
	case abi.Struct:
		st := (*abi.StructType)(unsafe.Pointer(t))
		for i := range st.Fields {
			f := &st.Fields[i]
			if f.Name.IsBlank() {
				continue
			}
			h = typehash(f.Typ, unsafe.Add(p, f.Offset), h)
		}
		return h
	default:
		return fnv64a(p, t.Size_, h)
	}
}

//go:linkname llgo2GoTypeHash __llgo2_go_type_hash
func llgo2GoTypeHash(tRaw, p unsafe.Pointer, seed uintptr) uintptr {
	if tRaw == nil || p == nil {
		return seed
	}
	t := (*abi.Type)(tRaw)
	if t.Equal == nil {
		panic(errorString("hash of unhashable type " + rtAbiTypeString(unsafe.Pointer(t))))
	}
	return typehash(t, p, seed)
}

//go:linkname reflectTypehash reflect.typehash
func reflectTypehash(t *abi.Type, p unsafe.Pointer, h uintptr) uintptr {
	return typehash(t, p, h)
}

// legacyMap implements Go 1.22-1.23 maps with `used uint64` at offset 0 (matching OpMapLen).
type legacyMap struct {
	used    uint64
	cap     uint64
	tomb    uint64
	seed    uintptr
	states  []uint8          // 0=empty, 1=occupied, 2=tombstone
	keys    []unsafe.Pointer // pointer to allocated key value
	elems   []unsafe.Pointer // pointer to allocated elem value
	hashes  []uintptr
}

type legacyMapIter struct {
	key unsafe.Pointer
	val unsafe.Pointer
	m   *legacyMap
	idx uint64
}

func legacyKeyEqual(t *abi.MapType, a, b unsafe.Pointer) bool {
	if t.Key.Equal != nil {
		return t.Key.Equal(a, b)
	}
	return a == b
}

func legacyKeyHash(t *abi.MapType, k unsafe.Pointer, seed uintptr) uintptr {
	if t.Hasher != nil {
		return t.Hasher(k, seed)
	}
	return typehash(t.Key, k, seed)
}

func legacyAllocCopy(typ *abi.Type, src unsafe.Pointer) unsafe.Pointer {
	dst := rtAllocTyped(unsafe.Pointer(typ), 1)
	if src != nil && typ.Size_ > 0 {
		rtMemmove(dst, src, int64(typ.Size_), false)
	}
	return dst
}

func (m *legacyMap) grow(t *abi.MapType, minCap uint64) {
	ncap := uint64(8)
	for ncap < minCap {
		ncap <<= 1
	}
	oldStates := m.states
	oldKeys := m.keys
	oldElems := m.elems
	oldHashes := m.hashes
	m.cap = ncap
	m.tomb = 0
	m.states = make([]uint8, ncap)
	m.keys = make([]unsafe.Pointer, ncap)
	m.elems = make([]unsafe.Pointer, ncap)
	m.hashes = make([]uintptr, ncap)
	mask := ncap - 1
	for i := range oldStates {
		if oldStates[i] != 1 {
			continue
		}
		h := oldHashes[i]
		slot := uint64(h) & mask
		for m.states[slot] == 1 {
			slot = (slot + 1) & mask
		}
		m.states[slot] = 1
		m.keys[slot] = oldKeys[i]
		m.elems[slot] = oldElems[i]
		m.hashes[slot] = h
	}
}

//go:linkname makemap_small
func makemap_small() *legacyMap {
	return &legacyMap{seed: uintptr(rand())}
}

//go:linkname makemap
func makemap(t *abi.MapType, hint int, m *legacyMap) *legacyMap {
	if m == nil {
		m = &legacyMap{seed: uintptr(rand())}
	}
	if hint > 0 {
		m.grow(t, uint64(hint)*2)
	}
	return m
}

func makemap64(t *abi.MapType, hint int64, m *legacyMap) *legacyMap {
	if int64(int(hint)) != hint {
		hint = 0
	}
	return makemap(t, int(hint), m)
}

//go:linkname makemap_stack
func makemap_stack(t *abi.MapType, hint int64, m *legacyMap, grp unsafe.Pointer) *legacyMap {
	return makemap64(t, hint, nil)
}

func mapaccess2(t *abi.MapType, m *legacyMap, key unsafe.Pointer) (unsafe.Pointer, bool) {
	if m == nil || m.used == 0 || m.cap == 0 {
		return unsafe.Pointer(&zeroVal[0]), false
	}
	h := legacyKeyHash(t, key, m.seed)
	mask := m.cap - 1
	slot := uint64(h) & mask
	for probes := uint64(0); probes < m.cap; probes++ {
		st := m.states[slot]
		if st == 0 {
			return unsafe.Pointer(&zeroVal[0]), false
		}
		if st == 1 && m.hashes[slot] == h && legacyKeyEqual(t, m.keys[slot], key) {
			return m.elems[slot], true
		}
		slot = (slot + 1) & mask
	}
	return unsafe.Pointer(&zeroVal[0]), false
}

func mapaccess1(t *abi.MapType, m *legacyMap, key unsafe.Pointer) unsafe.Pointer {
	p, _ := mapaccess2(t, m, key)
	return p
}

func mapassign(t *abi.MapType, m *legacyMap, key unsafe.Pointer) unsafe.Pointer {
	if m == nil {
		panic(plainError("assignment to entry in nil map"))
	}
	if m.cap == 0 || (m.used+m.tomb+1)*10 >= m.cap*7 {
		nc := m.cap * 2
		if nc < 8 {
			nc = 8
		}
		if m.used*4 < m.cap && m.cap >= 8 {
			nc = m.cap
		}
		m.grow(t, nc)
	}
	h := legacyKeyHash(t, key, m.seed)
	mask := m.cap - 1
	slot := uint64(h) & mask
	firstTomb := ^uint64(0)
	for probes := uint64(0); probes < m.cap; probes++ {
		st := m.states[slot]
		if st == 0 {
			dst := slot
			if firstTomb != ^uint64(0) {
				dst = firstTomb
				m.tomb--
			}
			m.states[dst] = 1
			m.keys[dst] = legacyAllocCopy(t.Key, key)
			m.elems[dst] = rtAllocTyped(unsafe.Pointer(t.Elem), 1)
			m.hashes[dst] = h
			m.used++
			return m.elems[dst]
		}
		if st == 2 && firstTomb == ^uint64(0) {
			firstTomb = slot
		} else if st == 1 && m.hashes[slot] == h && legacyKeyEqual(t, m.keys[slot], key) {
			if t.Key.Size_ > 0 {
				rtMemmove(m.keys[slot], key, int64(t.Key.Size_), false)
			}
			return m.elems[slot]
		}
		slot = (slot + 1) & mask
	}
	m.grow(t, m.cap*2)
	return mapassign(t, m, key)
}

func mapdelete(t *abi.MapType, m *legacyMap, key unsafe.Pointer) {
	if m == nil || m.used == 0 || m.cap == 0 {
		return
	}
	h := legacyKeyHash(t, key, m.seed)
	mask := m.cap - 1
	slot := uint64(h) & mask
	for probes := uint64(0); probes < m.cap; probes++ {
		st := m.states[slot]
		if st == 0 {
			return
		}
		if st == 1 && m.hashes[slot] == h && legacyKeyEqual(t, m.keys[slot], key) {
			m.states[slot] = 2
			m.keys[slot] = nil
			m.elems[slot] = nil
			m.used--
			m.tomb++
			return
		}
		slot = (slot + 1) & mask
	}
}

func mapclear(t *abi.MapType, m *legacyMap) {
	if m == nil || m.used == 0 {
		return
	}
	for i := range m.states {
		m.states[i] = 0
		m.keys[i] = nil
		m.elems[i] = nil
	}
	m.used = 0
	m.tomb = 0
}

func mapaccess1_fast32(t *abi.MapType, m *legacyMap, key uint32) unsafe.Pointer {
	return mapaccess1(t, m, unsafe.Pointer(&key))
}
func mapaccess2_fast32(t *abi.MapType, m *legacyMap, key uint32) (unsafe.Pointer, bool) {
	return mapaccess2(t, m, unsafe.Pointer(&key))
}
func mapassign_fast32(t *abi.MapType, m *legacyMap, key uint32) unsafe.Pointer {
	return mapassign(t, m, unsafe.Pointer(&key))
}
func mapassign_fast32ptr(t *abi.MapType, m *legacyMap, key unsafe.Pointer) unsafe.Pointer {
	return mapassign(t, m, unsafe.Pointer(&key))
}
func mapdelete_fast32(t *abi.MapType, m *legacyMap, key uint32) {
	mapdelete(t, m, unsafe.Pointer(&key))
}

func mapaccess1_fast64(t *abi.MapType, m *legacyMap, key uint64) unsafe.Pointer {
	return mapaccess1(t, m, unsafe.Pointer(&key))
}
func mapaccess2_fast64(t *abi.MapType, m *legacyMap, key uint64) (unsafe.Pointer, bool) {
	return mapaccess2(t, m, unsafe.Pointer(&key))
}
func mapassign_fast64(t *abi.MapType, m *legacyMap, key uint64) unsafe.Pointer {
	return mapassign(t, m, unsafe.Pointer(&key))
}
func mapassign_fast64ptr(t *abi.MapType, m *legacyMap, key unsafe.Pointer) unsafe.Pointer {
	return mapassign(t, m, unsafe.Pointer(&key))
}
func mapdelete_fast64(t *abi.MapType, m *legacyMap, key uint64) {
	mapdelete(t, m, unsafe.Pointer(&key))
}

func mapaccess1_faststr(t *abi.MapType, m *legacyMap, ky string) unsafe.Pointer {
	return mapaccess1(t, m, unsafe.Pointer(&ky))
}
func mapaccess2_faststr(t *abi.MapType, m *legacyMap, ky string) (unsafe.Pointer, bool) {
	return mapaccess2(t, m, unsafe.Pointer(&ky))
}
func mapassign_faststr(t *abi.MapType, m *legacyMap, s string) unsafe.Pointer {
	return mapassign(t, m, unsafe.Pointer(&s))
}
func mapdelete_faststr(t *abi.MapType, m *legacyMap, ky string) {
	mapdelete(t, m, unsafe.Pointer(&ky))
}

func llgo2MapIterInit(t *abi.MapType, m *legacyMap) *legacyMapIter {
	if m == nil || m.used == 0 {
		return nil
	}
	return &legacyMapIter{m: m, idx: 0}
}

func llgo2MapIterInitInPlace(t *abi.MapType, m *legacyMap, buf unsafe.Pointer) *legacyMapIter {
	if m == nil || m.used == 0 {
		return nil
	}
	if buf != nil && unsafe.Sizeof(legacyMapIter{}) <= 192 {
		it := (*legacyMapIter)(buf)
		*it = legacyMapIter{m: m, idx: 0}
		return it
	}
	return &legacyMapIter{m: m, idx: 0}
}

func llgo2MapIterNext(it *legacyMapIter) (unsafe.Pointer, unsafe.Pointer) {
	if it == nil || it.m == nil {
		return nil, nil
	}
	for it.idx < it.m.cap {
		i := it.idx
		it.idx++
		if it.m.states[i] == 1 {
			it.key = it.m.keys[i]
			it.val = it.m.elems[i]
			return it.key, it.val
		}
	}
	it.key = nil
	it.val = nil
	return nil, nil
}

// --- reflect / reflectlite / maps.Clone hooks for Go 1.22-1.23 ---

//go:linkname reflectliteMaplen internal/reflectlite.maplen
func reflectliteMaplen(m *legacyMap) int {
	if m == nil {
		return 0
	}
	return int(m.used)
}

//go:linkname reflectMaplen reflect.maplen
func reflectMaplen(m *legacyMap) int {
	if m == nil {
		return 0
	}
	return int(m.used)
}

//go:linkname reflectMakemap reflect.makemap
func reflectMakemap(t *abi.MapType, cap int) *legacyMap {
	return makemap(t, cap, nil)
}

//go:linkname reflectMapaccess reflect.mapaccess
func reflectMapaccess(t *abi.MapType, m *legacyMap, key unsafe.Pointer) unsafe.Pointer {
	elem, ok := mapaccess2(t, m, key)
	if !ok {
		return nil
	}
	return elem
}

//go:linkname reflectMapaccessFaststr reflect.mapaccess_faststr
func reflectMapaccessFaststr(t *abi.MapType, m *legacyMap, key string) unsafe.Pointer {
	elem, ok := mapaccess2_faststr(t, m, key)
	if !ok {
		return nil
	}
	return elem
}

//go:linkname reflectMapassign0 reflect.mapassign0
func reflectMapassign0(t *abi.MapType, m *legacyMap, key, elem unsafe.Pointer) {
	p := mapassign(t, m, key)
	if t.Elem.Size_ > 0 {
		rtMemmove(p, elem, int64(t.Elem.Size_), false)
	}
}

//go:linkname reflectMapassignFaststr0 reflect.mapassign_faststr0
func reflectMapassignFaststr0(t *abi.MapType, m *legacyMap, key string, elem unsafe.Pointer) {
	p := mapassign_faststr(t, m, key)
	if t.Elem.Size_ > 0 {
		rtMemmove(p, elem, int64(t.Elem.Size_), false)
	}
}

//go:linkname reflectMapdelete reflect.mapdelete
func reflectMapdelete(t *abi.MapType, m *legacyMap, key unsafe.Pointer) {
	mapdelete(t, m, key)
}

//go:linkname reflectMapdeleteFaststr reflect.mapdelete_faststr
func reflectMapdeleteFaststr(t *abi.MapType, m *legacyMap, key string) {
	mapdelete_faststr(t, m, key)
}

//go:linkname reflectMapclear reflect.mapclear
func reflectMapclear(t *abi.MapType, m *legacyMap) {
	mapclear(t, m)
}

//go:linkname reflectMapiterinit reflect.mapiterinit
func reflectMapiterinit(t *abi.MapType, m *legacyMap, it *legacyMapIter) {
	*it = legacyMapIter{m: m, idx: 0}
	llgo2MapIterNext(it)
}

//go:linkname reflectMapiternext reflect.mapiternext
func reflectMapiternext(it *legacyMapIter) {
	llgo2MapIterNext(it)
}

//go:linkname reflectMapiterkey reflect.mapiterkey
func reflectMapiterkey(it *legacyMapIter) unsafe.Pointer {
	if it == nil {
		return nil
	}
	return it.key
}

//go:linkname reflectMapiterelem reflect.mapiterelem
func reflectMapiterelem(it *legacyMapIter) unsafe.Pointer {
	if it == nil {
		return nil
	}
	return it.val
}

//go:linkname mapsClone maps.clone
func mapsClone(m any) any {
	ef := *(*efaceWord)(unsafe.Pointer(&m))
	if ef.data == nil {
		return m
	}
	t := (*abi.MapType)(ef.typ)
	src := (*legacyMap)(ef.data)
	dst := makemap(t, int(src.used), nil)
	for i := range src.states {
		if src.states[i] == 1 {
			p := mapassign(t, dst, src.keys[i])
			if t.Elem.Size_ > 0 {
				rtMemmove(p, src.elems[i], int64(t.Elem.Size_), false)
			}
		}
	}
	out := efaceWord{typ: ef.typ, data: unsafe.Pointer(dst)}
	return *(*any)(unsafe.Pointer(&out))
}
