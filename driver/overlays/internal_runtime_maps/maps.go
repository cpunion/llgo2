//go:build llgo2

package maps

import (
	"internal/abi"
	"unsafe"
)

// Pure-Go overlay for internal/runtime/maps bridging GOROOT reflect.MapIter
// (used by reflect.DeepEqual, fmt, encoding/json, net/url, maps) directly onto
// llgo2's compact 1-byte-ctrl runtime hash map layout in runtime/c/rt_map.c.

const Use64BitHash = unsafe.Sizeof(uintptr(0)) == 8

type llgo2MapSKey struct {
	ptr unsafe.Pointer
	len int64
}

type Map struct {
	keyKind int64
	valSize int64
	length  int64
	cap     int64
	used    int64
	ctrl    *uint8
	ikeys   *int64
	skeys   *llgo2MapSKey
	vals    unsafe.Pointer
}

func (m *Map) Used() uint64 {
	if m == nil {
		return 0
	}
	return uint64(m.length)
}

type Iter struct {
	key    unsafe.Pointer
	elem   unsafe.Pointer
	typ    *abi.MapType
	m      *Map
	idx    int64
	strKey string
}

func (it *Iter) Init(typ *abi.MapType, m *Map) {
	it.typ = typ
	it.m = m
	it.idx = 0
	it.key = nil
	it.elem = nil
}

func (it *Iter) Initialized() bool {
	return it.typ != nil
}

func (it *Iter) Map() *Map {
	return it.m
}

func (it *Iter) Key() unsafe.Pointer {
	return it.key
}

func (it *Iter) Elem() unsafe.Pointer {
	return it.elem
}

func (it *Iter) Next() {
	it.key = nil
	it.elem = nil
	m := it.m
	if m == nil || m.ctrl == nil {
		return
	}
	const skeySize = unsafe.Sizeof(llgo2MapSKey{})
	const ikeySize = unsafe.Sizeof(int64(0))
	for it.idx < m.cap {
		slot := it.idx
		it.idx++
		c := *(*uint8)(unsafe.Add(unsafe.Pointer(m.ctrl), uintptr(slot)))
		if (c & 0x80) != 0 {
			if m.keyKind != 0 {
				sk := (*llgo2MapSKey)(unsafe.Add(unsafe.Pointer(m.skeys), uintptr(slot)*skeySize))
				if it.typ != nil && it.typ.Key != nil && it.typ.Key.Kind() == abi.String {
					it.strKey = unsafe.String((*byte)(sk.ptr), int(sk.len))
					it.key = unsafe.Pointer(&it.strKey)
				} else {
					it.key = sk.ptr
				}
			} else {
				it.key = unsafe.Add(unsafe.Pointer(m.ikeys), uintptr(slot)*ikeySize)
			}
			it.elem = unsafe.Add(m.vals, uintptr(slot)*uintptr(m.valSize))
			return
		}
	}
}
