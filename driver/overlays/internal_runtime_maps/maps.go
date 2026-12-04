//go:build llgo2

package maps

import (
	"internal/abi"
	"unsafe"
)

// Pure-Go overlay for internal/runtime/maps bridging GOROOT reflect.MapIter
// (used by reflect.DeepEqual, fmt, encoding/json, net/url, maps) directly onto
// llgo2's runtime hash map layout.

type llgo2MapEntry struct {
	state   uint8
	_       [7]byte
	ikey    int64
	skeyPtr unsafe.Pointer
	skeyLen int64
	valPtr  unsafe.Pointer
}

type Map struct {
	keyKind int64
	valSize int64
	length  int64
	cap     int64
	entries *llgo2MapEntry
	used    int64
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
	if m == nil || m.entries == nil {
		return
	}
	const entrySize = unsafe.Sizeof(llgo2MapEntry{})
	for it.idx < m.cap {
		e := (*llgo2MapEntry)(unsafe.Add(unsafe.Pointer(m.entries), uintptr(it.idx)*entrySize))
		it.idx++
		if e.state == 1 {
			if m.keyKind == 1 {
				if it.typ != nil && it.typ.Key != nil && it.typ.Key.Kind() == abi.String {
					it.strKey = unsafe.String((*byte)(e.skeyPtr), int(e.skeyLen))
					it.key = unsafe.Pointer(&it.strKey)
				} else {
					it.key = e.skeyPtr
				}
			} else {
				it.key = unsafe.Pointer(&e.ikey)
			}
			it.elem = e.valPtr
			return
		}
	}
}
