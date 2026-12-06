//go:build llgo2

package runtime

import (
	"internal/abi"
	"internal/runtime/maps"
)

type abiMapType = abi.SwissMapType

func initMapAlg() {
	alginit()
}

func cloneSwissMap(t *abiMapType, m *maps.Map) *maps.Map {
	dst := makemap(t, int(m.Used()), nil)
	var it maps.Iter
	it.Init(t, m)
	for it.Next(); it.Key() != nil; it.Next() {
		p := mapassign(t, dst, it.Key())
		mapsTypedmemmove(t.Elem, p, it.Elem())
	}
	return dst
}
