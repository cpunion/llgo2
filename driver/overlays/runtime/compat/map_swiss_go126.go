//go:build llgo2

package runtime

import (
	"internal/abi"
	"internal/runtime/maps"
)

type abiMapType = abi.MapType

func initMapAlg() {
	alginit()
}

func cloneSwissMap(t *abiMapType, m *maps.Map) *maps.Map {
	return m.Clone(t)
}
