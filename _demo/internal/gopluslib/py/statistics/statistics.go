package statistics

import "github.com/goplus/lib/py"

var attrMean py.CachedAttr

func Mean(data *py.Object) *py.Object {
	return attrMean.Call("statistics", "mean", data)
}
