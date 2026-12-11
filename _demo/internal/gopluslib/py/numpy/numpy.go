package numpy

import "github.com/goplus/lib/py"

var attrAdd py.CachedAttr

func Add(a, b *py.Object) *py.Object {
	return attrAdd.Call("numpy", "add", a, b)
}
