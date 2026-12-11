package math

import (
	"github.com/goplus/lib/c"
	"github.com/goplus/lib/py"
)

var (
	Pi       *py.Object
	attrSqrt py.CachedAttr
)

func init() {
	mod := py.MustImport("math")
	Pi = mod.GetAttrString(c.Str("pi"))
}

func Sqrt(x *py.Object) *py.Object {
	return attrSqrt.Call("math", "sqrt", x)
}
