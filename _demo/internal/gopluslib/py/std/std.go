package std

import "github.com/goplus/lib/py"

var (
	attrMax   py.CachedAttr
	attrMin   py.CachedAttr
	attrIter  py.CachedAttr
	attrPrint py.CachedAttr
)

func Max(args ...*py.Object) *py.Object {
	return attrMax.Call("builtins", "max", args...)
}

func Min(args ...*py.Object) *py.Object {
	return attrMin.Call("builtins", "min", args...)
}

func Iter(object *py.Object) *py.Object {
	return attrIter.Call("builtins", "iter", object)
}

func Print(args ...*py.Object) *py.Object {
	return attrPrint.Call("builtins", "print", args...)
}
