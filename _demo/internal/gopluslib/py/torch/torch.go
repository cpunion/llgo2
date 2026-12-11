package torch

import "github.com/goplus/lib/py"

var attrTensor py.CachedAttr

func Tensor(x *py.Object) *py.Object {
	return attrTensor.Call("torch", "tensor", x)
}
