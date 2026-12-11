package py

/*
#cgo pkg-config: python3-embed
#include <stdint.h>
*/
import "C"

import (
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/goplus/lib/c"
)

type Object struct {
	unused [8]byte
}

//go:linkname pyIsInitialized C.Py_IsInitialized
func pyIsInitialized() c.Int

//go:linkname pyInitializeEx C.Py_InitializeEx
func pyInitializeEx(initsigs c.Int)

//go:linkname pyImportModule C.PyImport_ImportModule
func pyImportModule(name *c.Char) *Object

//go:linkname pyObjectGetAttrString C.PyObject_GetAttrString
func pyObjectGetAttrString(o *Object, name *c.Char) *Object

//go:linkname pyObjectCallObject C.PyObject_CallObject
func pyObjectCallObject(callable, args *Object) *Object

//go:noescape
//go:linkname pyObjectVectorcall C.PyObject_Vectorcall
func pyObjectVectorcall(callable *Object, args **Object, nargsf uintptr, kwnames *Object) *Object

//go:linkname pyFloatFromDouble C.PyFloat_FromDouble
func pyFloatFromDouble(v float64) *Object

//go:linkname pyFloatAsDouble C.PyFloat_AsDouble
func pyFloatAsDouble(o *Object) float64

//go:linkname pyLongFromLongLong C.PyLong_FromLongLong
func pyLongFromLongLong(v int64) *Object

//go:linkname pyLongAsLongLong C.PyLong_AsLongLong
func pyLongAsLongLong(o *Object) int64

//go:linkname pyUnicodeFromStringAndSize C.PyUnicode_FromStringAndSize
func pyUnicodeFromStringAndSize(s *c.Char, n int) *Object

//go:linkname pyBoolFromLong C.PyBool_FromLong
func pyBoolFromLong(v c.Long) *Object

//go:linkname pyListNew C.PyList_New
func pyListNew(n int) *Object

//go:linkname pyListSetItem C.PyList_SetItem
func pyListSetItem(list *Object, idx int, item *Object) c.Int

//go:linkname pyListSize C.PyList_Size
func pyListSize(list *Object) int

//go:linkname pyListGetItem C.PyList_GetItem
func pyListGetItem(list *Object, idx int) *Object

//go:linkname pyTupleNew C.PyTuple_New
func pyTupleNew(n int) *Object

//go:linkname pyTupleSetItem C.PyTuple_SetItem
func pyTupleSetItem(tuple *Object, idx int, item *Object) c.Int

//go:linkname pyIncRef C.Py_IncRef
func pyIncRef(o *Object)

//go:linkname pyDecRef C.Py_DecRef
func pyDecRef(o *Object)

var initOnce sync.Once

func EnsureInit() {
	initOnce.Do(func() {
		if pyIsInitialized() == 0 {
			pyInitializeEx(0)
		}
	})
}

func ImportModule(name string) *Object {
	EnsureInit()
	return pyImportModule(c.Str(name))
}

func MustImport(name string) *Object {
	mod := ImportModule(name)
	if mod == nil {
		panic("py: failed to import module " + name)
	}
	return mod
}

// CachedAttr caches a Python attribute looked up on a module via atomic.Pointer.
type CachedAttr struct {
	ptr atomic.Pointer[Object]
}

func (ca *CachedAttr) Get(modName, attrName string) *Object {
	if obj := ca.ptr.Load(); obj != nil {
		return obj
	}
	mod := MustImport(modName)
	obj := mod.GetAttrString(c.Str(attrName))
	if obj == nil {
		panic("py: missing attribute " + modName + "." + attrName)
	}
	ca.ptr.Store(obj)
	return obj
}

func (ca *CachedAttr) Call(modName, attrName string, args ...*Object) *Object {
	return Call(ca.Get(modName, attrName), args...)
}

func Call(fn *Object, args ...*Object) *Object {
	var ptr **Object
	if len(args) > 0 {
		ptr = &args[0]
	}
	return pyObjectVectorcall(fn, ptr, uintptr(len(args)), nil)
}

func Float(v float64) *Object {
	EnsureInit()
	return pyFloatFromDouble(v)
}

func Long(v int64) *Object {
	EnsureInit()
	return pyLongFromLongLong(v)
}

func Str(s string) *Object {
	EnsureInit()
	return pyUnicodeFromStringAndSize((*c.Char)(unsafe.Pointer(unsafe.StringData(s))), len(s))
}

func toOwnedObject(v any) *Object {
	switch x := v.(type) {
	case *Object:
		if x != nil {
			pyIncRef(x)
		}
		return x
	case float64:
		return pyFloatFromDouble(x)
	case float32:
		return pyFloatFromDouble(float64(x))
	case int:
		return pyLongFromLongLong(int64(x))
	case int64:
		return pyLongFromLongLong(x)
	case int32:
		return pyLongFromLongLong(int64(x))
	case string:
		return pyUnicodeFromStringAndSize((*c.Char)(unsafe.Pointer(unsafe.StringData(x))), len(x))
	case bool:
		if x {
			return pyBoolFromLong(1)
		}
		return pyBoolFromLong(0)
	default:
		panic("py: unsupported argument type")
	}
}

func List(elems ...any) *Object {
	EnsureInit()
	lst := pyListNew(len(elems))
	for i, e := range elems {
		pyListSetItem(lst, i, toOwnedObject(e))
	}
	return lst
}

func Tuple(elems ...any) *Object {
	EnsureInit()
	tup := pyTupleNew(len(elems))
	for i, e := range elems {
		pyTupleSetItem(tup, i, toOwnedObject(e))
	}
	return tup
}

func (o *Object) Float64() float64 {
	return pyFloatAsDouble(o)
}

func (o *Object) Long() int64 {
	return pyLongAsLongLong(o)
}

func (o *Object) GetAttrString(name *c.Char) *Object {
	return pyObjectGetAttrString(o, name)
}

func (o *Object) CallObject(args *Object) *Object {
	return pyObjectCallObject(o, args)
}

func (o *Object) ListLen() int {
	return pyListSize(o)
}

func (o *Object) ListItem(idx int) *Object {
	return pyListGetItem(o, idx)
}
