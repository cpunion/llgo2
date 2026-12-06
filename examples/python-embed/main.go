package main

import "unsafe"

//llgo:link cstr llgo.cstr
func cstr(s string) *byte { return nil }

//go:linkname pyInit C.Py_Initialize
func pyInit()

//go:linkname pyFinalize C.Py_Finalize
func pyFinalize()

//go:linkname pyLongFromLong C.PyLong_FromLong
func pyLongFromLong(v int64) unsafe.Pointer

//go:linkname pyLongAsLong C.PyLong_AsLong
func pyLongAsLong(obj unsafe.Pointer) int64

//go:linkname pyNumberAdd C.PyNumber_Add
func pyNumberAdd(a, b unsafe.Pointer) unsafe.Pointer

//go:linkname pyRunSimple C.PyRun_SimpleString
func pyRunSimple(code *byte) int32

func main() {
	pyInit()
	a := pyLongFromLong(19)
	b := pyLongFromLong(23)
	sum := pyNumberAdd(a, b)
	rc := pyRunSimple(cstr("print('hello from embedded python3:', 6 * 7)"))
	println("python3 C-API sum:", pyLongAsLong(sum), "rc:", rc)
	pyFinalize()
}
