package driver

import "testing"

func TestSourceHasCCallbackPreCgo(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{
			name: "plain_go",
			src:  "package main\nfunc main() { println(42) }\n",
			want: false,
		},
		{
			name: "cgo_no_export",
			src: `package main
/*
static int add(int a, int b) { return a + b; }
*/
import "C"
func main() { println(C.add(1, 2)) }
`,
			want: false,
		},
		{
			name: "linkname_c_calls_only",
			src: `package main
//go:linkname cWork C.c_work
func cWork(x int32) int32
//go:linkname cPuts C.puts
func cPuts(s *byte) int32
func main() { _ = cWork(1) }
`,
			want: false,
		},
		{
			name: "cgo_export",
			src: `package main
import "C"
//export GoAdd
func GoAdd(a, b C.int) C.int { return a + b }
`,
			want: true,
		},
		{
			name: "linkname_go_body_exported_to_c",
			src: `package main
//go:linkname myCb C.my_cb
func myCb() { println("cb") }
`,
			want: true,
		},
		{
			name: "linkname_c_taking_inline_func_param",
			src: `package main
import "unsafe"
//go:linkname muslBsearch C.musl_bsearch
func muslBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp func(a, b unsafe.Pointer) int32) unsafe.Pointer
`,
			want: true,
		},
		{
			name: "linkname_c_taking_named_func_type",
			src: `package main
import "unsafe"
type CmpFn func(a, b unsafe.Pointer) int32
//go:linkname muslBsearch C.musl_bsearch
func muslBsearch(key, base unsafe.Pointer, nel, width uintptr, cmp CmpFn) unsafe.Pointer
`,
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sourceHasCCallbackPreCgo(tc.src); got != tc.want {
				t.Fatalf("sourceHasCCallbackPreCgo(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
