package gotest

import (
	"reflect"
	"testing"
)

type assertFuncA func(int32) int32
type assertFuncB func(int32) int32
type assertFuncAlias = assertFuncA

func assertsFuncType[T any](v any) bool {
	_, ok := v.(T)
	return ok
}

func TestFunctionTypeAssertionIdentity(t *testing.T) {
	plain := func(x int32) int32 { return x + 1 }
	named := assertFuncA(plain)
	for _, tc := range []struct {
		name   string
		value  any
		assert func(any) bool
		want   bool
	}{
		{"named to unnamed", named, assertsFuncType[func(int32) int32], false},
		{"unnamed to named", plain, assertsFuncType[assertFuncA], false},
		{"distinct named", named, assertsFuncType[assertFuncB], false},
		{"exact named", named, assertsFuncType[assertFuncA], true},
		{"alias named", named, assertsFuncType[assertFuncAlias], true},
		{"exact unnamed", plain, assertsFuncType[func(int32) int32], true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.assert(tc.value); got != tc.want {
				t.Fatalf("assertion of %v: got %v, want %v", reflect.TypeOf(tc.value), got, tc.want)
			}
		})
	}
}
