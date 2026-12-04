// Package slices provides a Go 1.20-compatible subset of the Go 1.21+ stdlib slices package.
package slices

import (
	"sort"

	"github.com/xgo-dev/llgo2/internal/gofront/go20compat/cmp"
)

func Index[S ~[]E, E comparable](s S, v E) int {
	for i := range s {
		if v == s[i] {
			return i
		}
	}
	return -1
}

func Contains[S ~[]E, E comparable](s S, v E) bool {
	return Index(s, v) >= 0
}

func Equal[S ~[]E, E comparable](s1, s2 S) bool {
	if len(s1) != len(s2) {
		return false
	}
	for i := range s1 {
		if s1[i] != s2[i] {
			return false
		}
	}
	return true
}

func EqualFunc[S1 ~[]E1, S2 ~[]E2, E1, E2 any](s1 S1, s2 S2, eq func(E1, E2) bool) bool {
	if len(s1) != len(s2) {
		return false
	}
	for i, v1 := range s1 {
		if !eq(v1, s2[i]) {
			return false
		}
	}
	return true
}

func Sort[S ~[]E, E cmp.Ordered](x S) {
	sort.Slice(x, func(i, j int) bool {
		return cmp.Less(x[i], x[j])
	})
}

func SortFunc[S ~[]E, E any](x S, cmpFn func(a, b E) int) {
	sort.Slice(x, func(i, j int) bool {
		return cmpFn(x[i], x[j]) < 0
	})
}

func SortStableFunc[S ~[]E, E any](x S, cmpFn func(a, b E) int) {
	sort.SliceStable(x, func(i, j int) bool {
		return cmpFn(x[i], x[j]) < 0
	})
}

func IsSortedFunc[S ~[]E, E any](x S, cmpFn func(a, b E) int) bool {
	for i := len(x) - 1; i > 0; i-- {
		if cmpFn(x[i], x[i-1]) < 0 {
			return false
		}
	}
	return true
}

func Clone[S ~[]E, E any](s S) S {
	if s == nil {
		return nil
	}
	return append(S([]E{}), s...)
}

func Reverse[S ~[]E, E any](s S) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

func Compact[S ~[]E, E comparable](s S) S {
	if len(s) < 2 {
		return s
	}
	i := 1
	for k := 1; k < len(s); k++ {
		if s[k] != s[k-1] {
			if i != k {
				s[i] = s[k]
			}
			i++
		}
	}
	return s[:i]
}

func CompactFunc[S ~[]E, E any](s S, eq func(E, E) bool) S {
	if len(s) < 2 {
		return s
	}
	i := 1
	for k := 1; k < len(s); k++ {
		if !eq(s[k], s[k-1]) {
			if i != k {
				s[i] = s[k]
			}
			i++
		}
	}
	return s[:i]
}

func Clip[S ~[]E, E any](s S) S {
	return s[:len(s):len(s)]
}

func Grow[S ~[]E, E any](s S, n int) S {
	if n < 0 {
		panic("cannot be negative")
	}
	if n -= cap(s) - len(s); n > 0 {
		s = append(s[:cap(s)], make([]E, n)...)[:len(s)]
	}
	return s
}

func Delete[S ~[]E, E any](s S, i, j int) S {
	_ = s[i:j:len(s)]
	if i == j {
		return s
	}
	oldlen := len(s)
	s = append(s[:i], s[j:]...)
	var zero E
	for k := len(s); k < oldlen; k++ {
		s[k] = zero
	}
	return s
}
