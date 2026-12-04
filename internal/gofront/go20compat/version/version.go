// Package version provides a Go 1.20-compatible implementation of Go 1.22+
// stdlib go/version (Lang, Compare, IsValid).
package version

import "strings"

// Lang returns the Go language version for version x (e.g. "go1.24.3" -> "go1.24").
func Lang(x string) string {
	v, ok := parse(x)
	if !ok {
		return ""
	}
	if v.minor == "" {
		return "go" + v.major
	}
	return "go" + v.major + "." + v.minor
}

// IsValid reports whether the version x is valid.
func IsValid(x string) bool {
	_, ok := parse(x)
	return ok
}

// Compare returns -1, 0, or +1 depending on whether x < y, x == y, or x > y.
func Compare(x, y string) int {
	vx, okx := parse(x)
	vy, oky := parse(y)
	if !okx && !oky {
		return 0
	}
	if !okx {
		return -1
	}
	if !oky {
		return +1
	}
	if c := cmpInt(vx.major, vy.major); c != 0 {
		return c
	}
	if c := cmpInt(vx.minor, vy.minor); c != 0 {
		return c
	}
	if c := cmpInt(vx.patch, vy.patch); c != 0 {
		return c
	}
	if vx.kind != vy.kind {
		if vx.kind == "" {
			return +1
		}
		if vy.kind == "" {
			return -1
		}
		if vx.kind < vy.kind {
			return -1
		}
		return +1
	}
	return cmpInt(vx.pre, vy.pre)
}

type parsed struct {
	major string
	minor string
	patch string
	kind  string // "alpha", "beta", "rc", or ""
	pre   string
}

func parse(x string) (parsed, bool) {
	if !strings.HasPrefix(x, "go") {
		return parsed{}, false
	}
	s := x[2:]
	if s == "" {
		return parsed{}, false
	}
	var p parsed
	var ok bool
	p.major, s, ok = cutNum(s)
	if !ok {
		return parsed{}, false
	}
	if s == "" {
		return p, true
	}
	if s[0] != '.' {
		return parsed{}, false
	}
	p.minor, s, ok = cutNum(s[1:])
	if !ok {
		return parsed{}, false
	}
	if s == "" {
		return p, true
	}
	if s[0] == '.' {
		p.patch, s, ok = cutNum(s[1:])
		if !ok {
			return parsed{}, false
		}
		if s == "" {
			return p, true
		}
	}
	for _, kind := range []string{"alpha", "beta", "rc"} {
		if strings.HasPrefix(s, kind) {
			p.kind = kind
			rem := s[len(kind):]
			if rem == "" {
				return p, true
			}
			p.pre, rem, ok = cutNum(rem)
			if !ok || rem != "" {
				return parsed{}, false
			}
			return p, true
		}
	}
	return parsed{}, false
}

func cutNum(s string) (num, rest string, ok bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return "", s, false
	}
	if i > 1 && s[0] == '0' {
		return "", s, false
	}
	return s[:i], s[i:], true
}

func cmpInt(x, y string) int {
	if x == y {
		return 0
	}
	if x == "" {
		return -1
	}
	if y == "" {
		return +1
	}
	if len(x) != len(y) {
		if len(x) < len(y) {
			return -1
		}
		return +1
	}
	if x < y {
		return -1
	}
	return +1
}
