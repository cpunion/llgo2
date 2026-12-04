// Package constraint re-exports go/build/constraint and adds Go 1.21's
// GoVersion helper for Go 1.20 host compatibility.
package constraint

import (
	stdconstraint "go/build/constraint"
	"strconv"
	"strings"
)

type Expr = stdconstraint.Expr
type AndExpr = stdconstraint.AndExpr
type OrExpr = stdconstraint.OrExpr
type NotExpr = stdconstraint.NotExpr
type TagExpr = stdconstraint.TagExpr
type SyntaxError = stdconstraint.SyntaxError

func Parse(line string) (Expr, error) { return stdconstraint.Parse(line) }
func IsGoBuild(line string) bool      { return stdconstraint.IsGoBuild(line) }
func IsPlusBuild(line string) bool    { return stdconstraint.IsPlusBuild(line) }

// GoVersion returns the minimum Go version implied by a build expression.
func GoVersion(x Expr) string {
	v := minVersion(x, +1)
	if v < 0 {
		return ""
	}
	if v == 0 {
		return "go1"
	}
	return "go1." + strconv.Itoa(v)
}

func minVersion(z Expr, sign int) int {
	switch z := z.(type) {
	default:
		return -1
	case *AndExpr:
		op := andVersion
		if sign < 0 {
			op = orVersion
		}
		return op(minVersion(z.X, sign), minVersion(z.Y, sign))
	case *OrExpr:
		op := orVersion
		if sign < 0 {
			op = andVersion
		}
		return op(minVersion(z.X, sign), minVersion(z.Y, sign))
	case *NotExpr:
		return minVersion(z.X, -sign)
	case *TagExpr:
		if sign < 0 {
			return -1
		}
		if z.Tag == "go1" {
			return 0
		}
		_, v, ok := strings.Cut(z.Tag, "go1.")
		if !ok {
			return -1
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return -1
		}
		return n
	}
}

func andVersion(x, y int) int {
	const unknown = -1
	if x == unknown {
		return y
	}
	if y == unknown {
		return x
	}
	if x > y {
		return x
	}
	return y
}

func orVersion(x, y int) int {
	const unknown = -1
	if x == unknown || y == unknown {
		return unknown
	}
	if x < y {
		return x
	}
	return y
}
