package cgo

import (
	"fmt"
	"strings"
)

// RewriteGotypes transforms `//go:cgo_unsafe_args` wrapper functions generated
// by `go tool cgo` so they pack parameters and return slots into an explicit Go
// struct with pointer-aligned results (`_ [0]uintptr`), matching `*.cgo2.c`'s
// packed C frame layout without relying on cmd/compile's contiguous stack ABI.
func RewriteGotypes(src string) string {
	lines := strings.Split(src, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed != "//go:cgo_unsafe_args" {
			out = append(out, lines[i])
			continue
		}
		// Collect the complete function block immediately following `//go:cgo_unsafe_args`.
		if i+1 >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "func ") {
			continue
		}
		start := i + 1
		end := start
		depth := 0
		for end < len(lines) {
			for _, ch := range lines[end] {
				if ch == '{' {
					depth++
				} else if ch == '}' {
					depth--
				}
			}
			if depth == 0 && strings.Contains(lines[end], "}") {
				break
			}
			end++
		}
		if end >= len(lines) {
			out = append(out, lines[start:]...)
			break
		}
		rewritten, ok := rewriteUnsafeArgsFunc(lines[start : end+1])
		if ok {
			out = append(out, rewritten...)
		} else {
			out = append(out, lines[start:end+1]...)
		}
		i = end
	}
	return strings.Join(out, "\n")
}

type paramField struct {
	name string
	typ  string
}

func rewriteUnsafeArgsFunc(fnLines []string) ([]string, bool) {
	if len(fnLines) < 3 {
		return nil, false
	}
	header := strings.TrimSpace(fnLines[0])
	if !strings.HasPrefix(header, "func ") || !strings.HasSuffix(header, "{") {
		return nil, false
	}
	// Parse: func NAME(PARAMS) (RESULTS) {   OR   func NAME(PARAMS) {
	rest := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(header, "func "), "{"))
	lp := strings.IndexByte(rest, '(')
	if lp < 0 {
		return nil, false
	}
	rp := findMatchingParen(rest, lp)
	if rp < 0 {
		return nil, false
	}
	paramsStr := strings.TrimSpace(rest[lp+1 : rp])
	afterParams := strings.TrimSpace(rest[rp+1:])
	resultsStr := ""
	if strings.HasPrefix(afterParams, "(") {
		rrp := findMatchingParen(afterParams, 0)
		if rrp > 0 {
			resultsStr = strings.TrimSpace(afterParams[1:rrp])
		}
	}

	params := parseFieldList(paramsStr)
	results := parseFieldList(resultsStr)

	// Locate the `_cgo_runtime_cgocall(fnSym, ...)` line inside the body.
	body := strings.Join(fnLines[1:len(fnLines)-1], "\n")
	callIdx := strings.Index(body, "_cgo_runtime_cgocall(")
	if callIdx < 0 {
		return nil, false
	}
	callRest := body[callIdx+len("_cgo_runtime_cgocall("):]
	comma := strings.IndexByte(callRest, ',')
	if comma < 0 {
		return nil, false
	}
	fnExpr := strings.TrimSpace(callRest[:comma])
	hasErrno := strings.Contains(body, "errno := _cgo_runtime_cgocall(")
	hasCmallocCheck := strings.Contains(body, `runtime_throw("runtime: C malloc failed")`)

	// Determine whether r1 is a real C return value (not `_Ctype_void` and not `error`).
	var retField *paramField
	if len(results) >= 1 && results[0].typ != "_Ctype_void" && results[0].typ != "error" {
		rf := results[0]
		retField = &rf
	}
	var errName string
	if hasErrno && len(results) >= 2 && results[1].typ == "error" {
		errName = results[1].name
	} else if hasErrno && len(results) == 1 && results[0].typ == "error" {
		errName = results[0].name
	}

	var out []string
	out = append(out, fnLines[0])
	if len(params) == 0 && retField == nil {
		if hasErrno {
			out = append(out, fmt.Sprintf("\terrno := _cgo_runtime_cgocall(%s, 0)", fnExpr))
			if errName != "" {
				out = append(out, fmt.Sprintf("\tif errno != 0 { %s = syscall.Errno(errno) }", errName))
			}
		} else {
			out = append(out, fmt.Sprintf("\t_cgo_runtime_cgocall(%s, 0)", fnExpr))
		}
		out = append(out, "\treturn")
		out = append(out, "}")
		return out, true
	}

	out = append(out, "\tvar _cgo_frame struct {")
	for _, p := range params {
		out = append(out, fmt.Sprintf("\t\t%s %s", p.name, p.typ))
	}
	if retField != nil {
		out = append(out, "\t\tres struct {")
		out = append(out, "\t\t\t_ [0]uintptr")
		out = append(out, fmt.Sprintf("\t\t\t%s %s", retField.name, retField.typ))
		out = append(out, "\t\t}")
	}
	out = append(out, "\t}")
	for _, p := range params {
		out = append(out, fmt.Sprintf("\t_cgo_frame.%s = %s", p.name, p.name))
	}
	if hasErrno {
		out = append(out, fmt.Sprintf("\terrno := _cgo_runtime_cgocall(%s, uintptr(unsafe.Pointer(&_cgo_frame)))", fnExpr))
		if errName != "" {
			out = append(out, fmt.Sprintf("\tif errno != 0 { %s = syscall.Errno(errno) }", errName))
		}
	} else {
		out = append(out, fmt.Sprintf("\t_cgo_runtime_cgocall(%s, uintptr(unsafe.Pointer(&_cgo_frame)))", fnExpr))
	}
	if retField != nil {
		out = append(out, fmt.Sprintf("\t%s = _cgo_frame.res.%s", retField.name, retField.name))
	}
	if hasCmallocCheck && retField != nil {
		out = append(out, fmt.Sprintf("\tif %s == nil {", retField.name))
		out = append(out, "\t\truntime_throw(\"runtime: C malloc failed\")")
		out = append(out, "\t}")
	}
	out = append(out, "\treturn")
	out = append(out, "}")
	return out, true
}

func findMatchingParen(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func parseFieldList(s string) []paramField {
	if s == "" {
		return nil
	}
	// Split on top-level commas (respecting nested parens/brackets/braces).
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if last := strings.TrimSpace(s[start:]); last != "" {
		parts = append(parts, last)
	}
	var out []paramField
	for _, p := range parts {
		sp := strings.IndexAny(p, " \t")
		if sp <= 0 {
			continue
		}
		name := strings.TrimSpace(p[:sp])
		typ := strings.TrimSpace(p[sp+1:])
		if name != "" && typ != "" {
			out = append(out, paramField{name: name, typ: typ})
		}
	}
	return out
}
