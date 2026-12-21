package cgo

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
)

// DirectCgoFunc describes a direct C-ABI entry point synthesized in *.cgo2.c
// to eliminate _cgo_frame struct packing and _cgo_runtime_cgocall overhead.
type DirectCgoFunc struct {
	DirectSym string // e.g. "_llgo2__cgo_0e49bf56ee6b_Cfunc_c_add"
	CName     string // e.g. "c_add", "abs", "fill"
	HasErrno  bool   // true for _C2func_* (accepts trailing `int* _llgo2_errno_out`)
	HasRet    bool   // true when the C function returns a non-void value
	NumParams int
}

const cgo2DirectMarker = "\n/* llgo2-adr09-direct-cabi */\n"

const cgo2FencePreamble = `#if (defined(__APPLE__) || defined(__linux__)) && (defined(__x86_64__) || defined(__aarch64__))
#define LLGO2_CGO_HAS_FENCE 1
#include <setjmp.h>
#include <stdint.h>
typedef struct _llgo2_c_fence_s {
	jmp_buf jb;
	void*   prev;
	void*   saved_gc_frame;
	void*   saved_dstack_top;
	void*   saved_eh_catch_top;
	void*   saved_m_state;
	void*   saved_fp;
	void*   callback_fp;
	int     saved_ns_depth;
	int     saved_ns_expected;
	void*   pending_ex;
} _llgo2_c_fence_t;
extern volatile int __llgo2_c_fence_enabled;
extern volatile unsigned int __llgo2_c_fence_safe_token;
extern int __llgo2_c_fence_check_site(unsigned int*, void*);
extern void __llgo2_c_fence_push(void*, void (*)(void*), void*);
extern void __llgo2_c_fence_pop(void*);
extern void __llgo2_c_fence_rethrow(void*) __attribute__((noreturn));
static inline void _llgo2_c_fence_cleanup(_llgo2_c_fence_t** _fp) {
	if (*_fp) __llgo2_c_fence_pop(*_fp);
}
#ifdef __APPLE__
#define LLGO2_CGO_SETJMP(jb) _setjmp(jb)
static void _llgo2_c_fence_do_longjmp(void* _jb) { _longjmp(*(jmp_buf*)_jb, 1); }
#else
#define LLGO2_CGO_SETJMP(jb) setjmp(jb)
static void _llgo2_c_fence_do_longjmp(void* _jb) { longjmp(*(jmp_buf*)_jb, 1); }
#endif
#else
#define LLGO2_CGO_HAS_FENCE 0
#endif
`

// RewriteCgo2C parses `go tool cgo`'s generated `*.cgo2.c` wrapper functions
// and appends direct C-ABI entry points `_llgo2_<cgoSym>(p0, p1, ...)` that
// call the underlying C function directly in registers without packing/unpacking
// a `void *v` frame struct.
func RewriteCgo2C(src string) (string, map[string]DirectCgoFunc) {
	return RewriteCgo2CWithOptions(src, false, nil)
}

// RewriteCgo2CWithOptions parses `*.cgo2.c` and appends direct C-ABI entry
// points. When enableFence is false (programs with zero C->Go callbacks), ZERO
// unwind-fence checks, globals, or setjmp trampolines are emitted, preserving
// full ThinLTO inlining and literal 0 fast-path overhead. Even when enableFence
// is true, functions listed in noCallback (`#cgo nocallback`) or the pure-leaf
// nonblocking allowlist omit fence wrappers completely.
func RewriteCgo2CWithOptions(src string, enableFence bool, noCallback map[string]bool) (string, map[string]DirectCgoFunc) {
	funcs := make(map[string]DirectCgoFunc)
	// Strip any prior appended block so re-running is idempotent.
	if idx := strings.Index(src, cgo2DirectMarker); idx >= 0 {
		src = src[:idx]
	}

	lines := strings.Split(src, "\n")
	var bodies strings.Builder
	emitted := 0
	anyFence := false

	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "CGO_NO_SANITIZE_THREAD" {
			continue
		}
		if i+2 >= len(lines) {
			break
		}
		retKind := strings.TrimSpace(lines[i+1])
		if retKind != "void" && retKind != "int" {
			continue
		}
		sigLine := strings.TrimSpace(lines[i+2])
		if !strings.HasSuffix(sigLine, "(void *v)") {
			continue
		}
		cgoSym := strings.TrimSuffix(sigLine, "(void *v)")
		cName, isErrno, ok := parseCgoSymName(cgoSym)
		if !ok {
			continue
		}

		// Find matching function body `{ ... }`.
		bodyStart := i + 3
		for bodyStart < len(lines) && strings.TrimSpace(lines[bodyStart]) != "{" {
			bodyStart++
		}
		if bodyStart >= len(lines) {
			break
		}
		depth := 0
		bodyEnd := bodyStart
		for bodyEnd < len(lines) {
			for _, ch := range lines[bodyEnd] {
				if ch == '{' {
					depth++
				} else if ch == '}' {
					depth--
				}
			}
			if depth == 0 {
				break
			}
			bodyEnd++
		}
		if bodyEnd >= len(lines) {
			break
		}

		fnBody := lines[bodyStart+1 : bodyEnd]
		useFence := enableFence && !noCallback[cName] && !directive.IsAllowlistedNonBlockingC(cName) && !directive.IsNoCFenceC(cName)
		info, code, ok := buildDirectCWrapper(cgoSym, cName, isErrno, fnBody, useFence)
		if ok {
			funcs[cgoSym] = info
			bodies.WriteString(code)
			bodies.WriteByte('\n')
			emitted++
			if useFence {
				anyFence = true
			}
		}
		i = bodyEnd
	}

	if emitted == 0 {
		return src, funcs
	}
	var appended strings.Builder
	appended.WriteString(cgo2DirectMarker)
	if anyFence {
		appended.WriteString(cgo2FencePreamble)
	}
	appended.WriteString(bodies.String())
	return src + appended.String(), funcs
}

func parseCgoSymName(sym string) (cName string, isErrno bool, ok bool) {
	if idx := strings.Index(sym, "_C2func_"); idx >= 0 {
		return sym[idx+len("_C2func_"):], true, true
	}
	if idx := strings.Index(sym, "_Cfunc_"); idx >= 0 {
		return sym[idx+len("_Cfunc_"):], false, true
	}
	return "", false, false
}

func buildDirectCWrapper(cgoSym, cName string, isErrno bool, body []string, useFence bool) (DirectCgoFunc, string, bool) {
	var paramDecls []string
	var retDecl string
	inStruct := false
	structDepth := 0

	for i := 0; i < len(body); i++ {
		t := strings.TrimSpace(body[i])
		if !inStruct {
			if t == "struct {" {
				inStruct = true
				structDepth = 1
			}
			continue
		}
		if strings.HasPrefix(t, "}") {
			structDepth--
			if structDepth <= 0 {
				inStruct = false
			}
			continue
		}
		// Handle multi-line inline struct/union field declarations (e.g. `struct { int a; } r;`)
		// by flattening lines up to the closing brace & semicolon instead of bailing immediately.
		declLine := t
		subDepth := strings.Count(t, "{") - strings.Count(t, "}")
		for subDepth > 0 && i+1 < len(body) {
			i++
			next := strings.TrimSpace(body[i])
			declLine += " " + next
			subDepth += strings.Count(next, "{") - strings.Count(next, "}")
		}
		if subDepth != 0 || !strings.HasSuffix(declLine, ";") {
			return DirectCgoFunc{}, "", false
		}
		decl := strings.TrimSpace(strings.TrimSuffix(declLine, ";"))
		if strings.HasPrefix(decl, "char __pad") || strings.Contains(decl, ":") {
			// Skip padding fields; bail on bitfields.
			if strings.Contains(decl, ":") {
				return DirectCgoFunc{}, "", false
			}
			continue
		}
		if isFieldNamed(decl, "r") {
			retDecl = decl
		} else if isParamField(decl, len(paramDecls)) {
			paramDecls = append(paramDecls, decl)
		} else {
			return DirectCgoFunc{}, "", false
		}
	}

	// Extract call statements between `_cgo_tsan_acquire();` and `_cgo_tsan_release();`.
	// If _cgo_tsan_acquire is absent (e.g. simple void/0-arg stubs), scan the top-level body.
	acqIdx, relIdx := -1, -1
	for idx, line := range body {
		t := strings.TrimSpace(line)
		if t == "_cgo_tsan_acquire();" && acqIdx < 0 {
			acqIdx = idx
		} else if t == "_cgo_tsan_release();" && acqIdx >= 0 {
			relIdx = idx
			break
		}
	}
	if acqIdx < 0 || relIdx <= acqIdx+1 {
		// Fall back to direct call statements after any `_cgo_a` struct block.
		startScan := 0
		for idx, line := range body {
			if strings.Contains(line, "_cgo_a = _cgo_v;") {
				startScan = idx + 1
				break
			}
		}
		acqIdx = startScan - 1
		relIdx = len(body)
	}

	var callLines []string
	for idx := acqIdx + 1; idx < relIdx; idx++ {
		t := strings.TrimSpace(body[idx])
		if t == "" || t == "errno = 0;" || t == "_cgo_errno = errno;" ||
			t == "_cgo_tsan_acquire();" || t == "_cgo_tsan_release();" {
			continue
		}
		if strings.HasPrefix(t, "int _cgo_errno") || strings.HasPrefix(t, "void *_cgo_v") ||
			strings.HasPrefix(t, "__typeof__(") || t == "struct {" || strings.HasSuffix(t, "_cgo_a = v;") {
			continue
		}
		rewritten := strings.ReplaceAll(t, "_cgo_a->p", "p")
		if strings.Contains(rewritten, "_cgo_a->r") && retDecl != "" {
			rewritten = strings.ReplaceAll(rewritten, "_cgo_a->r", "_cgo_r")
		}
		if strings.Contains(rewritten, "_cgo_a") {
			return DirectCgoFunc{}, "", false
		}
		callLines = append(callLines, rewritten)
	}
	if len(callLines) == 0 {
		return DirectCgoFunc{}, "", false
	}

	directSym := "_llgo2_" + cgoSym
	var sb strings.Builder

	retTypeExpr := "void"
	if retDecl != "" {
		retTypedefName := "_llgo2_ret_" + cgoSym
		td, ok := replaceDeclIdent(retDecl, "r", retTypedefName)
		if !ok {
			return DirectCgoFunc{}, "", false
		}
		fmt.Fprintf(&sb, "typedef %s;\n", td)
		retTypeExpr = retTypedefName
	}

	cParams := append([]string(nil), paramDecls...)
	if isErrno {
		cParams = append(cParams, "int* _llgo2_errno_out")
	}
	paramSig := "void"
	if len(cParams) > 0 {
		paramSig = strings.Join(cParams, ", ")
	}

	emitBody := func(indent string) {
		if isErrno {
			sb.WriteString(indent + "errno = 0;\n")
		}
		if retDecl != "" {
			fmt.Fprintf(&sb, "%s%s _cgo_r;\n", indent, retTypeExpr)
		}
		for _, cl := range callLines {
			fmt.Fprintf(&sb, "%s%s\n", indent, cl)
		}
		if isErrno {
			sb.WriteString(indent + "*_llgo2_errno_out = errno;\n")
		}
		if retDecl != "" {
			sb.WriteString(indent + "return _cgo_r;\n")
		}
	}

	if useFence {
		var argNames []string
		for idx := range paramDecls {
			argNames = append(argNames, fmt.Sprintf("p%d", idx))
		}
		if isErrno {
			argNames = append(argNames, "_llgo2_errno_out")
		}
		fenceSym := "_llgo2_fence_" + cgoSym
		siteSym := "_llgo2_site_" + cgoSym
		sb.WriteString("#if LLGO2_CGO_HAS_FENCE\n")
		fmt.Fprintf(&sb, "static unsigned int %s = 0;\n", siteSym)
		fmt.Fprintf(&sb, "CGO_NO_SANITIZE_THREAD\n%s\n%s(%s);\n", retTypeExpr, directSym, paramSig)
		fmt.Fprintf(&sb, "static __attribute__((noinline, cold))\n%s\n%s(%s)\n{\n", retTypeExpr, fenceSym, paramSig)
		fmt.Fprintf(&sb, "#ifdef %s\n\tvoid* _llgo2_tgt = (void*)(uintptr_t)&%s;\n#else\n\tvoid* _llgo2_tgt = (void*)(uintptr_t)(%s);\n#endif\n", cName, directSym, cName)
		fmt.Fprintf(&sb, "\tif (__llgo2_c_fence_check_site(&%s, _llgo2_tgt) == 0) {\n", siteSym)
		emitBody("\t\t")
		if retDecl == "" {
			sb.WriteString("\t\treturn;\n")
		}
		sb.WriteString("\t}\n")
		sb.WriteString("\t_llgo2_c_fence_t _llgo2_f;\n")
		sb.WriteString("\t_llgo2_c_fence_t* _llgo2_fp __attribute__((cleanup(_llgo2_c_fence_cleanup))) = &_llgo2_f;\n")
		sb.WriteString("\t__llgo2_c_fence_push(&_llgo2_f, _llgo2_c_fence_do_longjmp, __builtin_frame_address(0));\n")
		sb.WriteString("\tif (__builtin_expect(LLGO2_CGO_SETJMP(_llgo2_f.jb) == 0, 1)) {\n")
		if isErrno {
			sb.WriteString("\t\terrno = 0;\n")
		}
		if retDecl != "" {
			fmt.Fprintf(&sb, "\t\t%s _cgo_r;\n", retTypeExpr)
		}
		for _, cl := range callLines {
			fmt.Fprintf(&sb, "\t\t%s\n", cl)
		}
		if isErrno {
			sb.WriteString("\t\t*_llgo2_errno_out = errno;\n")
		}
		sb.WriteString("\t\t_llgo2_fp = 0;\n")
		sb.WriteString("\t\t__llgo2_c_fence_pop(&_llgo2_f);\n")
		if retDecl != "" {
			sb.WriteString("\t\treturn _cgo_r;\n")
		} else {
			sb.WriteString("\t\treturn;\n")
		}
		sb.WriteString("\t} else {\n")
		sb.WriteString("\t\t_llgo2_fp = 0;\n")
		sb.WriteString("\t\t__llgo2_c_fence_rethrow(&_llgo2_f);\n")
		sb.WriteString("\t}\n")
		sb.WriteString("}\n")
		sb.WriteString("#endif\n")

		fmt.Fprintf(&sb, "CGO_NO_SANITIZE_THREAD\n%s\n%s(%s)\n{\n", retTypeExpr, directSym, paramSig)
		sb.WriteString("#if LLGO2_CGO_HAS_FENCE\n")
		fmt.Fprintf(&sb, "\tif (__builtin_expect(%s != __llgo2_c_fence_safe_token, 0)) {\n", siteSym)
		if retDecl != "" {
			fmt.Fprintf(&sb, "\t\treturn %s(%s);\n", fenceSym, strings.Join(argNames, ", "))
		} else {
			fmt.Fprintf(&sb, "\t\t%s(%s);\n\t\treturn;\n", fenceSym, strings.Join(argNames, ", "))
		}
		sb.WriteString("\t}\n")
		sb.WriteString("#endif\n")
		emitBody("\t")
		sb.WriteString("}\n")
	} else {
		fmt.Fprintf(&sb, "CGO_NO_SANITIZE_THREAD\n%s\n%s(%s)\n{\n", retTypeExpr, directSym, paramSig)
		emitBody("\t")
		sb.WriteString("}\n")
	}

	info := DirectCgoFunc{
		DirectSym: directSym,
		CName:     cName,
		HasErrno:  isErrno,
		HasRet:    retDecl != "",
		NumParams: len(paramDecls),
	}
	return info, sb.String(), true
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isFieldNamed(decl, name string) bool {
	_, ok := replaceDeclIdent(decl, name, name)
	return ok
}

func isParamField(decl string, idx int) bool {
	name := fmt.Sprintf("p%d", idx)
	_, ok := replaceDeclIdent(decl, name, name)
	return ok
}

// replaceDeclIdent replaces the declared variable identifier `ident` in a C
// declarator (e.g. `int r`, `void* r`, `int (*r)(int)`) with `replacement`.
func replaceDeclIdent(decl, ident, replacement string) (string, bool) {
	// Search from right to left for a standalone occurrence of ident that is
	// either at the end of decl or immediately followed by ')' or '['.
	for pos := len(decl) - len(ident); pos >= 0; pos-- {
		if decl[pos:pos+len(ident)] != ident {
			continue
		}
		if pos > 0 && isIdentByte(decl[pos-1]) {
			continue
		}
		end := pos + len(ident)
		if end < len(decl) && isIdentByte(decl[end]) {
			continue
		}
		if end == len(decl) || decl[end] == ')' || decl[end] == '[' {
			return decl[:pos] + replacement + decl[end:], true
		}
	}
	return "", false
}

// RewriteGotypes transforms `//go:cgo_unsafe_args` wrapper functions generated
// by `go tool cgo` using the portable _cgo_frame fallback (used when *.cgo2.c
// direct entry points are not supplied).
func RewriteGotypes(src string) string {
	return RewriteGotypesDirect(src, nil, Directives{})
}

// RewriteGotypesDirect transforms `//go:cgo_unsafe_args` wrappers in
// `_cgo_gotypes.go`. Whenever `directMap` provides a direct C-ABI entry point
// (from RewriteCgo2C), it emits a direct `//go:linkname ... C.<directSym>`
// binding (with `//go:noescape` for `#cgo noescape` and `//llgo:nonblocking`
// for pure libc allowlist) — eliminating `_cgo_frame` packing and
// `_cgo_runtime_cgocall` completely. Any remaining functions fall back cleanly
// to the packed `_cgo_frame` trampoline.
func RewriteGotypesDirect(src string, directMap map[string]DirectCgoFunc, dirs Directives) string {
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
		rewritten, ok := rewriteUnsafeArgsFunc(lines[start:end+1], directMap, dirs)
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

func rewriteUnsafeArgsFunc(fnLines []string, directMap map[string]DirectCgoFunc, dirs Directives) ([]string, bool) {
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
	fnName := strings.TrimSpace(rest[:lp])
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

	// ADR-09 fast path: direct C-ABI call with zero _cgo_frame and zero _cgo_runtime_cgocall!
	if info, ok := directMap[fnExpr]; ok && info.NumParams == len(params) &&
		info.HasErrno == hasErrno && info.HasRet == (retField != nil) {
		return emitDirectCgoBinding(fnLines[0], fnName, paramsStr, params, retField, errName, hasErrno, hasCmallocCheck, info, dirs), true
	}

	// Fallback: packed _cgo_frame trampoline.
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

func emitDirectCgoBinding(
	origHeader string,
	fnName string,
	paramsStr string,
	params []paramField,
	retField *paramField,
	errName string,
	hasErrno bool,
	hasCmallocCheck bool,
	info DirectCgoFunc,
	dirs Directives,
) []string {
	var directives []string
	if dirs.NoEscape[info.CName] {
		directives = append(directives, "//go:noescape")
	}
	if directive.IsAllowlistedNonBlockingC(info.CName) {
		directives = append(directives, "//llgo:nonblocking")
	}

	// Case 1: Pure direct value-returning C function (no errno, no cmalloc throw) ->
	// zero-body direct //go:linkname on _Cfunc_<name> itself!
	if !hasErrno && !hasCmallocCheck && retField != nil {
		var out []string
		out = append(out, directives...)
		out = append(out, fmt.Sprintf("//go:linkname %s C.%s", fnName, info.DirectSym))
		out = append(out, fmt.Sprintf("func %s(%s) (%s %s)", fnName, paramsStr, retField.name, retField.typ))
		return out
	}

	// Cases 2–4: void return (`_Ctype_void`), errno (`_C2func_*`), or cmalloc nil check ->
	// emit a direct //go:linkname helper + 1-line inlineable Go wrapper.
	helperName := "_llgo2_d_" + fnName
	helperParams := paramsStr
	if hasErrno {
		if helperParams != "" {
			helperParams += ", _errno *int32"
		} else {
			helperParams = "_errno *int32"
		}
	}
	helperRet := ""
	if retField != nil {
		helperRet = " " + retField.typ
	}

	var argNames []string
	for _, p := range params {
		argNames = append(argNames, p.name)
	}
	if hasErrno {
		argNames = append(argNames, "&_errno")
	}
	callArgs := strings.Join(argNames, ", ")

	var out []string
	out = append(out, directives...)
	out = append(out, fmt.Sprintf("//go:linkname %s C.%s", helperName, info.DirectSym))
	out = append(out, fmt.Sprintf("func %s(%s)%s", helperName, helperParams, helperRet))
	out = append(out, origHeader)
	if hasErrno {
		out = append(out, "\tvar _errno int32")
	}
	if retField != nil {
		out = append(out, fmt.Sprintf("\t%s = %s(%s)", retField.name, helperName, callArgs))
	} else {
		out = append(out, fmt.Sprintf("\t%s(%s)", helperName, callArgs))
	}
	if hasErrno && errName != "" {
		out = append(out, fmt.Sprintf("\tif _errno != 0 { %s = syscall.Errno(_errno) }", errName))
	}
	if hasCmallocCheck && retField != nil {
		out = append(out, fmt.Sprintf("\tif %s == nil {", retField.name))
		out = append(out, "\t\truntime_throw(\"runtime: C malloc failed\")")
		out = append(out, "\t}")
	}
	out = append(out, "\treturn")
	out = append(out, "}")
	return out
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

// RewriteCgo1Go unwraps synthetic `cmd/cgo` `_cgoCheckPointer` IIFE closures in
// generated `*.cgo1.go` files:
//
//	func() R { var _cgo0 T0 = e0; _cgo1 := e1; _cgoCheckPointer(_cgo1, nil); return _Cfunc_f(_cgo0, _cgo1) }()
//
// -> `_Cfunc_f(e0, e1)`.
//
// Because llgo2 lowers `runtime.cgoCheckPointer` to a no-op, stripping the
// synthetic closure eliminates stack closure construction, `.funcN` symbols,
// and cross-package inlining blockers (e.g. `native.enterTrapped.func1`) while
// preserving exact left-to-right argument evaluation order and all `//line`
// directives. Complex wrappers (e.g. `_cgoBase*` bindings or side-effecting
// check arguments) are left untouched and handled by backend AlwaysInline.
func RewriteCgo1Go(src string) string {
	if !strings.Contains(src, "_cgoCheckPointer(") {
		return src
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, 0)
	if err != nil || file == nil {
		return src
	}
	tf := fset.File(file.Pos())
	if tf == nil {
		return src
	}
	type edit struct {
		start int
		end   int
		repl  string
	}
	var edits []edit

	isPureCheckArg := func(e ast.Expr, known map[string]bool) bool {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name == "nil" || x.Name == "true" || x.Name == "false" || known[x.Name]
		case *ast.BasicLit:
			return true
		default:
			return false
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 || call.Ellipsis.IsValid() {
			return true
		}
		fl, ok := call.Fun.(*ast.FuncLit)
		if !ok || fl.Type == nil || fl.Type.Params.NumFields() != 0 || fl.Body == nil || len(fl.Body.List) < 2 {
			return true
		}
		stmts := fl.Body.List
		var innerCall *ast.CallExpr
		switch last := stmts[len(stmts)-1].(type) {
		case *ast.ReturnStmt:
			if len(last.Results) == 1 {
				innerCall, _ = last.Results[0].(*ast.CallExpr)
			}
		case *ast.ExprStmt:
			innerCall, _ = last.X.(*ast.CallExpr)
		}
		if innerCall == nil || innerCall.Ellipsis.IsValid() {
			return true
		}
		calleeIdent, ok := innerCall.Fun.(*ast.Ident)
		if !ok || (!strings.HasPrefix(calleeIdent.Name, "_Cfunc_") && !strings.HasPrefix(calleeIdent.Name, "_C2func_")) {
			return true
		}

		// Collect `_cgoK` definitions and verify every other statement is a pure `_cgoCheckPointer(...)`.
		argExprs := make(map[string]ast.Expr, len(innerCall.Args))
		knownVars := make(map[string]bool, len(innerCall.Args))
		var order []string
		hasCheckPtr := false
		valid := true

		for _, st := range stmts[:len(stmts)-1] {
			switch s := st.(type) {
			case *ast.AssignStmt:
				if s.Tok != token.DEFINE || len(s.Lhs) != 1 || len(s.Rhs) != 1 {
					valid = false
					break
				}
				id, ok := s.Lhs[0].(*ast.Ident)
				if !ok || !strings.HasPrefix(id.Name, "_cgo") || strings.HasPrefix(id.Name, "_cgoBase") {
					valid = false
					break
				}
				if _, dup := argExprs[id.Name]; dup {
					valid = false
					break
				}
				argExprs[id.Name] = s.Rhs[0]
				knownVars[id.Name] = true
				order = append(order, id.Name)
			case *ast.DeclStmt:
				gd, ok := s.Decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR || len(gd.Specs) != 1 {
					valid = false
					break
				}
				vs, ok := gd.Specs[0].(*ast.ValueSpec)
				if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
					valid = false
					break
				}
				name := vs.Names[0].Name
				if !strings.HasPrefix(name, "_cgo") || strings.HasPrefix(name, "_cgoBase") {
					valid = false
					break
				}
				if _, dup := argExprs[name]; dup {
					valid = false
					break
				}
				argExprs[name] = vs.Values[0]
				knownVars[name] = true
				order = append(order, name)
			case *ast.ExprStmt:
				cc, ok := s.X.(*ast.CallExpr)
				if !ok {
					valid = false
					break
				}
				cid, ok := cc.Fun.(*ast.Ident)
				if !ok || cid.Name != "_cgoCheckPointer" {
					valid = false
					break
				}
				for _, ca := range cc.Args {
					if !isPureCheckArg(ca, knownVars) {
						valid = false
						break
					}
				}
				hasCheckPtr = true
			default:
				valid = false
			}
			if !valid {
				break
			}
		}
		if !valid || !hasCheckPtr || len(order) != len(innerCall.Args) {
			return true
		}

		// Verify innerCall passes `_cgo0, _cgo1, ...` in exact declaration order
		// and no RHS references an earlier `_cgoK` temporary.
		for idx, arg := range innerCall.Args {
			aid, ok := arg.(*ast.Ident)
			want := "_cgo" + strconv.Itoa(idx)
			if !ok || aid.Name != want || order[idx] != want {
				return true
			}
		}
		for _, name := range order {
			refPrev := false
			ast.Inspect(argExprs[name], func(sub ast.Node) bool {
				if id, ok := sub.(*ast.Ident); ok && knownVars[id.Name] {
					refPrev = true
					return false
				}
				return true
			})
			if refPrev {
				return true
			}
		}

		start := tf.Offset(call.Pos())
		end := tf.Offset(call.End())
		if start < 0 || end <= start || end > len(src) {
			return true
		}
		var sb strings.Builder
		sb.WriteString(calleeIdent.Name)
		sb.WriteByte('(')
		for idx, name := range order {
			if idx > 0 {
				sb.WriteString(", ")
			}
			e := argExprs[name]
			es := tf.Offset(e.Pos())
			ee := tf.Offset(e.End())
			if es < 0 || ee <= es || ee > len(src) {
				return true
			}
			sb.WriteString(strings.TrimSpace(src[es:ee]))
		}
		sb.WriteByte(')')
		edits = append(edits, edit{start: start, end: end, repl: sb.String()})
		// Do not recurse inside a replaced IIFE.
		return false
	})

	if len(edits) == 0 {
		return src
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var out strings.Builder
	out.Grow(len(src))
	pos := 0
	for _, ed := range edits {
		if ed.start < pos {
			continue
		}
		out.WriteString(src[pos:ed.start])
		out.WriteString(ed.repl)
		pos = ed.end
	}
	out.WriteString(src[pos:])
	res := out.String()
	// Unwrapping `_cgoCheckPointer` IIFEs can remove the sole reference to cgo's
	// synthetic `import _cgo_unsafe "unsafe"` alias; pin it with a blank var so
	// Go typechecking never fails with "imported and not used".
	if strings.Contains(res, `_cgo_unsafe "unsafe"`) && !strings.Contains(res, "_cgo_unsafe.") {
		res += "\nvar _ = _cgo_unsafe.Pointer(nil)\n"
	}
	return res
}
