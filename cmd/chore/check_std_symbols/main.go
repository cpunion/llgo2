// Package main implements check_std_symbols, a tool that verifies test coverage
// for all exported symbols in Go standard library packages (and optionally checks
// that exported functions/methods are actually invoked rather than blank-assigned).
//
// Usage:
//
//	go run ./chore/check_std_symbols [-modfile test.mod] [-all | -pkg math ...] [-check-behavior] [-v]
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type pkgSpec struct {
	pkgPath string
	testDir string
}

type pkgSpecs []pkgSpec

func (p *pkgSpecs) String() string {
	var parts []string
	for _, spec := range *p {
		parts = append(parts, fmt.Sprintf("%s=%s", spec.pkgPath, spec.testDir))
	}
	return strings.Join(parts, ", ")
}

func (p *pkgSpecs) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("invalid pkg specification %q (empty)", value)
	}

	var pkgPath, testDir string
	if strings.Contains(value, "=") {
		parts := strings.SplitN(value, "=", 2)
		pkgPath = strings.TrimSpace(parts[0])
		testDir = strings.TrimSpace(parts[1])
		if pkgPath == "" || testDir == "" {
			return fmt.Errorf("invalid pkg specification %q (empty component)", value)
		}
	} else {
		pkgPath = value
		testDir = filepath.Join("test", "std", value)
	}
	*p = append(*p, pkgSpec{pkgPath: pkgPath, testDir: testDir})
	return nil
}

type symbolKind string

type symbol struct {
	kind     symbolKind
	name     string
	receiver string
}

var pkgPathPattern = regexp.MustCompile(`^[A-Za-z0-9_/.\-]+$`)

const (
	kindConst  symbolKind = "const"
	kindVar    symbolKind = "var"
	kindFunc   symbolKind = "func"
	kindType   symbolKind = "type"
	kindMethod symbolKind = "method"
)

const (
	testingPkg        = "testing"
	testingCommonType = "common"
)

var testingCommonEmbeddedIn = []string{"T", "B", "F"}

func main() {
	var specs pkgSpecs
	var modfile string
	var checkAll bool
	var checkBehavior bool
	var verbose bool
	flag.Var(&specs, "pkg", "package coverage check in the form <import path>[=<test dir>]")
	flag.StringVar(&modfile, "modfile", "", "alternate go.mod used to load version-tagged tests")
	flag.BoolVar(&checkAll, "all", false, "check all public Go standard library packages under test/std")
	flag.BoolVar(&checkBehavior, "check-behavior", false, "verify exported functions/methods are actually called rather than only blank-assigned")
	flag.BoolVar(&verbose, "v", false, "display coverage status for each exported symbol")
	flag.Parse()

	debugUsed := os.Getenv("DEBUG_USED_SYMBOLS") != ""

	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to determine working directory: %v\n", err)
		os.Exit(2)
	}
	if modfile != "" {
		modfile, err = filepath.Abs(modfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to resolve modfile: %v\n", err)
			os.Exit(2)
		}
	}

	if checkAll {
		allPkgs, err := discoverPublicStdPkgs()
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to discover std packages: %v\n", err)
			os.Exit(2)
		}
		for _, p := range allPkgs {
			_ = specs.Set(p)
		}
	}

	if len(specs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./chore/check_std_symbols [-modfile test.mod] [-all | -pkg math ...] [-check-behavior] [-v]")
		os.Exit(2)
	}

	var failures int

	for _, spec := range specs {
		if err := validatePkgPath(spec.pkgPath); err != nil {
			fmt.Fprintf(os.Stderr, "invalid package path %s: %v\n", spec.pkgPath, err)
			failures++
			continue
		}

		symbols, err := exportedSymbols(spec.pkgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to inspect package %s: %v\n", spec.pkgPath, err)
			failures++
			continue
		}

		testDir := filepath.Join(root, filepath.Clean(spec.testDir))
		if !pathWithin(root, testDir) {
			fmt.Fprintf(os.Stderr, "test directory %s escapes repository root\n", spec.testDir)
			failures++
			continue
		}
		usage, err := usedSymbols(testDir, spec.pkgPath, modfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to inspect tests in %s: %v\n", spec.testDir, err)
			failures++
			continue
		}
		if debugUsed {
			fmt.Println("-- used symbols for", spec.pkgPath)
			var keys []string
			for k := range usage.used {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Println("used:", k)
			}
		}

		missing := collectMissing(symbols, usage.used, spec.pkgPath, verbose)
		if len(missing) > 0 {
			sort.Strings(missing)
			fmt.Fprintf(os.Stderr, "package %s missing coverage for %d exported identifiers:\n", spec.pkgPath, len(missing))
			for _, name := range missing {
				fmt.Fprintf(os.Stderr, "  - %s\n", name)
			}
			failures++
			continue
		}

		if checkBehavior {
			uncalled := collectUncalledCallables(symbols, usage.called, spec.pkgPath)
			if len(uncalled) > 0 {
				sort.Strings(uncalled)
				fmt.Fprintf(os.Stderr, "package %s references %d functions/methods without calling them:\n", spec.pkgPath, len(uncalled))
				for _, name := range uncalled {
					fmt.Fprintf(os.Stderr, "  - %s\n", name)
				}
				failures++
				continue
			}
		}

		fmt.Printf("package %s: %d exported identifiers covered by tests in %s\n", spec.pkgPath, len(symbols), spec.testDir)
	}

	if failures > 0 {
		os.Exit(1)
	}
}

func discoverPublicStdPkgs() ([]string, error) {
	cmd := exec.Command("go", "list", "std")
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("go list std: %w\n%s", err, out)
	}
	seen := make(map[string]bool)
	var pkgs []string
	for _, ln := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(ln)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "vendor/") || strings.HasPrefix(p, "internal/") ||
			strings.Contains(p, "/internal/") || strings.HasSuffix(p, "/internal") {
			continue
		}
		if !seen[p] {
			seen[p] = true
			pkgs = append(pkgs, p)
		}
	}
	if !seen["unsafe"] {
		pkgs = append(pkgs, "unsafe")
	}
	sort.Strings(pkgs)
	return pkgs, nil
}

func symbolKey(sym symbol) string {
	if sym.kind == kindMethod {
		return fmt.Sprintf("%s.%s", sym.receiver, sym.name)
	}
	return sym.name
}

func collectMissing(symbols []symbol, used map[string]bool, pkgPath string, verbose bool) []string {
	var missing []string
	if verbose && len(symbols) > 0 {
		fmt.Printf("package %s symbols:\n", pkgPath)
	}
	for _, sym := range symbols {
		key := symbolKey(sym)

		// Skip intrinsic symbols that are compiled away
		if shouldSkipSymbol(pkgPath, key) {
			if verbose {
				fmt.Printf("  SKIP %s (intrinsic)\n", key)
			}
			continue
		}

		if used[key] {
			if verbose {
				fmt.Printf("  OK   %s\n", key)
			}
			continue
		}
		missing = append(missing, key)
		if verbose {
			fmt.Printf("  MISS %s\n", key)
		}
	}
	if verbose && len(symbols) > 0 {
		fmt.Println()
	}
	return missing
}

func collectUncalledCallables(symbols []symbol, called map[string]bool, pkgPath string) []string {
	var uncalled []string
	for _, sym := range symbols {
		if sym.kind != kindFunc && sym.kind != kindMethod {
			continue
		}
		key := symbolKey(sym)
		if shouldSkipSymbol(pkgPath, key) || shouldSkipBehaviorCall(pkgPath, key) {
			continue
		}
		if !called[key] {
			uncalled = append(uncalled, key)
		}
	}
	return uncalled
}

func shouldSkipSymbol(pkgPath, symbolName string) bool {
	// unsafe package has special intrinsic symbols that are compiled away
	if pkgPath == "unsafe" {
		intrinsics := map[string]bool{
			"Alignof":       true,
			"ArbitraryType": true,
			"IntegerType":   true,
			"Offsetof":      true,
			"Sizeof":        true,
			"String":        true,
			"StringData":    true,
		}
		return intrinsics[symbolName]
	}
	return false
}

func shouldSkipBehaviorCall(pkgPath, symbolName string) bool {
	// Intentional trap / OS-destructive / debugger-trap / process-terminating calls
	// that tests verify exist without crashing the test runner itself.
	if pkgPath == "runtime" && symbolName == "Breakpoint" {
		return true
	}
	if pkgPath == "os" && (symbolName == "Exit" || symbolName == "Executable") {
		return symbolName == "Exit"
	}
	return false
}

func exportedSymbols(pkgPath string) ([]symbol, error) {
	out, err := runGoDoc(pkgPath)
	if err != nil {
		return nil, err
	}

	parser := newDocParser(out)
	if err := parser.parse(); err != nil {
		return nil, err
	}

	symbols := parser.symbols()
	sort.Slice(symbols, func(i, j int) bool {
		return symbolKey(symbols[i]) < symbolKey(symbols[j])
	})
	return symbols, nil
}

func exportedName(name string) bool {
	if name == "" {
		return false
	}
	r := rune(name[0])
	return unicode.IsUpper(r)
}

func parseIdentifier(input string) string {
	for i, r := range input {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
			if i == 0 {
				return ""
			}
			return input[:i]
		}
	}
	return input
}

func receiverTypeName(recv string) string {
	fields := strings.Fields(recv)
	if len(fields) == 0 {
		return ""
	}
	typ := fields[len(fields)-1]
	typ = strings.TrimPrefix(typ, "*")
	return parseIdentifier(typ)
}

type usageInfo struct {
	used   map[string]bool
	called map[string]bool
}

type goListPkg struct {
	Dir          string   `json:"Dir"`
	ImportPath   string   `json:"ImportPath"`
	Name         string   `json:"Name"`
	Export       string   `json:"Export"`
	GoFiles      []string `json:"GoFiles"`
	TestGoFiles  []string `json:"TestGoFiles"`
	XTestGoFiles []string `json:"XTestGoFiles"`
	Imports      []string `json:"Imports"`
}

func runGoListJSON(testDir, modfile string, args ...string) ([]goListPkg, error) {
	cmdArgs := []string{"list"}
	if modfile != "" {
		cmdArgs = append(cmdArgs, "-modfile="+modfile)
	}
	cmdArgs = append(cmdArgs, args...)
	cmd := exec.Command("go", cmdArgs...)
	cmd.Dir = testDir
	env := os.Environ()
	if modfile != "" {
		env = setEnvVar(env, "GOWORK", "off")
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w\n%s", strings.Join(cmdArgs, " "), err, out)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var pkgs []goListPkg
	for {
		var p goListPkg
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func setEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	out = append(out, prefix+val)
	return out
}

func usedSymbols(testDir, targetPkg, modfile string) (usageInfo, error) {
	dirAbs, err := filepath.Abs(testDir)
	if err != nil {
		return usageInfo{}, fmt.Errorf("resolve test directory: %w", err)
	}

	curPkgs, err := runGoListJSON(dirAbs, modfile, "-json", ".")
	if err != nil {
		return usageInfo{}, err
	}
	if len(curPkgs) == 0 {
		return usageInfo{}, fmt.Errorf("no Go package found in %s", testDir)
	}
	lp := curPkgs[0]

	depPkgs, err := runGoListJSON(dirAbs, modfile, "-deps", "-export", "-json", "-test", ".")
	if err != nil {
		return usageInfo{}, err
	}
	exportMap := make(map[string]string, len(depPkgs))
	for _, dp := range depPkgs {
		if dp.ImportPath != "" && dp.Export != "" {
			exportMap[dp.ImportPath] = dp.Export
		}
	}

	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		expPath := exportMap[path]
		if expPath == "" {
			return nil, fmt.Errorf("no export file found for %q", path)
		}
		return os.Open(expPath)
	})

	usage := usageInfo{
		used:   make(map[string]bool),
		called: make(map[string]bool),
	}

	checkGroup := func(pkgName string, relFiles []string, checkSelfPkg *types.Package) (*types.Package, error) {
		if len(relFiles) == 0 {
			return nil, nil
		}
		var astFiles []*ast.File
		for _, f := range relFiles {
			af, err := parser.ParseFile(fset, filepath.Join(dirAbs, f), nil, 0)
			if err != nil {
				return nil, err
			}
			astFiles = append(astFiles, af)
		}
		if err := rejectDotImports(fset, astFiles, targetPkg, dirAbs); err != nil {
			return nil, err
		}
		info := &types.Info{
			Types:      make(map[ast.Expr]types.TypeAndValue),
			Defs:       make(map[*ast.Ident]types.Object),
			Uses:       make(map[*ast.Ident]types.Object),
			Selections: make(map[*ast.SelectorExpr]*types.Selection),
		}
		cfg := &types.Config{
			Importer: imp,
		}
		tpkg, err := cfg.Check(pkgName, fset, astFiles, info)
		if err != nil {
			return nil, err
		}
		_ = checkSelfPkg
		for ident, obj := range info.Uses {
			if obj == nil || !isIdentifierInDir(fset, ident, dirAbs) {
				continue
			}
			markIfFromTarget(usage.used, obj, targetPkg)
		}
		for selExpr, sel := range info.Selections {
			if !isSelectorInDir(fset, selExpr, dirAbs) {
				continue
			}
			markSelectionUsage(usage.used, sel, targetPkg)
		}
		recordCalledSymbols(fset, astFiles, info, usage.called, targetPkg, dirAbs)
		return tpkg, nil
	}

	inFiles := make([]string, 0, len(lp.GoFiles)+len(lp.TestGoFiles))
	inFiles = append(inFiles, lp.GoFiles...)
	inFiles = append(inFiles, lp.TestGoFiles...)
	tpkg, err := checkGroup(lp.Name, inFiles, nil)
	if err != nil {
		return usageInfo{}, err
	}
	if _, err := checkGroup(lp.Name+"_test", lp.XTestGoFiles, tpkg); err != nil {
		return usageInfo{}, err
	}
	return usage, nil
}

func recordCalledSymbols(fset *token.FileSet, files []*ast.File, info *types.Info, called map[string]bool, targetPkg, dirAbs string) {
	for _, f := range files {
		pos := fset.PositionFor(f.Pos(), false)
		if pos.Filename == "" || !pathWithinAbs(dirAbs, pos.Filename) || !strings.HasSuffix(pos.Filename, "_test.go") {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee := unwrapCallee(call.Fun)
			switch fnNode := callee.(type) {
			case *ast.SelectorExpr:
				if sel := info.Selections[fnNode]; sel != nil {
					markSelectionUsage(called, sel, targetPkg)
				} else if obj := info.Uses[fnNode.Sel]; obj != nil {
					markIfFromTarget(called, obj, targetPkg)
				}
			case *ast.Ident:
				if obj := info.Uses[fnNode]; obj != nil {
					markIfFromTarget(called, obj, targetPkg)
				}
			}
			return true
		})
	}
}

func unwrapCallee(expr ast.Expr) ast.Expr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		default:
			return expr
		}
	}
}

func rejectDotImports(fset *token.FileSet, files []*ast.File, targetPkg, dirAbs string) error {
	for _, file := range files {
		for _, imp := range file.Imports {
			if imp.Name == nil || imp.Name.Name != "." {
				continue
			}
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if importPath != targetPkg {
				continue
			}
			pos := fset.PositionFor(imp.Pos(), false)
			if pos.Filename == "" {
				continue
			}
			if !pathWithinAbs(dirAbs, pos.Filename) || !strings.HasSuffix(pos.Filename, "_test.go") {
				continue
			}
			return fmt.Errorf("dot imports of %s are not supported (found in %s)", targetPkg, pos.Filename)
		}
	}
	return nil
}

func isIdentifierInDir(fset *token.FileSet, ident *ast.Ident, dirAbs string) bool {
	pos := fset.PositionFor(ident.Pos(), false)
	if pos.Filename == "" {
		return false
	}
	if !pathWithinAbs(dirAbs, pos.Filename) {
		return false
	}
	return strings.HasSuffix(pos.Filename, "_test.go")
}

func isSelectorInDir(fset *token.FileSet, sel *ast.SelectorExpr, dirAbs string) bool {
	if sel == nil {
		return false
	}
	pos := fset.PositionFor(sel.Sel.Pos(), false)
	if pos.Filename == "" {
		return false
	}
	if !pathWithinAbs(dirAbs, pos.Filename) {
		return false
	}
	return strings.HasSuffix(pos.Filename, "_test.go")
}

// markIfFromTarget marks obj as used if it belongs to targetPkg.
// For methods, it handles both direct methods and methods from embedded types,
// marking both the method and its receiver type.
func markIfFromTarget(used map[string]bool, obj types.Object, targetPkg string) {
	pkg := obj.Pkg()
	if pkg == nil {
		// For methods, package is obtained from the receiver type.
		if fn, ok := obj.(*types.Func); ok {
			markMethodUsage(used, fn, targetPkg)
		}
		return
	}

	if fn, ok := obj.(*types.Func); ok {
		sig, isSig := fn.Type().(*types.Signature)
		if isSig && sig.Recv() != nil {
			recv := sig.Recv().Type()
			recvNames := findReceiversInPackage(recv, targetPkg)
			for _, recvName := range recvNames {
				used[recvName] = true
				used[fmt.Sprintf("%s.%s", recvName, fn.Name())] = true
			}
			if len(recvNames) > 0 {
				return
			}
		}
	}

	if pkg.Path() != targetPkg {
		return
	}
	switch obj := obj.(type) {
	case *types.Const:
		used[obj.Name()] = true
	case *types.Var:
		if obj.IsField() {
			return
		}
		used[obj.Name()] = true
	case *types.TypeName:
		used[obj.Name()] = true
	case *types.Func:
		sig := obj.Type().(*types.Signature)
		if sig.Recv() == nil {
			used[obj.Name()] = true
		} else {
			recv := receiverFromType(sig.Recv().Type(), targetPkg)
			if recv != "" {
				used[recv] = true
				used[fmt.Sprintf("%s.%s", recv, obj.Name())] = true
			}
		}
	}
}

func findReceiversInPackage(recvType types.Type, targetPkg string) []string {
	var result []string
	actualRecv := recvType
	if ptr, ok := recvType.(*types.Pointer); ok {
		actualRecv = ptr.Elem()
	}
	named, ok := actualRecv.(*types.Named)
	if !ok {
		return nil
	}
	obj := named.Obj()
	if obj == nil || obj.Pkg() == nil {
		return nil
	}
	recvPkg := obj.Pkg().Path()
	if recvPkg == targetPkg && obj.Name() == testingCommonType && targetPkg == testingPkg {
		result = append(result, testingCommonEmbeddedIn...)
	}
	if strings.HasPrefix(recvPkg, targetPkg+"/") || strings.HasSuffix(recvPkg, "/"+targetPkg) {
		recvName := obj.Name()
		if exportedName(recvName) {
			result = append(result, recvName)
		}
	}
	return result
}

func markMethodUsage(used map[string]bool, fn *types.Func, targetPkg string) {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return
	}
	recv := receiverFromType(sig.Recv().Type(), targetPkg)
	if recv == "" {
		return
	}
	if fn.Pkg() != nil && fn.Pkg().Path() != targetPkg {
		return
	}
	if fn.Pkg() == nil {
		recvObj := getReceiverTypeObj(sig.Recv().Type())
		if recvObj == nil || recvObj.Pkg() == nil || recvObj.Pkg().Path() != targetPkg {
			return
		}
	}
	used[recv] = true
	used[fmt.Sprintf("%s.%s", recv, fn.Name())] = true
}

func getReceiverTypeObj(t types.Type) *types.TypeName {
	switch tt := t.(type) {
	case *types.Pointer:
		return getReceiverTypeObj(tt.Elem())
	case *types.Named:
		return tt.Obj()
	}
	return nil
}

func markSelectionUsage(used map[string]bool, sel *types.Selection, targetPkg string) {
	obj := sel.Obj()
	if obj == nil {
		return
	}
	recvName := typeNameFromType(sel.Recv(), targetPkg)
	if recvName == "" {
		return
	}
	used[recvName] = true
	used[fmt.Sprintf("%s.%s", recvName, obj.Name())] = true
}

func typeNameFromType(t types.Type, targetPkg string) string {
	switch tt := t.(type) {
	case *types.Pointer:
		return typeNameFromType(tt.Elem(), targetPkg)
	case *types.Named:
		if tt.Obj() != nil && tt.Obj().Pkg() != nil && tt.Obj().Pkg().Path() == targetPkg {
			return tt.Obj().Name()
		}
	}
	return ""
}

func receiverFromType(t types.Type, targetPkg string) string {
	switch tt := t.(type) {
	case *types.Pointer:
		return receiverFromType(tt.Elem(), targetPkg)
	case *types.Named:
		if tt.Obj() != nil && tt.Obj().Pkg() != nil && tt.Obj().Pkg().Path() == targetPkg {
			return tt.Obj().Name()
		}
	}
	return ""
}

func validatePkgPath(path string) error {
	if !pkgPathPattern.MatchString(path) {
		return fmt.Errorf("package path must match pattern %s", pkgPathPattern.String())
	}
	if strings.Contains(path, "..") {
		return fmt.Errorf("package path cannot contain '..'")
	}
	if strings.HasPrefix(path, "/") {
		return fmt.Errorf("package path cannot be absolute")
	}
	return nil
}

func pathWithin(base, target string) bool {
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return false
	}
	return pathWithinAbs(baseAbs, target)
}

func pathWithinAbs(baseAbs, target string) bool {
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(baseAbs, targetAbs)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".."
}

func runGoDoc(pkgPath string) ([]byte, error) {
	cmd := exec.Command("go", "doc", "-all", pkgPath)
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("go doc %q: %w\n%s", pkgPath, err, out)
	}
	return out, nil
}

type docSection int

const (
	sectionNone docSection = iota
	sectionConst
	sectionVar
	sectionFunc
	sectionType
)

type docParser struct {
	scanner     *bufio.Scanner
	section     docSection
	inConst     bool
	inVar       bool
	seen        map[string]struct{}
	accumulated []symbol
}

func newDocParser(out []byte) *docParser {
	return &docParser{
		scanner: bufio.NewScanner(bytes.NewReader(out)),
		section: sectionNone,
		seen:    make(map[string]struct{}),
	}
}

func (p *docParser) parse() error {
	for p.scanner.Scan() {
		raw := p.scanner.Text()
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if p.switchSection(line) {
			continue
		}
		switch p.section {
		case sectionConst:
			p.handleConst(line)
		case sectionVar:
			p.handleVar(line)
		case sectionFunc:
			p.handleFunc(line, raw)
		case sectionType:
			p.handleType(line, raw)
		}
	}
	if err := p.scanner.Err(); err != nil {
		return fmt.Errorf("scan go doc output: %w", err)
	}
	return nil
}

func (p *docParser) switchSection(line string) bool {
	switch line {
	case "CONSTANTS":
		p.section = sectionConst
		p.inConst = false
		p.inVar = false
		return true
	case "VARIABLES":
		p.section = sectionVar
		p.inConst = false
		p.inVar = false
		return true
	case "FUNCTIONS":
		p.section = sectionFunc
		p.inConst = false
		p.inVar = false
		return true
	case "TYPES":
		p.section = sectionType
		p.inConst = false
		p.inVar = false
		return true
	}
	return false
}

func (p *docParser) handleConst(line string) {
	switch {
	case strings.HasPrefix(line, "const ("):
		p.inConst = true
	case line == ")":
		p.inConst = false
	case strings.HasPrefix(line, "const "):
		name := parseIdentifier(strings.TrimSpace(strings.TrimPrefix(line, "const ")))
		p.addSymbol(symbol{kind: kindConst, name: name})
	case p.inConst:
		name := parseIdentifier(line)
		p.addSymbol(symbol{kind: kindConst, name: name})
	}
}

func (p *docParser) handleVar(line string) {
	switch {
	case strings.HasPrefix(line, "var ("):
		p.inVar = true
	case line == ")":
		p.inVar = false
	case strings.HasPrefix(line, "var "):
		name := parseIdentifier(strings.TrimSpace(strings.TrimPrefix(line, "var ")))
		p.addSymbol(symbol{kind: kindVar, name: name})
	case p.inVar:
		name := parseIdentifier(line)
		p.addSymbol(symbol{kind: kindVar, name: name})
	}
}

func (p *docParser) handleFunc(line, raw string) {
	if !strings.HasPrefix(line, "func ") {
		return
	}
	if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
		return
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "func "))
	if strings.HasPrefix(rest, "(") {
		return
	}
	name := parseIdentifier(rest)
	p.addSymbol(symbol{kind: kindFunc, name: name})
}

func (p *docParser) handleType(line, raw string) {
	switch {
	case strings.HasPrefix(line, "type "):
		if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			return
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "type "))
		name := parseIdentifier(rest)
		p.addSymbol(symbol{kind: kindType, name: name})
	case strings.HasPrefix(line, "func ("):
		if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			return
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "func "))
		recvEnd := strings.Index(rest, ")")
		if recvEnd == -1 {
			return
		}
		recvPart := rest[1:recvEnd]
		methodPart := strings.TrimSpace(rest[recvEnd+1:])
		methodName := parseIdentifier(methodPart)
		if methodName == "" {
			return
		}
		receiver := receiverTypeName(recvPart)
		if receiver == "" {
			return
		}
		p.addSymbol(symbol{kind: kindMethod, name: methodName, receiver: receiver})
	}
}

func (p *docParser) addSymbol(sym symbol) {
	if sym.name == "" {
		return
	}
	if sym.kind == kindMethod && sym.receiver == "" {
		return
	}
	if sym.kind != kindMethod && !exportedName(sym.name) {
		return
	}
	if sym.kind == kindMethod {
		if !exportedName(sym.name) || !exportedName(sym.receiver) {
			return
		}
	}
	key := symbolKey(sym)
	if key == "" {
		return
	}
	if _, exists := p.seen[key]; exists {
		return
	}
	p.seen[key] = struct{}{}
	p.accumulated = append(p.accumulated, sym)
}

func (p *docParser) symbols() []symbol {
	return p.accumulated
}
