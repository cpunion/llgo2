// Package driver provides the pure-Go 1.20 compiler SDK orchestrating
// Frontend -> Unified HIR -> Flat Arena Go-MIR -> Pluggable Backend -> Linker.
package driver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// CompileRequest describes an in-memory compilation job for the SDK.
type CompileRequest struct {
	PkgPath    string
	GoVersion  string
	Target     *target.Spec
	Sources    []frontend.SourceFile
	Backend    backend.Backend
	Opts       backend.Options
	RuntimeC   string // Path to runtime/c/llgo2_rt.c for M1 linking
	OutputPath string // Output executable path (for BuildExecutable)
	ExtraLibs  []string
}

// CompilePackage runs the full pure-Go frontend -> Unified HIR -> Flat Go-MIR
// -> Verify -> Backend pipeline and returns the backend compilation Result.
func CompilePackage(req CompileRequest) (*backend.Result, error) {
	if req.Backend == nil {
		return nil, fmt.Errorf("driver: Backend is required")
	}
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   req.PkgPath,
		GoVersion: req.GoVersion,
		Target:    req.Target,
	}, req.Sources)
	if err != nil {
		return nil, err
	}

	hirPkg := hir.Build(cp)
	blob, err := hir.Encode(hirPkg)
	if err != nil {
		return nil, err
	}
	reader, err := hir.Open(blob)
	if err != nil {
		return nil, err
	}

	unit := &backend.Unit{
		PkgPath: reader.Pkg.Path,
		Target:  req.Target,
		Types:   reader.Pkg.Types,
	}

	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		goName := reader.Pkg.Str(fs.Name)
		if fs.BuiltinOp != directive.BuiltinNone {
			continue // Compiler builtins are lowered inline, not declared as symbols.
		}
		isExternal := (fs.Flags & hir.FlagHasBody) == 0
		sym := goName
		if fs.LinkSymbol != 0 {
			sym = reader.Pkg.Str(fs.LinkSymbol)
		} else if !isExternal {
			sym = reader.Pkg.Name + "." + goName
		}

		unit.Decls = append(unit.Decls, backend.FuncDecl{
			Sym:           sym,
			GoName:        goName,
			ParamTypes:    fs.ParamTypes,
			ResultTypes:   fs.ResultTypes,
			LinkNamespace: fs.LinkNamespace,
			VariadicC:     (fs.Flags & hir.FlagVariadicC) != 0,
			IsExternal:    isExternal,
		})

		if !isExternal {
			body, err := reader.DecodeBody(fs.ID)
			if err != nil {
				return nil, err
			}
			mfn, err := mir.BuildFunc(reader.Pkg, fs, body, req.Target)
			if err != nil {
				return nil, err
			}
			mfn.Name = sym
			if err := mir.Verify(mfn); err != nil {
				return nil, fmt.Errorf("MIR verification failed for %s: %w", sym, err)
			}
			unit.Funcs = append(unit.Funcs, mfn)
			if reader.Pkg.Name == "main" && goName == "main" {
				unit.EntryMain = sym
			}
		}
	}

	return req.Backend.CompileUnit(unit, req.Opts)
}

// BuildExecutable compiles a Go package to a native object via req.Backend and
// links it with the minimal runtime into a runnable native executable at req.OutputPath.
func BuildExecutable(req CompileRequest) (*backend.Result, error) {
	req.Opts.EmitObject = true
	res, err := CompilePackage(req)
	if err != nil {
		return nil, err
	}
	if len(res.Object) == 0 {
		return nil, fmt.Errorf("driver: backend produced empty object file")
	}
	if req.OutputPath == "" {
		return nil, fmt.Errorf("driver: OutputPath is required")
	}

	tmpDir, err := os.MkdirTemp("", "llgo2-link-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	objPath := filepath.Join(tmpDir, "pkg.o")
	if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
		return nil, err
	}

	ccArgs := []string{objPath}
	if req.RuntimeC != "" {
		ccArgs = append(ccArgs, req.RuntimeC)
	}
	ccArgs = append(ccArgs, "-lm")
	ccArgs = append(ccArgs, req.ExtraLibs...)
	ccArgs = append(ccArgs, "-o", req.OutputPath)

	cmd := exec.Command("clang", ccArgs...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("driver: link failed: %v\n%s", err, string(out))
	}
	return res, nil
}
