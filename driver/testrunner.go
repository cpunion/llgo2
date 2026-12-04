package driver

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/target"
)

//go:embed overlays/testing/*.go
var testingOverlayFS embed.FS

func llgo2TestingPackage(goVer string) *PackageFiles {
	entries, err := fs.ReadDir(testingOverlayFS, "overlays/testing")
	if err != nil {
		panic("driver: failed to read embedded testing overlay: " + err.Error())
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var sources []frontend.SourceFile
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		data, err := testingOverlayFS.ReadFile("overlays/testing/" + ent.Name())
		if err != nil {
			panic("driver: failed to read testing overlay file " + ent.Name() + ": " + err.Error())
		}
		sources = append(sources, frontend.SourceFile{
			Name: "<llgo2/testing>/" + ent.Name(),
			Src:  string(data),
		})
	}
	return &PackageFiles{
		ImportPath: "testing",
		Dir:        "<llgo2/testing>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources:    sources,
		Imports:    []string{"fmt", "os", "strings", "time"},
	}
}

// TestModuleRequest configures `llgo2 test` execution for a Go package directory.
type TestModuleRequest struct {
	PkgDir   string
	GOROOT   string
	Target   *target.Spec
	Backend  backend.Backend
	Opts     backend.Options
	CacheDir string
	RuntimeC string
	Args     []string
}

// TestResult holds the combined output and exit code of a `llgo2 test` run.
type TestResult struct {
	Tests    []string
	Output   string
	ExitCode int
}

var pkgDeclRe = regexp.MustCompile(`(?m)^package\s+[A-Za-z_][A-Za-z0-9_]*`)

// TestModule discovers `*_test.go` tests in req.PkgDir, synthesizes a native
// test runner binary, compiles it with BuildModule, executes it, and returns
// the results.
func TestModule(req TestModuleRequest) (*TestResult, error) {
	if req.Backend == nil {
		return nil, fmt.Errorf("driver: Backend is required")
	}
	entries, err := os.ReadDir(req.PkgDir)
	if err != nil {
		return nil, fmt.Errorf("driver: read test dir %s: %w", req.PkgDir, err)
	}

	tmpDir, err := os.MkdirTemp("", "llgo2-test-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	workDir := filepath.Join(tmpDir, "pkg")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return nil, err
	}

	// Copy go.mod (or synthesize one if the target directory is a standalone package).
	goModSrc := filepath.Join(req.PkgDir, "go.mod")
	if data, err := os.ReadFile(goModSrc); err == nil {
		_ = os.WriteFile(filepath.Join(workDir, "go.mod"), data, 0o644)
	} else {
		_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module llgo2test\n\ngo 1.27\n"), 0o644)
	}

	filterLoader := NewLoader(&ModuleInfo{RootDir: workDir}, req.GOROOT, req.Target, nil)

	var testNames []string
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		if strings.HasSuffix(name, "_test.go") {
			if !filterLoader.matchFilenameOSArch(strings.TrimSuffix(name, "_test.go") + ".go") {
				continue
			}
		} else if !filterLoader.matchFilenameOSArch(name) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(req.PkgDir, name))
		if err != nil {
			return nil, err
		}
		src := string(raw)
		if !filterLoader.matchBuildConstraint(src) {
			continue
		}
		if strings.HasSuffix(name, "_test.go") {
			discovered, err := discoverTestFuncs(name, src)
			if err != nil {
				return nil, fmt.Errorf("driver: parse test file %s: %w", name, err)
			}
			testNames = append(testNames, discovered...)
		}
		rewritten := pkgDeclRe.ReplaceAllString(src, "package main")
		dstName := name
		if strings.HasSuffix(dstName, "_test.go") {
			dstName = strings.TrimSuffix(dstName, "_test.go") + "_llgo2test.go"
		}
		if err := os.WriteFile(filepath.Join(workDir, dstName), []byte(rewritten), 0o644); err != nil {
			return nil, err
		}
	}
	// Copy non-Go data files (e.g. //go:embed fixtures) in the directory.
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || strings.HasSuffix(name, ".go") || name == "go.mod" || name == "go.sum" {
			continue
		}
		if raw, err := os.ReadFile(filepath.Join(req.PkgDir, name)); err == nil {
			_ = os.WriteFile(filepath.Join(workDir, name), raw, 0o644)
		}
	}

	sort.Strings(testNames)
	var mainSrc strings.Builder
	mainSrc.WriteString("package main\n\nimport \"testing\"\n\nfunc main() {\n\ttesting.RunTests([]testing.InternalTest{\n")
	for _, tn := range testNames {
		fmt.Fprintf(&mainSrc, "\t\t{Name: %q, F: %s},\n", tn, tn)
	}
	mainSrc.WriteString("\t})\n}\n")
	if err := os.WriteFile(filepath.Join(workDir, "zz_llgo2_testmain_gen.go"), []byte(mainSrc.String()), 0o644); err != nil {
		return nil, err
	}

	binPath := filepath.Join(tmpDir, "test.bin")
	opts := req.Opts
	opts.EmitObject = true
	_, err = BuildModule(BuildModuleRequest{
		ModuleDir:  workDir,
		EntryPkg:   ".",
		GOROOT:     req.GOROOT,
		Target:     req.Target,
		Backend:    req.Backend,
		Opts:       opts,
		CacheDir:   req.CacheDir,
		RuntimeC:   req.RuntimeC,
		OutputPath: binPath,
	})
	if err != nil {
		return nil, err
	}

	runArgs := req.Args
	if len(runArgs) == 0 {
		runArgs = []string{"-test.v"}
	}
	cmd := exec.Command(binPath, runArgs...)
	out, runErr := cmd.CombinedOutput()
	res := &TestResult{
		Tests:  testNames,
		Output: string(out),
	}
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			return res, runErr
		}
	}
	return res, nil
}

func discoverTestFuncs(filename, src string) ([]string, error) {
	f, err := syntax.Parse(syntax.NewFileBase(filename), strings.NewReader(src), nil, nil, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range f.DeclList {
		fd, ok := d.(*syntax.FuncDecl)
		if !ok || fd.Recv != nil || fd.Name == nil {
			continue
		}
		name := fd.Name.Value
		if !strings.HasPrefix(name, "Test") || name == "TestMain" {
			continue
		}
		if fd.Type != nil && len(fd.Type.ParamList) == 1 && len(fd.Type.ResultList) == 0 {
			names = append(names, name)
		}
	}
	return names, nil
}
