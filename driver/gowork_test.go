package driver

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/xgo-dev/llgo2/target"
)

func TestGoWorkWorkspaceRootWithoutGoMod(t *testing.T) {
	wsDir := t.TempDir()
	modA := filepath.Join(wsDir, "moda")
	modB := filepath.Join(wsDir, "modb")
	if err := os.MkdirAll(modA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modB, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(wsDir, "go.work"), []byte("go 1.24\n\nuse (\n\t./moda\n\t./modb\n)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modA, "go.mod"), []byte("module example.com/moda\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modA, "a.go"), []byte("package moda\nfunc Answer() int { return 99 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modB, "go.mod"), []byte("module example.com/modb\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modB, "main.go"), []byte("package main\nimport \"example.com/moda\"\nfunc main() { println(\"work-val:\", moda.Answer()) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GOWORK", filepath.Join(wsDir, "go.work"))
	info, err := ParseGoMod(wsDir)
	if err != nil {
		t.Fatalf("ParseGoMod(wsDir) failed: %v", err)
	}
	if info.Module != "__workspace__" || len(info.WorkModules) != 2 {
		t.Fatalf("unexpected workspace ModuleInfo: %+v", info)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	ldr := NewLoader(info, runtime.GOROOT(), spec, nil)
	pkgs, err := ldr.LoadGraph("./modb")
	if err != nil {
		t.Fatalf("LoadGraph(./modb) failed: %v", err)
	}
	seen := map[string]bool{}
	for _, pf := range pkgs {
		seen[pf.ImportPath] = true
	}
	if !seen["example.com/moda"] || !seen["example.com/modb"] {
		t.Fatalf("expected example.com/moda and example.com/modb in loaded graph, got %v", seen)
	}
}
