package cgo

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func TestParseDirectives(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	srcs := []frontend.SourceFile{{
		Name: "a.go",
		Src: `package demo
// #cgo CFLAGS: -I./include -O2
// #cgo darwin LDFLAGS: -framework CoreFoundation
// #cgo linux LDFLAGS: -lrt
// #cgo pkg-config: zlib
import "C"
`,
	}}
	if !HasImportC(srcs) {
		t.Fatalf("expected HasImportC=true")
	}
	d := ParseDirectives(srcs, spec)
	if !reflect.DeepEqual(d.CFLAGS, []string{"-I./include", "-O2"}) {
		t.Fatalf("unexpected CFLAGS: %v", d.CFLAGS)
	}
	if !reflect.DeepEqual(d.LDFLAGS, []string{"-framework", "CoreFoundation"}) {
		t.Fatalf("unexpected LDFLAGS: %v", d.LDFLAGS)
	}
	if !reflect.DeepEqual(d.PkgConfig, []string{"zlib"}) {
		t.Fatalf("unexpected PkgConfig: %v", d.PkgConfig)
	}
}

func TestProcessClassicCgo(t *testing.T) {
	dir := t.TempDir()
	src := `package cgodemo

/*
static int add_c(int a, int b) { return a + b; }
*/
import "C"

func Add(a, b int) int {
	return int(C.add_c(C.int(a), C.int(b)))
}
`
	fPath := filepath.Join(dir, "add.go")
	if err := os.WriteFile(fPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	res, err := Process(Request{
		PkgPath:  "example.com/cgodemo",
		PkgDir:   dir,
		GOROOT:   runtime.GOROOT(),
		Target:   spec,
		Sources:  []frontend.SourceFile{{Name: fPath, Src: src}},
		CacheDir: filepath.Join(dir, "cache"),
		Mode:     ModeClassic,
	})
	if err != nil {
		t.Fatalf("cgo Process failed: %v", err)
	}
	if len(res.GoSources) < 2 {
		t.Fatalf("expected _cgo_gotypes.go + add.cgo1.go, got %d files", len(res.GoSources))
	}
	if len(res.ObjFiles) < 1 {
		t.Fatalf("expected compiled C wrapper .o files, got %d", len(res.ObjFiles))
	}
}
