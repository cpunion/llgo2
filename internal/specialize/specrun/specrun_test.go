package specrun_test

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/internal/specialize/specrun"
	"github.com/xgo-dev/llgo2/target"
)

type stubImporter struct {
	pkgs map[string]*types2.Package
}

func (s *stubImporter) Import(path string) (*types2.Package, error) {
	if path == "unsafe" {
		return types2.Unsafe, nil
	}
	if p, ok := s.pkgs[path]; ok {
		return p, nil
	}
	return nil, nil
}

func makeStubStdlib() *stubImporter {
	imp := &stubImporter{pkgs: make(map[string]*types2.Package)}
	// Minimal stub packages matching real GOROOT signatures for fast Go 1.20 unit tests.
	stubs := map[string]string{
		"io": `package io
type Writer interface { Write(p []byte) (int, error) }
type Reader interface { Read(p []byte) (int, error) }
func ReadFull(r Reader, buf []byte) (int, error) { return 0, nil }
`,
		"fmt": `package fmt
func Print(a ...any) (int, error) { return 0, nil }
func Printf(format string, a ...any) (int, error) { return 0, nil }
func Println(a ...any) (int, error) { return 0, nil }
func Sprint(a ...any) string { return "" }
func Sprintf(format string, a ...any) string { return "" }
func Sprintln(a ...any) string { return "" }
`,
		"encoding/json": `package json
func Marshal(v any) ([]byte, error) { return nil, nil }
func Unmarshal(data []byte, v any) error { return nil }
`,
		"encoding/binary": `package binary
import "io"
type ByteOrder interface { Uint16([]byte) uint16 }
type le struct{}
func (le) Uint16([]byte) uint16 { return 0 }
var LittleEndian le
var BigEndian le
func Size(v any) int { return 0 }
func Write(w io.Writer, order ByteOrder, data any) error { return nil }
func Read(r io.Reader, order ByteOrder, data any) error { return nil }
`,
		"reflect": `package reflect
type Type interface {
	Name() string
	Size() uintptr
	NumField() int
}
func TypeOf(i any) Type { return nil }
`,
	}
	stubs[specrun.SpecRTImportPath] = specrun.SpecRTSource
	order := []string{"io", "fmt", "encoding/json", "encoding/binary", "reflect", specrun.SpecRTImportPath}
	specTarget, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		panic(err)
	}
	for _, p := range order {
		cp, err := frontend.ParseAndCheck(frontend.Config{
			PkgPath:  p,
			Target:   specTarget,
			Importer: imp,
		}, []frontend.SourceFile{{Name: p + ".go", Src: stubs[p]}})
		if err != nil {
			panic(err)
		}
		imp.pkgs[p] = cp.Pkg
	}
	return imp
}

func checkAndSpecialize(t *testing.T, imp types2.Importer, src string) specrun.Outcome {
	t.Helper()
	specTarget, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	srcs := []frontend.SourceFile{{Name: "main.go", Src: src}}
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:  "example.com/test",
		Target:   specTarget,
		Importer: imp,
	}, srcs)
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	out := specrun.Specialize(cp, srcs)
	if out.Changed {
		// Verify specialized sources still parse & typecheck cleanly!
		if _, err := frontend.ParseAndCheck(frontend.Config{
			PkgPath:  "example.com/test",
			Target:   specTarget,
			Importer: imp,
		}, out.Sources); err != nil {
			t.Fatalf("specialized sources failed typecheck: %v\n--- main.go ---\n%s\n--- gen ---\n%s",
				err, out.Sources[0].Src, out.Sources[len(out.Sources)-1].Src)
		}
	}
	return out
}

func TestSpecializeAllStatic(t *testing.T) {
	imp := makeStubStdlib()
	src := `package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
)

type User struct {
	Name  string ` + "`json:\"name\"`" + `
	Age   int    ` + "`json:\"age\"`" + `
	Tags  []string ` + "`json:\"tags,omitempty\"`" + `
}

type Packet struct {
	Magic uint16
	Seq   int32
}

type nopRW struct{}
func (*nopRW) Write(p []byte) (int, error) { return len(p), nil }
func (*nopRW) Read(p []byte) (int, error)  { return len(p), nil }

var _ io.Writer = (*nopRW)(nil)

func main() {
	fmt.Printf("hello world\n")
	fmt.Printf("%d %s %t %g\n", -17, "ok", true, 1.25)
	u := User{Name: "alice", Age: 30, Tags: []string{"go"}}
	fmt.Println(u)
	raw, _ := json.Marshal(u)
	var u2 User
	_ = json.Unmarshal(raw, &u2)
	var rw nopRW
	pkt := Packet{Magic: 0x1234, Seq: 7}
	_ = binary.Size(pkt)
	_ = binary.Write(&rw, binary.LittleEndian, pkt)
	var pkt2 Packet
	_ = binary.Read(&rw, binary.LittleEndian, &pkt2)
	_ = reflect.TypeOf(u).Name()
	_ = reflect.TypeOf(u).NumField()
}
`
	out := checkAndSpecialize(t, imp, src)
	if !out.Changed {
		t.Fatalf("expected specialization to trigger")
	}
	gotDropped := strings.Join(out.DroppedImports, ",")
	for _, want := range []string{"fmt", "encoding/json", "encoding/binary", "reflect"} {
		if !strings.Contains(gotDropped, want) {
			t.Fatalf("expected %q in dropped imports, got %v", want, out.DroppedImports)
		}
	}
	for _, impPath := range []string{`"fmt"`, `"encoding/json"`, `"encoding/binary"`, `"reflect"`} {
		if strings.Contains(out.Sources[0].Src, impPath) {
			t.Fatalf("expected import %s removed from main.go, got:\n%s", impPath, out.Sources[0].Src)
		}
	}
}

func TestDynamicFallbackPreserved(t *testing.T) {
	imp := makeStubStdlib()
	// Custom String() method + dynamic format string MUST bail out cleanly.
	src := `package main

import "fmt"

type custom struct{ x int }
func (c custom) String() string { return "custom" }

func main() {
	f := "%v\n"
	fmt.Printf(f, custom{x: 1})
}
`
	out := checkAndSpecialize(t, imp, src)
	if out.Changed {
		t.Fatalf("expected dynamic fmt call with String() not to specialize, got dropped=%v", out.DroppedImports)
	}
}
