package llvm_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func buildAndDiffM9(t *testing.T, src string, opt backend.OptLevel) (*driver.BuildStats, int64) {
	t.Helper()
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module m9spec\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	outBin := filepath.Join(tmp, "app_bin")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, opt, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	stats, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   filepath.Join(tmp, "cache"),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: opt},
	})
	if err != nil {
		t.Fatalf("llgo2 BuildModule failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	gotBytes, err := exec.CommandContext(ctx, outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("llgo2 binary failed: %v\noutput:\n%s", err, string(gotBytes))
	}

	goCmd := exec.CommandContext(ctx, "go", "run", ".")
	goCmd.Dir = pkgDir
	wantBytes, err := goCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go run failed: %v\noutput:\n%s", err, string(wantBytes))
	}
	if string(gotBytes) != string(wantBytes) {
		t.Fatalf("output mismatch vs go run!\ngot:\n%q\nwant:\n%q", string(gotBytes), string(wantBytes))
	}

	// Measure stripped size.
	stripped := outBin + ".stripped"
	data, err := os.ReadFile(outBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stripped, data, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("strip", stripped).Run()
	st, err := os.Stat(stripped)
	if err != nil {
		t.Fatal(err)
	}
	return stats, st.Size()
}

func assertPrunedToUserAndSpecRT(t *testing.T, stats *driver.BuildStats, label string) {
	t.Helper()
	if stats.TotalPackages > 2 {
		t.Fatalf("expected %s pruned to user pkg (+ cached llgo2/internal/specrt), got %d (%v)", label, stats.TotalPackages, stats.CompiledPkgs)
	}
	for _, p := range stats.CompiledPkgs {
		if p != "m9spec" && p != "llgo2/internal/specrt" {
			t.Fatalf("expected %s pruned, unexpected compiled pkg %q in %v", label, p, stats.CompiledPkgs)
		}
	}
}

func TestM9SpecFmtLiteral(t *testing.T) {
	src := `package main
import "fmt"
func main() {
	fmt.Printf("hello world\n")
}
`
	stats, sz := buildAndDiffM9(t, src, backend.OptOz)
	t.Logf("fmt-literal: pkgs=%d stripped=%d bytes (%.1f KB)", stats.TotalPackages, sz, float64(sz)/1024)
	assertPrunedToUserAndSpecRT(t, stats, "fmt")
	if sz > 100*1024 {
		t.Fatalf("expected stripped fmt-literal < 100 KB, got %d bytes", sz)
	}
}

func TestM9SpecFmtScalarsAndStruct(t *testing.T) {
	src := `package main
import "fmt"

type reading struct {
	Tick  int32
	Seen  [2]bool
	Owner string
}

func main() {
	fmt.Printf("%d %d %t %s %g %g\n", -17, uint64(42), true, "lab", 1.25, 2+3i)
	r := reading{Tick: 9, Seen: [2]bool{true, false}, Owner: "sensor"}
	fmt.Println(r)
	fmt.Printf("hex=%x HEX=%X q=%q f=%.2f\n", 255, 255, "hi\n", 3.14159)
}
`
	stats, sz := buildAndDiffM9(t, src, backend.OptO2)
	t.Logf("fmt-scalars+struct: pkgs=%d stripped=%d bytes (%.1f KB)", stats.TotalPackages, sz, float64(sz)/1024)
	assertPrunedToUserAndSpecRT(t, stats, "fmt")
}

func TestM9SpecJSONStatic(t *testing.T) {
	src := `package main
import (
	"encoding/json"
	"fmt"
)

type User struct {
	Name   string   ` + "`json:\"name\"`" + `
	Age    int      ` + "`json:\"age\"`" + `
	Score  float64  ` + "`json:\"score\"`" + `
	Active bool     ` + "`json:\"active\"`" + `
	Tags   []string ` + "`json:\"tags,omitempty\"`" + `
	Skip   int      ` + "`json:\"-\"`" + `
}

func main() {
	u := User{Name: "alice", Age: 30, Score: 99.5, Active: true, Tags: []string{"go", "llgo2"}, Skip: 999}
	raw, err := json.Marshal(u)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(raw))
	var u2 User
	if err := json.Unmarshal(raw, &u2); err != nil {
		panic(err)
	}
	fmt.Printf("%s %d %g %t %v %d\n", u2.Name, u2.Age, u2.Score, u2.Active, u2.Tags, u2.Skip)
}
`
	stats, sz := buildAndDiffM9(t, src, backend.OptO2)
	t.Logf("json-static: pkgs=%d stripped=%d bytes (%.1f KB)", stats.TotalPackages, sz, float64(sz)/1024)
	assertPrunedToUserAndSpecRT(t, stats, "encoding/json + fmt")
}

func TestM9SpecBinaryFixed(t *testing.T) {
	src := `package main
import (
	"bytes"
	"encoding/binary"
	"fmt"
)

type Header struct {
	Magic uint16
	Flags int32
	Tag   [4]byte
	Value float64
}

func main() {
	h := Header{Magic: 0x1234, Flags: -77, Tag: [4]byte{'L', 'L', 'G', 'O'}, Value: 12.5}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, h); err != nil {
		panic(err)
	}
	var h2 Header
	if err := binary.Read(&buf, binary.LittleEndian, &h2); err != nil {
		panic(err)
	}
	var be bytes.Buffer
	if err := binary.Write(&be, binary.BigEndian, uint32(0x01020304)); err != nil {
		panic(err)
	}
	var v uint32
	if err := binary.Read(&be, binary.BigEndian, &v); err != nil {
		panic(err)
	}
	fmt.Printf("sz=%d magic=%x flags=%d tag=%s val=%g be=%x\n",
		binary.Size(h), h2.Magic, h2.Flags, string(h2.Tag[:]), h2.Value, v)
}
`
	stats, sz := buildAndDiffM9(t, src, backend.OptO2)
	t.Logf("binary-fixed: pkgs=%d stripped=%d bytes (%.1f KB)", stats.TotalPackages, sz, float64(sz)/1024)
	for _, p := range stats.CompiledPkgs {
		if p == "reflect" || p == "encoding/binary" || p == "fmt" {
			t.Fatalf("expected %s to be pruned, compiled=%v", p, stats.CompiledPkgs)
		}
	}
}

func TestM9SpecReflectStatic(t *testing.T) {
	src := `package main
import (
	"fmt"
	"reflect"
)

type Point struct {
	X, Y int64
	Tag  string
}

func main() {
	var p Point
	fmt.Printf("name=%s size=%d fields=%d\n",
		reflect.TypeOf(p).Name(),
		reflect.TypeOf(p).Size(),
		reflect.TypeOf(p).NumField())
}
`
	stats, sz := buildAndDiffM9(t, src, backend.OptO2)
	t.Logf("reflect-static: pkgs=%d stripped=%d bytes (%.1f KB)", stats.TotalPackages, sz, float64(sz)/1024)
	assertPrunedToUserAndSpecRT(t, stats, "reflect + fmt")
}

func TestM9SpecDynamicFallback(t *testing.T) {
	src := `package main
import "fmt"

type custom struct{ v int }
func (c custom) String() string { return "custom-ok" }

func main() {
	f := "dyn=%v\n"
	fmt.Printf(f, custom{v: 42})
}
`
	stats, sz := buildAndDiffM9(t, src, backend.OptO2)
	t.Logf("dynamic-fallback: pkgs=%d stripped=%d bytes (%.1f KB)", stats.TotalPackages, sz, float64(sz)/1024)
	if stats.TotalPackages <= 1 {
		t.Fatalf("expected dynamic fmt call to fall back to real GOROOT fmt, got %d pkgs", stats.TotalPackages)
	}
}
