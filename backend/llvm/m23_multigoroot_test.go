package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

// discoverLocalGOROOTs returns one representative GOROOT per Go minor version
// (1.22..1.28) discovered from the active GOROOT plus Go's toolchain module cache.
func discoverLocalGOROOTs(t *testing.T) map[string]string {
	t.Helper()
	found := make(map[string]string)
	register := func(dir string) {
		data, err := os.ReadFile(filepath.Join(dir, "VERSION"))
		if err != nil {
			return
		}
		ver := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
		if !strings.HasPrefix(ver, "go1.") {
			return
		}
		parts := strings.Split(strings.TrimPrefix(ver, "go"), ".")
		if len(parts) < 2 {
			return
		}
		minorKey := "go" + parts[0] + "." + parts[1]
		if minorKey < "go1.22" {
			return
		}
		// Prefer latest patch version for each minor.
		if prev, ok := found[minorKey]; !ok || dir > prev {
			found[minorKey] = dir
		}
	}
	register(runtime.GOROOT())
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			gopath = filepath.Join(home, "go")
		}
	}
	suffix := "." + runtime.GOOS + "-" + runtime.GOARCH
	if ents, err := os.ReadDir(filepath.Join(gopath, "pkg", "mod", "golang.org")); err == nil {
		for _, e := range ents {
			name := e.Name()
			if e.IsDir() && strings.HasPrefix(name, "toolchain@") && strings.HasSuffix(name, suffix) {
				register(filepath.Join(gopath, "pkg", "mod", "golang.org", name))
			}
		}
	}
	return found
}

// TestM23MultiGOROOTCompatibility verifies that llgo2 compiles and executes
// unmodified GOROOT stdlib (net/http, encoding/json, crypto/sha256, reflect,
// maps, sort, sync, sync/atomic, time, fmt, goroutines+channels) across every
// installed Go 1.22-1.27+ GOROOT with zero source patches to GOROOT.
func TestM23MultiGOROOTCompatibility(t *testing.T) {
	goroots := discoverLocalGOROOTs(t)
	if len(goroots) == 0 {
		t.Skip("no Go 1.22+ GOROOT found")
	}
	var keys []string
	for k := range goroots {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	modDir := t.TempDir()
	const modSrc = "module example.com/multigoroot\n\ngo 1.22\n"
	const mainSrc = `package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Item struct {
	Name string ` + "`json:\"name\"`" + `
	N    int    ` + "`json:\"n\"`" + `
}

func main() {
	var mu sync.Mutex
	var c atomic.Int64
	var wg sync.WaitGroup
	ch := make(chan int, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ch <- 1
	}()
	wg.Wait()
	v := <-ch

	m := map[string]int{"b": 2, "a": 1}
	mu.Lock()
	m["c"] = 3
	m2 := maps.Clone(m)
	rv := reflect.ValueOf(m2)
	rv.SetMapIndex(reflect.ValueOf("d"), reflect.ValueOf(4))
	c.Add(int64(len(m2) + v - 1))
	mu.Unlock()

	keys := []string{"c", "a", "b"}
	sort.Strings(keys)
	raw, err := json.Marshal(Item{Name: keys[0], N: int(c.Load())})
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(raw)

	t0 := time.Now()
	if t0.IsZero() {
		panic("zero time")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {})
	req, err := http.NewRequest("GET", "http://example.com/ok?v=1", strings.NewReader(""))
	if err != nil {
		panic(err)
	}
	_, pat := mux.Handler(req)
	fmt.Printf("%s %x %s\n", string(raw), h[:4], pat)
}
`
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(modSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	const want = `{"name":"a","n":4} 63094f2f /ok`
	for _, k := range keys {
		goroot := goroots[k]
		t.Run(k, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "prog")
			_, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     goroot,
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
				CacheDir:   t.TempDir(),
				RuntimeC:   runtimeCPath(t),
				OutputPath: bin,
			})
			if err != nil {
				t.Fatalf("BuildModule(%s, GOROOT=%s) failed: %v", k, goroot, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", k, err, string(out))
			}
			if got := strings.TrimSpace(string(out)); got != want {
				t.Fatalf("run(%s) output = %q, want %q", k, got, want)
			}
			t.Logf("%s (%s): PASS (%s)", k, goroot, want)
		})
	}
}
