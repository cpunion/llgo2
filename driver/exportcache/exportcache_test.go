package exportcache

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func TestStripFileBodiesAndUnusedImports(t *testing.T) {
	src := `package sample

import (
	"fmt"
	"io"
)

type Box struct {
	W io.Writer
}

func (b *Box) WriteMsg(s string) (int, error) {
	fmt.Println(s)
	return b.W.Write([]byte(s))
}

func Identity[T any](v T) T {
	return v
}
`
	stripped := StripFileBodies("sample.go", src)
	if strings.Contains(stripped, "fmt.Println") {
		t.Fatalf("expected non-generic function body to be stripped:\n%s", stripped)
	}
	if strings.Contains(stripped, `"fmt"`) {
		t.Fatalf("expected body-only import fmt to be pruned:\n%s", stripped)
	}
	if !strings.Contains(stripped, `"io"`) {
		t.Fatalf("expected signature import io to be preserved:\n%s", stripped)
	}
	if !strings.Contains(stripped, "return v") {
		t.Fatalf("expected generic function body to be preserved:\n%s", stripped)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := New(dir)

	se := &ScanEntry{
		DirMtime: 123456789,
		GoFiles:  []string{"a.go", "b.go"},
		AsmFiles: []string{"a_arm64.s"},
		Imports:  []string{"io", "os"},
	}
	st.PutScan("/fake/dir", "darwin/arm64", se)

	// Re-open fresh Store to verify disk persistence.
	st2 := New(dir)
	got, ok := st2.GetScan("/fake/dir", "darwin/arm64", 123456789)
	if !ok || len(got.Imports) != 2 || got.Imports[0] != "io" {
		t.Fatalf("GetScan mismatch: ok=%v got=%+v", ok, got)
	}
	if _, ok := st2.GetScan("/fake/dir", "darwin/arm64", 999); ok {
		t.Fatalf("expected stale mtime to miss cache")
	}

	files := []frontend.SourceFile{{Name: "a.go", Src: "package p\nfunc Foo(x int) int { return x + 1 }\n"}}
	st.PutAPI("k1", files)
	gotFiles, ok := st2.GetAPI("k1")
	if !ok || len(gotFiles) != 1 || strings.Contains(gotFiles[0].Src, "return x + 1") {
		t.Fatalf("GetAPI mismatch: ok=%v files=%+v", ok, gotFiles)
	}
	specTarget, _ := target.Resolve("darwin", "arm64", "")
	if _, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:                  "p",
		Target:                   specTarget,
		DisableUnusedImportCheck: true,
	}, gotFiles); err != nil {
		t.Fatalf("stripped API failed ParseAndCheck: %v\n%s", err, gotFiles[0].Src)
	}
}
