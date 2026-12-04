package native

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDepfile(t *testing.T) {
	raw := "foo.o: /tmp/foo.c \\\n  /tmp/inc/a.h /tmp/inc/my\\ header.h\n"
	deps := ParseDepfile(raw)
	if len(deps) != 3 {
		t.Fatalf("expected 3 deps, got %v", deps)
	}
	if deps[0] != "/tmp/foo.c" || deps[1] != "/tmp/inc/a.h" || deps[2] != "/tmp/inc/my header.h" {
		t.Fatalf("unexpected deps: %v", deps)
	}
}

func TestCompileUnitHeaderInvalidation(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	hdr := filepath.Join(dir, "val.h")
	src := filepath.Join(dir, "val.c")
	if err := os.WriteFile(hdr, []byte("#define VAL 10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("#include \"val.h\"\nint get_val(void) { return VAL; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	req := CompileRequest{
		WorkDir:    dir,
		SourcePath: src,
		Flags:      []string{"-O2"},
		TargetFP:   "host",
		CacheDir:   cacheDir,
	}
	obj1, hit1, err := CompileUnit(req)
	if err != nil || hit1 || obj1 == "" {
		t.Fatalf("first compile failed: obj=%s hit=%v err=%v", obj1, hit1, err)
	}
	// Second compile with unchanged header MUST hit cache!
	_, hit2, err := CompileUnit(req)
	if err != nil || !hit2 {
		t.Fatalf("expected cache hit on second compile: hit=%v err=%v", hit2, err)
	}
	// Mutating included header MUST invalidate cache even though val.c did not change!
	if err := os.WriteFile(hdr, []byte("#define VAL 99\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, hit3, err := CompileUnit(req)
	if err != nil || hit3 {
		t.Fatalf("expected cache miss after header edit: hit=%v err=%v", hit3, err)
	}
}
