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

func TestExpandFlagsAlternativesAndEnv(t *testing.T) {
	t.Setenv("LLGO_TEST_ENV_EMPTY", "")
	t.Setenv("LLGO_TEST_ENV_SET", "-L/opt/py -lpython3")

	flags, err := ExpandFlags("$LLGO_TEST_ENV_EMPTY; ${LLGO_TEST_ENV_SET} -lm;")
	if err != nil {
		t.Fatalf("ExpandFlags fallback failed: %v", err)
	}
	want := []string{"-L/opt/py", "-lpython3", "-lm"}
	if len(flags) != len(want) {
		t.Fatalf("ExpandFlags got %v, want %v", flags, want)
	}
	for i := range want {
		if flags[i] != want[i] {
			t.Fatalf("ExpandFlags[%d] = %q, want %q", i, flags[i], want[i])
		}
	}

	if got, err := ExpandFlags("  $LLGO_TEST_ENV_EMPTY ; "); err != nil || len(got) != 0 {
		t.Fatalf("ExpandFlags all-empty got (%v, %v), want (nil, nil)", got, err)
	}
	if _, err := ExpandFlags("$(pkg-config --libs __nonexistent_pkg_llgo2__)"); err == nil {
		t.Fatal("expected error for missing pkg-config package without fallback")
	}
}

func TestNormalizeLinkFlags(t *testing.T) {
	check := func(in, want []string) {
		t.Helper()
		got := NormalizeLinkFlags(in)
		if len(got) != len(want) {
			t.Fatalf("NormalizeLinkFlags(%v) = %v, want %v", in, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("NormalizeLinkFlags(%v)[%d] = %q, want %q", in, i, got[i], want[i])
			}
		}
	}
	check([]string{"c++"}, []string{"-lc++"})
	check([]string{"/opt/foo/bar", "-pthread"}, []string{"-lbar", "-L/opt/foo", "-pthread"})
	check([]string{"-lm", "-lc++"}, []string{"-lm", "-lc++"})
	check([]string{"/path/to/libfoo.a"}, []string{"/path/to/libfoo.a"})
}

func TestLinuxLibCXXTargetAndFlags(t *testing.T) {
	// TargetFP is a 16-char hex digest from target.Spec.Fingerprint(); Linux
	// detection must honor TargetOS even when TargetFP contains no "linux".
	if !isLinuxCompileTarget(CompileRequest{TargetOS: "linux", TargetFP: "a1b2c3d4e5f60708"}) {
		t.Fatal("expected TargetOS=linux with hex TargetFP to be detected as Linux")
	}
	if isLinuxCompileTarget(CompileRequest{TargetOS: "darwin", TargetFP: "a1b2c3d4e5f60708"}) {
		t.Fatal("expected TargetOS=darwin not to be detected as Linux")
	}

	got := applyLinuxLibCXXFlag([]string{"-O2"}, true, ".cpp", true, true)
	if len(got) != 2 || got[0] != "-O2" || got[1] != "-stdlib=libc++" {
		t.Fatalf("applyLinuxLibCXXFlag(.cpp) = %v, want [-O2 -stdlib=libc++]", got)
	}
	// Preserve explicit -stdlib=... override.
	custom := applyLinuxLibCXXFlag([]string{"-O2", "-stdlib=libstdc++"}, true, ".cpp", true, true)
	if len(custom) != 2 || custom[1] != "-stdlib=libstdc++" {
		t.Fatalf("applyLinuxLibCXXFlag(explicit) = %v, want preserved", custom)
	}
	// Never add -stdlib=libc++ for C files or Objective-C++ (.mm) or non-Linux.
	if cFlags := applyLinuxLibCXXFlag([]string{"-O2"}, false, ".c", true, true); len(cFlags) != 1 {
		t.Fatalf("unexpected flag added for .c: %v", cFlags)
	}
	if mmFlags := applyLinuxLibCXXFlag([]string{"-O2"}, true, ".mm", true, true); len(mmFlags) != 1 {
		t.Fatalf("unexpected flag added for .mm: %v", mmFlags)
	}
	if macFlags := applyLinuxLibCXXFlag([]string{"-O2"}, true, ".cpp", false, true); len(macFlags) != 1 {
		t.Fatalf("unexpected flag added for non-Linux: %v", macFlags)
	}
}
