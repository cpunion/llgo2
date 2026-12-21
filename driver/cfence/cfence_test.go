package cfence

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/target"
)

func TestAnalyzeStaticCFenceArchives(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("static cfence archive test targets darwin/linux")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	sym := func(name string) string {
		if runtime.GOOS == "darwin" {
			return "_" + name
		}
		return name
	}

	compileObj := func(name, src string, extra ...string) string {
		t.Helper()
		cPath := filepath.Join(tmp, name+".c")
		oPath := filepath.Join(tmp, name+".o")
		if err := os.WriteFile(cPath, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-c", "-O2"}, extra...)
		args = append(args, cPath, "-o", oPath)
		if out, err := exec.Command("clang", args...).CombinedOutput(); err != nil {
			t.Fatalf("clang %s failed: %v\n%s", name, err, string(out))
		}
		return oPath
	}
	makeArchive := func(name string, objs ...string) string {
		t.Helper()
		aPath := filepath.Join(tmp, "lib"+name+".a")
		args := append([]string{"rcs", aPath}, objs...)
		if out, err := exec.Command("ar", args...).CombinedOutput(); err != nil {
			t.Fatalf("ar %s failed: %v\n%s", name, err, string(out))
		}
		return aPath
	}

	// 1. Safe archive with normal unwind tables (+ an unreferenced dead member that must NOT be emitted).
	safeObj := compileObj("safe_fn", `
int safe_a_add(int a, int b) { return a + b; }
`)
	deadObj := compileObj("dead_fn", `
int unused_dead_fn(void) { return 42; }
`, "-fno-unwind-tables", "-fno-asynchronous-unwind-tables")
	libSafe := makeArchive("safe_a", safeObj, deadObj)

	// 2. Unsafe archive compiled with -fno-unwind-tables.
	unsafeObj := compileObj("unsafe_fn", `
int unsafe_a_call(int (*cb)(int), int x) { return cb(x) + 1; }
`, "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer")
	libUnsafe := makeArchive("unsafe_a", unsafeObj)

	// 3. Archive WITH unwind tables that transitively calls unsafe_a_call.
	transObj := compileObj("trans_fn", `
extern int unsafe_a_call(int (*cb)(int), int x);
int trans_a_wrap(int (*cb)(int), int x) { return unsafe_a_call(cb, x) * 2; }
`)
	libTrans := makeArchive("trans_a", transObj)

	// 4. Shared library compiled with -fno-unwind-tables, called by a safe-compiled archive.
	dsoExt := ".so"
	if runtime.GOOS == "darwin" {
		dsoExt = ".dylib"
	}
	dsoSrc := filepath.Join(tmp, "dso_nofde.c")
	if err := os.WriteFile(dsoSrc, []byte(`
int dso_nofde_call(int (*cb)(int), int x) { return cb(x) + 7; }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	libDSO := filepath.Join(tmp, "libdso_nofde"+dsoExt)
	dsoArgs := []string{"-shared", "-O2", "-fPIC", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-fomit-frame-pointer", "-o", libDSO, dsoSrc}
	if runtime.GOOS == "darwin" {
		dsoArgs = append([]string{"-install_name", "@rpath/libdso_nofde.dylib"}, dsoArgs...)
	}
	if out, err := exec.Command("clang", dsoArgs...).CombinedOutput(); err != nil {
		t.Fatalf("clang build dso failed: %v\n%s", err, string(out))
	}
	aCallsDSOObj := compileObj("a_calls_dso", `
extern int dso_nofde_call(int (*cb)(int), int x);
int a_calls_unsafe_dso(int (*cb)(int), int x) { return dso_nofde_call(cb, x); }
`)
	libACallsDSO := makeArchive("a_calls_dso", aCallsDSOObj)

	// 5. Caller object referencing safe_a_add, unsafe_a_call, trans_a_wrap, a_calls_unsafe_dso (NOT unused_dead_fn!).
	callerObj := compileObj("caller", `
extern int safe_a_add(int, int);
extern int unsafe_a_call(int (*)(int), int);
extern int trans_a_wrap(int (*)(int), int);
extern int a_calls_unsafe_dso(int (*)(int), int);
static int id(int x) { return x; }
int run_all(void) {
	return safe_a_add(1, 2) + unsafe_a_call(id, 3) + trans_a_wrap(id, 4) + a_calls_unsafe_dso(id, 5);
}
`)

	extraLibs := []string{"-L" + tmp, "-lsafe_a", "-lunsafe_a", "-ltrans_a", "-la_calls_dso", "-ldso_nofde"}
	staticInputs, dsoInputs, searchDirs := discoverExternalLinkInputs(spec, "", extraLibs)
	if len(staticInputs) != 4 || len(dsoInputs) != 1 {
		t.Fatalf("unexpected discovered inputs: static=%v dso=%v", staticInputs, dsoInputs)
	}
	_ = libSafe
	_ = libUnsafe
	_ = libTrans
	_ = libACallsDSO

	plan, err := analyzeStaticCFenceInputs(spec, []string{callerObj}, staticInputs, dsoInputs, searchDirs)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.hasUnsafe {
		t.Fatalf("expected plan.hasUnsafe == true")
	}
	wantSafe := []string{sym("safe_a_add")}
	wantUnsafe := []string{sym("a_calls_unsafe_dso"), sym("trans_a_wrap"), sym("unsafe_a_call")}
	if strings.Join(plan.safeSyms, ",") != strings.Join(wantSafe, ",") {
		t.Fatalf("safeSyms = %v, want %v", plan.safeSyms, wantSafe)
	}
	if strings.Join(plan.unsafeSyms, ",") != strings.Join(wantUnsafe, ",") {
		t.Fatalf("unsafeSyms = %v, want %v", plan.unsafeSyms, wantUnsafe)
	}

	// Verify dead unsafe member in libsafe_a is NOT pulled when caller only references safe_a_add.
	safeOnlyCaller := compileObj("safe_only_caller", `
extern int safe_a_add(int, int);
int run_safe(void) { return safe_a_add(1, 2); }
`)
	safePlan, err := analyzeStaticCFenceInputs(spec, []string{safeOnlyCaller}, []string{libSafe}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if safePlan.hasUnsafe || len(safePlan.unsafeSyms) != 0 || len(safePlan.safeSyms) != 1 || safePlan.safeSyms[0] != sym("safe_a_add") {
		t.Fatalf("safe-only plan mismatch: %+v", safePlan)
	}

	// Verify metadata .o compiles cleanly and caches.
	cacheDir := filepath.Join(tmp, "cache")
	metaObj, cleanup, err := BuildStaticMetadataObj(spec, cacheDir, []string{callerObj}, "", extraLibs)
	if err != nil {
		t.Fatalf("BuildStaticMetadataObj failed: %v", err)
	}
	defer cleanup()
	if metaObj == "" {
		t.Fatal("expected non-empty metadata object path")
	}
	if st, err := os.Stat(metaObj); err != nil || st.Size() == 0 {
		t.Fatalf("metadata object missing or empty: %v", err)
	}
}

func TestBuildStaticMetadataObjZeroOverheadFastPath(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	// Pure-Go / standard system link flags with zero external .a/.o must return
	// immediately with zero subprocesses and zero files created in cacheDir.
	metaObj, cleanup, err := BuildStaticMetadataObj(
		spec,
		cacheDir,
		nil,
		"/tmp/libllgo2_rt_dummy.a",
		[]string{"-lm", "-lpthread", "-lresolv", "-Wl,-dead_strip"},
	)
	if err != nil {
		t.Fatalf("unexpected error on fast path: %v", err)
	}
	defer cleanup()
	if metaObj != "" {
		t.Fatalf("expected empty metadata obj on fast path, got %q", metaObj)
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 files created in cacheDir on fast path, got %d", len(entries))
	}
}
