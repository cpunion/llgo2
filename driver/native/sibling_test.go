package native

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xgo-dev/llgo2/target"
)

func TestDiscoverSiblingFilesFiltering(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"common.c":         "int common_fn(void) { return 1; }\n",
		"helper.cpp":       "extern \"C\" int cpp_fn() { return 2; }\n",
		"asm_unix.S":       "//go:build unix\n",
		"plan9_amd64.s":    "TEXT ·foo(SB),$0\n", // Lowercase .s is Go Plan 9 asm, NOT sibling C/asm!
		"arch_arm64.c":     "int arch_fn(void) { return 64; }\n",
		"arch_amd64.c":     "int arch_fn(void) { return 86; }\n",
		"os_darwin.c":      "int os_fn(void) { return 10; }\n",
		"os_linux.c":       "int os_fn(void) { return 20; }\n",
		"os_windows.c":     "int os_fn(void) { return 30; }\n",
		"tagged_on.c":      "//go:build llgo2 && !windows\nint tag_on(void) { return 1; }\n",
		"tagged_off.c":     "//go:build never_enabled_xyz\n#error excluded\n",
		"skip_test.c":      "#error test file must be skipped\n",
		"_private.c":       "#error underscore file must be skipped\n",
		".hidden.c":        "#error hidden file must be skipped\n",
		"header.h":         "int common_fn(void);\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	darwinArm64, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	gotDarwin := DiscoverSiblingFiles(dir, darwinArm64)
	wantDarwin := []string{"arch_arm64.c", "asm_unix.S", "common.c", "helper.cpp", "os_darwin.c", "tagged_on.c"}
	assertBaseNames(t, "darwin/arm64", gotDarwin, wantDarwin)

	winAmd64, err := target.Resolve("windows", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	gotWin := DiscoverSiblingFiles(dir, winAmd64)
	wantWin := []string{"arch_amd64.c", "common.c", "helper.cpp", "os_windows.c"}
	assertBaseNames(t, "windows/amd64", gotWin, wantWin)
}

func assertBaseNames(t *testing.T, label string, fullPaths []string, want []string) {
	t.Helper()
	got := make([]string, len(fullPaths))
	for i, p := range fullPaths {
		got[i] = filepath.Base(p)
	}
	if len(got) != len(want) {
		t.Fatalf("%s: got %v, want %v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s: got %v, want %v", label, got, want)
		}
	}
}
