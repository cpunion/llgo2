package target

import "testing"

func TestResolveTargets(t *testing.T) {
	cases := []struct {
		goos, goarch, named string
		ptr, word           int64
		wasm32Wide          bool
		win                 bool
		embedded            bool
	}{
		{"darwin", "arm64", "", 8, 8, false, false, false},
		{"linux", "amd64", "", 8, 8, false, false, false},
		{"windows", "386", "", 4, 4, false, true, false},
		{"windows", "arm64", "", 8, 8, false, true, false},
		{"js", "wasm", "", 4, 8, true, false, false},
		{"wasip1", "wasm", "", 4, 8, true, false, false},
		{"", "", "emscripten-memory64", 8, 8, false, false, false},
		{"", "", "esp32", 4, 4, false, false, true},
		{"", "", "esp32s3", 4, 4, false, false, true},
		{"", "", "esp32c3", 4, 4, false, false, true},
		{"", "", "esp32c6", 4, 4, false, false, true},
		{"", "", "cortex-m4", 4, 4, false, false, true},
	}
	seen := make(map[string]string)
	for _, tc := range cases {
		spec, err := Resolve(tc.goos, tc.goarch, tc.named)
		if err != nil {
			t.Fatalf("Resolve(%q,%q,%q) error: %v", tc.goos, tc.goarch, tc.named, err)
		}
		if spec.PointerSize != tc.ptr || spec.GoWordSize != tc.word {
			t.Fatalf("%s: sizes = (%d,%d), want (%d,%d)", spec.Triple, spec.PointerSize, spec.GoWordSize, tc.ptr, tc.word)
		}
		if spec.IsWasm32WideGo() != tc.wasm32Wide {
			t.Fatalf("%s: IsWasm32WideGo = %v, want %v", spec.Triple, spec.IsWasm32WideGo(), tc.wasm32Wide)
		}
		if spec.IsWindows() != tc.win {
			t.Fatalf("%s: IsWindows = %v, want %v", spec.Triple, spec.IsWindows(), tc.win)
		}
		if spec.Embedded != tc.embedded {
			t.Fatalf("%s: Embedded = %v, want %v", spec.Triple, spec.Embedded, tc.embedded)
		}
		fp := spec.Fingerprint()
		if prev, dup := seen[fp]; dup {
			t.Fatalf("duplicate fingerprint %s for %s and %s", fp, prev, spec.Triple)
		}
		seen[fp] = spec.Triple
	}
}

func TestResolveErrors(t *testing.T) {
	if _, err := Resolve("", "", ""); err == nil {
		t.Fatal("expected error for empty target")
	}
	if _, err := Resolve("plan9", "mips", ""); err == nil {
		t.Fatal("expected error for unsupported GOOS/GOARCH")
	}
	if _, err := Resolve("", "", "unknown-board"); err == nil {
		t.Fatal("expected error for unknown named target")
	}
}
