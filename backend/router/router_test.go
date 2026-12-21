package router_test

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/target"
)

type stubBackend struct {
	tag   string
	calls int
}

func (s *stubBackend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	s.calls++
	return &backend.Result{IR: "; compiled by " + s.tag + " for " + unit.Target.Triple}, nil
}

func (s *stubBackend) Close() error { return nil }

func TestMultiVersionLLVMTargetRouting(t *testing.T) {
	llvm22 := &stubBackend{tag: "llvm-22-inproc"}
	xtensa19 := &stubBackend{tag: "espressif-llvm-19-worker"}

	r := router.New(router.ModeAuto, llvm22, "llvm-22")
	r.RegisterArch("xtensa", "espressif-llvm-19", xtensa19)

	// 1. Mainline targets converge onto primary LLVM 22!
	for _, tc := range []struct {
		goos, goarch, named string
	}{
		{"darwin", "arm64", ""},
		{"linux", "amd64", ""},
		{"wasip1", "wasm", ""},
		{"", "", "cortex-m4"},
		{"", "", "esp32c3"}, // RISC-V32 ESP32-C3 runs on mainline LLVM 22!
	} {
		spec, err := target.Resolve(tc.goos, tc.goarch, tc.named)
		if err != nil {
			t.Fatalf("target.Resolve(%v) failed: %v", tc, err)
		}
		dec, err := r.Resolve(spec)
		if err != nil {
			t.Fatal(err)
		}
		if dec.BackendName != "llvm-22" {
			t.Fatalf("target %s routed to %q, want llvm-22", spec.Triple, dec.BackendName)
		}
	}

	// 2. Vendor-fork Xtensa routes to registered Espressif LLVM 19 worker!
	xtensaSpec := &target.Spec{
		GOOS:        "none",
		GOARCH:      "xtensa",
		Triple:      "xtensa-esp32-elf",
		PointerSize: 4,
		GoWordSize:  4,
	}
	res, err := r.CompileUnit(&backend.Unit{PkgPath: "app", Target: xtensaSpec}, backend.Options{EmitIR: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.LastRoute().BackendName != "espressif-llvm-19" || xtensa19.calls != 1 {
		t.Fatalf("expected xtensa to route to espressif-llvm-19, got %+v", r.LastRoute())
	}
	if res.IR != "; compiled by espressif-llvm-19-worker for xtensa-esp32-elf" {
		t.Fatalf("unexpected result IR: %q", res.IR)
	}

	// 3. Unregistered Xtensa target gracefully falls back to portable .ll (zero crash)!
	rFallback := router.New(router.ModeAuto, llvm22, "llvm-22")
	dec, err := rFallback.Resolve(xtensaSpec)
	if err != nil {
		t.Fatal(err)
	}
	if dec.BackendName != "tier0-portable-ll" {
		t.Fatalf("expected unregistered xtensa fallback to tier0-portable-ll, got %q", dec.BackendName)
	}

	// 4. Explicit Tier-0 mode bypasses LLVM completely!
	rTier0 := router.New(router.ModeTier0, llvm22, "llvm-22")
	hostSpec, _ := target.Resolve("darwin", "arm64", "")
	dec0, err := rTier0.Resolve(hostSpec)
	if err != nil {
		t.Fatal(err)
	}
	if dec0.BackendName != "tier0-pure-go" {
		t.Fatalf("expected ModeTier0 -> tier0-pure-go, got %q", dec0.BackendName)
	}

	// 5. Named pluggable backend registration (e.g., future Kova backend) + unknown mode error.
	kova := &stubBackend{tag: "kova-bytecode"}
	rKova := router.New(router.Mode("kova"), llvm22, "llvm-22")
	rKova.RegisterNamed("kova", kova)
	decK, err := rKova.Resolve(hostSpec)
	if err != nil {
		t.Fatal(err)
	}
	if decK.BackendName != "kova" || rKova.BackendCacheKey(hostSpec) != "kova" {
		t.Fatalf("expected named backend kova, got dec=%+v key=%q", decK, rKova.BackendCacheKey(hostSpec))
	}
	rBad := router.New(router.Mode("nonexistent"), llvm22, "llvm-22")
	if _, err := rBad.Resolve(hostSpec); err == nil {
		t.Fatalf("expected unknown backend mode to return error")
	}
}

type stubKBCThinLTOBackend struct {
	stubBackend
	ltoCalls int
	lastIn   []string
}

func (s *stubKBCThinLTOBackend) LinkThinLTO(paths []string, outDir, cacheDir string, optLevel backend.OptLevel, _ map[string][]string) ([]string, error) {
	s.ltoCalls++
	s.lastIn = append([]string(nil), paths...)
	return []string{"out.o"}, nil
}

func (s *stubKBCThinLTOBackend) UsesKBCThinLTO() bool { return true }

func TestRouterNamedKBCThinLTODelegation(t *testing.T) {
	hostSpec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	llvmStub := &stubBackend{tag: "llvm-no-lto"}
	kovaStub := &stubKBCThinLTOBackend{stubBackend: stubBackend{tag: "kova"}}

	r := router.New(router.Mode("kova"), llvmStub, "llvm-22")
	r.RegisterNamed("kova", kovaStub)

	if !r.SupportsThinLTO(hostSpec) || !r.UsesKBCThinLTO() {
		t.Fatalf("expected kova mode to report SupportsThinLTO=true and UsesKBCThinLTO=true")
	}
	objs, err := r.LinkThinLTO([]string{"a.kbc", "b.kbc"}, "/tmp", "", backend.OptO3, nil)
	if err != nil {
		t.Fatalf("LinkThinLTO: %v", err)
	}
	if kovaStub.ltoCalls != 1 || len(objs) != 1 || objs[0] != "out.o" || len(kovaStub.lastIn) != 2 {
		t.Fatalf("unexpected delegation result: calls=%d objs=%v in=%v", kovaStub.ltoCalls, objs, kovaStub.lastIn)
	}

	rAuto := router.New(router.ModeAuto, llvmStub, "llvm-22")
	rAuto.RegisterNamed("kova", kovaStub)
	if rAuto.SupportsThinLTO(hostSpec) || rAuto.UsesKBCThinLTO() {
		t.Fatalf("auto mode with non-LTO primary must not report Kova ThinLTO")
	}
}
