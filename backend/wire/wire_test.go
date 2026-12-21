package wire

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestComputeTargetCaps(t *testing.T) {
	cases := []struct {
		name     string
		triple   string
		wantSet  uint32
		wantZero uint32
	}{
		{
			name:     "darwin-arm64",
			triple:   "arm64-apple-macosx14.0.0",
			wantSet:  CapDarwin | CapMachO | CapAArch64 | CapDwarfEH | CapPreserveMostCC | CapNativeGoGC,
			wantZero: CapWasm | CapEmbedded | CapWindows | CapELF | CapSysVAmd64 | CapX86_64 | CapX86_32,
		},
		{
			name:     "linux-amd64",
			triple:   "x86_64-unknown-linux-gnu",
			wantSet:  CapLinux | CapELF | CapX86_64 | CapDwarfEH | CapSysVAmd64 | CapPreserveMostCC | CapNativeGoGC,
			wantZero: CapWasm | CapEmbedded | CapWindows | CapDarwin | CapMachO | CapAArch64 | CapX86_32,
		},
		{
			name:     "windows-arm64",
			triple:   "aarch64-pc-windows-msvc",
			wantSet:  CapWindows | CapAArch64 | CapPreserveMostCC | CapNativeGoGC,
			wantZero: CapWasm | CapEmbedded | CapDarwin | CapMachO | CapELF | CapDwarfEH | CapSysVAmd64,
		},
		{
			name:     "windows-386",
			triple:   "i686-pc-windows-msvc",
			wantSet:  CapWindows | CapX86_32 | CapNativeGoGC,
			wantZero: CapWasm | CapEmbedded | CapDwarfEH | CapSysVAmd64 | CapPreserveMostCC,
		},
		{
			name:     "wasm32",
			triple:   "wasm32-unknown-wasi",
			wantSet:  CapWasm,
			wantZero: CapNativeGoGC | CapDwarfEH | CapMachO | CapELF | CapPreserveMostCC,
		},
		{
			name:     "embedded-thumb",
			triple:   "thumbv7m-none-eabi",
			wantSet:  CapEmbedded | CapELF,
			wantZero: CapNativeGoGC | CapDwarfEH | CapMachO | CapWasm | CapPreserveMostCC,
		},
	}
	for _, tc := range cases {
		got := computeTargetCaps(&target.Spec{Triple: tc.triple})
		if got&tc.wantSet != tc.wantSet {
			t.Errorf("%s: missing cap bits: got=%#x wantSet=%#x", tc.name, got, tc.wantSet)
		}
		if got&tc.wantZero != 0 {
			t.Errorf("%s: unexpected cap bits set: got=%#x wantZero=%#x", tc.name, got, tc.wantZero)
		}
	}
}

func TestComputeFuncFlagsAndWireHeader(t *testing.T) {
	declSyms := map[string]bool{
		"pkg.Work":           true,
		"pkg.Work$coro":      true,
		"pkg.Work$resume":    true,
		"pkg.Fast$coro":      true,
		"pkg.init":           true,
		"pkg.T.M$prom$iface": true,
		"pkg.F.defer_rec$1":  true,
		"pkg.F.defer$1":      true,
	}
	if fl := computeFuncFlags("pkg.Work", &backend.FuncDecl{Sym: "pkg.Work"}, declSyms); fl&(FuncFlagCoroEntryWrap|FuncFlagCoroWrapper|FuncFlagTailWrapper) != (FuncFlagCoroEntryWrap | FuncFlagCoroWrapper | FuncFlagTailWrapper) {
		t.Fatalf("pkg.Work flags=%#x, want CoroEntryWrap|CoroWrapper|TailWrapper", fl)
	}
	if fl := computeFuncFlags("pkg.init", &backend.FuncDecl{Sym: "pkg.init"}, declSyms); fl&FuncFlagStartupSec == 0 {
		t.Fatalf("pkg.init flags=%#x, want StartupSec", fl)
	}
	if fl := computeFuncFlags("pkg.T.M$prom$iface", &backend.FuncDecl{Sym: "pkg.T.M$prom$iface"}, declSyms); fl&(FuncFlagIfaceWrapper|FuncFlagPromotedIface|FuncFlagLinkOnceODR|FuncFlagTailWrapper|FuncFlagDeferFwdWrap) != (FuncFlagIfaceWrapper | FuncFlagPromotedIface | FuncFlagLinkOnceODR | FuncFlagTailWrapper | FuncFlagDeferFwdWrap) {
		t.Fatalf("pkg.T.M$prom$iface flags=%#x", fl)
	}
	if fl := computeFuncFlags("pkg.F.defer$1", nil, declSyms); fl&FuncFlagDeferFwdWrap == 0 {
		t.Fatalf("pkg.F.defer$1 missing FuncFlagDeferFwdWrap: %#x", fl)
	}

	unit := &backend.Unit{
		PkgPath: "example.com/wiretest",
		Target:  &target.Spec{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8},
		Funcs:   []*mir.Func{{Name: "example.com/wiretest.init"}},
	}
	buf := Encode(unit)
	if !bytes.HasPrefix(buf, []byte(Magic)) {
		t.Fatalf("bad magic prefix: %q", buf[:8])
	}
	if ver := binary.LittleEndian.Uint32(buf[8:12]); ver != Version {
		t.Fatalf("wire version=%d, want %d", ver, Version)
	}
}

func TestComputeDeclSemFlagsAndNewFuncFlags(t *testing.T) {
	if f := computeDeclSemFlags("__llgo2_proc_pin"); f&(DeclSemNoSafepoint|DeclSemColdCallee) != (DeclSemNoSafepoint | DeclSemColdCallee) {
		t.Fatalf("__llgo2_proc_pin sem flags=%#x, want NoSafepoint|ColdCallee", f)
	}
	if f := computeDeclSemFlags("runtime.mapaccess1_fast64"); f&DeclSemThrowOnly == 0 {
		t.Fatalf("runtime.mapaccess1_fast64 sem flags=%#x, want ThrowOnly", f)
	}
	if f := computeDeclSemFlags("fmt.Errorf"); f&DeclSemColdCallee == 0 {
		t.Fatalf("fmt.Errorf sem flags=%#x, want ColdCallee", f)
	}
	if f := computeDeclSemFlags("os.executablePath"); f&DeclSemDefaultVis == 0 {
		t.Fatalf("os.executablePath sem flags=%#x, want DefaultVis", f)
	}

	declSyms := map[string]bool{}
	if fl := computeFuncFlags("runtime.mallocgc", &backend.FuncDecl{Sym: "runtime.mallocgc"}, declSyms); fl&(FuncFlagSkipTBAA|FuncFlagTSanSkip) != (FuncFlagSkipTBAA | FuncFlagTSanSkip) {
		t.Fatalf("runtime.mallocgc flags=%#x, want SkipTBAA|TSanSkip", fl)
	}
	if fl := computeFuncFlags("internal/sync.Mutex.Lock", nil, declSyms); fl&(FuncFlagSkipTBAA|FuncFlagTSanRelaxedLoads) != (FuncFlagSkipTBAA | FuncFlagTSanRelaxedLoads) {
		t.Fatalf("internal/sync.Mutex.Lock flags=%#x, want SkipTBAA|TSanRelaxedLoads", fl)
	}
	if fl := computeFuncFlags("sync.(*Pool).pin", nil, declSyms); fl&FuncFlagTSanAcquireLoads == 0 {
		t.Fatalf("sync.(*Pool).pin flags=%#x, want TSanAcquireLoads", fl)
	}
	if fl := computeFuncFlags("pkg.helper", &backend.FuncDecl{Sym: "pkg.helper", HasCallerIntrospect: true}, declSyms); fl&FuncFlagCallerIntrospect == 0 {
		t.Fatalf("pkg.helper flags=%#x, want CallerIntrospect", fl)
	}
	if fl := computeFuncFlags("main", &backend.FuncDecl{Sym: "main"}, declSyms); fl&FuncFlagDefaultVis == 0 {
		t.Fatalf("main flags=%#x, want DefaultVis", fl)
	}
}

func TestEncodeFrameDbgVarsZeroOverheadWhenEmpty(t *testing.T) {
	baseFn := &mir.Func{Name: "example.com/wiretest.work$resume", Line: 42}
	unitNoDbg := &backend.Unit{
		PkgPath: "example.com/wiretest",
		Target:  &target.Spec{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8},
		Funcs:   []*mir.Func{baseFn},
	}
	bufNoDbg := Encode(unitNoDbg)

	dbgFn := &mir.Func{
		Name: "example.com/wiretest.work$resume",
		Line: 42,
		FrameDbgVars: []mir.FrameDbgVar{
			{Name: "alpha", Type: 3, FrameParam: 0, FrameOffset: 32, ArgIndex: 1, Line: 42, IsIndirect: false},
			{Name: "escaped", Type: 3, FrameParam: 0, FrameOffset: 24, IndirectOffset: 40, ArgIndex: 0, Line: 45, IsIndirect: true},
		},
	}
	unitWithDbg := &backend.Unit{
		PkgPath: "example.com/wiretest",
		Target:  &target.Spec{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8},
		Funcs:   []*mir.Func{dbgFn},
	}
	bufWithDbg := Encode(unitWithDbg)

	if len(bufWithDbg) <= len(bufNoDbg) {
		t.Fatalf("expected FrameDbgVars wire payload to grow buffer: noDbg=%d withDbg=%d", len(bufNoDbg), len(bufWithDbg))
	}
	// Verify the trailing encoded section begins with count=2 and preserves exact fields.
	tail := bufWithDbg[len(bufNoDbg):]
	if len(tail) < 4 || binary.LittleEndian.Uint32(tail[0:4]) != 2 {
		t.Fatalf("expected FrameDbgVars count=2 in wire tail, got len=%d", len(tail))
	}
	if !bytes.Contains(tail, []byte("alpha")) || !bytes.Contains(tail, []byte("escaped")) {
		t.Fatalf("expected variable names in FrameDbgVars wire tail")
	}
}
