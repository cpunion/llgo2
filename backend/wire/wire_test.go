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
	if fl := computeFuncFlags("pkg.Fast$coro", &backend.FuncDecl{Sym: "pkg.Fast$coro", IsCoro: true}, declSyms); fl&(FuncFlagCompactCoro|FuncFlagCoroBridge) != (FuncFlagCompactCoro | FuncFlagCoroBridge) {
		t.Fatalf("pkg.Fast$coro flags=%#x, want CompactCoro|CoroBridge", fl)
	}
	if fl := computeFuncFlags("pkg.Work$coro", &backend.FuncDecl{Sym: "pkg.Work$coro", IsCoro: true}, declSyms); fl&FuncFlagCompactCoro == 0 || fl&FuncFlagCoroBridge != 0 {
		t.Fatalf("pkg.Work$coro flags=%#x, want CompactCoro without CoroBridge", fl)
	}
	if fl := computeFuncFlags("pkg.init", &backend.FuncDecl{Sym: "pkg.init"}, declSyms); fl&(FuncFlagPkgInit|FuncFlagStartupSec|FuncFlagInitLike) != (FuncFlagPkgInit | FuncFlagStartupSec | FuncFlagInitLike) {
		t.Fatalf("pkg.init flags=%#x, want PkgInit|StartupSec|InitLike", fl)
	}
	if fl := computeFuncFlags("pkg.T.M$prom$iface", &backend.FuncDecl{Sym: "pkg.T.M$prom$iface"}, declSyms); fl&(FuncFlagIfaceWrapper|FuncFlagPromotedIface|FuncFlagLinkOnceODR|FuncFlagTailWrapper|FuncFlagDeferFwdWrap) != (FuncFlagIfaceWrapper | FuncFlagPromotedIface | FuncFlagLinkOnceODR | FuncFlagTailWrapper | FuncFlagDeferFwdWrap) {
		t.Fatalf("pkg.T.M$prom$iface flags=%#x", fl)
	}
	if fl := computeFuncFlags("pkg.F.defer_rec$1", nil, declSyms); fl&FuncFlagDeferRecover == 0 {
		t.Fatalf("pkg.F.defer_rec$1 missing FuncFlagDeferRecover: %#x", fl)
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
