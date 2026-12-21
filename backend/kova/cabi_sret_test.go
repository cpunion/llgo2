package kova

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

// TestKovaCABI_SRetAndByValParamAttrs verifies that mir/lower.LowerCABI's
// CSRetType and CByValTypes lower into exact KIR ParamAttrs (PAttrSRet on
// param 0 and makeByValAttr(size) on SysV AMD64 byval params) across AArch64,
// SysV AMD64, and Win64 for both extern declarations and defined C-ABI funcs.
func TestKovaCABI_SRetAndByValParamAttrs(t *testing.T) {
	targets := []struct {
		goos      string
		goarch    string
		wantCC    uint32
		wantByVal bool
	}{
		{"darwin", "arm64", CCC, false},       // AAPCS64: x8 sret, PassIndirect (>16B)
		{"linux", "amd64", CCC, true},         // SysV AMD64: sret + byval(24)
		{"windows", "amd64", CCWin64, false},  // Win64: sret + PassIndirect (>8B)
	}

	for _, tc := range targets {
		t.Run(tc.goos+"_"+tc.goarch, func(t *testing.T) {
			spec, err := target.Resolve(tc.goos, tc.goarch, "")
			if err != nil {
				t.Fatalf("resolve %s/%s: %v", tc.goos, tc.goarch, err)
			}
			types := []hir.TypeDesc{
				{Kind: hir.TypeInvalid},
				{Kind: hir.TypeVoid},
				{Kind: hir.TypeInt64, Size: 8, Align: 8},
				{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},
				{
					Kind:  hir.TypeStruct,
					Size:  24,
					Align: 8,
					Fields: []hir.FieldDesc{
						{Type: 2, Offset: 0},
						{Type: 2, Offset: 8},
						{Type: 2, Offset: 16},
					},
				},
			}
			i64ABI := cabi.Type{Kind: cabi.KindInt, Size: 8, Align: 8, Signed: true}
			bigABI := cabi.Type{
				Kind:  cabi.KindStruct,
				Size:  24,
				Align: 8,
				Fields: []cabi.Field{
					{Offset: 0, Type: i64ABI},
					{Offset: 8, Type: i64ABI},
					{Offset: 16, Type: i64ABI},
				},
			}
			abiSig := cabi.ClassifySignature(spec, cabi.CallConvC, cabi.PolicySplitGoFast, []cabi.Type{bigABI, i64ABI}, []cabi.Type{bigABI})

			caller := &mir.Func{
				Name:        "pkg.callBig",
				ParamTypes:  []hir.TypeID{4, 2},
				ResultTypes: []hir.TypeID{4},
			}
			b0 := caller.NewBlock("entry")
			m0 := caller.Emit(b0, mir.OpInitMem, 1, 0, "", mir.FlagIsMem, 1)
			p0 := caller.Emit(b0, mir.OpParam, 4, 0, "x", 0, 1)
			p1 := caller.Emit(b0, mir.OpParam, 2, 1, "k", 0, 1)
			res := caller.Emit(b0, mir.OpForeignCall, 4, 0, "cabi_scale_big", 0, 2, p0, p1, m0)
			caller.SetReturn(b0, res, res)

			// Also include a defined C-ABI function with explicit CSRetType to verify
			// defined functions receive PAttrSRet identically to extern declarations.
			defSRet := &mir.Func{
				Name:       "cabi_def_big",
				ParamTypes: []hir.TypeID{3, 2},
			}
			db0 := defSRet.NewBlock("entry")
			dm0 := defSRet.Emit(db0, mir.OpInitMem, 1, 0, "", mir.FlagIsMem, 1)
			dp0 := defSRet.Emit(db0, mir.OpParam, 3, 0, "out", 0, 1)
			dp1 := defSRet.Emit(db0, mir.OpParam, 2, 1, "val", 0, 1)
			dm1 := defSRet.Emit(db0, mir.OpStore, 1, 0, "", 0, 2, dp0, dp1, dm0)
			defSRet.SetReturn(db0, mir.NoValue, dm1)

			unit := &backend.Unit{
				PkgPath: "pkg",
				Target:  spec,
				Types:   types,
				Decls: []backend.FuncDecl{
					{
						Sym:         "pkg.callBig",
						ParamTypes:  []hir.TypeID{4, 2},
						ResultTypes: []hir.TypeID{4},
						CallConv:    cabi.CallConvGo,
					},
					{
						Sym:         "cabi_scale_big",
						ParamTypes:  []hir.TypeID{4, 2},
						ResultTypes: []hir.TypeID{4},
						CallConv:    cabi.CallConvC,
						IsExternal:  true,
						ABI:         abiSig,
					},
					{
						Sym:        "cabi_def_big",
						ParamTypes: []hir.TypeID{3, 2},
						CallConv:   cabi.CallConvC,
						CSRetType:  4,
					},
				},
				Funcs: []*mir.Func{caller, defSRet},
			}

			low := lower.LowerUnit(unit, lower.UnitOptions{
				RTTI: lower.Options{OptLevel: backend.OptO2},
				Ops:  lower.OpsOptions{OptLevel: backend.OptO2},
			})

			km, kbcBytes, _, err := emitKBCWithDebug(low, backend.OptO2)
			if err != nil {
				t.Fatalf("emitKBCWithDebug failed: %v", err)
			}
			if len(kbcBytes) < 16 {
				t.Fatalf("kbc too short: %d", len(kbcBytes))
			}

			var extFn, defFn *KirFunc
			for i := range km.Funcs {
				switch km.Funcs[i].Name {
				case "cabi_scale_big":
					extFn = km.Funcs[i]
				case "cabi_def_big":
					defFn = km.Funcs[i]
				}
			}
			if extFn == nil || !extFn.IsExtern {
				t.Fatalf("missing extern KirFunc cabi_scale_big")
			}
			if extFn.CC != tc.wantCC {
				t.Fatalf("expected CC %d, got %d", tc.wantCC, extFn.CC)
			}
			if len(extFn.RetTys) != 0 {
				t.Fatalf("expected void RetTys for sret callee, got %v", extFn.RetTys)
			}
			if len(extFn.ParamTys) != 3 || extFn.ParamTys[0] != TyPtrAs0 || extFn.ParamTys[1] != TyPtrAs0 || extFn.ParamTys[2] != TyI64 {
				t.Fatalf("unexpected ParamTys: %v", extFn.ParamTys)
			}
			if len(extFn.ParamAttrs) != 3 {
				t.Fatalf("expected 3 ParamAttrs, got %v", extFn.ParamAttrs)
			}
			if extFn.ParamAttrs[0] != PAttrSRet {
				t.Fatalf("param 0 attr = %#x, want PAttrSRet (%#x)", extFn.ParamAttrs[0], PAttrSRet)
			}
			if tc.wantByVal {
				wantBV := makeByValAttr(24)
				if extFn.ParamAttrs[1] != wantBV {
					t.Fatalf("param 1 attr = %#x, want byval(24) (%#x)", extFn.ParamAttrs[1], wantBV)
				}
			} else if extFn.ParamAttrs[1] != PAttrNone {
				t.Fatalf("param 1 attr = %#x, want PAttrNone on %s/%s", extFn.ParamAttrs[1], tc.goos, tc.goarch)
			}
			if extFn.ParamAttrs[2] != PAttrNone {
				t.Fatalf("param 2 attr = %#x, want PAttrNone", extFn.ParamAttrs[2])
			}

			if defFn == nil || defFn.IsExtern {
				t.Fatalf("missing defined KirFunc cabi_def_big")
			}
			if len(defFn.ParamAttrs) != 2 || defFn.ParamAttrs[0] != PAttrSRet || defFn.ParamAttrs[1] != PAttrNone {
				t.Fatalf("defined CSRet func ParamAttrs = %#x, want [PAttrSRet, 0]", defFn.ParamAttrs)
			}
		})
	}
}

// TestKovaBackendCacheKeyFingerprint verifies that BackendCacheKey incorporates
// the content hash of the active libkova / kova CLI binary so upgrading or
// swapping Kova invalidates stale package object caches (including in-place
// overwrites within a single process).
func TestKovaBackendCacheKeyFingerprint(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	binA := filepath.Join(dir, "kova-a")
	binB := filepath.Join(dir, "kova-b")
	if err := os.WriteFile(binA, []byte("kova-binary-version-A"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binB, []byte("kova-binary-version-B"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LLGO2_KOVA_CLI", "1")
	beA := NewWithOptions(Options{Target: spec, KovaBin: binA})
	beB := NewWithOptions(Options{Target: spec, KovaBin: binB})

	keyA := beA.BackendCacheKey(spec)
	keyB := beB.BackendCacheKey(spec)
	if !strings.HasPrefix(keyA, "kova3_cli_") || len(keyA) <= len("kova3_cli_") {
		t.Fatalf("expected fingerprinted CLI cache key, got %q", keyA)
	}
	if keyA == keyB {
		t.Fatalf("distinct kova binaries produced identical cache key %q", keyA)
	}
	if keyA != beA.BackendCacheKey(spec) {
		t.Fatalf("cache key must be deterministic for unchanged binary")
	}

	// Overwrite binA in place (with different content & updated mtime) to simulate
	// an in-place Kova reinstall: cache key MUST change immediately.
	future := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(binA, []byte("kova-binary-version-A-rebuilt-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(binA, future, future); err != nil {
		t.Fatal(err)
	}
	keyA2 := beA.BackendCacheKey(spec)
	if keyA2 == keyA {
		t.Fatalf("in-place binary rebuild did not invalidate BackendCacheKey: still %q", keyA2)
	}
}
