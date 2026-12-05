package layout

import (
	"testing"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/target"
)

func makeFakeNamedSIMD(pkgPath, name string, underlying types2.Type) *types2.Named {
	pkg := types2.NewPackage(pkgPath, "archsimd")
	tname := types2.NewTypeName(syntax.Pos{}, pkg, name, nil)
	return types2.NewNamed(tname, underlying, nil)
}

func TestSIMDVectorLayoutAndHostLayoutAlignment(t *testing.T) {
	emptyStruct := types2.NewStruct(nil, nil)

	f32x4 := makeFakeNamedSIMD("simd/archsimd", "Float32x4", emptyStruct)
	f32x8 := makeFakeNamedSIMD("simd/archsimd", "Float32x8", emptyStruct)
	f32x16 := makeFakeNamedSIMD("simd/archsimd", "Float32x16", emptyStruct)
	m32x4 := makeFakeNamedSIMD("simd/archsimd", "Mask32x4", emptyStruct)
	i8s := makeFakeNamedSIMD("simd", "Int8s", emptyStruct)

	// Verify AMD64 natural SIMD vector alignment: 16 / 32 / 64 bytes.
	amd64Spec, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatalf("target.Resolve(linux/amd64): %v", err)
	}
	amd64Ctx := NewContext(amd64Spec, nil)

	if got := amd64Ctx.Layout(f32x4); got.Size != 16 || got.Align != 16 || got.HasPointers {
		t.Errorf("amd64 Float32x4: got %+v, want Size=16 Align=16 HasPointers=false", got)
	}
	if got := amd64Ctx.Layout(f32x8); got.Size != 32 || got.Align != 32 || got.HasPointers {
		t.Errorf("amd64 Float32x8: got %+v, want Size=32 Align=32 HasPointers=false", got)
	}
	if got := amd64Ctx.Layout(f32x16); got.Size != 64 || got.Align != 64 || got.HasPointers {
		t.Errorf("amd64 Float32x16: got %+v, want Size=64 Align=64 HasPointers=false", got)
	}
	if got := amd64Ctx.Layout(m32x4); got.Size != 16 || got.Align != 16 || got.HasPointers {
		t.Errorf("amd64 Mask32x4: got %+v, want Size=16 Align=16 HasPointers=false", got)
	}
	if got := amd64Ctx.Layout(i8s); got.Size != 16 || got.Align != 16 || got.HasPointers {
		t.Errorf("amd64 simd.Int8s: got %+v, want Size=16 Align=16 HasPointers=false", got)
	}

	// Verify ARM64 caps SIMD vector alignment at 16 bytes (NEON Q-register ABI).
	arm64Spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve(darwin/arm64): %v", err)
	}
	arm64Ctx := NewContext(arm64Spec, nil)

	if got := arm64Ctx.Layout(f32x4); got.Size != 16 || got.Align != 16 {
		t.Errorf("arm64 Float32x4: got %+v, want Size=16 Align=16", got)
	}
	if got := arm64Ctx.Layout(f32x8); got.Size != 32 || got.Align != 16 {
		t.Errorf("arm64 Float32x8: got %+v, want Size=32 Align=16", got)
	}
	if got := arm64Ctx.Layout(f32x16); got.Size != 64 || got.Align != 16 {
		t.Errorf("arm64 Float32x16: got %+v, want Size=64 Align=16", got)
	}

	// Verify struct containing { byte; Float32x8 } pads to 32B on amd64 vs 16B on arm64 (HostLayout ABI).
	pkg := types2.NewPackage("test", "test")
	st := types2.NewStruct([]*types2.Var{
		types2.NewField(syntax.Pos{}, pkg, "tag", types2.Typ[types2.Uint8], false),
		types2.NewField(syntax.Pos{}, pkg, "vec", f32x8, false),
	}, nil)
	if got := amd64Ctx.Layout(st); got.Align != 32 || got.Size != 64 || got.Offsets[1] != 32 {
		t.Errorf("amd64 struct{byte; Float32x8}: got Size=%d Align=%d Offsets=%v, want Size=64 Align=32 Offsets=[0 32]",
			got.Size, got.Align, got.Offsets)
	}
	if got := arm64Ctx.Layout(st); got.Align != 16 || got.Size != 48 || got.Offsets[1] != 16 {
		t.Errorf("arm64 struct{byte; Float32x8}: got Size=%d Align=%d Offsets=%v, want Size=48 Align=16 Offsets=[0 16]",
			got.Size, got.Align, got.Offsets)
	}
}
