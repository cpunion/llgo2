package driver

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

//go:embed overlays/runtime/*.go
var runtimeOverlayFS embed.FS

// llgo2RuntimePackage returns llgo2's minimal Go "runtime" overlay package from
// driver/overlays/runtime/*.go, replacing cmd/compile's tightly-coupled
// GOROOT/src/runtime while allowing all other GOROOT stdlib packages
// (internal/bytealg, internal/cpu, internal/abi, internal/reflectlite, reflect,
// fmt, encoding/json, syscall, time, os, io/fs, sync, sync/atomic, slices,
// sort, strconv, strings, bytes, unicode/utf8, math, cmp, ...) to compile
// directly from unmodified GOROOT source + Plan 9 assembly (.s).
func llgo2RuntimePackage(spec *target.Spec, goVer string) *PackageFiles {
	entries, err := fs.ReadDir(runtimeOverlayFS, "overlays/runtime")
	if err != nil {
		panic("driver: failed to read embedded runtime overlay: " + err.Error())
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	sources := make([]frontend.SourceFile, 0, len(entries)+1)
	sources = append(sources, frontend.SourceFile{
		Name: "<llgo2/runtime>/target_consts.go",
		Src: fmt.Sprintf(`package runtime

const (
	GOOS   = %q
	GOARCH = %q
)
`, spec.GOOS, spec.GOARCH),
	})
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		data, err := runtimeOverlayFS.ReadFile("overlays/runtime/" + ent.Name())
		if err != nil {
			panic("driver: failed to read runtime overlay file " + ent.Name() + ": " + err.Error())
		}
		sources = append(sources, frontend.SourceFile{
			Name: "<llgo2/runtime>/" + ent.Name(),
			Src:  string(data),
		})
	}

	return &PackageFiles{
		ImportPath: "runtime",
		Dir:        "<llgo2/runtime>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources:    sources,
		Imports:    nil,
	}
}
