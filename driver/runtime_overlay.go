package driver

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

//go:embed overlays/runtime/*.go
var runtimeOverlayFS embed.FS

//go:embed overlays/runtime_cgo/*.go
var runtimeCgoOverlayFS embed.FS

//go:embed overlays/plugin/*.go
var pluginOverlayFS embed.FS

// llgo2RuntimePackage returns llgo2's minimal Go "runtime" overlay package from
// driver/overlays/runtime/*.go, replacing cmd/compile's tightly-coupled
// GOROOT/src/runtime while allowing all other GOROOT stdlib packages
// (internal/bytealg, internal/cpu, internal/abi, internal/reflectlite, reflect,
// fmt, encoding/json, syscall, time, os, io/fs, sync, sync/atomic, slices,
// sort, strconv, strings, bytes, unicode/utf8, math, cmp, ...) to compile
// directly from unmodified GOROOT source + Plan 9 assembly (.s).
func llgo2RuntimePackage(spec *target.Spec, goVer, goroot string) *PackageFiles {
	entries, err := fs.ReadDir(runtimeOverlayFS, "overlays/runtime")
	if err != nil {
		panic("driver: failed to read embedded runtime overlay: " + err.Error())
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	rtGoVer := detectGorootVersion(goroot, goVer)
	sources := make([]frontend.SourceFile, 0, len(entries)+1)
	sources = append(sources, frontend.SourceFile{
		Name: "<llgo2/runtime>/target_consts.go",
		Src: fmt.Sprintf(`package runtime

const (
	GOOS             = %q
	GOARCH           = %q
	defaultGOROOT    = %q
	defaultGoVersion = %q
)
`, spec.GOOS, spec.GOARCH, goroot, rtGoVer),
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
	// Reuse unmodified pure-Go GOROOT src/runtime files directly (zero patches).
	if goroot != "" {
		for _, name := range []string{"alg.go", "complex.go", "float.go", "utf8.go"} {
			p := filepath.Join(goroot, "src", "runtime", name)
			if data, rerr := os.ReadFile(p); rerr == nil {
				sources = append(sources, frontend.SourceFile{
					Name: p,
					Src:  string(data),
				})
			}
		}
	}

	return &PackageFiles{
		ImportPath: "runtime",
		Dir:        "<llgo2/runtime>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources:    sources,
		Imports: []string{
			"internal/abi",
			"internal/byteorder",
			"internal/chacha8rand",
			"internal/goarch",
			"internal/runtime/atomic",
			"internal/runtime/maps",
			"internal/runtime/sys",
		},
	}
}

// llgo2RuntimeCgoPackage returns llgo2's minimal "runtime/cgo" overlay package.
func llgo2RuntimeCgoPackage(goVer string) *PackageFiles {
	data, err := runtimeCgoOverlayFS.ReadFile("overlays/runtime_cgo/cgo.go")
	if err != nil {
		panic("driver: failed to read embedded runtime/cgo overlay: " + err.Error())
	}
	return &PackageFiles{
		ImportPath: "runtime/cgo",
		Dir:        "<llgo2/runtime/cgo>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources: []frontend.SourceFile{
			{Name: "<llgo2/runtime/cgo>/cgo.go", Src: string(data)},
		},
		Imports: []string{"sync"},
	}
}

func detectGorootVersion(goroot, fallback string) string {
	if goroot != "" {
		if data, err := os.ReadFile(filepath.Join(goroot, "VERSION")); err == nil {
			line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
			if line != "" {
				return line
			}
		}
	}
	if fallback != "" {
		if strings.HasPrefix(fallback, "go") {
			return fallback
		}
		return "go" + fallback
	}
	return "go1.27"
}

func llgo2PluginPackage(goVer string) *PackageFiles {
	data, err := pluginOverlayFS.ReadFile("overlays/plugin/plugin.go")
	if err != nil {
		panic("driver: failed to read embedded plugin overlay: " + err.Error())
	}
	return &PackageFiles{
		ImportPath: "plugin",
		Dir:        "<llgo2/plugin>",
		IsStd:      true,
		GoVersion:  goVer,
		Sources: []frontend.SourceFile{
			{Name: "<llgo2/plugin>/plugin.go", Src: string(data)},
		},
		Imports: []string{"errors", "unsafe"},
	}
}
