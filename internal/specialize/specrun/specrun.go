// Package specrun orchestrates entry-package standard library specialization
// across spec/fmtspec, spec/jsonspec, spec/binaryspec, and spec/reflectspec.
package specrun

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/specialize"
	"github.com/xgo-dev/llgo2/internal/specialize/binaryspec"
	"github.com/xgo-dev/llgo2/internal/specialize/fmtspec"
	"github.com/xgo-dev/llgo2/internal/specialize/jsonspec"
	"github.com/xgo-dev/llgo2/internal/specialize/reflectspec"
)

// Outcome describes the specialized entry package sources and pruned imports.
type Outcome struct {
	Sources        []frontend.SourceFile
	DroppedImports []string
	Changed        bool
	NeedsSpecRT    bool
}

// Specialize runs all modular stdlib specialization passes on the type-checked
// entry package. Any package with dynamic or unspecializable calls is left
// completely untouched so real GOROOT stdlib handles it seamlessly.
func Specialize(cp *frontend.CheckedPackage, sources []frontend.SourceFile) Outcome {
	if cp == nil || cp.Pkg == nil || len(sources) == 0 {
		return Outcome{Sources: sources}
	}
	idxByFile := make(map[string]*spec.LineIndex, len(sources))
	for _, sf := range sources {
		idxByFile[sf.Name] = spec.NewLineIndex(sf.Src)
	}

	var allEdits []spec.Edit
	var genBody strings.Builder
	var dropped []string
	needUnsafe := false
	needIO := false
	extraImports := make(map[string]string)

	if r := fmtspec.Plan(cp, idxByFile); r != nil {
		allEdits = append(allEdits, r.Edits...)
		genBody.WriteString(r.GeneratedSrc)
		dropped = append(dropped, "fmt")
	}
	if r := jsonspec.Plan(cp, idxByFile); r != nil {
		allEdits = append(allEdits, r.Edits...)
		genBody.WriteString(r.GeneratedSrc)
		dropped = append(dropped, "encoding/json")
	}
	if r := binaryspec.Plan(cp, idxByFile); r != nil {
		allEdits = append(allEdits, r.Edits...)
		genBody.WriteString(r.GeneratedSrc)
		dropped = append(dropped, "encoding/binary")
		if r.NeedsIO {
			needIO = true
		}
		if r.NeedsUnsafe {
			needUnsafe = true
		}
		for alias, path := range r.ExtraImports {
			extraImports[alias] = path
		}
	}
	if r := reflectspec.Plan(cp, idxByFile); r != nil {
		allEdits = append(allEdits, r.Edits...)
		genBody.WriteString(r.GeneratedSrc)
		dropped = append(dropped, "reflect")
	}

	if len(dropped) == 0 {
		return Outcome{Sources: sources}
	}

	// Remove now-unused stdlib imports from the entry package files.
	for _, f := range cp.Files {
		fname := f.Pos().RelFilename()
		li := idxByFile[fname]
		if li == nil {
			continue
		}
		for _, impPath := range dropped {
			allEdits = append(allEdits, spec.RemoveImportEdits(fname, f, li, impPath)...)
		}
	}

	editsByFile := make(map[string][]spec.Edit)
	for _, e := range allEdits {
		editsByFile[e.File] = append(editsByFile[e.File], e)
	}

	outSources := make([]frontend.SourceFile, 0, len(sources)+1)
	for _, sf := range sources {
		if es := editsByFile[sf.Name]; len(es) > 0 {
			outSources = append(outSources, frontend.SourceFile{
				Name: sf.Name,
				Src:  spec.ApplyEdits(sf.Src, es),
			})
		} else {
			outSources = append(outSources, sf)
		}
	}

	bodySrc := genBody.String()
	needSpecRT := strings.Contains(bodySrc, "__llgo2_specrt.")

	// Synthesize tiny zero-reflection companion file.
	var gen strings.Builder
	fmt.Fprintf(&gen, "package %s\n\n", cp.Pkg.Name())
	if needIO || needUnsafe || needSpecRT || len(extraImports) > 0 {
		gen.WriteString("import (\n")
		if needIO {
			gen.WriteString("\t\"io\"\n")
		}
		if needUnsafe {
			gen.WriteString("\t\"unsafe\"\n")
		}
		if needSpecRT {
			fmt.Fprintf(&gen, "\t__llgo2_specrt %q\n", SpecRTImportPath)
		}
		for alias, path := range extraImports {
			fmt.Fprintf(&gen, "\t%s %q\n", alias, path)
		}
		gen.WriteString(")\n\n")
	}
	gen.WriteString(bodySrc)

	outSources = append(outSources, frontend.SourceFile{
		Name: "<llgo2/spec>/zz_llgo2_spec_gen.go",
		Src:  gen.String(),
	})

	return Outcome{
		Sources:        outSources,
		DroppedImports: dropped,
		Changed:        true,
		NeedsSpecRT:    needSpecRT,
	}
}
