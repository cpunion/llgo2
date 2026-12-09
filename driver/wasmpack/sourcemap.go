package wasmpack

import (
	"debug/dwarf"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"sort"
	"strings"
)

// PathMapping rewrites a DWARF source path prefix to a local or served prefix.
type PathMapping struct {
	From string
	To   string
}

// LineMapping represents one WebAssembly code-offset -> Go source file/line mapping.
type LineMapping struct {
	WasmOffset uint64 // Byte offset from start of Wasm module (codePayloadOff + relAddr)
	File       string
	Line       int
	Column     int
}

type sourceMapV3 struct {
	Version        int      `json:"version"`
	File           string   `json:"file,omitempty"`
	Sources        []string `json:"sources"`
	Names          []string `json:"names"`
	Mappings       string   `json:"mappings"`
	SourcesContent []string `json:"sourcesContent,omitempty"`
}

func openWasmDWARF(module []byte) (*dwarf.Data, int, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return nil, 0, err
	}
	codePayloadOff := -1
	dwarfSecs := make(map[string][]byte)
	for _, s := range secs {
		if s.id == sectionIDCode && codePayloadOff < 0 {
			codePayloadOff = s.payloadOff
		}
		if s.id == sectionIDCustom && strings.HasPrefix(s.name, ".debug_") {
			dwarfSecs[s.name[len(".debug_"):]] = s.content
		}
	}
	if len(dwarfSecs["info"]) == 0 || len(dwarfSecs["abbrev"]) == 0 || len(dwarfSecs["line"]) == 0 {
		return nil, codePayloadOff, errors.New("wasmpack: module has no DWARF .debug_info/.debug_line sections")
	}
	d, err := dwarf.New(
		dwarfSecs["abbrev"],
		dwarfSecs["aranges"],
		dwarfSecs["frame"],
		dwarfSecs["info"],
		dwarfSecs["line"],
		dwarfSecs["pubnames"],
		dwarfSecs["ranges"],
		dwarfSecs["str"],
	)
	if err != nil {
		return nil, codePayloadOff, err
	}
	for _, extra := range []string{"line_str", "str_offsets", "addr", "rnglists"} {
		if data := dwarfSecs[extra]; len(data) > 0 {
			_ = d.AddSection(".debug_"+extra, data)
		}
	}
	return d, codePayloadOff, nil
}

// ExtractLineMappings parses DWARF `.debug_line` entries from a WebAssembly module
// and returns sorted module-byte-offset -> source-file/line mappings.
func ExtractLineMappings(module []byte) ([]LineMapping, error) {
	d, codeOff, err := openWasmDWARF(module)
	if err != nil {
		return nil, err
	}
	if codeOff < 0 {
		return nil, errors.New("wasmpack: module has no WebAssembly code section")
	}
	r := d.Reader()
	var out []LineMapping
	for {
		entry, err := r.Next()
		if err != nil {
			return nil, err
		}
		if entry == nil {
			break
		}
		if entry.Tag != dwarf.TagCompileUnit {
			r.SkipChildren()
			continue
		}
		lr, err := d.LineReader(entry)
		if err != nil || lr == nil {
			r.SkipChildren()
			continue
		}
		var le dwarf.LineEntry
		for {
			if err := lr.Next(&le); err != nil {
				if err == io.EOF {
					break
				}
				break
			}
			if le.EndSequence || le.File == nil || le.File.Name == "" || le.Line <= 0 {
				continue
			}
			col := le.Column
			if col < 1 {
				col = 1
			}
			out = append(out, LineMapping{
				WasmOffset: uint64(codeOff) + le.Address,
				File:       le.File.Name,
				Line:       le.Line,
				Column:     col,
			})
		}
		r.SkipChildren()
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].WasmOffset < out[j].WasmOffset
	})
	// Deduplicate identical consecutive offsets.
	dedup := out[:0]
	for _, m := range out {
		if len(dedup) > 0 && dedup[len(dedup)-1].WasmOffset == m.WasmOffset {
			dedup[len(dedup)-1] = m
			continue
		}
		dedup = append(dedup, m)
	}
	return dedup, nil
}

// ApplyPathMappings rewrites a DWARF source path using the first matching PathMapping prefix.
func ApplyPathMappings(path string, mappings []PathMapping) string {
	clean := filepath.ToSlash(path)
	for _, m := range mappings {
		from := strings.TrimSuffix(filepath.ToSlash(m.From), "/")
		to := strings.TrimSuffix(filepath.ToSlash(m.To), "/")
		if from == "" {
			continue
		}
		if clean == from {
			return to
		}
		if strings.HasPrefix(clean, from+"/") {
			return to + clean[len(from):]
		}
	}
	return clean
}

// GenerateSourceMapV3 converts a WebAssembly module's DWARF `.debug_line` tables
// directly into standard WebAssembly Source Map v3 JSON (zero Chrome extension needed).
// Optional urlRewriter converts each resolved local source path into the URL exposed
// in the source map's `sources` array.
func GenerateSourceMapV3(module []byte, wasmFileName string, mappings []PathMapping, urlRewriter func(localPath string) string) ([]byte, []string, error) {
	lines, err := ExtractLineMappings(module)
	if err != nil {
		return nil, nil, err
	}
	srcIdx := make(map[string]int)
	var sources []string
	var localSources []string
	var sb strings.Builder

	prevGenCol := 0
	prevSrc := 0
	prevOrigLine := 0
	prevOrigCol := 0

	for i, lm := range lines {
		localPath := ApplyPathMappings(lm.File, mappings)
		urlPath := localPath
		if urlRewriter != nil {
			urlPath = urlRewriter(localPath)
		}
		idx, ok := srcIdx[urlPath]
		if !ok {
			idx = len(sources)
			srcIdx[urlPath] = idx
			sources = append(sources, urlPath)
			localSources = append(localSources, localPath)
		}
		if i > 0 {
			sb.WriteByte(',')
		}
		genCol := int(lm.WasmOffset)
		origLine := lm.Line - 1
		if origLine < 0 {
			origLine = 0
		}
		origCol := lm.Column - 1
		if origCol < 0 {
			origCol = 0
		}
		writeVLQ(&sb, genCol-prevGenCol)
		writeVLQ(&sb, idx-prevSrc)
		writeVLQ(&sb, origLine-prevOrigLine)
		writeVLQ(&sb, origCol-prevOrigCol)

		prevGenCol = genCol
		prevSrc = idx
		prevOrigLine = origLine
		prevOrigCol = origCol
	}

	sm := sourceMapV3{
		Version:  3,
		File:     wasmFileName,
		Sources:  sources,
		Names:    []string{},
		Mappings: sb.String(),
	}
	data, err := json.Marshal(sm)
	if err != nil {
		return nil, nil, err
	}
	return data, localSources, nil
}

const vlqAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func writeVLQ(sb *strings.Builder, value int) {
	var v uint32
	if value < 0 {
		v = uint32((-value)<<1) | 1
	} else {
		v = uint32(value << 1)
	}
	for {
		digit := v & 0x1f
		v >>= 5
		if v > 0 {
			digit |= 0x20
		}
		sb.WriteByte(vlqAlphabet[digit])
		if v == 0 {
			break
		}
	}
}
