package main

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type sizeReport struct {
	Path   string         `json:"path"`
	Format string         `json:"binary_format"`
	Level  string         `json:"level"`
	Code   uint64         `json:"code"`
	ROData uint64         `json:"rodata"`
	Data   uint64         `json:"data"`
	BSS    uint64         `json:"bss"`
	Total  uint64         `json:"total"`
	File   uint64         `json:"file_bytes"`
	Items  []sizeItem     `json:"sections,omitempty"`
}

type sizeItem struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Size uint64 `json:"size"`
}

func emitSizeReport(binPath, format, level string) error {
	st, err := os.Stat(binPath)
	if err != nil {
		return fmt.Errorf("size report: %w", err)
	}
	if format == "" {
		format = "text"
	}
	if level == "" {
		level = "full"
	}
	rep := sizeReport{
		Path:  binPath,
		Level: level,
		File:  uint64(st.Size()),
	}
	switch {
	case populateELFSize(&rep, binPath):
	case populateMachOSize(&rep, binPath):
	case populatePESize(&rep, binPath):
	case populateWasmSize(&rep, binPath):
	default:
		rep.Format = "raw"
		rep.Total = rep.File
	}
	if rep.Total == 0 {
		rep.Total = rep.Code + rep.ROData + rep.Data + rep.BSS
	}
	if format == "json" {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	fmt.Printf("   code   rodata     data      bss    total  file\n")
	fmt.Printf("%7d  %7d  %7d  %7d  %7d  %s\n", rep.Code, rep.ROData, rep.Data, rep.BSS, rep.Total, binPath)
	if level == "full" && len(rep.Items) > 0 {
		for _, it := range rep.Items {
			fmt.Printf("  %-24s %-8s %d\n", it.Name, it.Kind, it.Size)
		}
	}
	return nil
}

func populateELFSize(rep *sizeReport, path string) bool {
	f, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	rep.Format = "elf"
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC == 0 || s.Size == 0 {
			continue
		}
		kind := "rodata"
		switch {
		case s.Flags&elf.SHF_EXECINSTR != 0:
			kind = "code"
			rep.Code += s.Size
		case s.Type == elf.SHT_NOBITS:
			kind = "bss"
			rep.BSS += s.Size
		case s.Flags&elf.SHF_WRITE != 0:
			kind = "data"
			rep.Data += s.Size
		default:
			rep.ROData += s.Size
		}
		rep.Items = append(rep.Items, sizeItem{Name: s.Name, Kind: kind, Size: s.Size})
	}
	return true
}

func populateMachOSize(rep *sizeReport, path string) bool {
	f, err := macho.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	rep.Format = "macho"
	for _, s := range f.Sections {
		if s.Size == 0 {
			continue
		}
		kind := "rodata"
		switch {
		case s.Seg == "__TEXT" && (strings.HasPrefix(s.Name, "__text") || strings.HasPrefix(s.Name, "__stubs")):
			kind = "code"
			rep.Code += s.Size
		case s.Name == "__bss" || s.Name == "__common":
			kind = "bss"
			rep.BSS += s.Size
		case s.Seg == "__DATA" || s.Seg == "__DATA_CONST":
			kind = "data"
			rep.Data += s.Size
		default:
			rep.ROData += s.Size
		}
		rep.Items = append(rep.Items, sizeItem{Name: s.Seg + "," + s.Name, Kind: kind, Size: s.Size})
	}
	return true
}

func populatePESize(rep *sizeReport, path string) bool {
	f, err := pe.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	rep.Format = "pe"
	for _, s := range f.Sections {
		sz := uint64(s.VirtualSize)
		if sz == 0 {
			sz = uint64(s.Size)
		}
		if sz == 0 {
			continue
		}
		kind := "rodata"
		const (
			cntCode        = 0x00000020
			cntInitData    = 0x00000040
			cntUninitData  = 0x00000080
			memWrite       = 0x80000000
		)
		switch {
		case s.Characteristics&cntCode != 0:
			kind = "code"
			rep.Code += sz
		case s.Characteristics&cntUninitData != 0:
			kind = "bss"
			rep.BSS += sz
		case s.Characteristics&memWrite != 0 && s.Characteristics&cntInitData != 0:
			kind = "data"
			rep.Data += sz
		default:
			rep.ROData += sz
		}
		rep.Items = append(rep.Items, sizeItem{Name: s.Name, Kind: kind, Size: sz})
	}
	return true
}

func populateWasmSize(rep *sizeReport, path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 8 || string(data[:4]) != "\x00asm" {
		return false
	}
	rep.Format = "wasm"
	names := map[byte]string{
		0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
		5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
		10: "code", 11: "data", 12: "datacount", 13: "tag",
	}
	pos := 8
	for pos < len(data) {
		secID := data[pos]
		pos++
		secLen, n := readUleb128(data[pos:])
		if n <= 0 || pos+n+int(secLen) > len(data) {
			break
		}
		pos += n
		name := names[secID]
		if name == "" {
			name = fmt.Sprintf("sec%d", secID)
		}
		if secID == 0 {
			if nlen, nn := readUleb128(data[pos:]); nn > 0 && int(nlen) <= int(secLen)-nn {
				name = "custom:" + string(data[pos+nn:pos+nn+int(nlen)])
			}
		}
		kind := "rodata"
		switch secID {
		case 10:
			kind = "code"
			rep.Code += secLen
		case 11:
			kind = "data"
			rep.Data += secLen
		default:
			rep.ROData += secLen
		}
		rep.Items = append(rep.Items, sizeItem{Name: name, Kind: kind, Size: secLen})
		pos += int(secLen)
	}
	return true
}

func readUleb128(b []byte) (uint64, int) {
	var v uint64
	var shift uint
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, i + 1
		}
		shift += 7
	}
	return 0, 0
}

type traceEvent struct {
	Name string            `json:"name"`
	Cat  string            `json:"cat"`
	Ph   string            `json:"ph"`
	Ts   int64             `json:"ts"`
	Dur  int64             `json:"dur"`
	Pid  int               `json:"pid"`
	Tid  int               `json:"tid"`
	Args map[string]string `json:"args,omitempty"`
}

type buildTrace struct {
	path   string
	start  time.Time
	events []traceEvent
}

func newBuildTrace(path string) *buildTrace {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	return &buildTrace{path: path, start: time.Now()}
}

func (t *buildTrace) span(name, cat string, args map[string]string) func() {
	if t == nil {
		return func() {}
	}
	begin := time.Since(t.start)
	return func() {
		dur := time.Since(t.start) - begin
		t.events = append(t.events, traceEvent{
			Name: name,
			Cat:  cat,
			Ph:   "X",
			Ts:   begin.Microseconds(),
			Dur:  dur.Microseconds(),
			Pid:  os.Getpid(),
			Tid:  1,
			Args: args,
		})
	}
}

func (t *buildTrace) flush() error {
	if t == nil {
		return nil
	}
	doc := struct {
		TraceEvents []traceEvent `json:"traceEvents"`
	}{TraceEvents: t.events}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(t.path, data, 0o644)
}
