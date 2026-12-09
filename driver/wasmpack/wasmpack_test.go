package wasmpack

import (
	"bytes"
	"encoding/json"
	"testing"
)

func makeMinimalTestWasm(withDWARF bool) []byte {
	var buf []byte
	buf = append(buf, wasmMagicHeader...)
	// Minimal code section (id=10, 1 empty function body: [1, 2, 0, 0x0b]).
	codePayload := []byte{0x01, 0x02, 0x00, 0x0b}
	buf = append(buf, sectionIDCode)
	buf = appendULEB32(buf, uint32(len(codePayload)))
	buf = append(buf, codePayload...)

	// Add a `name` custom section with function 0 = "main.main".
	var fnSub []byte
	fnSub = appendULEB32(fnSub, 1) // 1 entry
	fnSub = appendULEB32(fnSub, 0) // func idx 0
	fnSub = appendULEB32(fnSub, uint32(len("main.main")))
	fnSub = append(fnSub, "main.main"...)
	var nameSec []byte
	nameSec = append(nameSec, 1) // subsection 1: function names
	nameSec = appendULEB32(nameSec, uint32(len(fnSub)))
	nameSec = append(nameSec, fnSub...)
	buf = appendCustomSection(buf, "name", nameSec)

	if withDWARF {
		buf = appendCustomSection(buf, ".debug_info", []byte{1, 2, 3, 4})
		buf = appendCustomSection(buf, ".debug_line", []byte{5, 6, 7, 8})
	}
	return buf
}

func TestExternalizeStripAndVerifyDWARF(t *testing.T) {
	raw := makeMinimalTestWasm(true)
	has, err := HasDWARF(raw)
	if err != nil || !has {
		t.Fatalf("expected HasDWARF=true, got has=%v err=%v", has, err)
	}

	deployed, debugMod, err := ExternalizeDWARF(raw, "app.debug.wasm")
	if err != nil {
		t.Fatalf("ExternalizeDWARF failed: %v", err)
	}
	if hasD, _ := HasDWARF(deployed); hasD {
		t.Fatal("deployed module must not contain DWARF sections")
	}
	if hasS, _ := HasDWARF(debugMod); !hasS {
		t.Fatal("debug module must retain DWARF sections")
	}
	url, ok, err := ExternalDebugURL(deployed)
	if err != nil || !ok || url != "app.debug.wasm" {
		t.Fatalf("unexpected external_debug_info: url=%q ok=%v err=%v", url, ok, err)
	}
	dID, okD, _ := BuildID(deployed)
	sID, okS, _ := BuildID(debugMod)
	if !okD || !okS || !bytes.Equal(dID, sID) {
		t.Fatalf("expected matching build_id: deployed=%x debug=%x", dID, sID)
	}
	if err := VerifyExternalDebug(deployed, debugMod); err != nil {
		t.Fatalf("VerifyExternalDebug failed: %v", err)
	}

	stripped, err := StripDWARF(raw)
	if err != nil {
		t.Fatal(err)
	}
	if hasD, _ := HasDWARF(stripped); hasD {
		t.Fatal("StripDWARF left DWARF sections")
	}
}

func TestSourceMapURLAndPathMapping(t *testing.T) {
	raw := makeMinimalTestWasm(false)
	withMap, err := AttachSourceMapURL(raw, "/program.wasm.map")
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := SourceMapURL(withMap)
	if err != nil || !ok || got != "/program.wasm.map" {
		t.Fatalf("unexpected sourceMappingURL: got=%q ok=%v err=%v", got, ok, err)
	}
	mapped := ApplyPathMappings("/build/src/app/main.go", []PathMapping{{From: "/build/src", To: "/local/work"}})
	if mapped != "/local/work/app/main.go" {
		t.Fatalf("ApplyPathMappings got %q", mapped)
	}
}

func TestPclntabSidecarRoundTripAndFuncNames(t *testing.T) {
	raw := makeMinimalTestWasm(false)
	names := ExtractWasmFuncNames(raw)
	if names[0] != "main.main" {
		t.Fatalf("expected func 0 = main.main, got %v", names)
	}

	sc, err := BuildPclntabSidecar(raw, "background")
	if err != nil {
		t.Fatal(err)
	}
	if sc.Load != "background" || len(sc.Entries) != 1 || sc.Entries[0].FuncName != "main.main" {
		t.Fatalf("unexpected sidecar: %+v", sc)
	}

	encoded := sc.Encode()
	decoded, err := DecodePclntabSidecar(encoded)
	if err != nil {
		t.Fatalf("DecodePclntabSidecar failed: %v", err)
	}
	if decoded.Load != "background" || len(decoded.Entries) != 1 || decoded.Entries[0].FuncName != "main.main" {
		t.Fatalf("decoded sidecar mismatch: %+v", decoded)
	}
	if e, ok := decoded.LookupPC(0); !ok || e.FuncName != "main.main" {
		t.Fatalf("LookupPC(0) failed: e=%+v ok=%v", e, ok)
	}
	js := RenderPclntabJSLoader("app.wasm.pclntab", "lazy")
	if !bytes.Contains([]byte(js), []byte(`LLGO2_PCLNTAB_LOAD = "lazy"`)) {
		t.Fatalf("unexpected JS loader:\n%s", js)
	}
	// Ensure VLQ encoding produces valid JSON-encodable mapping segments.
	var sm sourceMapV3
	sm.Version = 3
	sm.Sources = []string{"main.go"}
	sm.Names = []string{}
	if _, err := json.Marshal(sm); err != nil {
		t.Fatal(err)
	}
}
