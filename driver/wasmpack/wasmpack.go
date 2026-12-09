// Package wasmpack implements pure-Go (Go 1.20, zero external deps) WebAssembly
// binary section packaging:
//   - DWARF stripping (-debug-artifact=none) and externalization (-debug-artifact=external)
//     following the WebAssembly tool-conventions `build_id` + `external_debug_info` spec.
//   - Pure-Go DWARF `.debug_line` -> WebAssembly Source Map v3 (.wasm.map) generation
//     and `sourceMappingURL` injection for zero-extension Chrome/Firefox DevTools debugging.
//   - External `.pclntab` sidecar extraction and eager/lazy JS loader generation
//     (-pclntab=external, -pclntab-load=eager|lazy).
package wasmpack

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	sectionIDCustom     = 0
	sectionIDCode       = 10
	externalDebugInfo   = "external_debug_info"
	buildIDSection      = "build_id"
	sourceMappingURLSec = "sourceMappingURL"
)

var wasmMagicHeader = []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}

type wasmSection struct {
	raw        []byte
	id         byte
	name       string
	content    []byte
	payloadOff int // byte offset of section payload inside the full Wasm module
}

func readULEB32(raw []byte, off *int) (uint32, error) {
	var val uint32
	for shift := uint(0); shift < 35; shift += 7 {
		if *off >= len(raw) {
			return 0, errors.New("wasmpack: truncated varuint32")
		}
		b := raw[*off]
		(*off)++
		if shift == 28 && b > 0x0f {
			return 0, errors.New("wasmpack: varuint32 overflow")
		}
		val |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return val, nil
		}
	}
	return 0, errors.New("wasmpack: invalid varuint32")
}

func appendULEB32(dst []byte, val uint32) []byte {
	for {
		b := byte(val & 0x7f)
		val >>= 7
		if val != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if val == 0 {
			return dst
		}
	}
}

func readWasmName(raw []byte, off *int) (string, error) {
	size, err := readULEB32(raw, off)
	if err != nil {
		return "", err
	}
	if uint64(size) > uint64(len(raw)-*off) {
		return "", errors.New("wasmpack: truncated name")
	}
	name := raw[*off : *off+int(size)]
	*off += int(size)
	if !utf8.Valid(name) {
		return "", errors.New("wasmpack: invalid UTF-8 name")
	}
	return string(name), nil
}

func parseWasmSections(raw []byte) ([]wasmSection, error) {
	if len(raw) < len(wasmMagicHeader) || !bytes.Equal(raw[:len(wasmMagicHeader)], wasmMagicHeader) {
		return nil, errors.New("wasmpack: invalid WebAssembly magic/version header")
	}
	var secs []wasmSection
	for off := len(wasmMagicHeader); off < len(raw); {
		start := off
		id := raw[off]
		off++
		size, err := readULEB32(raw, &off)
		if err != nil {
			return nil, err
		}
		if uint64(size) > uint64(len(raw)-off) {
			return nil, errors.New("wasmpack: truncated section payload")
		}
		end := off + int(size)
		sec := wasmSection{
			raw:        raw[start:end],
			id:         id,
			content:    raw[off:end],
			payloadOff: off,
		}
		if id == sectionIDCustom {
			pOff := off
			sec.name, err = readWasmName(raw[:end], &pOff)
			if err != nil {
				return nil, fmt.Errorf("wasmpack: custom section header: %w", err)
			}
			sec.content = raw[pOff:end]
			sec.payloadOff = pOff
		}
		secs = append(secs, sec)
		off = end
	}
	return secs, nil
}

func isDWARFSection(name string) bool {
	return strings.HasPrefix(name, ".debug_") ||
		strings.HasPrefix(name, ".zdebug_") ||
		strings.HasPrefix(name, "reloc..debug_") ||
		strings.HasPrefix(name, "reloc..zdebug_")
}

func appendCustomSection(dst []byte, name string, content []byte) []byte {
	payload := appendULEB32(nil, uint32(len(name)))
	payload = append(payload, name...)
	payload = append(payload, content...)
	dst = append(dst, sectionIDCustom)
	dst = appendULEB32(dst, uint32(len(payload)))
	return append(dst, payload...)
}

func encodeStringContent(s string) []byte {
	out := appendULEB32(nil, uint32(len(s)))
	return append(out, s...)
}

func encodeBytesContent(b []byte) []byte {
	out := appendULEB32(nil, uint32(len(b)))
	return append(out, b...)
}

// HasDWARF reports whether module contains any WebAssembly DWARF custom section.
func HasDWARF(module []byte) (bool, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return false, err
	}
	for _, s := range secs {
		if s.id == sectionIDCustom && isDWARFSection(s.name) {
			return true, nil
		}
	}
	return false, nil
}

// BuildID extracts the WebAssembly tool-conventions `build_id` custom section if present.
func BuildID(module []byte) ([]byte, bool, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return nil, false, err
	}
	var id []byte
	found := false
	for _, s := range secs {
		if s.id != sectionIDCustom || s.name != buildIDSection {
			continue
		}
		if found {
			return nil, false, errors.New("wasmpack: duplicate build_id custom sections")
		}
		off := 0
		n, err := readULEB32(s.content, &off)
		if err != nil || int(n) != len(s.content)-off {
			return nil, false, errors.New("wasmpack: malformed build_id custom section")
		}
		id = append([]byte(nil), s.content[off:]...)
		found = true
	}
	return id, found, nil
}

// ExternalDebugURL extracts the URL stored in the `external_debug_info` custom section, if any.
func ExternalDebugURL(module []byte) (string, bool, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return "", false, err
	}
	for _, s := range secs {
		if s.id != sectionIDCustom || s.name != externalDebugInfo {
			continue
		}
		off := 0
		url, err := readWasmName(s.content, &off)
		if err != nil || off != len(s.content) {
			return "", false, errors.New("wasmpack: malformed external_debug_info custom section")
		}
		return url, true, nil
	}
	return "", false, nil
}

// SourceMapURL extracts the URL stored in the `sourceMappingURL` custom section, if any.
func SourceMapURL(module []byte) (string, bool, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return "", false, err
	}
	for _, s := range secs {
		if s.id != sectionIDCustom || s.name != sourceMappingURLSec {
			continue
		}
		off := 0
		url, err := readWasmName(s.content, &off)
		if err != nil || off != len(s.content) {
			return "", false, errors.New("wasmpack: malformed sourceMappingURL custom section")
		}
		return url, true, nil
	}
	return "", false, nil
}

// StripDWARF removes all DWARF, external_debug_info, and sourceMappingURL custom sections.
func StripDWARF(module []byte) ([]byte, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(module))
	out = append(out, wasmMagicHeader...)
	for _, s := range secs {
		if s.id == sectionIDCustom && (isDWARFSection(s.name) || s.name == externalDebugInfo || s.name == sourceMappingURLSec) {
			continue
		}
		out = append(out, s.raw...)
	}
	return out, nil
}

// ExternalizeDWARF splits a WebAssembly module with DWARF into:
//   - deployed: stripped of `.debug_*` sections, tagged with `build_id` and `external_debug_info` pointing to externalURL.
//   - debugMod: full debug module containing all sections + matching `build_id` (suitable for Chrome DWARF ext / LLDB / Wasmtime).
func ExternalizeDWARF(module []byte, externalURL string) (deployed []byte, debugMod []byte, err error) {
	if strings.TrimSpace(externalURL) == "" {
		return nil, nil, errors.New("wasmpack: external debug URL must not be empty")
	}
	secs, err := parseWasmSections(module)
	if err != nil {
		return nil, nil, err
	}
	id, hasID, err := BuildID(module)
	if err != nil {
		return nil, nil, err
	}
	if !hasID {
		h := sha256.New()
		for _, s := range secs {
			if s.id == sectionIDCustom && (isDWARFSection(s.name) || s.name == externalDebugInfo || s.name == sourceMappingURLSec || s.name == buildIDSection) {
				continue
			}
			h.Write(s.raw)
		}
		sum := h.Sum(nil)
		id = sum[:16]
	}

	deployed = make([]byte, 0, len(module))
	deployed = append(deployed, wasmMagicHeader...)
	debugMod = make([]byte, 0, len(module)+64)
	debugMod = append(debugMod, wasmMagicHeader...)

	for _, s := range secs {
		if s.id == sectionIDCustom && s.name == externalDebugInfo {
			continue
		}
		debugMod = append(debugMod, s.raw...)
		if s.id == sectionIDCustom && isDWARFSection(s.name) {
			continue
		}
		deployed = append(deployed, s.raw...)
	}
	if !hasID {
		bidContent := encodeBytesContent(id)
		deployed = appendCustomSection(deployed, buildIDSection, bidContent)
		debugMod = appendCustomSection(debugMod, buildIDSection, bidContent)
	}
	deployed = appendCustomSection(deployed, externalDebugInfo, encodeStringContent(externalURL))
	return deployed, debugMod, nil
}

// VerifyExternalDebug checks that debugMod matches deployed (same build_id if present,
// and identical non-DWARF code/data/type sections).
func VerifyExternalDebug(deployed, debugMod []byte) error {
	dID, hasDID, err := BuildID(deployed)
	if err != nil {
		return err
	}
	sID, hasSID, err := BuildID(debugMod)
	if err != nil {
		return err
	}
	if hasDID && hasSID && !bytes.Equal(dID, sID) {
		return errors.New("wasmpack: external debug module build_id mismatch")
	}
	a, err := StripDWARF(deployed)
	if err != nil {
		return err
	}
	b, err := StripDWARF(debugMod)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return errors.New("wasmpack: external debug module code/data does not match deployed module")
	}
	return nil
}

// AttachSourceMapURL replaces or appends the WebAssembly `sourceMappingURL` custom section.
func AttachSourceMapURL(module []byte, mapURL string) ([]byte, error) {
	secs, err := parseWasmSections(module)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(module)+len(mapURL)+32)
	out = append(out, wasmMagicHeader...)
	for _, s := range secs {
		if s.id == sectionIDCustom && s.name == sourceMappingURLSec {
			continue
		}
		out = append(out, s.raw...)
	}
	if strings.TrimSpace(mapURL) != "" {
		out = appendCustomSection(out, sourceMappingURLSec, encodeStringContent(mapURL))
	}
	return out, nil
}
