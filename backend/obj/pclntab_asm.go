package obj

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/xgo-dev/llgo2/internal/fsutil"
)

func asmQuoteSym(sym string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(sym); i++ {
		c := sym[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}


// EnsurePCLNObj builds or returns the cached per-object PCLN sidecar (or
// embedded replacement ELF on Linux) for objPath.
func EnsurePCLNObj(objPath, goos, goarch, triple, tmpDir string) (string, bool, error) {
	if (goos != "darwin" && goos != "linux" && goos != "windows") || !strings.HasSuffix(objPath, ".o") {
		return "", false, nil
	}
	sidecarSuffix := ".pcln4.o"
	if goos == "linux" || goos == "windows" {
		sidecarSuffix = ".pcln5.side.o"
	}
	embPath := ""
	if goos == "linux" {
		embPath = objPath + ".pcln5.emb.o"
		if _, err := os.Stat(embPath); err == nil {
			return embPath, true, nil
		}
	}
	sidecarPath := objPath + sidecarSuffix
	if _, err := os.Stat(sidecarPath); err == nil {
		return sidecarPath, false, nil
	}
	emptySentinel := objPath + sidecarSuffix + ".empty"
	if _, err := os.Stat(emptySentinel); err == nil {
		return "", false, nil
	}

	var parsed *objPCLN
	var err error
	if data, rerr := os.ReadFile(objPath + ".pcln"); rerr == nil {
		if pre, ok := decodeObjPCLN(data); ok && len(pre.funcs) > 0 {
			parsed = pre
			if goos == "linux" {
				populateELFSymIndices(objPath, parsed)
			}
		}
	}
	if parsed == nil {
		switch goos {
		case "darwin":
			parsed, err = extractMachoObjPCLN(objPath)
		case "linux":
			parsed, err = extractELFObjPCLN(objPath)
		case "windows":
			parsed, err = extractPEObjPCLN(objPath)
		}
	}
	if err != nil || parsed == nil || len(parsed.funcs) == 0 {
		_ = fsutil.WriteAtomic(emptySentinel, nil)
		return "", false, nil
	}
	filePoolBytes, funcs := encodeObjPCLNFuncs(parsed, goarch)
	if len(funcs) == 0 {
		_ = fsutil.WriteAtomic(emptySentinel, nil)
		return "", false, nil
	}

	if goos == "darwin" {
		objBytes, werr := writeDarwinPCLNObj(goarch, filePoolBytes, funcs)
		if werr != nil {
			return "", false, werr
		}
		if err := fsutil.WriteAtomic(sidecarPath, objBytes); err != nil {
			return "", false, err
		}
		return sidecarPath, false, nil
	}

	if goos == "linux" {
		// Linux ELF: embed per-function SHF_LINK_ORDER llgo2_pcln sections directly
		// into a cached copy of the ELF object (zero clang subprocesses, exact
		// --gc-sections compatibility matching Mach-O S_ATTR_LIVE_SUPPORT).
		if objBytes, werr := writeAugmentedELFPCLNObj(objPath, goarch, filePoolBytes, funcs); werr == nil && len(objBytes) > 0 {
			if err := fsutil.WriteAtomic(embPath, objBytes); err != nil {
				return "", false, err
			}
			return embPath, true, nil
		}
	}

	// Fallback for non-ELF64 / huge section counts (SHF_GNU_RETAIN sidecar) or Windows COFF.
	asmFile := filepath.Join(tmpDir, fmt.Sprintf("pcln_%d_%d.s", os.Getpid(), fsutil.NextTmpSeq()))
	var sb strings.Builder
	writeBytes := func(data []byte) {
		for i := 0; i < len(data); i += 16 {
			end := i + 16
			if end > len(data) {
				end = len(data)
			}
			sb.WriteString("\t.byte ")
			for j := i; j < end; j++ {
				if j > i {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, "%d", data[j])
			}
			sb.WriteByte('\n')
		}
	}
	if goos == "windows" {
		sum := sha256.Sum256([]byte(objPath))
		tag := hex.EncodeToString(sum[:4])
		keepSym := "__llgo2_pcln_keep_" + tag
		sb.WriteString(".section .llgo2pf,\"r\"\n.p2align 2\n.L_pclnf_0:\n")
		writeBytes(filePoolBytes)
		sb.WriteString(".section .llgo2pd,\"r\"\n")
		for i, fn := range funcs {
			fmt.Fprintf(&sb, ".p2align 2\n.L_pclnd_%d:\n\t.long .L_pclnf_0 - .\n", i)
			if fn.isInline {
				fmt.Fprintf(&sb, "\t.long %d\n", fn.inlineVal)
			} else {
				writeBytes(fn.stream)
			}
		}
		sb.WriteString(".section .llgo2pn,\"r\"\n.p2align 2\n")
		fmt.Fprintf(&sb, ".globl %s\n%s:\n", keepSym, keepSym)
		for i, fn := range funcs {
			qsym := asmQuoteSym(fn.sym)
			fmt.Fprintf(&sb, "\t.long %s - .\n", qsym)
			fmt.Fprintf(&sb, "\t.long %d\n", fn.size)
			fmt.Fprintf(&sb, "\t.long .L_pclnd_%d - .\n", i)
		}
		fmt.Fprintf(&sb, ".section .drectve,\"yn\"\n\t.ascii \" -include:%s\"\n", keepSym)
	} else {
		sb.WriteString(".section .rodata.llgo2_pclnf,\"a\",@progbits\n.p2align 2\n.L_pclnf_0:\n")
		writeBytes(filePoolBytes)
		sb.WriteString(".section .rodata.llgo2_pclnd,\"a\",@progbits\n")
		for i, fn := range funcs {
			fmt.Fprintf(&sb, ".p2align 2\n.L_pclnd_%d:\n\t.long .L_pclnf_0 - .\n", i)
			if fn.isInline {
				fmt.Fprintf(&sb, "\t.long %d\n", fn.inlineVal)
			} else {
				writeBytes(fn.stream)
			}
		}
		sb.WriteString(".section llgo2_pcln,\"aR\",@progbits\n.p2align 2\n")
		for i, fn := range funcs {
			qsym := asmQuoteSym(fn.sym)
			fmt.Fprintf(&sb, "\t.long %s - .\n", qsym)
			fmt.Fprintf(&sb, "\t.long %d\n", fn.size)
			fmt.Fprintf(&sb, "\t.long .L_pclnd_%d - .\n", i)
		}
	}
	if err := os.WriteFile(asmFile, []byte(sb.String()), 0o644); err != nil {
		return "", false, err
	}
	defer os.Remove(asmFile)
	tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", sidecarPath, os.Getpid(), fsutil.NextTmpSeq())
	asmCmd := exec.Command("clang", "-c", "-x", "assembler", asmFile, "-o", tmpObj)
	if triple != "" {
		asmCmd = exec.Command("clang", "-target", triple, "-c", "-x", "assembler", asmFile, "-o", tmpObj)
	}
	if aout, aerr := asmCmd.CombinedOutput(); aerr != nil {
		_ = os.Remove(tmpObj)
		return "", false, fmt.Errorf("assemble per-obj pclntab failed: %v\n%s", aerr, string(aout))
	}
	if err := fsutil.RenameAtomic(tmpObj, sidecarPath); err != nil {
		_ = os.Remove(tmpObj)
		return "", false, err
	}
	return sidecarPath, false, nil
}

// populateELFSymIndices fills ELF section and symbol-table indices for
// precomputed .pcln entries loaded from <obj>.pcln (e.g. Kova backend).
func populateELFSymIndices(objPath string, p *objPCLN) {
	ef, err := elf.Open(objPath)
	if err != nil {
		return
	}
	defer ef.Close()
	esyms, err := ef.Symbols()
	if err != nil {
		return
	}
	type symLoc struct {
		sect elf.SectionIndex
		idx  uint32
	}
	byName := make(map[string]symLoc, len(esyms))
	for k, s := range esyms {
		if elf.ST_BIND(s.Info) == elf.STB_LOCAL || s.Section == elf.SHN_UNDEF || s.Section >= elf.SHN_LORESERVE {
			continue
		}
		if s.Name != "" {
			byName[s.Name] = symLoc{sect: s.Section, idx: uint32(k + 1)}
		}
	}
	for i := range p.funcs {
		if loc, ok := byName[p.funcs[i].sym]; ok {
			p.funcs[i].sect = loc.sect
			p.funcs[i].symIdx = loc.idx
		}
	}
}
