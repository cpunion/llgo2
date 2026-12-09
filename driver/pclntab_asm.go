package driver

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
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


func ensureObjPCLNObj(objPath, goos, goarch, triple, tmpDir string) (string, bool, error) {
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
	switch goos {
	case "darwin":
		parsed, err = extractMachoObjPCLN(objPath)
	case "linux":
		parsed, err = extractELFObjPCLN(objPath)
	case "windows":
		parsed, err = extractPEObjPCLN(objPath)
	}
	if err != nil || parsed == nil || len(parsed.funcs) == 0 {
		_ = writeAtomic(emptySentinel, nil)
		return "", false, nil
	}
	filePoolBytes, funcs := encodeObjPCLNFuncs(parsed, goarch)
	if len(funcs) == 0 {
		_ = writeAtomic(emptySentinel, nil)
		return "", false, nil
	}

	if goos == "darwin" {
		objBytes, werr := writeDarwinPCLNObj(goarch, filePoolBytes, funcs)
		if werr != nil {
			return "", false, werr
		}
		if err := writeAtomic(sidecarPath, objBytes); err != nil {
			return "", false, err
		}
		return sidecarPath, false, nil
	}

	if goos == "linux" {
		// Linux ELF: embed per-function SHF_LINK_ORDER llgo2_pcln sections directly
		// into a cached copy of the ELF object (zero clang subprocesses, exact
		// --gc-sections compatibility matching Mach-O S_ATTR_LIVE_SUPPORT).
		if objBytes, werr := writeAugmentedELFPCLNObj(objPath, goarch, filePoolBytes, funcs); werr == nil && len(objBytes) > 0 {
			if err := writeAtomic(embPath, objBytes); err != nil {
				return "", false, err
			}
			return embPath, true, nil
		}
	}

	// Fallback for non-ELF64 / huge section counts (SHF_GNU_RETAIN sidecar) or Windows COFF.
	asmFile := filepath.Join(tmpDir, fmt.Sprintf("pcln_%d_%d.s", os.Getpid(), atomic.AddUint64(&atomicTmpSeq, 1)))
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
	tmpObj := fmt.Sprintf("%s.%d.%d.tmp.o", sidecarPath, os.Getpid(), atomic.AddUint64(&atomicTmpSeq, 1))
	asmCmd := exec.Command("clang", "-c", "-x", "assembler", asmFile, "-o", tmpObj)
	if triple != "" {
		asmCmd = exec.Command("clang", "-target", triple, "-c", "-x", "assembler", asmFile, "-o", tmpObj)
	}
	if aout, aerr := asmCmd.CombinedOutput(); aerr != nil {
		_ = os.Remove(tmpObj)
		return "", false, fmt.Errorf("assemble per-obj pclntab failed: %v\n%s", aerr, string(aout))
	}
	if err := os.Rename(tmpObj, sidecarPath); err != nil {
		_ = os.Remove(tmpObj)
		if _, serr := os.Stat(sidecarPath); serr != nil {
			return "", false, err
		}
	}
	return sidecarPath, false, nil
}

// emitPCLNTabAsm extracts DWARF line info from all compiled Go .o files (using
// per-.o .pcln caches) and emits a single compact, dead-strip-friendly assembly
// table for __llgo2_pc_file_line.
func emitPCLNTabAsm(objPaths []string, goos, goarch, outAsmPath string) (bool, error) {
	if goos != "darwin" && goos != "linux" {
		return false, nil
	}
	pcShift := uint(0)
	if goarch == "arm64" {
		pcShift = 2
	}
	files := []string{""} // fileIdx 0 = empty
	fileIdxMap := map[string]uint32{"": 0}
	internGlobalFile := func(path string) uint32 {
		if idx, ok := fileIdxMap[path]; ok {
			return idx
		}
		idx := uint32(len(files))
		files = append(files, path)
		fileIdxMap[path] = idx
		return idx
	}

	type mergedFunc struct {
		sym       string
		size      uint32
		inlineVal uint32 // non-zero when isInline=true: (fileIdx<<19)|line
		isInline  bool
		stream    []byte
	}
	type rawObjFunc struct {
		fn    pclnFunc
		gIdxs []uint32
	}
	seenSym := make(map[string]bool)
	hasResume := make(map[string]bool)
	var rawFuncs []rawObjFunc

	for _, op := range objPaths {
		if !strings.HasSuffix(op, ".o") {
			continue
		}
		p, err := loadOrExtractObjPCLN(op, goos)
		if err != nil || p == nil || len(p.funcs) == 0 {
			continue
		}
		gIdxs := make([]uint32, len(p.files))
		for i, f := range p.files {
			gIdxs[i] = internGlobalFile(f)
		}
		for _, fn := range p.funcs {
			if seenSym[fn.sym] {
				continue
			}
			seenSym[fn.sym] = true
			if strings.HasSuffix(fn.sym, "$resume") {
				hasResume[strings.TrimSuffix(fn.sym, "$resume")] = true
			}
			rawFuncs = append(rawFuncs, rawObjFunc{fn: fn, gIdxs: gIdxs})
		}
	}
	var funcs []mergedFunc
	for _, rf := range rawFuncs {
		fn := rf.fn
		if strings.HasSuffix(fn.sym, "$resume") {
			continue
		}
		gIdxs := rf.gIdxs
		var wrapBit uint32
		if isWrapperPCLNSym(fn.sym, hasResume) {
			wrapBit = 0x40000000
		}
		if len(fn.rows) == 1 && fn.size < 0x40000000 {
			fi := gIdxs[fn.rows[0].fileIdx]
			ln := fn.rows[0].line
			if fi < 4096 && ln < 0x80000 {
				funcs = append(funcs, mergedFunc{
					sym:       fn.sym,
					size:      fn.size | 0x80000000 | wrapBit,
					inlineVal: (fi << 19) | (ln & 0x7FFFF),
					isInline:  true,
				})
				continue
			}
		}
		funcs = append(funcs, mergedFunc{
			sym:    fn.sym,
			size:   (fn.size & 0x3FFFFFFF) | wrapBit,
			stream: encodePCLNStream(fn.rows, gIdxs, pcShift),
		})
	}
	if len(funcs) == 0 {
		return false, nil
	}

	filePoolBytes := encodePCLNFilePool(files)

	f, err := os.Create(outAsmPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 64*1024)

	writeBytes := func(data []byte) {
		for i := 0; i < len(data); i += 16 {
			end := i + 16
			if end > len(data) {
				end = len(data)
			}
			w.WriteString("\t.byte ")
			for j := i; j < end; j++ {
				if j > i {
					w.WriteByte(',')
				}
				fmt.Fprintf(w, "%d", data[j])
			}
			w.WriteByte('\n')
		}
	}

	if goos == "darwin" {
		w.WriteString(".subsections_via_symbols\n")
		w.WriteString(".section __TEXT,__llgo2_pclnf,regular\n")
		w.WriteString(".p2align 2\n")
		w.WriteString(".globl ___llgo2_pclnf_base\n")
		w.WriteString("___llgo2_pclnf_base:\n")
		writeBytes(filePoolBytes)

		w.WriteString(".section __TEXT,__llgo2_pclnd,regular\n")
		for i, fn := range funcs {
			if fn.isInline {
				continue
			}
			fmt.Fprintf(w, "l_pclnd_%d:\n", i)
			writeBytes(fn.stream)
		}

		w.WriteString(".section __TEXT,__llgo2_pcln,regular,live_support\n")
		w.WriteString(".p2align 2\n")
		for i, fn := range funcs {
			asmSym := fn.sym
			if !strings.HasPrefix(asmSym, "_") {
				asmSym = "_" + asmSym
			}
			fmt.Fprintf(w, "l_pcln_%d:\n", i)
			fmt.Fprintf(w, "\t.long %s - .\n", asmQuoteSym(asmSym))
			fmt.Fprintf(w, "\t.long %d\n", fn.size)
			if fn.isInline {
				fmt.Fprintf(w, "\t.long %d\n", fn.inlineVal)
			} else {
				fmt.Fprintf(w, "\t.long l_pclnd_%d - .\n", i)
			}
		}
	} else {
		w.WriteString(".section .rodata.llgo2_pclnf,\"a\",@progbits\n")
		w.WriteString(".p2align 2\n")
		w.WriteString(".globl __llgo2_pclnf_base\n")
		w.WriteString("__llgo2_pclnf_base:\n")
		writeBytes(filePoolBytes)

		w.WriteString(".section .rodata.llgo2_pclnd,\"a\",@progbits\n")
		for i, fn := range funcs {
			if fn.isInline {
				continue
			}
			fmt.Fprintf(w, ".L_pclnd_%d:\n", i)
			writeBytes(fn.stream)
		}

		w.WriteString(".section llgo2_pcln,\"aR\",@progbits\n")
		w.WriteString(".p2align 2\n")
		for i, fn := range funcs {
			qsym := asmQuoteSym(fn.sym)
			fmt.Fprintf(w, "\t.long %s - .\n", qsym)
			fmt.Fprintf(w, "\t.long %d\n", fn.size)
			if fn.isInline {
				fmt.Fprintf(w, "\t.long %d\n", fn.inlineVal)
			} else {
				fmt.Fprintf(w, "\t.long .L_pclnd_%d - .\n", i)
			}
		}
	}

	if err := w.Flush(); err != nil {
		return false, err
	}
	return true, nil
}
