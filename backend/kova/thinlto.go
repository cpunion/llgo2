package kova

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/internal/fsutil"
)

// KSUM v1 binary summary constants (matching kova/opt/thinlto.taut).
const (
	KSUMMagic   uint32 = 0x4d55534b // "KSUM" LE
	KSUMVersion uint32 = 1

	ThinLTOFnLeaf      uint32 = 1 << 0
	ThinLTOFnReadOnly  uint32 = 1 << 1
	ThinLTOFnReadNone  uint32 = 1 << 2
	ThinLTOFnNoUnwind  uint32 = 1 << 3
	ThinLTOFnCold      uint32 = 1 << 4
	ThinLTOFnHasEH     uint32 = 1 << 5
	ThinLTOFnLocalRef  uint32 = 1 << 6
	ThinLTOFnSmallElig uint32 = 1 << 7
	ThinLTOFnExported  uint32 = 1 << 8
	ThinLTOFnNoInline  uint32 = 1 << 9
	ThinLTOFnAlwaysInl uint32 = 1 << 10
	ThinLTOFnVariadic  uint32 = 1 << 11

	maxThinLTOPeers = 256
)

// ThinLTOFuncSummary is one decoded KSUM v1 per-function summary record.
type ThinLTOFuncSummary struct {
	Name         string
	InstCount    int32
	BlockCount   int32
	EffCost      int32
	Flags        uint32
	SymFlags     uint32
	CC           int32
	ParamCount   int32
	RetCount     int32
	DigestSHA256 string
	Callees      []string
}

// ThinLTOModuleSummary is one decoded KSUM v1 module summary.
type ThinLTOModuleSummary struct {
	ModuleName string
	Funcs      []ThinLTOFuncSummary
}

// DecodeKSUM parses a binary KSUM v1 buffer emitted by kova_thinlto_summary_mem
// or `kova thinlto-summary`.
func DecodeKSUM(raw []byte) (*ThinLTOModuleSummary, error) {
	pos := 0
	readI32 := func() (int32, error) {
		if pos+4 > len(raw) {
			return 0, fmt.Errorf("ksum: truncated i32 at offset %d", pos)
		}
		v := int32(binary.LittleEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		return v, nil
	}
	readStr := func() (string, error) {
		n, err := readI32()
		if err != nil {
			return "", err
		}
		if n < 0 || int(n) > len(raw)-pos {
			return "", fmt.Errorf("ksum: invalid string length %d at offset %d", n, pos)
		}
		s := string(raw[pos : pos+int(n)])
		pos += int(n)
		return s, nil
	}

	magic, err := readI32()
	if err != nil {
		return nil, err
	}
	if uint32(magic) != KSUMMagic {
		return nil, fmt.Errorf("ksum: invalid magic 0x%x", uint32(magic))
	}
	ver, err := readI32()
	if err != nil {
		return nil, err
	}
	if uint32(ver) != KSUMVersion {
		return nil, fmt.Errorf("ksum: unsupported version %d", ver)
	}
	mname, err := readStr()
	if err != nil {
		return nil, err
	}
	nf, err := readI32()
	if err != nil {
		return nil, err
	}
	if nf < 0 || nf > 262144 {
		return nil, fmt.Errorf("ksum: invalid function count %d", nf)
	}
	funcs := make([]ThinLTOFuncSummary, nf)
	for i := int32(0); i < nf; i++ {
		name, err := readStr()
		if err != nil {
			return nil, err
		}
		if pos+32 > len(raw) {
			return nil, fmt.Errorf("ksum: truncated func header at %d", pos)
		}
		ic := int32(binary.LittleEndian.Uint32(raw[pos : pos+4]))
		bc := int32(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
		ec := int32(binary.LittleEndian.Uint32(raw[pos+8 : pos+12]))
		fl := binary.LittleEndian.Uint32(raw[pos+12 : pos+16])
		sfl := binary.LittleEndian.Uint32(raw[pos+16 : pos+20])
		cc := int32(binary.LittleEndian.Uint32(raw[pos+20 : pos+24]))
		pc := int32(binary.LittleEndian.Uint32(raw[pos+24 : pos+28]))
		rc := int32(binary.LittleEndian.Uint32(raw[pos+28 : pos+32]))
		pos += 32

		dig, err := readStr()
		if err != nil {
			return nil, err
		}
		nc, err := readI32()
		if err != nil {
			return nil, err
		}
		if nc < 0 || nc > 65536 {
			return nil, fmt.Errorf("ksum: invalid callee count %d", nc)
		}
		var callees []string
		if nc > 0 {
			callees = make([]string, nc)
			for ci := int32(0); ci < nc; ci++ {
				c, err := readStr()
				if err != nil {
					return nil, err
				}
				callees[ci] = c
			}
		}
		funcs[i] = ThinLTOFuncSummary{
			Name:         name,
			InstCount:    ic,
			BlockCount:   bc,
			EffCost:      ec,
			Flags:        fl,
			SymFlags:     sfl,
			CC:           cc,
			ParamCount:   pc,
			RetCount:     rc,
			DigestSHA256: dig,
			Callees:      callees,
		}
	}
	if pos != len(raw) {
		return nil, fmt.Errorf("ksum: %d trailing bytes", len(raw)-pos)
	}
	return &ThinLTOModuleSummary{
		ModuleName: mname,
		Funcs:      funcs,
	}, nil
}

func isThinLTOImportCandidate(fn *ThinLTOFuncSummary) bool {
	if fn == nil || fn.Name == "" {
		return false
	}
	if (fn.Flags & ThinLTOFnExported) == 0 {
		return false
	}
	if (fn.Flags & (ThinLTOFnLocalRef | ThinLTOFnNoInline | ThinLTOFnCold | ThinLTOFnVariadic | ThinLTOFnHasEH)) != 0 {
		return false
	}
	if (fn.SymFlags & (SymLinkWeak | SymLinkCommon)) != 0 {
		return false
	}
	return (fn.Flags&ThinLTOFnSmallElig) != 0 || (fn.Flags&ThinLTOFnAlwaysInl) != 0
}

func resolveThinLTOWorkers() int {
	w := runtime.GOMAXPROCS(0)
	if v := strings.TrimSpace(os.Getenv("LLGO2_JOBS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < w {
			w = n
		}
	}
	if w > 8 {
		w = 8
	}
	if w < 1 {
		w = 1
	}
	return w
}

// ExtractThinLTOSummary extracts a KSUM v1 summary buffer from raw KBC bytes
// using in-process libkova when available, falling back to `kova thinlto-summary`.
func (b *Backend) ExtractThinLTOSummary(kbc []byte, kbcPath string) ([]byte, error) {
	if os.Getenv("LLGO2_KOVA_CLI") != "1" {
		if raw, tried, err := thinLTOSummaryInProcess(kbc, b.libPath); tried {
			return raw, err
		}
	}
	if kbcPath != "" {
		return b.extractKSUMSubprocess(kbcPath)
	}
	tmpDir, err := os.MkdirTemp("", "llgo2-ksum-in-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	p := filepath.Join(tmpDir, "unit.kbc")
	if err := os.WriteFile(p, kbc, 0o644); err != nil {
		return nil, err
	}
	return b.extractKSUMSubprocess(p)
}

func (b *Backend) ensureKovaThinLTOPCLN(kbcPath, objPath string, objBytes []byte) {
	if b.spec == nil || b.spec.Embedded || (b.spec.GOOS != "darwin" && b.spec.GOOS != "linux") {
		return
	}
	if _, err := os.Stat(objPath + ".pcln"); err == nil {
		return
	}
	rawDbg, err := os.ReadFile(kbcPath + ".kpcln")
	if err != nil || len(rawDbg) == 0 {
		return
	}
	unitFiles, fnDebug, ok := decodeKovaFnDebug(rawDbg)
	if !ok || len(fnDebug) == 0 {
		return
	}
	if len(objBytes) == 0 {
		objBytes, err = os.ReadFile(objPath)
		if err != nil || len(objBytes) == 0 {
			return
		}
	}
	if pcln := buildKovaPCLN(objBytes, b.spec, unitFiles, fnDebug); len(pcln) > 0 {
		_ = fsutil.WriteAtomic(objPath+".pcln", pcln)
	}
}

// LinkThinLTO executes Kova K-2 Cross-Module Thin-LTO across all Go `.kbc`
// modules in kbcPaths:
//   - At -O0/-Os/-Oz or single-module builds, compiles directly with zero KSUM overhead.
//   - At -O1/-O2/-O3 with >=2 modules:
//     1. Extracts (or loads cached) KSUM v1 summaries in parallel.
//     2. Indexes unique import-eligible peer definitions across modules.
//     3. Filters per-module peer KBCs to only those supplying demanded externs
//     and computes an exact peer-digest object cache key (invalidating
//     callers whenever any imported callee body or signature changes, while
//     preserving cache hits across unrelated peer edits).
//     4. Compiles cache-miss modules in parallel via lock-free
//     kova_compile_kbc_thinlto_mem_reentrant (with CLI --thinlto-lib fallback)
//     and reconstructs LPCLN1 `.pcln` sidecars.
func (b *Backend) LinkThinLTO(kbcPaths []string, outDir, cacheDir string, optLevel backend.OptLevel, _ map[string][]string) ([]string, error) {
	if len(kbcPaths) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	if cacheDir != "" {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return nil, err
		}
	}
	kovaTarget, err := kovaTargetString(b.spec)
	if err != nil {
		return nil, err
	}
	libOpt, cliFlag := kovaOptLevel(optLevel)
	bkKey := b.BackendCacheKey(b.spec)
	workers := resolveThinLTOWorkers()

	n := len(kbcPaths)
	kbcSHA := make([]string, n)
	kbcSize := make([]int64, n)
	if err := runParallel(n, workers, func(i int) error {
		shaHex, sz, herr := hashFileSHA256(kbcPaths[i])
		if herr != nil {
			return fmt.Errorf("kova thinlto: hash %s: %w", kbcPaths[i], herr)
		}
		kbcSHA[i] = shaHex
		kbcSize[i] = sz
		return nil
	}); err != nil {
		return nil, err
	}

	// Fast path: Kova disables Thin-LTO imports at -O0 / -Os / -Oz, and single-module
	// builds have no peers. Also degrade cleanly if an older libkova lacks ABI 710 Thin-LTO
	// symbols while in-process mode is active.
	useCLI := os.Getenv("LLGO2_KOVA_CLI") == "1"
	inProcThinLTO := !useCLI && HasThinLTOLibKova(b.libPath)
	inProcPlainOnly := !useCLI && !inProcThinLTO && loadLibKova(b.libPath)
	enablePeerImport := n >= 2 && optLevel >= backend.OptO1 && optLevel <= backend.OptO3 && !inProcPlainOnly

	summaries := make([]*ThinLTOModuleSummary, n)
	if enablePeerImport {
		if err := runParallel(n, workers, func(i int) error {
			var ksumBytes []byte
			ksumCachePath := ""
			if cacheDir != "" {
				ksumCachePath = filepath.Join(cacheDir, "ksum_"+bkKey+"_"+kbcSHA[i][:24]+".ksum")
				if cached, rerr := os.ReadFile(ksumCachePath); rerr == nil && len(cached) >= 8 {
					ksumBytes = cached
				}
			}
			if len(ksumBytes) == 0 {
				raw, rerr := os.ReadFile(kbcPaths[i])
				if rerr != nil {
					return fmt.Errorf("kova thinlto: read %s: %w", kbcPaths[i], rerr)
				}
				var serr error
				ksumBytes, serr = b.ExtractThinLTOSummary(raw, kbcPaths[i])
				if serr != nil {
					return fmt.Errorf("kova thinlto: summary %s: %w", filepath.Base(kbcPaths[i]), serr)
				}
				if ksumCachePath != "" {
					_ = fsutil.WriteAtomic(ksumCachePath, ksumBytes)
				}
			}
			sm, derr := DecodeKSUM(ksumBytes)
			if derr != nil {
				return fmt.Errorf("kova thinlto: decode summary %s: %w", filepath.Base(kbcPaths[i]), derr)
			}
			summaries[i] = sm
			return nil
		}); err != nil {
			return nil, err
		}
	}

	// Build global unique provider index across all modules (rejecting duplicates,
	// matching kova/opt/thinlto.taut's fail-closed `!dup` rule).
	type providerEntry struct {
		modIdx int
		fn     *ThinLTOFuncSummary
	}
	providers := make(map[string]providerEntry, n*16)
	dups := make(map[string]bool)
	if enablePeerImport {
		for i, sm := range summaries {
			if sm == nil {
				continue
			}
			for fi := range sm.Funcs {
				fn := &sm.Funcs[fi]
				if fn.Name == "" {
					continue
				}
				if _, seen := providers[fn.Name]; seen {
					dups[fn.Name] = true
				} else {
					providers[fn.Name] = providerEntry{modIdx: i, fn: fn}
				}
			}
		}
	}

	// Plan minimal per-module peer lists + exact incremental cache keys.
	outPaths := make([]string, n)
	selectedPeers := make([][]int, n)
	var missIdxs []int
	needPeerC := make(map[int]bool)

	for i := 0; i < n; i++ {
		h := sha256.New()
		fmt.Fprintf(h, "kova_tlto_v1\n%s\n%s\n%d\n%s\n", bkKey, kovaTarget, libOpt, kbcSHA[i])
		if enablePeerImport && summaries[i] != nil {
			localDefs := make(map[string]bool, len(summaries[i].Funcs))
			for fi := range summaries[i].Funcs {
				localDefs[summaries[i].Funcs[fi].Name] = true
			}
			demandedSet := make(map[string]bool, 32)
			for fi := range summaries[i].Funcs {
				for _, c := range summaries[i].Funcs[fi].Callees {
					if !localDefs[c] {
						demandedSet[c] = true
					}
				}
			}
			if len(demandedSet) > 0 {
				demanded := make([]string, 0, len(demandedSet))
				for sym := range demandedSet {
					demanded = append(demanded, sym)
				}
				sort.Strings(demanded)

				peerSeen := make(map[int]bool, 8)
				var peers []int
				for _, sym := range demanded {
					if dups[sym] {
						continue
					}
					pe, ok := providers[sym]
					if !ok || pe.modIdx == i || !isThinLTOImportCandidate(pe.fn) {
						continue
					}
					if !peerSeen[pe.modIdx] {
						if len(peers) >= maxThinLTOPeers {
							continue
						}
						peerSeen[pe.modIdx] = true
						peers = append(peers, pe.modIdx)
					}
					fn := pe.fn
					fmt.Fprintf(h, "imp:%s=%s:%d:%d:%d:%d",
						fn.Name, fn.DigestSHA256, fn.CC, fn.SymFlags, fn.ParamCount, fn.RetCount)
					if len(fn.Callees) > 0 {
						// Non-leaf imported callee copies sub-callee extern prototypes from peer;
						// bind peer KBC digest to guarantee 100% cache soundness.
						fmt.Fprintf(h, ":sub=%s:%s", strings.Join(fn.Callees, ","), kbcSHA[pe.modIdx][:24])
					}
					h.Write([]byte{'\n'})
				}
				sort.Ints(peers)
				selectedPeers[i] = peers
			}
		}

		objKey := hex.EncodeToString(h.Sum(nil))[:24]
		var dstPath string
		if cacheDir != "" {
			dstPath = filepath.Join(cacheDir, "tlto_"+objKey+".o")
			if st, serr := os.Stat(dstPath); serr == nil && st.Size() > 0 {
				b.ensureKovaThinLTOPCLN(kbcPaths[i], dstPath, nil)
				outPaths[i] = dstPath
				continue
			}
		} else {
			dstPath = filepath.Join(outDir, fmt.Sprintf("kova_lto_%03d_%s.o", i, objKey[:8]))
		}
		outPaths[i] = dstPath
		missIdxs = append(missIdxs, i)
		for _, pidx := range selectedPeers[i] {
			needPeerC[pidx] = true
		}
	}

	if len(missIdxs) == 0 {
		return outPaths, nil
	}

	// Keep only module labels and drop summary/provider maps before Phase 4
	// so Go GC can reclaim summary memory prior to libkova compilation.
	modLabels := make([]string, n)
	for i := 0; i < n; i++ {
		if summaries[i] != nil && summaries[i].ModuleName != "" {
			modLabels[i] = summaries[i].ModuleName
		} else {
			modLabels[i] = filepath.Base(kbcPaths[i])
		}
	}
	summaries = nil
	providers = nil
	dups = nil

	// Schedule largest KBCs first to minimize parallel worker tail latency.
	sort.Slice(missIdxs, func(a, b int) bool {
		ia, ib := missIdxs[a], missIdxs[b]
		if kbcSize[ia] != kbcSize[ib] {
			return kbcSize[ia] > kbcSize[ib]
		}
		return ia < ib
	})

	// Pin only peer KBCs actually needed by cache-miss modules into C-heap buffers once.
	var cPeers map[int]cKBCBuf
	if inProcThinLTO && len(needPeerC) > 0 {
		cPeers = make(map[int]cKBCBuf, len(needPeerC))
		defer func() {
			for _, cb := range cPeers {
				freeCKBCBuf(cb)
			}
		}()
		for pidx := range needPeerC {
			raw, rerr := os.ReadFile(kbcPaths[pidx])
			if rerr != nil {
				return nil, fmt.Errorf("kova thinlto: read peer %s: %w", kbcPaths[pidx], rerr)
			}
			cPeers[pidx] = allocCKBCBuf(raw)
		}
	}

	if err := runParallel(len(missIdxs), workers, func(mi int) error {
		i := missIdxs[mi]
		peers := selectedPeers[i]
		pkgLabel := modLabels[i]
		rawKBC, rerr := os.ReadFile(kbcPaths[i])
		if rerr != nil {
			return fmt.Errorf("kova thinlto: read %s: %w", kbcPaths[i], rerr)
		}

		var objBytes []byte
		var cerr error
		if len(peers) > 0 && inProcThinLTO {
			pbufs := make([]cKBCBuf, len(peers))
			for j, pidx := range peers {
				pbufs[j] = cPeers[pidx]
			}
			var tried bool
			objBytes, tried, cerr = compileKBCThinLTOInProcess(rawKBC, pbufs, kovaTarget, libOpt, b.libPath)
			if !tried {
				objBytes, cerr = b.compileKBCToObject(rawKBC, kovaTarget, optLevel, pkgLabel)
			} else if cerr != nil {
				cerr = fmt.Errorf("kova thinlto (%s): %w", pkgLabel, cerr)
			}
		} else if len(peers) > 0 && (useCLI || !inProcPlainOnly) {
			// CLI mode or libkova unavailable (e.g. Windows / !cgo): invoke kova CLI with --thinlto-lib.
			ppaths := make([]string, len(peers))
			for j, pidx := range peers {
				ppaths[j] = kbcPaths[pidx]
			}
			objBytes, cerr = b.compileKBCSubprocessWithPeers(rawKBC, ppaths, kovaTarget, cliFlag, pkgLabel)
		} else {
			objBytes, cerr = b.compileKBCToObject(rawKBC, kovaTarget, optLevel, pkgLabel)
		}
		if cerr != nil {
			return cerr
		}
		if werr := fsutil.WriteAtomic(outPaths[i], objBytes); werr != nil {
			return werr
		}
		b.ensureKovaThinLTOPCLN(kbcPaths[i], outPaths[i], objBytes)
		return nil
	}); err != nil {
		return nil, err
	}

	return outPaths, nil
}

func hashFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func runParallel(n, workers int, fn func(int) error) error {
	if n <= 0 {
		return nil
	}
	if workers <= 1 || n == 1 {
		for i := 0; i < n; i++ {
			if err := fn(i); err != nil {
				return err
			}
		}
		return nil
	}
	if workers > n {
		workers = n
	}
	jobs := make(chan int, n)
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				mu.Lock()
				failed := firstErr != nil
				mu.Unlock()
				if failed {
					return
				}
				if err := fn(idx); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}
