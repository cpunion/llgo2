package kova

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

var kovaDumpSeq uint64

// ErrLibKovaNotLoaded is returned by CompileRawKBCForTest when no libkova
// shared library is available on the host (e.g. pure-Go CI runners).
var ErrLibKovaNotLoaded = errors.New("libkova not loaded")

// Options configures the Kova backend.
type Options struct {
	Target  *target.Spec
	KovaBin string // Optional path to `kova` CLI binary (fallback when libkova is unavailable)
	LibPath string // Optional path to `libkova.dylib` / `libkova.so` for in-process compilation
}

// Backend implements backend.Backend, backend.CacheKeyer, and backend.LLCompiler.
type Backend struct {
	spec    *target.Spec
	kovaBin string
	libPath string
	llFallb *tier0.Backend
}

// New creates a Kova backend targeting spec.
func New(spec *target.Spec) *Backend {
	return NewWithOptions(Options{Target: spec})
}

// NewWithOptions creates a Kova backend with custom binary/library paths.
func NewWithOptions(opts Options) *Backend {
	return &Backend{
		spec:    opts.Target,
		kovaBin: opts.KovaBin,
		libPath: opts.LibPath,
		llFallb: tier0.New(opts.Target),
	}
}

type kovaFileFPKey struct {
	path    string
	size    int64
	modNano int64
}

var (
	kovaFPMu    sync.Mutex
	kovaFPCache = make(map[kovaFileFPKey]string)
)

func fingerprintKovaArtifact(path string) string {
	if path == "" {
		return ""
	}
	if !filepath.IsAbs(path) {
		if resolved, err := exec.LookPath(path); err == nil {
			path = resolved
		}
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return ""
	}
	key := kovaFileFPKey{path: path, size: st.Size(), modNano: st.ModTime().UnixNano()}
	kovaFPMu.Lock()
	if fp, ok := kovaFPCache[key]; ok {
		kovaFPMu.Unlock()
		return fp
	}
	kovaFPMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, f)
	_ = f.Close()
	if copyErr != nil {
		return ""
	}
	fp := hex.EncodeToString(h.Sum(nil)[:6])

	kovaFPMu.Lock()
	kovaFPCache[key] = fp
	kovaFPMu.Unlock()
	return fp
}

// BackendCacheKey returns a distinct build-cache discriminator for Kova objects,
// incorporating a SHA-256 content fingerprint of the active libkova library or
// kova CLI binary so upgrading or swapping Kova invalidates stale object caches.
func (b *Backend) BackendCacheKey(*target.Spec) string {
	mode := "cli"
	artifact := ""
	if os.Getenv("LLGO2_KOVA_CLI") != "1" {
		if lp := resolveLibKovaPath(b.libPath); lp != "" {
			mode = "lib"
			artifact = lp
		}
	}
	if artifact == "" {
		artifact = b.findKovaBin()
	}
	if fp := fingerprintKovaArtifact(artifact); fp != "" {
		return "kova3_" + mode + "_" + fp
	}
	return "kova3_" + mode
}

// Close releases resources.
func (b *Backend) Close() error { return nil }

// CompileUnit runs llgo2's pure-Go Core-IR lowering pipeline, translates the
// resulting unit into Kova's compact .kbc v1 bytecode, and invokes Kova
// (in-process libkova when available, otherwise `kova compile`) to emit a
// native object file.
func (b *Backend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if unit == nil {
		return nil, fmt.Errorf("kova: nil unit")
	}
	spec := unit.Target
	if spec == nil {
		spec = b.spec
	}
	kovaTarget, err := kovaTargetString(spec)
	if err != nil {
		return nil, err
	}

	info := target.ComputeInfo(spec)
	lowered := lower.LowerUnit(unit, lower.UnitOptions{
		RTTI: lower.Options{
			OptLevel:     opts.OptLevel,
			GOROOTMinor:  opts.GOROOTMinor,
			DisableRel32: !info.UseRelMachO(),
		},
		Ops: lower.OpsOptions{
			OptLevel:         opts.OptLevel,
			FloatToUint32Sat: opts.FloatToUint32Sat,
		},
		EnableSmallInline: opts.OptLevel >= backend.OptO2,
		EnableGCShadow:    true,
	})

	_, kbcBytes, fnDebug, err := emitKBCWithDebug(lowered, opts.OptLevel)
	if err != nil {
		return nil, fmt.Errorf("kova: emit kbc (%s): %w", unit.PkgPath, err)
	}

	if dumpDir := os.Getenv("LLGO2_KOVA_DUMP_DIR"); dumpDir != "" {
		_ = os.MkdirAll(dumpDir, 0o755)
		safe := strings.NewReplacer("/", "_", ".", "_", " ", "_").Replace(unit.PkgPath)
		if safe == "" {
			safe = "unit"
		}
		seq := atomic.AddUint64(&kovaDumpSeq, 1)
		_ = os.WriteFile(filepath.Join(dumpDir, fmt.Sprintf("%s_%d.kbc", safe, seq)), kbcBytes, 0o644)
	}

	res := &backend.Result{}
	if !opts.EmitObject {
		res.Bitcode = kbcBytes
		if !opts.DisableLineTables && spec != nil && !spec.Embedded && (spec.GOOS == "darwin" || spec.GOOS == "linux") {
			res.PCLN = encodeKovaFnDebug(unit.Files, fnDebug)
		}
		return res, nil
	}

	objBytes, err := b.compileKBCToObject(kbcBytes, kovaTarget, opts.OptLevel, unit.PkgPath)
	if err != nil {
		return nil, err
	}
	res.Object = objBytes
	if !opts.DisableLineTables && spec != nil && !spec.Embedded && (spec.GOOS == "darwin" || spec.GOOS == "linux") {
		res.PCLN = buildKovaPCLN(objBytes, spec, unit.Files, fnDebug)
	}
	return res, nil
}

// UsesKBCThinLTO reports that Kova's ThinLTO pipeline operates directly on
// Kova `.kbc` modules rather than LLVM bitcode.
func (b *Backend) UsesKBCThinLTO() bool { return true }

// CompileLL compiles textual LLVM IR (.ll) produced by Plan 9 assembly
// translation via Tier-0's portable clang path so Go stdlib .s files work
// seamlessly under -backend=kova.
func (b *Backend) CompileLL(llText string, opts backend.Options) (*backend.Result, error) {
	return b.llFallb.CompileLL(llText, opts)
}

func kovaOptLevel(opt backend.OptLevel) (libOpt int64, cliFlag string) {
	switch opt {
	case backend.OptO0:
		return 0, "-O0"
	case backend.OptO1, backend.OptO2:
		return 2, "-O2"
	case backend.OptOs, backend.OptOz:
		return 3, "-Oz"
	case backend.OptO3:
		return 4, "-O3"
	default:
		return 2, "-O2"
	}
}

func (b *Backend) compileKBCToObject(kbc []byte, kovaTarget string, opt backend.OptLevel, pkgPath string) ([]byte, error) {
	libOpt, cliFlag := kovaOptLevel(opt)
	if os.Getenv("LLGO2_KOVA_CLI") != "1" {
		if obj, tried, err := compileKBCInProcess(kbc, kovaTarget, libOpt, b.libPath); tried {
			if err != nil {
				return nil, fmt.Errorf("kova (%s): %w", pkgPath, err)
			}
			return obj, nil
		}
	}
	return b.compileKBCSubprocess(kbc, kovaTarget, cliFlag, pkgPath)
}

func (b *Backend) findKovaBin() string {
	if b.kovaBin != "" {
		return b.kovaBin
	}
	if env := os.Getenv("LLGO2_KOVA_BIN"); env != "" {
		return env
	}
	if p, err := exec.LookPath("kova"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".local", "bin", "kova")
		if _, statErr := os.Stat(cand); statErr == nil {
			return cand
		}
	}
	return "kova"
}

func (b *Backend) compileKBCSubprocess(kbc []byte, kovaTarget, optFlag, pkgPath string) ([]byte, error) {
	return b.compileKBCSubprocessWithPeers(kbc, nil, kovaTarget, optFlag, pkgPath)
}

func (b *Backend) compileKBCSubprocessWithPeers(kbc []byte, peerPaths []string, kovaTarget, optFlag, pkgPath string) ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "llgo2-kova-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	inPath := filepath.Join(tmpDir, "unit.kbc")
	outPath := filepath.Join(tmpDir, "unit.o")
	if err := os.WriteFile(inPath, kbc, 0o644); err != nil {
		return nil, err
	}
	bin := b.findKovaBin()
	args := []string{"compile", inPath, kovaTarget, outPath}
	if optFlag != "" && optFlag != "-O0" {
		args = append(args, optFlag)
	}
	for _, pp := range peerPaths {
		args = append(args, "--thinlto-lib", pp)
	}
	cmd := exec.Command(bin, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("kova compile (%s) failed: %v\n%s", pkgPath, err, strings.TrimSpace(string(out)))
	}
	return os.ReadFile(outPath)
}

func (b *Backend) extractKSUMSubprocess(kbcPath string) ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "llgo2-ksum-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	outPath := filepath.Join(tmpDir, "unit.ksum")
	bin := b.findKovaBin()
	cmd := exec.Command(bin, "thinlto-summary", kbcPath, outPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("kova thinlto-summary (%s) failed: %v\n%s", filepath.Base(kbcPath), err, strings.TrimSpace(string(out)))
	}
	return os.ReadFile(outPath)
}
