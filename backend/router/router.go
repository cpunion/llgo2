// Package router implements llgo2's Multi-Version LLVM & Tier-0 Target Router
// (ADR-03: doc/design/llvm-backend.md).
//
// It solves the multi-LLVM-version problem cleanly without duplicating compiler
// frontends or IR:
//   - Mainline targets (Native macOS/Linux/Windows, Wasm32/64, ARM Cortex-M,
//     RISC-V, AVR) converge onto a single Primary Backend (LLVM 22 C++20 shim).
//   - Vendor-fork targets (e.g., ESP32 Xtensa requiring Espressif LLVM 19/20)
//     route automatically to a target-specific plugin or portable .ll worker!
//   - Fast dev loops (`ModeTier0`) bypass LLVM completely via pure-Go Tier-0.
package router

import (
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/target"
)

// Mode selects top-level backend routing policy.
type Mode string

const (
	ModeAuto  Mode = "auto"  // Route by target capability: Primary LLVM 22 -> Target Override -> Portable .ll fallback
	ModeLLVM  Mode = "llvm"  // Force Primary LLVM backend
	ModeTier0 Mode = "tier0" // Force zero-LLVM pure-Go Tier-0 backend
)

// RouteDecision describes which backend route was selected for a target.
type RouteDecision struct {
	TargetTriple string
	BackendName  string
	Reason       string
	Backend      backend.Backend
}

// Router dispatches Low-MIR compilation units across Primary LLVM, target-specific
// legacy/vendor LLVM workers (e.g. Xtensa), and pure-Go Tier-0.
type Router struct {
	mode        Mode
	primary     backend.Backend
	primaryName string
	tier0       backend.Backend
	byName      map[string]namedBackend
	byArch      map[string]namedBackend
	byTriplePfx []prefixBackend
	lastRoute   RouteDecision
}

type namedBackend struct {
	name string
	bk   backend.Backend
}

type prefixBackend struct {
	prefix string
	name   string
	bk     backend.Backend
}

// New creates a multi-target backend Router. primary may be nil in zero-LLVM
// pure-Go host builds, in which case Tier-0 / portable .ll handles all targets.
func New(mode Mode, primary backend.Backend, primaryName string) *Router {
	if mode == "" {
		mode = ModeAuto
	}
	if primaryName == "" && primary != nil {
		primaryName = "llvm-22"
	}
	return &Router{
		mode:        mode,
		primary:     primary,
		primaryName: primaryName,
		tier0:       tier0.New(nil),
		byName:      make(map[string]namedBackend),
		byArch:      make(map[string]namedBackend),
	}
}

// RegisterNamed registers an explicit pluggable backend selectable via
// Mode(name) (for example, "-backend=kova") without hardcoding new Mode
// constants in router.Resolve.
func (r *Router) RegisterNamed(name string, bk backend.Backend) {
	if name == "" || bk == nil {
		return
	}
	r.byName[strings.ToLower(name)] = namedBackend{name: name, bk: bk}
}

// RegisterArch registers a dedicated backend or external legacy-LLVM worker for
// a specific architecture (for example, "xtensa" for ESP32 / ESP32-S3).
func (r *Router) RegisterArch(arch, name string, bk backend.Backend) {
	r.byArch[strings.ToLower(arch)] = namedBackend{name: name, bk: bk}
}

// RegisterTriplePrefix registers a dedicated backend for triples starting with prefix.
func (r *Router) RegisterTriplePrefix(prefix, name string, bk backend.Backend) {
	r.byTriplePfx = append(r.byTriplePfx, prefixBackend{
		prefix: strings.ToLower(prefix),
		name:   name,
		bk:     bk,
	})
}

// Resolve decides which backend handles spec and records the explanation.
func (r *Router) Resolve(spec *target.Spec) (RouteDecision, error) {
	triple := ""
	arch := ""
	if spec != nil {
		triple = spec.Triple
		arch = strings.ToLower(spec.GOARCH)
	}
	lowerTriple := strings.ToLower(triple)

	if r.mode == ModeTier0 {
		return RouteDecision{
			TargetTriple: triple,
			BackendName:  "tier0-pure-go",
			Reason:       "explicit tier0 mode",
			Backend:      r.tier0,
		}, nil
	}

	if r.mode == ModeLLVM {
		if r.primary == nil {
			return RouteDecision{}, fmt.Errorf("router: ModeLLVM requested but no primary LLVM backend registered")
		}
		return RouteDecision{
			TargetTriple: triple,
			BackendName:  r.primaryName,
			Reason:       "explicit llvm mode",
			Backend:      r.primary,
		}, nil
	}

	if r.mode != ModeAuto {
		if nb, ok := r.byName[strings.ToLower(string(r.mode))]; ok {
			return RouteDecision{
				TargetTriple: triple,
				BackendName:  nb.name,
				Reason:       "explicit named backend (" + nb.name + ")",
				Backend:      nb.bk,
			}, nil
		}
		supported := []string{"auto", "llvm", "tier0"}
		extra := make([]string, 0, len(r.byName))
		for k := range r.byName {
			extra = append(extra, k)
		}
		sort.Strings(extra)
		supported = append(supported, extra...)
		return RouteDecision{}, fmt.Errorf("router: unknown backend mode %q (supported: %s)", r.mode, strings.Join(supported, ", "))
	}

	// ModeAuto:
	// 1. Check triple prefix overrides (e.g. xtensa-esp32-*).
	for _, pb := range r.byTriplePfx {
		if strings.HasPrefix(lowerTriple, pb.prefix) {
			return RouteDecision{
				TargetTriple: triple,
				BackendName:  pb.name,
				Reason:       "target triple prefix override (" + pb.prefix + ")",
				Backend:      pb.bk,
			}, nil
		}
	}
	// 2. Check GOARCH overrides (e.g. xtensa).
	if nb, ok := r.byArch[arch]; ok {
		return RouteDecision{
			TargetTriple: triple,
			BackendName:  nb.name,
			Reason:       "target arch override (" + arch + ")",
			Backend:      nb.bk,
		}, nil
	}
	// 3. Built-in vendor-fork detection: Xtensa falls back to portable .ll if no
	//    dedicated Xtensa worker is registered (preventing mainline LLVM crash).
	if strings.HasPrefix(lowerTriple, "xtensa") || arch == "xtensa" {
		return RouteDecision{
			TargetTriple: triple,
			BackendName:  "tier0-portable-ll",
			Reason:       "vendor-fork target (xtensa) routed to portable .ll fallback",
			Backend:      r.tier0,
		}, nil
	}
	// 4. Primary mainline LLVM 22 backend (Native, Wasm32/64, ARM, RISC-V, AVR).
	if r.primary != nil {
		return RouteDecision{
			TargetTriple: triple,
			BackendName:  r.primaryName,
			Reason:       "mainline target converged on primary LLVM",
			Backend:      r.primary,
		}, nil
	}
	// 5. Pure-Go zero-LLVM fallback.
	return RouteDecision{
		TargetTriple: triple,
		BackendName:  "tier0-pure-go",
		Reason:       "no primary LLVM backend attached; using pure-Go Tier-0",
		Backend:      r.tier0,
	}, nil
}

// LastRoute returns the routing decision made for the most recent CompileUnit call.
func (r *Router) LastRoute() RouteDecision {
	return r.lastRoute
}

// BackendCacheKey returns a stable cache discriminator for the routed backend
// so switching `-backend=llvm` / `-backend=tier0` / future backends never
// cross-contaminates shared object caches.
func (r *Router) BackendCacheKey(spec *target.Spec) string {
	dec, err := r.Resolve(spec)
	if err != nil {
		return "unknown"
	}
	if ck, ok := dec.Backend.(backend.CacheKeyer); ok {
		if k := ck.BackendCacheKey(spec); k != "" {
			return k
		}
	}
	switch dec.BackendName {
	case "llvm-22", "llvm":
		return "llvm"
	case "tier0-portable-ll", "tier0-pure-go", "tier0":
		return "tier0"
	default:
		if dec.BackendName != "" {
			return dec.BackendName
		}
		return "unknown"
	}
}

// CompileUnit resolves the optimal backend for unit.Target and delegates compilation.
func (r *Router) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if unit == nil {
		return nil, fmt.Errorf("router: nil unit")
	}
	dec, err := r.Resolve(unit.Target)
	if err != nil {
		return nil, err
	}
	r.lastRoute = dec
	return dec.Backend.CompileUnit(unit, opts)
}

// CompileLL delegates LLVM IR text compilation (e.g. Plan 9 assembly) to the
// active backend when it implements backend.LLCompiler, falling back to Tier-0
// when running in pure-Go ModeTier0 or without a primary LLVM backend.
func (r *Router) CompileLL(llText string, opts backend.Options) (*backend.Result, error) {
	if r.mode == ModeTier0 {
		if ic, ok := r.tier0.(backend.LLCompiler); ok {
			return ic.CompileLL(llText, opts)
		}
	}
	if r.mode != ModeAuto && r.mode != ModeLLVM && r.mode != ModeTier0 {
		if nb, ok := r.byName[strings.ToLower(string(r.mode))]; ok {
			if ic, ok := nb.bk.(backend.LLCompiler); ok {
				return ic.CompileLL(llText, opts)
			}
		}
	}
	if ic, ok := r.primary.(backend.LLCompiler); ok {
		return ic.CompileLL(llText, opts)
	}
	if ic, ok := r.tier0.(backend.LLCompiler); ok {
		return ic.CompileLL(llText, opts)
	}
	return nil, fmt.Errorf("router: no backend implements LLCompiler")
}

func (r *Router) activeThinLTOLinker() backend.LTOLinker {
	switch r.mode {
	case ModeTier0:
		return nil
	case ModeAuto, ModeLLVM:
		if ll, ok := r.primary.(backend.LTOLinker); ok {
			return ll
		}
		return nil
	default:
		if nb, ok := r.byName[strings.ToLower(string(r.mode))]; ok {
			if ll, ok2 := nb.bk.(backend.LTOLinker); ok2 {
				return ll
			}
		}
		return nil
	}
}

// SupportsThinLTO reports whether the active routed backend for spec supports ThinLTO.
func (r *Router) SupportsThinLTO(spec *target.Spec) bool {
	dec, err := r.Resolve(spec)
	if err != nil || dec.Backend == nil {
		return false
	}
	_, ok := dec.Backend.(backend.LTOLinker)
	return ok
}

// UsesKBCThinLTO reports whether the active ThinLTO linker consumes Kova KBC
// modules instead of LLVM bitcode.
func (r *Router) UsesKBCThinLTO() bool {
	if ll := r.activeThinLTOLinker(); ll != nil {
		if kbc, ok := ll.(backend.KBCThinLTOLinker); ok {
			return kbc.UsesKBCThinLTO()
		}
	}
	return false
}

// LinkThinLTO delegates parallel ThinLTO linking to the active routed backend
// (primary LLVM backend or registered named backend such as Kova) when it
// implements backend.LTOLinker.
func (r *Router) LinkThinLTO(bcPaths []string, outDir, cacheDir string, optLevel backend.OptLevel, wpdTargets map[string][]string) ([]string, error) {
	if ll := r.activeThinLTOLinker(); ll != nil {
		return ll.LinkThinLTO(bcPaths, outDir, cacheDir, optLevel, wpdTargets)
	}
	return nil, fmt.Errorf("router: backend mode %q does not implement LTOLinker", r.mode)
}

// Close closes the primary backend and all registered target overrides.
func (r *Router) Close() error {
	var firstErr error
	if r.primary != nil {
		if err := r.primary.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, nb := range r.byName {
		if nb.bk != nil {
			if err := nb.bk.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	for _, nb := range r.byArch {
		if nb.bk != nil {
			if err := nb.bk.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	for _, pb := range r.byTriplePfx {
		if pb.bk != nil {
			if err := pb.bk.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
