package hir

// Package-level compiler policy helpers for compiling-runtime packages.
// Centralizing these rules avoids scattering string checks for "runtime" and
// "internal/runtime/maps" across mir, driver, reach, and inline.

// SuppressLoopPreempt reports whether loop back-edge preemption checks should
// be suppressed for pkgPath (matching Go's -+ compiling-runtime rule so runtime
// internal spinlocks and internal/runtime/maps probe/mutation loops never yield
// mid-critical-section or infect stdlib into coroutines).
func SuppressLoopPreempt(pkgPath string) bool {
	return pkgPath == "runtime" || pkgPath == "internal/runtime/maps" || pkgPath == "internal/runtime/atomic"
}

// SkipCrossPkgInline reports whether pkgPath should be excluded from
// cross-package inlining and intra-package escape-mask extraction.
func SkipCrossPkgInline(pkgPath string) bool {
	return pkgPath == "runtime"
}

// SeedAllFuncsInReach reports whether whole-program reachability must keep all
// functions in pkgPath alive for linkname / runtime bridges (relying on linker
// -dead_strip for final unused-code pruning).
func SeedAllFuncsInReach(pkgPath string) bool {
	return pkgPath == "runtime"
}
