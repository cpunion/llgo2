//go:build llgo2

package runtime

import "unsafe"

// Pure-Go runtime hooks required by Go 1.27 crypto/fips140, crypto/subtle,
// crypto/x509/internal/macos, internal/runtime/sys, and maps.Clone.
// Zero extra C code.

var (
	fipsBypassed  bool
	fipsIndicator uint8
)

//go:linkname fipsIsBypassed crypto/fips140.isBypassed
func fipsIsBypassed() bool { return fipsBypassed }

//go:linkname fipsSetBypass crypto/fips140.setBypass
func fipsSetBypass() { fipsBypassed = true }

//go:linkname fipsUnsetBypass crypto/fips140.unsetBypass
func fipsUnsetBypass() { fipsBypassed = false }

//go:linkname fipsInternalFatal crypto/internal/fips140.fatal
func fipsInternalFatal(s string) { panic(s) }

//go:linkname fipsGetIndicator crypto/internal/fips140.getIndicator
func fipsGetIndicator() uint8 { return fipsIndicator }

//go:linkname fipsSetIndicator crypto/internal/fips140.setIndicator
func fipsSetIndicator(v uint8) { fipsIndicator = v }

//go:linkname fipsMonoTime crypto/internal/fips140deps/time.monoTime
func fipsMonoTime() int64 { return rtNanotime() }

//go:linkname sysrandFatal crypto/internal/sysrand.fatal
func sysrandFatal(s string) { panic(s) }

//go:linkname randFatal crypto/rand.fatal
func randFatal(s string) { panic(s) }

//go:linkname subtleSetDITEnabled crypto/subtle.setDITEnabled
func subtleSetDITEnabled() bool { return false }

//go:linkname subtleSetDITDisabled crypto/subtle.setDITDisabled
func subtleSetDITDisabled() {}

//go:linkname macosX509Syscall crypto/x509/internal/macos.syscall
func macosX509Syscall(fn, a1, a2, a3, a4, a5 uintptr, f1 float64) uintptr {
	args := [5]uintptr{a1, a2, a3, a4, a5}
	var r1, r2 uintptr
	rtDarwinSyscallN(fn, &args[0], 5, &r1, &r2)
	return r1
}

//go:linkname sysGetCallerPC internal/runtime/sys.GetCallerPC
func sysGetCallerPC() uintptr { return 0 }

type efaceWord struct {
	typ  unsafe.Pointer
	data unsafe.Pointer
}

//go:linkname mapsClone maps.clone
func mapsClone(m any) any {
	ef := *(*efaceWord)(unsafe.Pointer(&m))
	if ef.data == nil {
		return m
	}
	out := efaceWord{typ: ef.typ, data: rtMapClone(ef.data)}
	return *(*any)(unsafe.Pointer(&out))
}
