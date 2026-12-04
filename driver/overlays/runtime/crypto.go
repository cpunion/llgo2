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

// Pure-Go shallow map clone matching llgo2_map / llgo2_map_entry in runtime/c/llgo2_rt.c.
type rtMapEntry struct {
	state   uint8
	_       [7]byte
	ikey    int64
	skeyPtr *byte
	skeyLen int64
	valPtr  unsafe.Pointer
}

type rtMapHeader struct {
	keyKind  int64
	valSize  int64
	length   int64
	cap      int64
	entries  unsafe.Pointer
	used     int64
	vals     unsafe.Pointer
	keyArena unsafe.Pointer
	keyHash  unsafe.Pointer
	keyEq    unsafe.Pointer
}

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
	src := (*rtMapHeader)(ef.data)
	dst := (*rtMapHeader)(rtAlloc(int64(unsafe.Sizeof(rtMapHeader{})), 0, 0))
	dst.keyKind = src.keyKind
	dst.valSize = src.valSize
	dst.length = src.length
	dst.cap = src.cap
	dst.used = src.used
	if src.cap <= 0 {
		dst.cap = 16
	}
	entrySz := int64(unsafe.Sizeof(rtMapEntry{}))
	dst.entries = rtAlloc(dst.cap*entrySz, 0, 0)
	if src.entries != nil && src.cap > 0 {
		vsz := src.valSize
		if vsz <= 0 {
			vsz = 8
		}
		for i := int64(0); i < src.cap; i++ {
			se := (*rtMapEntry)(unsafe.Add(src.entries, uintptr(i*entrySz)))
			de := (*rtMapEntry)(unsafe.Add(dst.entries, uintptr(i*entrySz)))
			*de = *se
			if se.state == 1 && se.valPtr != nil {
				nv := rtAlloc(vsz, 0, 0)
				rtMemmove(nv, se.valPtr, vsz, false)
				de.valPtr = nv
			}
		}
	}
	out := efaceWord{typ: ef.typ, data: unsafe.Pointer(dst)}
	return *(*any)(unsafe.Pointer(&out))
}
