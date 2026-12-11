package atomic

import (
	stdatomic "sync/atomic"
	"unsafe"
)

type valtype interface {
	~int | ~uint | ~uintptr | ~int32 | ~uint32 | ~int64 | ~uint64 | ~unsafe.Pointer
}

func Load[T valtype](ptr *T) T {
	var zero T
	switch unsafe.Sizeof(zero) {
	case 4:
		v := stdatomic.LoadUint32((*uint32)(unsafe.Pointer(ptr)))
		return *(*T)(unsafe.Pointer(&v))
	default:
		v := stdatomic.LoadUint64((*uint64)(unsafe.Pointer(ptr)))
		return *(*T)(unsafe.Pointer(&v))
	}
}

func Store[T valtype](ptr *T, v T) {
	switch unsafe.Sizeof(v) {
	case 4:
		stdatomic.StoreUint32((*uint32)(unsafe.Pointer(ptr)), *(*uint32)(unsafe.Pointer(&v)))
	default:
		stdatomic.StoreUint64((*uint64)(unsafe.Pointer(ptr)), *(*uint64)(unsafe.Pointer(&v)))
	}
}

func Exchange[T valtype](ptr *T, v T) T {
	switch unsafe.Sizeof(v) {
	case 4:
		old := stdatomic.SwapUint32((*uint32)(unsafe.Pointer(ptr)), *(*uint32)(unsafe.Pointer(&v)))
		return *(*T)(unsafe.Pointer(&old))
	default:
		old := stdatomic.SwapUint64((*uint64)(unsafe.Pointer(ptr)), *(*uint64)(unsafe.Pointer(&v)))
		return *(*T)(unsafe.Pointer(&old))
	}
}

func CompareAndExchange[T valtype](ptr *T, old, new T) (T, bool) {
	switch unsafe.Sizeof(old) {
	case 4:
		p := (*uint32)(unsafe.Pointer(ptr))
		o := *(*uint32)(unsafe.Pointer(&old))
		n := *(*uint32)(unsafe.Pointer(&new))
		if stdatomic.CompareAndSwapUint32(p, o, n) {
			return old, true
		}
		cur := stdatomic.LoadUint32(p)
		return *(*T)(unsafe.Pointer(&cur)), false
	default:
		p := (*uint64)(unsafe.Pointer(ptr))
		o := *(*uint64)(unsafe.Pointer(&old))
		n := *(*uint64)(unsafe.Pointer(&new))
		if stdatomic.CompareAndSwapUint64(p, o, n) {
			return old, true
		}
		cur := stdatomic.LoadUint64(p)
		return *(*T)(unsafe.Pointer(&cur)), false
	}
}

func Add[T valtype](ptr *T, v T) T {
	switch unsafe.Sizeof(v) {
	case 4:
		p := (*uint32)(unsafe.Pointer(ptr))
		delta := *(*uint32)(unsafe.Pointer(&v))
		nv := stdatomic.AddUint32(p, delta)
		old := nv - delta
		return *(*T)(unsafe.Pointer(&old))
	default:
		p := (*uint64)(unsafe.Pointer(ptr))
		delta := *(*uint64)(unsafe.Pointer(&v))
		nv := stdatomic.AddUint64(p, delta)
		old := nv - delta
		return *(*T)(unsafe.Pointer(&old))
	}
}

func Sub[T valtype](ptr *T, v T) T {
	switch unsafe.Sizeof(v) {
	case 4:
		p := (*uint32)(unsafe.Pointer(ptr))
		delta := *(*uint32)(unsafe.Pointer(&v))
		nv := stdatomic.AddUint32(p, ^delta+1)
		old := nv + delta
		return *(*T)(unsafe.Pointer(&old))
	default:
		p := (*uint64)(unsafe.Pointer(ptr))
		delta := *(*uint64)(unsafe.Pointer(&v))
		nv := stdatomic.AddUint64(p, ^delta+1)
		old := nv + delta
		return *(*T)(unsafe.Pointer(&old))
	}
}
