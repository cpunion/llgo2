// Umbrella translation unit for single-TU builds of the llgo2 C runtime.
// Multi-TU parallel builds compile each subsystem .c independently with -include rt_core.h
// and archive them into libllgo2_rt.a for parallel cold builds and dead-stripping.
#define LLGO2_RT_SINGLE_TU 1
#include "rt_core.h"
#include "rt_core.c"
#include "rt_str_slice.c"
#include "rt_map.c"
#include "rt_alloc_gc.c"
#include "rt_coro_chan.c"
#include "rt_iface_panic.c"
#include "rt_os_sig.c"
#include "rt_rtti_hash.c"
#include "rt_sig_pcln.c"
#include "rt_netpoll.c"
#include "rt_reflectcall.c"
