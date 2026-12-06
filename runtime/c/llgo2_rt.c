// Umbrella translation unit for single-TU builds of the llgo2 C runtime.
// Multi-TU parallel builds compile each subsystem .c independently with -include rt_core.h
// and archive them into libllgo2_rt.a for parallel cold builds and dead-stripping.
#define LLGO2_RT_SINGLE_TU 1
#include "rt_core.h"
#include "rt_core.c"
#include "rt_str_slice.c"
#include "rt_mprof.c"
#include "rt_alloc_gc.c"
#include "rt_coro_sched.c"
#include "rt_chan.c"
#include "rt_synctest.c"
#include "rt_iface.c"
#include "rt_panic.c"
#include "rt_panic_sjlj.c"
#include "rt_os_sig.c"
#include "rt_rtti_hash.c"
#include "rt_pcln.c"
#include "rt_unix_sig.c"
#include "rt_pprof_plugin.c"
#include "rt_netpoll.c"
#include "rt_reflectcall.c"
