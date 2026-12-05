// Umbrella translation unit for the llgo2 C runtime.
// Modularized by subsystem for maintainability while preserving single-TU
// cross-helper inlining and fast compilation.
#include "rt_core.h"
#include "rt_str_slice.c"
#include "rt_map.c"
#include "rt_alloc_gc.c"
#include "rt_coro_chan.c"
#include "rt_iface_panic.c"
#include "rt_os_sig.c"
#include "rt_netpoll.c"
#include "rt_reflectcall.c"
