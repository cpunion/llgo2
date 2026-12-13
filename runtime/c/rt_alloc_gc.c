// Umbrella translation unit for the native concurrent tri-color GC.
// Keeping these four modules in one hot TU preserves static linkage and
// cross-function inlining on allocation, write-barrier, and mark hot paths.
#include "gc_alloc.c"
#include "gc_mark_sweep.c"
#include "gc_fin_weak.c"
#include "gc_stw.c"
