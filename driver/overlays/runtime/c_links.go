//go:build llgo2

package runtime

import "unsafe"

// C runtime bridges implemented in runtime/c/llgo2_rt.c.

//llgo:nonblocking
//go:linkname gcCollect C.__llgo2_gc_collect
func gcCollect()

//llgo:nonblocking
//go:linkname rtGCBeforeFork C.__llgo2_gc_before_fork
func rtGCBeforeFork()

//llgo:nonblocking
//go:linkname rtGCAfterFork C.__llgo2_gc_after_fork
func rtGCAfterFork()

//llgo:nonblocking
//go:linkname rtGCAfterForkChild C.__llgo2_gc_after_fork_child
func rtGCAfterForkChild()

//go:linkname rtYield C.__llgo2_yield
func rtYield()

//llgo:nonblocking
//go:linkname rtNumCPU C.__llgo2_num_cpu
func rtNumCPU() int64

//llgo:nonblocking
//go:linkname rtAlloc C.__llgo2_alloc_gc
func rtAlloc(size, ptrdata int64, bitmap uint64) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtAllocGCTyped C.__llgo2_alloc_gc_typed
func rtAllocGCTyped(elemT unsafe.Pointer, n int64) unsafe.Pointer

//go:linkname rtMemmove llvm.memmove
func rtMemmove(dst, src unsafe.Pointer, size int64, isVolatile bool)

//go:linkname rtWBEnabled runtime.llgo2WBEnabled
func rtWBEnabled() bool

//llgo:nonblocking
//go:linkname rtWBRange C.__llgo2_gc_wb_range
func rtWBRange(base unsafe.Pointer, bytes int64)

func rtWBMemmove(dst, src unsafe.Pointer, size int64) {
	if size <= 0 || dst == nil || src == nil {
		return
	}
	if rtWBEnabled() && size >= 8 {
		rtWBRange(dst, size)
		rtMemmove(dst, src, size, false)
		rtWBRange(dst, size)
		return
	}
	rtMemmove(dst, src, size, false)
}

func rtWBMemclr(ptr unsafe.Pointer, size int64) {
	if size <= 0 || ptr == nil {
		return
	}
	if rtWBEnabled() && size >= 8 {
		rtWBRange(ptr, size)
	}
	rtMemset(ptr, 0, size, false)
}

//go:linkname rtGCPauseStats C.__llgo2_gc_pause_stats
func rtGCPauseStats(totalNs, maxNs, lastNs, ring256 *uint64)

//go:linkname rtMemset llvm.memset
func rtMemset(dst unsafe.Pointer, val byte, size int64, isVolatile bool)

func rtMemclr(ptr unsafe.Pointer, size int64) {
	if ptr != nil && size > 0 {
		rtMemset(ptr, 0, size, false)
	}
}

// Inline LLVM atomic IR instructions via internal/runtime/atomic.* (0 C call overhead).

//go:linkname rtAtomicLoadPtr internal/runtime/atomic.Loadp
func rtAtomicLoadPtr(addr *unsafe.Pointer) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtAtomicCASPtr C.__llgo2_atomic_cas_ptr
func rtAtomicCASPtr(addr *unsafe.Pointer, old, new unsafe.Pointer) bool

//llgo:nonblocking
//go:linkname rtAtomicStorePtr C.__llgo2_atomic_store_ptr
func rtAtomicStorePtr(addr *unsafe.Pointer, val unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtAtomicSwapPtr C.__llgo2_atomic_swap_ptr
func rtAtomicSwapPtr(addr *unsafe.Pointer, new unsafe.Pointer) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtMutexTryLock C.__llgo2_mutex_trylock
func rtMutexTryLock(state *int64) bool

//llgo:nonblocking
//go:linkname rtMutexUnlock C.__llgo2_mutex_unlock
func rtMutexUnlock(state *int64)

//llgo:nonblocking
//go:linkname rtTSanAcquire C.__llgo2_tsan_acquire
func rtTSanAcquire(addr unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtTSanRelease C.__llgo2_tsan_release
func rtTSanRelease(addr unsafe.Pointer)

//go:linkname rtAtomicLoadAcq32 internal/runtime/atomic.LoadAcq
func rtAtomicLoadAcq32(ptr *uint32) uint32

//go:linkname rtAtomicStoreRel32 internal/runtime/atomic.StoreRel
func rtAtomicStoreRel32(ptr *uint32, val uint32)

//go:linkname rtAtomicAdd32 internal/runtime/atomic.Xadd
func rtAtomicAdd32(ptr *uint32, delta int32) uint32

//go:linkname rtAtomicLoad64 internal/runtime/atomic.Load64
func rtAtomicLoad64(p *int64) int64

//go:linkname rtAtomicLoadAcq64 internal/runtime/atomic.LoadAcq64
func rtAtomicLoadAcq64(p *int64) int64

//go:linkname rtAtomicStore64 internal/runtime/atomic.Store64
func rtAtomicStore64(p *int64, v int64)

//go:linkname rtAtomicStoreRel64 internal/runtime/atomic.StoreRel64
func rtAtomicStoreRel64(p *int64, v int64)

//go:linkname rtAtomicCAS64 internal/runtime/atomic.Cas64
func rtAtomicCAS64(p *int64, old, new int64) bool

//go:linkname rtAtomicAdd64 internal/runtime/atomic.Xadd64
func rtAtomicAdd64(p *int64, delta int64) int64

//llgo:nonblocking
//go:linkname rtCurPID C.__llgo2_cur_pid
func rtCurPID() int64

//llgo:nonblocking
//go:linkname rtTimerSeq C.__llgo2_timer_seq
func rtTimerSeq() uint32

//llgo:nonblocking
//go:linkname rtTimerWake C.__llgo2_timer_wake
func rtTimerWake()

//go:linkname rtTimerWait C.__llgo2_timer_wait
func rtTimerWait(expectedSeq uint32, waitNs int64)

//go:linkname rtSetMemoryLimit C.__llgo2_set_memory_limit
func rtSetMemoryLimit(in int64) int64

//llgo:nonblocking
//go:linkname rtGCRegisterPoolCleanup C.__llgo2_gc_register_pool_cleanup
func rtGCRegisterPoolCleanup(fv unsafe.Pointer)

//go:linkname rtFreeOSMemory C.__llgo2_free_os_memory
func rtFreeOSMemory()

//go:linkname rtSemaAcquire C.__llgo2_sema_acquire
func rtSemaAcquire(addr *uint32)

//go:linkname rtSemaAcquireEx C.__llgo2_sema_acquire_ex
func rtSemaAcquireEx(addr *uint32, lifo bool)

//llgo:nonblocking
//go:linkname rtProcPin C.__llgo2_proc_pin
func rtProcPin() int

//llgo:nonblocking
//go:linkname rtProcUnpin C.__llgo2_proc_unpin
func rtProcUnpin()

//llgo:nonblocking
//go:linkname rtSemaRelease C.__llgo2_sema_release
func rtSemaRelease(addr *uint32)

//llgo:nonblocking
//go:linkname rtSemaReleaseEx C.__llgo2_sema_release_ex
func rtSemaReleaseEx(addr *uint32, handoff bool)

//llgo:nonblocking
//go:linkname rtProcyield C.__llgo2_procyield
func rtProcyield(cycles int32)

//llgo:nonblocking
//go:linkname rtCanSpin C.__llgo2_can_spin
func rtCanSpin(i int) bool

//go:linkname rtGosched C.__llgo2_gosched
func rtGosched()

//go:linkname rtGoexit C.__llgo2_goexit
func rtGoexit() int32

//go:noescape
//llgo:nonblocking
//go:linkname rtMemStats C.__llgo2_memstats
func rtMemStats(mallocs, frees, totalBytes *uint64)

//llgo:nonblocking
//go:linkname rtMemStatsMallocs C.__llgo2_memstats_mallocs
func rtMemStatsMallocs() uint64

//llgo:nonblocking
//go:linkname rtMemStatsFrees C.__llgo2_memstats_frees
func rtMemStatsFrees() uint64

//llgo:nonblocking
//go:linkname rtMemStatsBytes C.__llgo2_memstats_bytes
func rtMemStatsBytes() uint64

//go:linkname rtSchedEnsureBG C.__llgo2_sched_ensure_bg
func rtSchedEnsureBG()

//go:linkname rtSetGomaxprocs C.__llgo2_set_gomaxprocs
func rtSetGomaxprocs(n int64) int64

//llgo:nonblocking
//go:linkname rtNanotime C.__llgo2_nanotime
func rtNanotime() int64

//llgo:nonblocking
//go:linkname rtTLSRandState C.__llgo2_tls_rand_state
func rtTLSRandState() *uint64

//go:linkname rtDarwinSyscallN C.__llgo2_darwin_syscalln
func rtDarwinSyscallN(fn uintptr, args *uintptr, n int64, outR1, outR2 *uintptr) uintptr

//llgo:nonblocking
//go:linkname rtDarwinRawSyscallN C.__llgo2_darwin_rawsyscalln
func rtDarwinRawSyscallN(fn uintptr, args *uintptr, n int64, outR1, outR2 *uintptr) uintptr

//llgo:nonblocking
//go:linkname rtRealtimeNow C.__llgo2_realtime_now
func rtRealtimeNow(sec *int64, nsec *int32, mono *int64)

//go:linkname rtSleepNs C.__llgo2_sleep_ns
func rtSleepNs(ns int64)

//llgo:nonblocking
//go:linkname rtSleepParkBegin C.__llgo2_sleep_park_begin
func rtSleepParkBegin() unsafe.Pointer

//llgo:nonblocking
//go:linkname rtSleepParkCommit C.__llgo2_sleep_park_commit
func rtSleepParkCommit(coro unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtSleepWakeCoro C.__llgo2_sleep_wake_coro
func rtSleepWakeCoro(coro unsafe.Pointer)

//go:linkname rtArgCount C.__llgo2_arg_count
func rtArgCount() int64

//go:linkname rtArgPtr C.__llgo2_arg_ptr
func rtArgPtr(idx int64, outLen *int64) *byte

//go:linkname rtEnvCount C.__llgo2_env_count
func rtEnvCount() int64

//go:linkname rtEnvPtr C.__llgo2_env_ptr
func rtEnvPtr(idx int64, outLen *int64) *byte

//go:linkname rtSetenv C.__llgo2_setenv
func rtSetenv(k *byte, klen int64, v *byte, vlen int64)

//go:linkname rtUnsetenv C.__llgo2_unsetenv
func rtUnsetenv(k *byte, klen int64)

//go:linkname rtExit C.__llgo2_exit
func rtExit(code int32)

//llgo:nonblocking
//go:linkname rtGetpagesize C.__llgo2_getpagesize
func rtGetpagesize() int64

//go:linkname rtExecutablePath C.__llgo2_executable_path
func rtExecutablePath(buf *byte, cap int64) int64

//go:linkname rtFcntl C.__llgo2_fcntl
func rtFcntl(fd, cmd, arg int32, outErr *int32) int32

//llgo:nonblocking
//go:linkname rtCStrLen C.__llgo2_cstr_len
func rtCStrLen(p *byte) int64

//go:linkname rtReflectAddOff C.__llgo2_reflect_add_off
func rtReflectAddOff(p unsafe.Pointer) int32

//go:linkname rtReflectResolveOff C.__llgo2_reflect_resolve_off
func rtReflectResolveOff(base unsafe.Pointer, off int32) unsafe.Pointer

//go:linkname rtReflectcall C.__llgo2_reflectcall
func rtReflectcall(stackArgsType, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs unsafe.Pointer)

//go:linkname rtCoroNoSuspendEnter C.__llgo2_coro_nosuspend_enter
//llgo:nonblocking
func rtCoroNoSuspendEnter()

//go:linkname rtCoroNoSuspendExit C.__llgo2_coro_nosuspend_exit
//llgo:nonblocking
func rtCoroNoSuspendExit()

//llgo:nonblocking
//go:linkname rtSchedDone C.__llgo2_sched_done
func rtSchedDone() int32

//llgo:nonblocking
//go:linkname rtNumGoroutine C.__llgo2_num_goroutine
func rtNumGoroutine() int64

//go:linkname rtNetpollOpen C.__llgo2_netpoll_open
func rtNetpollOpen(fd int32) unsafe.Pointer

//go:linkname rtNetpollOpenEx C.__llgo2_netpoll_open_ex
func rtNetpollOpenEx(fd uintptr, outErr *int32) unsafe.Pointer

//go:linkname rtNetpollWaitCanceled C.__llgo2_netpoll_wait_canceled
func rtNetpollWaitCanceled(ctx unsafe.Pointer, mode int32)

//go:linkname rtNetpollClose C.__llgo2_netpoll_close
func rtNetpollClose(ctx unsafe.Pointer)

//go:linkname rtNetpollReset C.__llgo2_netpoll_reset
func rtNetpollReset(ctx unsafe.Pointer, mode int32) int32

//llgo:nonblocking
//go:linkname rtNetpollRetain C.__llgo2_netpoll_retain
func rtNetpollRetain(ctx unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtNetpollRelease C.__llgo2_netpoll_release
func rtNetpollRelease(ctx unsafe.Pointer)

//go:linkname rtNetpollSetDeadline C.__llgo2_netpoll_set_deadline
func rtNetpollSetDeadline(ctx unsafe.Pointer, d int64, mode int32)

//llgo:nonblocking
//go:linkname rtNetpollWakeDeadline C.__llgo2_netpoll_wake_deadline
func rtNetpollWakeDeadline(ctx unsafe.Pointer, mode int32)

//go:linkname rtNetpollUnblock C.__llgo2_netpoll_unblock
func rtNetpollUnblock(ctx unsafe.Pointer)

//go:linkname rtNetpollWait C.__llgo2_netpoll_wait
func rtNetpollWait(ctx unsafe.Pointer, mode int32) int

//llgo:nonblocking
//go:linkname rtNotifyAdd C.__llgo2_notify_add
func rtNotifyAdd(l unsafe.Pointer) uint32

//go:linkname rtNotifyWait C.__llgo2_notify_wait
func rtNotifyWait(l unsafe.Pointer, t uint32)

//llgo:nonblocking
//go:linkname rtNotifyAll C.__llgo2_notify_all
func rtNotifyAll(l unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtNotifyOne C.__llgo2_notify_one
func rtNotifyOne(l unsafe.Pointer)

//go:linkname rtSetFinalizer C.__llgo2_set_finalizer
func rtSetFinalizer(obj, fv unsafe.Pointer)

//go:linkname rtAddCleanup C.__llgo2_add_cleanup
func rtAddCleanup(obj, fv unsafe.Pointer) uint64

//go:linkname rtStopCleanup C.__llgo2_stop_cleanup
func rtStopCleanup(id uint64)

//go:linkname rtWeakRegister C.__llgo2_weak_register
func rtWeakRegister(p unsafe.Pointer) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtWeakLoad C.__llgo2_weak_load
func rtWeakLoad(u unsafe.Pointer) unsafe.Pointer

//go:linkname rtBacktrace C.__llgo2_backtrace
func rtBacktrace(buf *uintptr, cap int64) int64

//go:linkname rtDladdrName C.__llgo2_dladdr_name
func rtDladdrName(pc uintptr, out *byte, cap int64, entryOut *uintptr) int64

//go:linkname rtPCFileLine C.__llgo2_pc_file_line
func rtPCFileLine(pc uintptr, fileOut *byte, fileCap int64, lineOut *int64, entryOut *uintptr) int64

//go:linkname rtPCInlCount C.__llgo2_pc_inl_count
func rtPCInlCount(pc uintptr) int64

//go:linkname rtPCInlFrame C.__llgo2_pc_inl_frame
func rtPCInlFrame(pc uintptr, idx int64, funcOut *byte, funcCap int64, funcLenOut *int64, fileOut *byte, fileCap int64, lineOut *int64) int64

//go:linkname rtCurGoroutineInfo C.__llgo2_cur_goroutine_info
func rtCurGoroutineInfo(outGID *uint64, outCreatorGID *uint64, outCreatorPCs *uintptr)

//go:linkname rtStackAllCapture C.__llgo2_stack_all_capture
func rtStackAllCapture(out *uintptr, cap int64) int64

//go:linkname rtSigEnable C.__llgo2_sig_enable
func rtSigEnable(sig uint32)

//go:linkname rtGetAuxv C.__llgo2_get_auxv
func rtGetAuxv(out *uintptr, cap int64) int64

//go:linkname rtSigDisable C.__llgo2_sig_disable
func rtSigDisable(sig uint32)

//go:linkname rtSigIgnore C.__llgo2_sig_ignore
func rtSigIgnore(sig uint32)

//go:linkname rtSigIgnored C.__llgo2_sig_ignored
func rtSigIgnored(sig uint32) int32

//llgo:nonblocking
//go:linkname rtSigTryRecv C.__llgo2_sig_try_recv
func rtSigTryRecv() uint32

//llgo:nonblocking
//go:linkname rtSigPollDesc C.__llgo2_sig_poll_desc
func rtSigPollDesc() unsafe.Pointer

//go:linkname rtSigWait C.__llgo2_sig_wait
func rtSigWait()

//go:linkname rtSigIdlePush C.__llgo2_sig_idle_push
func rtSigIdlePush() int64

//llgo:nonblocking
//go:linkname rtSigIdleReached C.__llgo2_sig_idle_reached
func rtSigIdleReached(gen int64) int32

//go:linkname rtSigIdleWait C.__llgo2_sig_idle_wait
func rtSigIdleWait(gen int64)

//llgo:nonblocking
//go:linkname rtChanMake C.__llgo2_chan_make
func rtChanMake(elemSize, cap, elemHasPtr int64) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtChanLen C.__llgo2_chan_len
func rtChanLen(ch unsafe.Pointer) int64

//llgo:nonblocking
//go:linkname rtChanCap C.__llgo2_chan_cap
func rtChanCap(ch unsafe.Pointer) int64

//llgo:nonblocking
//go:linkname rtChanClose C.__llgo2_chan_close
func rtChanClose(ch unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtChanTrySendNB C.__llgo2_chan_try_send_nb
func rtChanTrySendNB(ch, val unsafe.Pointer) bool

//llgo:nonblocking
//go:linkname rtChanTryRecvNB C.__llgo2_chan_try_recv_nb
func rtChanTryRecvNB(ch, val unsafe.Pointer, ok *bool) bool

//llgo:nonblocking
//go:linkname rtChanTryRecvPoll C.__llgo2_chan_try_recv_poll
func rtChanTryRecvPoll(ch, val unsafe.Pointer, ok *bool) bool

//go:linkname rtPprofSetCPURate C.__llgo2_pprof_set_cpu_rate
func rtPprofSetCPURate(hz int64)

//go:linkname rtPprofReadCPU C.__llgo2_pprof_read_cpu
func rtPprofReadCPU(outData *uint64, cap int64, outNRecs *int64, outEOF *int32) int64

//llgo:nonblocking
//go:linkname rtPprofSetLabel C.__llgo2_pprof_set_label
func rtPprofSetLabel(p unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtPprofGetLabel C.__llgo2_pprof_get_label
func rtPprofGetLabel() unsafe.Pointer

//go:linkname rtPprofGoroutines C.__llgo2_pprof_goroutines
func rtPprofGoroutines(outPCs *uintptr, outDepths *int64, outLabels *unsafe.Pointer, maxG, maxFrames int64) int64

//go:linkname rtPprofSetBlockRate C.__llgo2_pprof_set_block_rate
func rtPprofSetBlockRate(rate int64)

//go:linkname rtPprofSetMutexFraction C.__llgo2_pprof_set_mutex_fraction
func rtPprofSetMutexFraction(rate int32) int32

//go:linkname rtPprofDrainEvents C.__llgo2_pprof_drain_events
func rtPprofDrainEvents(kind int32, outCounts, outCycles *int64, outPCs *uintptr, outDepths *int64, maxRecs, maxFrames int64) int64

//go:linkname rtPprofThreadCreatesCount C.__llgo2_pprof_thread_creates_count
func rtPprofThreadCreatesCount() int64

//go:linkname rtSetCgoTraceback C.__llgo2_set_cgo_traceback
func rtSetCgoTraceback(version int32, traceback, context, symbolizer unsafe.Pointer)

//go:linkname rtDlopen C.__llgo2_dlopen
func rtDlopen(path *byte, pathLen int64, errBuf *byte, errCap int64, outErrLen *int64) unsafe.Pointer

//go:linkname rtDlsym C.__llgo2_dlsym
func rtDlsym(h unsafe.Pointer, name *byte, nameLen int64, errBuf *byte, errCap int64, outErrLen *int64) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtSetPanicOnFault C.__llgo2_set_panic_on_fault
func rtSetPanicOnFault(v int32) int32

//go:linkname rtCleanupRunNext C.__llgo2_cleanup_run_next
func rtCleanupRunNext()

//go:linkname rtCleanupWaitEmpty C.__llgo2_cleanup_wait_empty
func rtCleanupWaitEmpty()

//go:linkname rtCallFV0 C.__llgo2_call_fv0
func rtCallFV0(fv unsafe.Pointer)

//llgo:nonblocking
//go:linkname rtGCCycles C.__llgo2_gc_cycles
func rtGCCycles() int64

//go:linkname rtRaiseSigpipe C.__llgo2_raise_sigpipe
func rtRaiseSigpipe()

//go:linkname rtTypelinksCount C.__llgo2_typelinks_count
func rtTypelinksCount() int64

//go:linkname rtTypelinksGet C.__llgo2_typelinks_get
func rtTypelinksGet(idx int64) unsafe.Pointer

//go:linkname rtRttiMaterialize C.__llgo2_rtti_materialize
func rtRttiMaterialize()

//go:linkname rtSetGCPercent C.__llgo2_set_gc_percent
func rtSetGCPercent(in int32) int32

//llgo:nonblocking
//go:linkname rtMemStatsLiveBytes C.__llgo2_memstats_live_bytes
func rtMemStatsLiveBytes() uint64

//llgo:nonblocking
//go:linkname rtMemStatsHeapSys C.__llgo2_memstats_heap_sys
func rtMemStatsHeapSys() uint64

//go:linkname rtSetFinalizerEx C.__llgo2_set_finalizer_ex
func rtSetFinalizerEx(obj, fv, ifaceTab unsafe.Pointer, retSize int64)

//go:linkname rtMprofSetRatePtr C.__llgo2_mprof_set_rate_ptr
func rtMprofSetRatePtr(ptr unsafe.Pointer)

//go:linkname rtMprofRead C.__llgo2_mprof_read
func rtMprofRead(out unsafe.Pointer, cap int64, inuseZero bool) int64

//llgo:nonblocking
//go:linkname rtGCIsHeapPtr C.__llgo2_gc_is_heap_ptr
func rtGCIsHeapPtr(p unsafe.Pointer) bool

//go:linkname rtSemaAcquireDurable C.__llgo2_sema_acquire_durable
func rtSemaAcquireDurable(addr *uint32)

//llgo:nonblocking
//go:linkname rtSynctestCurBubble C.__llgo2_synctest_cur_bubble
func rtSynctestCurBubble() unsafe.Pointer

//llgo:nonblocking
//go:linkname rtSynctestSetBubble C.__llgo2_synctest_set_bubble
func rtSynctestSetBubble(b unsafe.Pointer) unsafe.Pointer

//llgo:nonblocking
//go:linkname rtCoroSetSpawnSystem C.__llgo2_coro_set_spawn_system
func rtCoroSetSpawnSystem(v int32) int32

//llgo:nonblocking
//go:linkname rtSynctestActiveAdd C.__llgo2_synctest_active_add
func rtSynctestActiveAdd(delta int32)

//go:linkname rtFastLockU32 C.__llgo2_fast_lock_u32
func rtFastLockU32(mu *uint32)

//llgo:nonblocking
//go:linkname rtFastUnlockU32 C.__llgo2_fast_unlock_u32
func rtFastUnlockU32(mu *uint32)

//go:linkname rtFutexWaitSys C.__llgo2_futex_wait_sys
func rtFutexWaitSys(addr *uint32, expected uint32)

//llgo:nonblocking
//go:linkname rtFutexWakeN C.__llgo2_futex_wake_n
func rtFutexWakeN(addr *uint32, n int32)

//llgo:nonblocking
//go:linkname rtEnterSyscall C.__llgo2_entersyscall
func rtEnterSyscall()

//llgo:nonblocking
//go:linkname rtExitSyscall C.__llgo2_exitsyscall
func rtExitSyscall()

//go:linkname rtLinuxSyscall6 C.__llgo2_linux_syscall6
func rtLinuxSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr, errOut *uintptr) uintptr

//llgo:nonblocking
//go:linkname rtLinuxRawSyscall6 C.__llgo2_linux_rawsyscall6
func rtLinuxRawSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr, errOut *uintptr) uintptr

//llgo:nonblocking
//go:linkname rtLinuxRawVforkSyscall C.__llgo2_linux_raw_vfork_syscall
func rtLinuxRawVforkSyscall(trap, a1, a2, a3 uintptr, errOut *uintptr) uintptr

//go:linkname rtWinSyscallN C.__llgo2_win_syscalln
func rtWinSyscallN(fn uintptr, args *uintptr, n int64, outR1, outR2 *uintptr) uintptr

//go:linkname rtWinQPC C.__llgo2_win_qpc
func rtWinQPC() int64

//go:linkname rtWinQPF C.__llgo2_win_qpf
func rtWinQPF() int64

//go:linkname rtWinIsProcFeature C.__llgo2_win_is_proc_feature
func rtWinIsProcFeature(feature uint32) int32

//go:linkname rtWinGetSystemDir C.__llgo2_win_get_system_dir
func rtWinGetSystemDir(buf *byte, cap int64) int64
