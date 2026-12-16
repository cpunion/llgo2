package kova

import (
	"fmt"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// targetProps caches target properties derived from target.ComputeInfo.
type targetProps struct {
	info            target.Info
	kovaTarget      string
	ptrSize         int64
	wordSize        int64
	i64Align        int64
	wordTy          uint16
	ptrIntTy        uint16
	isMachO         bool
	isELF           bool
	isCOFF          bool
	isWindows       bool
	isDarwin        bool
	isAArch64       bool
	isX86_64        bool
	isWasm          bool
	isEmbedded      bool
	useDwarfEH      bool
	useSwiftSelf    bool
	usePreserveMost bool
	isNativeGoGC    bool
	maxRetGPR       int
	maxRetFPR       int
}

func kovaTargetString(spec *target.Spec) (string, error) {
	if spec == nil {
		return "aarch64-macos", nil
	}
	switch spec.GOARCH {
	case "arm64":
		switch spec.GOOS {
		case "darwin":
			return "aarch64-macos", nil
		case "linux":
			return "aarch64-linux", nil
		case "windows":
			return "aarch64-windows", nil
		default:
			return "aarch64-linux", nil
		}
	case "amd64":
		switch spec.GOOS {
		case "darwin":
			return "x86_64-macos", nil
		case "linux":
			return "x86_64-linux", nil
		case "windows":
			return "x86_64-windows", nil
		default:
			return "x86_64-linux", nil
		}
	case "riscv64":
		return "riscv64-linux", nil
	case "riscv32":
		return "riscv32", nil
	case "wasm":
		return "wasm32", nil
	default:
		return "", fmt.Errorf("kova: unsupported target %s/%s (%s)", spec.GOOS, spec.GOARCH, spec.Triple)
	}
}

func computeTargetProps(spec *target.Spec) (targetProps, error) {
	kt, err := kovaTargetString(spec)
	if err != nil {
		return targetProps{}, err
	}
	info := target.ComputeInfo(spec)
	wordTy := TyI64
	if info.WordSize == 4 {
		wordTy = TyI32
	}
	ptrIntTy := TyI64
	if info.PtrSize == 4 {
		ptrIntTy = TyI32
	}
	maxRetGPR := 8
	maxRetFPR := 4
	if info.IsX86_64() {
		if info.IsWindows() {
			maxRetGPR = 1
			maxRetFPR = 1
		} else {
			maxRetGPR = 2
			maxRetFPR = 2
		}
	} else if !info.IsAArch64() {
		maxRetGPR = 2
		maxRetFPR = 2
	}
	return targetProps{
		info:            info,
		kovaTarget:      kt,
		ptrSize:         info.PtrSize,
		wordSize:        info.WordSize,
		i64Align:        info.I64Align,
		wordTy:          wordTy,
		ptrIntTy:        ptrIntTy,
		isMachO:         info.IsMachO(),
		isELF:           info.IsELF(),
		isCOFF:          info.IsWindows(),
		isWindows:       info.IsWindows(),
		isDarwin:        info.IsDarwin(),
		isAArch64:       info.IsAArch64(),
		isX86_64:        info.IsX86_64(),
		isWasm:          info.IsWasm(),
		isEmbedded:      info.IsEmbedded(),
		useDwarfEH:      info.UseDwarfEH(),
		useSwiftSelf:    info.UseSwiftSelf(),
		usePreserveMost: info.UsePreserveMostCC(),
		isNativeGoGC:    info.IsNativeGoGC(),
		maxRetGPR:       maxRetGPR,
		maxRetFPR:       maxRetFPR,
	}, nil
}

// flatLeaf represents one scalar KIR leaf inside an aggregate Go type at its
// exact byte offset from the start of the aggregate.
type flatLeaf struct {
	Offset int64
	Ty     uint16
}

// flatFieldRange maps a top-level field index of a struct/tuple/array/string/slice/iface/complex
// to its slice [Start, Start+Count) inside the parent type's flatLeaf slice.
type flatFieldRange struct {
	Start int
	Count int
}

// typeFlatInfo caches the physical layout and flat scalar decomposition of one hir.TypeID.
type typeFlatInfo struct {
	Size       int64
	Align      int64
	IsAgg      bool
	Leaves     []flatLeaf       // Flattened scalar fields in memory order; empty for zero-sized types
	FieldRange []flatFieldRange // Indexed by immediate field index (for OpFieldExtract / OpExtractTuple / OpPackTuple)
	FieldOff   []int64          // Byte offset of immediate field i (for OpFieldAddr)
}

func alignUp64(v, a int64) int64 {
	if a <= 1 {
		return v
	}
	return (v + a - 1) &^ (a - 1)
}

func computeTypeFlatTable(types []hir.TypeDesc, typeGC []backend.TypeGCInfo, tp targetProps) []typeFlatInfo {
	phys := backend.ComputePhysLayouts(types, typeGC, tp.info)
	n := len(types)
	out := make([]typeFlatInfo, n)
	computed := make([]bool, n)

	var compute func(tid hir.TypeID) typeFlatInfo
	compute = func(tid hir.TypeID) typeFlatInfo {
		if tid == 0 || int(tid) >= n {
			return typeFlatInfo{Size: 0, Align: 1}
		}
		if computed[tid] {
			return out[tid]
		}
		computed[tid] = true
		p := phys[tid]
		td := &types[tid]
		fi := typeFlatInfo{Size: p.Size, Align: p.Align}
		switch td.Kind {
		case hir.TypeVoid:
			// empty
		case hir.TypeBool:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyI1}}
		case hir.TypeInt8, hir.TypeUint8:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyI8}}
		case hir.TypeInt16, hir.TypeUint16:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyI16}}
		case hir.TypeInt32, hir.TypeUint32:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyI32}}
		case hir.TypeInt64, hir.TypeUint64:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyI64}}
		case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: tp.wordTy}}
		case hir.TypeFloat32:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyF32}}
		case hir.TypeFloat64:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyF64}}
		case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			fi.Leaves = []flatLeaf{{Offset: 0, Ty: TyPtrAs0}}
		case hir.TypeString:
			fi.IsAgg = true
			wa := tp.wordSize
			if tp.wordSize == 8 {
				wa = tp.i64Align
			}
			lenOff := alignUp64(tp.ptrSize, wa)
			fi.Leaves = []flatLeaf{
				{Offset: 0, Ty: TyPtrAs0},
				{Offset: lenOff, Ty: tp.wordTy},
			}
			fi.FieldRange = []flatFieldRange{{0, 1}, {1, 1}}
			fi.FieldOff = []int64{0, lenOff}
		case hir.TypeSlice:
			fi.IsAgg = true
			wa := tp.wordSize
			if tp.wordSize == 8 {
				wa = tp.i64Align
			}
			lenOff := alignUp64(tp.ptrSize, wa)
			capOff := alignUp64(lenOff+tp.wordSize, wa)
			fi.Leaves = []flatLeaf{
				{Offset: 0, Ty: TyPtrAs0},
				{Offset: lenOff, Ty: tp.wordTy},
				{Offset: capOff, Ty: tp.wordTy},
			}
			fi.FieldRange = []flatFieldRange{{0, 1}, {1, 1}, {2, 1}}
			fi.FieldOff = []int64{0, lenOff, capOff}
		case hir.TypeInterface:
			fi.IsAgg = true
			fi.Leaves = []flatLeaf{
				{Offset: 0, Ty: TyPtrAs0},
				{Offset: tp.ptrSize, Ty: TyPtrAs0},
			}
			fi.FieldRange = []flatFieldRange{{0, 1}, {1, 1}}
			fi.FieldOff = []int64{0, tp.ptrSize}
		case hir.TypeComplex64:
			fi.IsAgg = true
			fi.Leaves = []flatLeaf{
				{Offset: 0, Ty: TyF32},
				{Offset: 4, Ty: TyF32},
			}
			fi.FieldRange = []flatFieldRange{{0, 1}, {1, 1}}
			fi.FieldOff = []int64{0, 4}
		case hir.TypeComplex128:
			fi.IsAgg = true
			fi.Leaves = []flatLeaf{
				{Offset: 0, Ty: TyF64},
				{Offset: 8, Ty: TyF64},
			}
			fi.FieldRange = []flatFieldRange{{0, 1}, {1, 1}}
			fi.FieldOff = []int64{0, 8}
		case hir.TypeStruct, hir.TypeTuple:
			fi.IsAgg = true
			fi.FieldRange = make([]flatFieldRange, len(td.Fields))
			fi.FieldOff = make([]int64, len(td.Fields))
			var off int64
			for idx, f := range td.Fields {
				sub := compute(f.Type)
				off = alignUp64(off, sub.Align)
				fi.FieldOff[idx] = off
				start := len(fi.Leaves)
				for _, lf := range sub.Leaves {
					fi.Leaves = append(fi.Leaves, flatLeaf{
						Offset: off + lf.Offset,
						Ty:     lf.Ty,
					})
				}
				fi.FieldRange[idx] = flatFieldRange{Start: start, Count: len(sub.Leaves)}
				off += sub.Size
			}
		case hir.TypeArray:
			fi.IsAgg = true
			sub := compute(td.Elem)
			if td.Len > 0 && sub.Size > 0 && len(sub.Leaves) > 0 && td.Len*int64(len(sub.Leaves)) <= 512 {
				fi.FieldRange = make([]flatFieldRange, td.Len)
				fi.FieldOff = make([]int64, td.Len)
				for idx := int64(0); idx < td.Len; idx++ {
					elemOff := idx * sub.Size
					fi.FieldOff[idx] = elemOff
					start := len(fi.Leaves)
					for _, lf := range sub.Leaves {
						fi.Leaves = append(fi.Leaves, flatLeaf{
							Offset: elemOff + lf.Offset,
							Ty:     lf.Ty,
						})
					}
					fi.FieldRange[idx] = flatFieldRange{Start: start, Count: len(sub.Leaves)}
				}
			}
		}
		out[tid] = fi
		return fi
	}

	for i := 1; i < n; i++ {
		compute(hir.TypeID(i))
	}
	return out
}

// paramSlotDesc maps one logical MIR parameter (index k) to its physical KIR parameter slice.
type paramSlotDesc struct {
	KirStart int      // First KIR param index in KirFunc.ParamTys
	KirCount int      // Number of KIR scalar params (0 for zero-sized; 1 for scalar/indirect; len(leaves) for flattened agg)
	Indirect bool     // True when Go aggregate > 256B is passed via hidden ptr
	Tid      hir.TypeID
	Leaves   []flatLeaf
}

// funcProto describes the lowered KIR calling convention and flattened signature of a function.
type funcProto struct {
	Sym             string
	CC              uint32
	SymFlags        uint32
	KirFuncIdx      int      // Index into KirModule.Funcs
	KirParamTys     []uint16
	KirParamAttrs   []uint32
	KirRetTys       []uint16
	KirRetAttrs     []uint32
	FixedParamCount int32
	Variadic        bool
	NoUnwind        bool
	ReturnsTwice    bool
	HasClosureEnv   bool

	// Go-level mapping:
	GoSRet       bool            // True when multi-return / large agg uses leading hidden ptr param 0
	CSRet        bool            // True when C ABI sret is already MIR param 0
	OrigRetTids  []hir.TypeID    // Logical return TypeIDs
	RetLeaves    []flatLeaf      // Flattened scalar return layout (offsets inside sret slot when GoSRet)
	RetSize      int64           // Total byte size of logical return tuple
	RetAlign     int64           // Alignment of logical return tuple
	RetFieldOff  []int64         // Byte offset of each logical result i inside RetLeaves / sret
	RetFieldRng  []flatFieldRange
	Params       []paramSlotDesc // Indexed by MIR param index (excluding GoSRet)
}

type runtimeSigSpec struct {
	sig          string
	preserveAll  bool
	preserveMost bool
	returnsTwice bool
	noUnwind     bool
}

// Runtime function signatures matching backend/tier0/tier0.go and backend/llvm/cshim_types.cpp.
var runtimeSigTable = map[string]runtimeSigSpec{
	"__llgo2_rt_init":                           {sig: "v"},
	"__llgo2_rt_init_args":                      {sig: "vip"},
	"__llgo2_rt_exit_main":                      {sig: "v"},
	"__llgo2_exit_fast":                         {sig: "vi"},
	"__llgo2_enter_c":                           {sig: "v"},
	"__llgo2_exit_c":                            {sig: "v"},
	"__llgo2_exitsyscall_slow":                  {sig: "vp", noUnwind: true},
	"__llgo2_yield":                             {sig: "v", noUnwind: true},
	"__llgo2_gc_safepoint":                      {sig: "v", preserveMost: true, noUnwind: true},
	"__llgo2_gc_collect":                        {sig: "v"},
	"__llgo2_tls_ptr":                           {sig: "p", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push":                           {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push1":                          {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push2":                          {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push3":                          {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push4":                          {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_r1":                        {sig: "ppqpq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_kr":                        {sig: "ppq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_nz":                        {sig: "ppq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_nz_r1":                     {sig: "ppqpq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_pop":                            {sig: "vp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_top":                            {sig: "p", preserveAll: true, noUnwind: true},
	"__llgo2_gc_set_top":                        {sig: "vp", preserveAll: true, noUnwind: true},
	"__llgo2_proc_pin":                          {sig: "q", noUnwind: true},
	"__llgo2_proc_unpin":                        {sig: "v", noUnwind: true},
	"__llgo2_run_init_susp":                     {sig: "v"},
	"__llgo2_sched_run":                         {sig: "v"},
	"__llgo2_sched_begin_main":                  {sig: "v"},
	"__llgo2_coro_get_susp":                     {sig: "p", noUnwind: true},
	"__llgo2_coro_set_susp":                     {sig: "vp", noUnwind: true},
	"__llgo2_coro_alloc_frame":                  {sig: "pqqqp", noUnwind: true},
	"__llgo2_coro_init_hdr":                     {sig: "vpp", noUnwind: true},
	"__llgo2_coro_save_frame":                   {sig: "vppqq", noUnwind: true},
	"__llgo2_coro_copy_payload":                 {sig: "vppq", noUnwind: true},
	"__llgo2_coro_scrub":                        {sig: "vpq", noUnwind: true},
	"__llgo2_coro_set_susp_wb":                  {sig: "vpq", noUnwind: true},
	"__llgo2_coro_resume_child":                 {sig: "ipp"},
	"__llgo2_coro_requeue_self":                 {sig: "v"},
	"__llgo2_coro_select_park":                  {sig: "v"},
	"__llgo2_coro_select_park_blocking":         {sig: "v"},
	"__llgo2_coro_select_resume":                {sig: "ipppqq"},
	"__llgo2_coro_spawn":                        {sig: "vpp"},
	"__llgo2_coro_run_sync":                     {sig: "vpp"},
	"__llgo2_coro_nosuspend_enter":              {sig: "v", noUnwind: true},
	"__llgo2_coro_nosuspend_exit":               {sig: "v", noUnwind: true},
	"__llgo2_dstack_push_slow":                  {sig: "ppqq", noUnwind: true},
	"__llgo2_dstack_pop_slow":                   {sig: "vpp", noUnwind: true},
	"__llgo2_dstack_unwind_to":                  {sig: "vp", noUnwind: true},
	"__llgo2_g_spawn":                           {sig: "vpp"},
	"__llgo2_sleep_park_begin":                  {sig: "p", noUnwind: true},
	"__llgo2_sleep_park_commit":                 {sig: "vp", noUnwind: true},
	"__llgo2_sleep_wake_coro":                   {sig: "vp", noUnwind: true},
	"__llgo2_netpoll_wake_deadline":             {sig: "vpi", noUnwind: true},
	"__llgo2_alloc":                             {sig: "pq", noUnwind: true},
	"__llgo2_alloc_gc":                          {sig: "pqqq", noUnwind: true},
	"__llgo2_alloc_tlab_slow":                   {sig: "pqqq", noUnwind: true},
	"__llgo2_alloc_gc_ext":                      {sig: "pqqp", noUnwind: true},
	"__llgo2_alloc_gc_typed":                    {sig: "ppq", noUnwind: true},
	"__llgo2_gc_wb_ptr":                         {sig: "vpp", preserveMost: true, noUnwind: true},
	"__llgo2_gc_wb_ptr_tls":                     {sig: "vppp", preserveMost: true, noUnwind: true},
	"__llgo2_gc_wb_range":                       {sig: "vpq", preserveMost: true, noUnwind: true},
	"__llgo2_gc_register_global":                {sig: "vpqq"},
	"__llgo2_gc_register_globals_ptr_batch":     {sig: "vpq"},
	"__llgo2_gc_register_globals_batch":         {sig: "vpq"},
	"__llgo2_gc_register_globals_ptr_batch_rel": {sig: "vpq"},
	"__llgo2_gc_register_globals_batch_rel":     {sig: "vpq"},
	"__llgo2_rtype_set_methods":                 {sig: "vppq"},
	"__llgo2_rtype_set_methods_batch":           {sig: "vppq"},
	"__llgo2_rtype_set_methods_batch_rel":       {sig: "vppq"},
	"__llgo2_rtype_set_ptr":                     {sig: "vpp"},
	"__llgo2_rtype_set_type_off":                {sig: "vpp"},
	"__llgo2_rtype_set_ptr_batch":               {sig: "vpq"},
	"__llgo2_rtype_set_type_off_batch":          {sig: "vpq"},
	"__llgo2_typelinks_add_batch":               {sig: "vpq"},
	"__llgo2_rtype_set_ptr_batch_rel":           {sig: "vpq"},
	"__llgo2_rtype_set_type_off_batch_rel":      {sig: "vpq"},
	"__llgo2_typelinks_add_batch_rel":           {sig: "vpq"},
	"__llgo2_rtype_eq":                          {sig: "bpp", noUnwind: true},
	"__llgo2_type_equal":                        {sig: "bppp"},
	"__llgo2_iface_eq":                          {sig: "bppppqq"},
	"__llgo2_iface_assert":                      {sig: "bppppqp", noUnwind: true},
	"__llgo2_iface_assert_cached":               {sig: "bppppqpp", noUnwind: true},
	"__llgo2_chan_make":                         {sig: "pqqq"},
	"__llgo2_chan_send_blocking":                {sig: "vpp"},
	"__llgo2_chan_recv_blocking":                {sig: "vppp"},
	"__llgo2_chan_try_send":                     {sig: "bpp"},
	"__llgo2_chan_try_send_nb":                  {sig: "bpp"},
	"__llgo2_chan_try_recv":                     {sig: "bppp"},
	"__llgo2_chan_try_recv_nb":                  {sig: "bppp"},
	"__llgo2_selectgo":                          {sig: "qpqb"},
	"__llgo2_chan_close":                        {sig: "vp"},
	"__llgo2_chan_len":                          {sig: "qp", noUnwind: true},
	"__llgo2_chan_cap":                          {sig: "qp", noUnwind: true},
	"__llgo2_memclr":                            {sig: "vpq", noUnwind: true},
	"__llgo2_memequal":                          {sig: "cppq", noUnwind: true},
	"__llgo2_memmove":                           {sig: "vppq", noUnwind: true},
	"__llgo2_str_concat":                        {sig: "vppqpq", noUnwind: true},
	"__llgo2_str_eq":                            {sig: "bpqpq", noUnwind: true},
	"__llgo2_str_cmp":                           {sig: "qpqpq", noUnwind: true},
	"__llgo2_utf8_next":                         {sig: "qpqqp", noUnwind: true},
	"__llgo2_bytes_to_str":                      {sig: "vppq", noUnwind: true},
	"__llgo2_str_to_bytes":                      {sig: "vppq", noUnwind: true},
	"__llgo2_runes_to_str":                      {sig: "vppq", noUnwind: true},
	"__llgo2_str_to_runes":                      {sig: "vppq", noUnwind: true},
	"__llgo2_rune_to_str":                       {sig: "vpq", noUnwind: true},
	"__llgo2_slice_make":                        {sig: "vpqqq"},
	"__llgo2_slice_make_data":                   {sig: "pqqq"},
	"__llgo2_slice_make_data_typed":             {sig: "ppqqq"},
	"__llgo2_slice_grow":                        {sig: "vpqq"},
	"__llgo2_slice_grow_typed":                  {sig: "vppqq"},
	"__llgo2_slice_append_slice":                {sig: "vppqq"},
	"__llgo2_slice_append_slice_typed":          {sig: "vpppqq"},
	"__llgo2_copy":                              {sig: "qpqpqq", noUnwind: true},
	"__llgo2_slice_clear":                       {sig: "vpqq", noUnwind: true},
	"__llgo2_complex128_div":                    {sig: "vddddpp", noUnwind: true},
	"__llgo2_unsafe_slice_check":                {sig: "vpqqq"},
	"__llgo2_unsafe_string_check":               {sig: "vpqq"},
	"__llgo2_println_space":                     {sig: "v"},
	"__llgo2_println_nl":                        {sig: "v"},
	"__llgo2_println_int":                       {sig: "vq"},
	"__llgo2_println_uint":                      {sig: "vq"},
	"__llgo2_println_bool":                      {sig: "vb"},
	"__llgo2_println_float":                     {sig: "vd"},
	"__llgo2_println_complex":                   {sig: "vdd"},
	"__llgo2_println_str":                       {sig: "vpq"},
	"__llgo2_println_ptr":                       {sig: "vp"},
	"__llgo2_println_slice":                     {sig: "vpqq"},
	"__llgo2_println_iface":                     {sig: "vpp"},
	"__llgo2_panic_throw":                       {sig: "vpp"},
	"__llgo2_panic_nil":                         {sig: "v"},
	"__llgo2_panic_simd_imm":                    {sig: "v"},
	"__llgo2_panic_div0":                        {sig: "v"},
	"__llgo2_panic_wrap":                        {sig: "v"},
	"__llgo2_panic_shift":                       {sig: "v"},
	"__llgo2_panic_bounds":                      {sig: "vqq"},
	"__llgo2_panic_bounds_u":                    {sig: "vqq"},
	"__llgo2_panic_makeslice":                   {sig: "vqq"},
	"__llgo2_panic_slice_to_array":              {sig: "vqq"},
	"__llgo2_panic_slice_bounds":                {sig: "vqqqqq"},
	"__llgo2_panic_type_assert":                 {sig: "vpppppqp"},
	"__llgo2_panic_push":                        {sig: "pp"},
	"__llgo2_panic_push_resume":                 {sig: "pp"},
	"__llgo2_coro_panic_enter":                  {sig: "ppp"},
	"__llgo2_coro_panic_suspend":                {sig: "vpp"},
	"__llgo2_panic_pop":                         {sig: "vp"},
	"__llgo2_panic_finish":                      {sig: "vp"},
	"__llgo2_defer_drain":                       {sig: "vp"},
	"__llgo2_recover":                           {sig: "vpp"},
	"__llgo2_recover_deferred":                  {sig: "vpp"},
	"__llgo2_recover_inline":                    {sig: "vpp"},
	"__llgo2_sjlj_set_inline_defer":             {sig: "vpq"},
	"__llgo2_defer_push":                        {sig: "vpp"},
	"__llgo2_defer_pop":                         {sig: "pp"},
	"__llgo2_eh_personality":                    {sig: "i*"},
	"__llgo2_eh_enter_lpad":                     {sig: "vpppi"},
	"__llgo2_eh_defer_push":                     {sig: "vpp"},
	"__llgo2_eh_coro_defer_push":                {sig: "vpp"},
	"__llgo2_eh_foreign_defer_push":             {sig: "vpp"},
	"__llgo2_eh_end_catch":                      {sig: "vp"},
	"__llgo2_eh_coro_handle_exit":               {sig: "vp"},
	"__llgo2_eh_defer_pop":                      {sig: "pp"},
	"__llgo2_eh_coro_defer_pop":                 {sig: "pp"},
	"__llgo2_eh_dyn_defer_save":                 {sig: "pp", noUnwind: true},
	"__llgo2_eh_dyn_defer_restore":              {sig: "vpp", noUnwind: true},
	"setjmp":                                    {sig: "ip", returnsTwice: true},
	"_setjmp":                                   {sig: "ip", returnsTwice: true},
	"__llgo2_setjmp":                            {sig: "ip", returnsTwice: true},
	"memcmp":                                    {sig: "ippq", noUnwind: true},
	"memcpy":                                    {sig: "pppq", noUnwind: true},
	"memmove":                                   {sig: "pppq", noUnwind: true},
	"memset":                                    {sig: "ppiq", noUnwind: true},
}

func (e *moduleEmitter) flatOf(tid hir.TypeID) typeFlatInfo {
	if int(tid) > 0 && int(tid) < len(e.flat) {
		return e.flat[tid]
	}
	return typeFlatInfo{Size: 0, Align: 1}
}

func (e *moduleEmitter) goTypeUsesIndirectParam(tid hir.TypeID) bool {
	fi := e.flatOf(tid)
	if !fi.IsAgg {
		return false
	}
	// Match backend/llvm & backend/tier0 (>256B), and also handle large arrays
	// whose leaves weren't expanded (>512 leaves).
	return fi.Size > 256 || (fi.Size > 0 && len(fi.Leaves) == 0)
}

func (e *moduleEmitter) flattenResults(rts []hir.TypeID) (leaves []flatLeaf, fieldOff []int64, fieldRng []flatFieldRange, totalSize, maxAlign int64, useSRet bool) {
	maxAlign = 1
	if len(rts) == 0 {
		return nil, nil, nil, 0, 1, false
	}
	fieldOff = make([]int64, len(rts))
	fieldRng = make([]flatFieldRange, len(rts))
	var off int64
	unflattenable := false
	for i, rt := range rts {
		fi := e.flatOf(rt)
		if fi.Align > maxAlign {
			maxAlign = fi.Align
		}
		off = alignUp64(off, fi.Align)
		fieldOff[i] = off
		start := len(leaves)
		if fi.Size > 0 && len(fi.Leaves) == 0 {
			unflattenable = true
		}
		for _, lf := range fi.Leaves {
			leaves = append(leaves, flatLeaf{
				Offset: off + lf.Offset,
				Ty:     lf.Ty,
			})
		}
		fieldRng[i] = flatFieldRange{Start: start, Count: len(fi.Leaves)}
		off += fi.Size
	}
	totalSize = alignUp64(off, maxAlign)

	if unflattenable || totalSize > 128 {
		return leaves, fieldOff, fieldRng, totalSize, maxAlign, true
	}
	gprs, fprs := 0, 0
	for _, lf := range leaves {
		if isFloatTy(lf.Ty) {
			fprs++
		} else {
			gprs++
		}
	}
	if gprs > e.tp.maxRetGPR || fprs > e.tp.maxRetFPR {
		return leaves, fieldOff, fieldRng, totalSize, maxAlign, true
	}
	return leaves, fieldOff, fieldRng, totalSize, maxAlign, false
}

func (e *moduleEmitter) kirCallConv(cc cabi.CallConv) uint32 {
	switch cc {
	case cabi.CallConvStdcall:
		return CCStdcall
	default:
		if e.tp.isWindows && e.tp.isX86_64 {
			return CCWin64
		}
		return CCC
	}
}
