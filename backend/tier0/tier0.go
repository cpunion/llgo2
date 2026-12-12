// Package tier0 implements llgo2's pure-Go 1.20, zero-CGo, zero-LLVM Tier-0
// fast development backend and portable LLVM IR (.ll) emitter.
//
// Tier-0 runs the full pure-Go mir/lower Core-IR pipeline (LowerRTTI, LowerOps,
// LowerCABI, LowerDefer, and opt-in LowerGCShadow) and emits portable opaque-
// pointer LLVM IR (.ll) that is 100% binary ABI compatible with the LLVM 22
// backend (including Go sret/indirect-param/swiftself, C-ABI sret/byval,
// RTTI/vtable relocations, 2B GC shadow frames, write barriers, and DWARF/SJLJ EH).
package tier0

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

// Options configures the pure-Go Tier-0 backend.
type Options struct {
	Target   *target.Spec
	ClangBin string // Optional external clang/llc binary used when EmitObject is true (defaults to "clang")
}

// Backend implements backend.Backend with zero CGo and zero libLLVM dependency.
type Backend struct {
	spec     *target.Spec
	clangBin string
}

// New creates a pure-Go Tier-0 backend targeting spec.
func New(spec *target.Spec) *Backend {
	return NewWithOptions(Options{Target: spec})
}

// NewWithOptions creates a pure-Go Tier-0 backend with custom external toolchain settings.
func NewWithOptions(opts Options) *Backend {
	cc := opts.ClangBin
	if cc == "" {
		cc = "clang"
	}
	return &Backend{spec: opts.Target, clangBin: cc}
}

// BackendCacheKey identifies the Pure-Go Tier-0 backend in shared driver caches.
func (b *Backend) BackendCacheKey(*target.Spec) string { return "tier0" }

// Close releases resources (no-op for pure-Go Tier-0).
func (b *Backend) Close() error { return nil }

// CompileUnit runs llgo2's pure-Go Core-IR lowering passes (RTTI, Ops, C-ABI,
// Defer/EH, and 2B GC shadow stack) and emits portable LLVM IR (.ll) directly
// in pure Go. When opts.EmitObject is true, invokes clang to assemble an object
// file binary-ABI-compatible with backend/llvm.
func (b *Backend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if unit == nil {
		return nil, fmt.Errorf("tier0: nil unit")
	}
	unit = lower.LowerUnit(unit, lower.UnitOptions{
		RTTI: lower.Options{
			OptLevel:    opts.OptLevel,
			GOROOTMinor: opts.GOROOTMinor,
		},
		Ops: lower.OpsOptions{
			OptLevel:         opts.OptLevel,
			FloatToUint32Sat: opts.FloatToUint32Sat,
		},
		EnableGCShadow: true,
	})

	irText := EmitPortableLL(unit)
	res := &backend.Result{}
	if opts.EmitIR || !opts.EmitObject {
		res.IR = irText
	}
	if opts.EmitObject {
		obj, err := b.compileLLToObject(irText, unit.Target, opts.OptLevel)
		if err != nil {
			return nil, err
		}
		res.Object = obj
	}
	return res, nil
}

func (b *Backend) compileLLToObject(irText string, spec *target.Spec, opt backend.OptLevel) ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "llgo2-tier0-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	llPath := filepath.Join(tmpDir, "unit.ll")
	objPath := filepath.Join(tmpDir, "unit.o")
	if err := os.WriteFile(llPath, []byte(irText), 0o644); err != nil {
		return nil, err
	}
	optFlag := "-O0"
	switch opt {
	case backend.OptO1:
		optFlag = "-O1"
	case backend.OptO2:
		optFlag = "-O2"
	case backend.OptO3:
		optFlag = "-O3"
	case backend.OptOs:
		optFlag = "-Os"
	case backend.OptOz:
		optFlag = "-Oz"
	}
	args := []string{"-x", "ir", "-c", optFlag, "-Wno-override-module"}
	if spec != nil && spec.Triple != "" {
		args = append(args, "-target", spec.Triple)
		tp := computeTargetProps(spec)
		if !tp.isWindows && !tp.isWasm && !tp.isEmbedded {
			args = append(args, "-fPIC")
		}
	}
	args = append(args, llPath, "-o", objPath)
	clangBin := b.clangBin
	if clangBin == "clang" {
		if _, lookErr := exec.LookPath("clang"); lookErr != nil {
			for _, cand := range []string{"clang-22", "/opt/homebrew/opt/llvm@22/bin/clang", "/usr/lib/llvm-22/bin/clang"} {
				if p, err := exec.LookPath(cand); err == nil {
					clangBin = p
					break
				}
			}
		}
	}
	cmd := exec.Command(clangBin, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("tier0: %s failed: %v\n%s", clangBin, err, string(out))
	}
	return os.ReadFile(objPath)
}

// targetProps mirrors backend/wire TargetCaps and cshim_internal.h ABI predicates.
type targetProps struct {
	ptrSize         int64
	wordSize        int64
	i64Align        int64
	wordTy          string
	ptrIntTy        string
	isWasm          bool
	isEmbedded      bool
	isWindows       bool
	isDarwin        bool
	isMachO         bool
	isCOFF          bool
	isAArch64       bool
	isX86_64        bool
	isX86_32        bool
	useDwarfEH      bool
	isSysVAmd64     bool
	useSwiftSelf    bool
	usePreserveMost bool
	isNativeGoGC    bool
}

func computeTargetProps(spec *target.Spec) targetProps {
	tp := targetProps{
		ptrSize:  8,
		wordSize: 8,
		i64Align: 8,
	}
	if spec != nil {
		if spec.PointerSize > 0 {
			tp.ptrSize = int64(spec.PointerSize)
		}
		if spec.GoWordSize > 0 {
			tp.wordSize = int64(spec.GoWordSize)
		}
		triple := spec.Triple
		tp.isWasm = strings.Contains(triple, "wasm")
		tp.isEmbedded = strings.Contains(triple, "none") ||
			strings.Contains(triple, "eabi") ||
			strings.Contains(triple, "xtensa") ||
			strings.Contains(triple, "riscv32") ||
			strings.Contains(triple, "thumb")
		tp.isWindows = strings.Contains(triple, "windows")
		tp.isCOFF = tp.isWindows
		tp.isDarwin = strings.Contains(triple, "apple") ||
			strings.Contains(triple, "darwin") ||
			strings.Contains(triple, "macos")
		tp.isMachO = tp.isDarwin
		isLinux := strings.Contains(triple, "linux")
		tp.isAArch64 = strings.Contains(triple, "aarch64") || strings.Contains(triple, "arm64")
		tp.isX86_64 = strings.Contains(triple, "x86_64") || strings.Contains(triple, "amd64")
		tp.isX86_32 = strings.HasPrefix(triple, "i386") || strings.HasPrefix(triple, "i486") ||
			strings.HasPrefix(triple, "i586") || strings.HasPrefix(triple, "i686") ||
			strings.HasPrefix(triple, "x86-")
		if tp.isX86_32 {
			tp.i64Align = 4
		}
		tp.useDwarfEH = !tp.isWasm && (tp.isDarwin || isLinux) && (tp.isAArch64 || tp.isX86_64)
		tp.isSysVAmd64 = tp.isX86_64 && !tp.isWindows
		tp.useSwiftSelf = !tp.isWasm && !tp.isEmbedded
		tp.isNativeGoGC = !tp.isWasm && !tp.isEmbedded
		tp.usePreserveMost = tp.isNativeGoGC && (tp.isAArch64 || tp.isX86_64)
	} else {
		tp.useSwiftSelf = true
		tp.isNativeGoGC = true
	}
	tp.wordTy = fmt.Sprintf("i%d", tp.wordSize*8)
	tp.ptrIntTy = fmt.Sprintf("i%d", tp.ptrSize*8)
	return tp
}

type typeLayout struct {
	size  int64
	align int64
}

type funcProto struct {
	sym            string
	retTy          string   // physical LLVM return type ("void" if sret)
	origRetTy      string   // logical return type before Go/C sret
	origRetTid     hir.TypeID
	paramTys       []string // physical LLVM parameter types (includes leading sret if any)
	paramAttrs     []string // per-param LLVM attributes (e.g. "sret(T)", "byval(T)", "swiftself")
	goSRet         bool     // Go-synthesized sret (not present in MIR call args)
	cSRet          bool     // C-ABI sret (already present as MIR call arg 0)
	goIndirectMask []bool   // indexed by physical param index
	variadic       bool
	cc             string // "", "preserve_allcc", "preserve_mostcc", "x86_stdcallcc"
	returnsTwice   bool
	noUnwind       bool
}

type runtimeSigSpec struct {
	sig          string
	preserveAll  bool
	preserveMost bool
	returnsTwice bool
	noUnwind     bool
}

// Compact runtime function descriptors matching backend/llvm/cshim_types.cpp.
// sig: "<ret><params>[*]" with v=void b=i1 c=i8 i=i32 q=i64 d=double p=ptr s=%llgo2.string R={ptr,i1} P={ptr,ptr}.
var runtimeSigTable = map[string]runtimeSigSpec{
	"__llgo2_rt_init":                         {sig: "v"},
	"__llgo2_rt_init_args":                    {sig: "vip"},
	"__llgo2_rt_exit_main":                    {sig: "v"},
	"__llgo2_exit_fast":                       {sig: "vi"},
	"__llgo2_enter_c":                         {sig: "v"},
	"__llgo2_exit_c":                          {sig: "v"},
	"__llgo2_exitsyscall_slow":                {sig: "vp", noUnwind: true},
	"__llgo2_yield":                           {sig: "v", noUnwind: true},
	"__llgo2_gc_safepoint":                    {sig: "v", preserveMost: true, noUnwind: true},
	"__llgo2_gc_collect":                      {sig: "v"},
	"__llgo2_tls_ptr":                         {sig: "p", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push":                         {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push1":                        {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push2":                        {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push3":                        {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push4":                        {sig: "pp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_r1":                      {sig: "ppqpq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_kr":                      {sig: "ppq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_nz":                      {sig: "ppq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_push_nz_r1":                   {sig: "ppqpq", preserveAll: true, noUnwind: true},
	"__llgo2_gc_pop":                          {sig: "vp", preserveAll: true, noUnwind: true},
	"__llgo2_gc_top":                          {sig: "p", preserveAll: true, noUnwind: true},
	"__llgo2_gc_set_top":                      {sig: "vp", preserveAll: true, noUnwind: true},
	"__llgo2_proc_pin":                        {sig: "q", noUnwind: true},
	"__llgo2_proc_unpin":                      {sig: "v", noUnwind: true},
	"__llgo2_run_init_susp":                   {sig: "v"},
	"__llgo2_sched_run":                       {sig: "v"},
	"__llgo2_sched_begin_main":                {sig: "v"},
	"__llgo2_coro_get_susp":                   {sig: "p", noUnwind: true},
	"__llgo2_coro_set_susp":                   {sig: "vp", noUnwind: true},
	"__llgo2_coro_alloc_frame":                {sig: "pqqqp", noUnwind: true},
	"__llgo2_coro_init_hdr":                   {sig: "vpp", noUnwind: true},
	"__llgo2_coro_save_frame":                 {sig: "vppqq", noUnwind: true},
	"__llgo2_coro_copy_payload":               {sig: "vppq", noUnwind: true},
	"__llgo2_coro_scrub":                      {sig: "vpq", noUnwind: true},
	"__llgo2_coro_set_susp_wb":                {sig: "vpq", noUnwind: true},
	"__llgo2_coro_resume_child":               {sig: "ipp"},
	"__llgo2_coro_requeue_self":               {sig: "v"},
	"__llgo2_coro_select_park":                {sig: "v"},
	"__llgo2_coro_select_park_blocking":       {sig: "v"},
	"__llgo2_coro_select_resume":              {sig: "ipppqq"},
	"__llgo2_coro_spawn":                      {sig: "vpp"},
	"__llgo2_coro_run_sync":                   {sig: "vpp"},
	"__llgo2_coro_nosuspend_enter":            {sig: "v", noUnwind: true},
	"__llgo2_coro_nosuspend_exit":             {sig: "v", noUnwind: true},
	"__llgo2_dstack_push_slow":                {sig: "ppqq", noUnwind: true},
	"__llgo2_dstack_pop_slow":                 {sig: "vpp", noUnwind: true},
	"__llgo2_dstack_unwind_to":                {sig: "vp", noUnwind: true},
	"__llgo2_g_spawn":                         {sig: "vpp"},
	"__llgo2_sleep_park_begin":                {sig: "p", noUnwind: true},
	"__llgo2_sleep_park_commit":               {sig: "vp", noUnwind: true},
	"__llgo2_sleep_wake_coro":                 {sig: "vp", noUnwind: true},
	"__llgo2_netpoll_wake_deadline":           {sig: "vpi", noUnwind: true},
	"__llgo2_alloc":                           {sig: "pq", noUnwind: true},
	"__llgo2_alloc_gc":                        {sig: "pqqq", noUnwind: true},
	"__llgo2_alloc_gc_ext":                    {sig: "pqqp", noUnwind: true},
	"__llgo2_alloc_gc_typed":                  {sig: "ppq", noUnwind: true},
	"__llgo2_gc_wb_ptr":                       {sig: "vpp", preserveMost: true, noUnwind: true},
	"__llgo2_gc_wb_ptr_tls":                   {sig: "vppp", preserveMost: true, noUnwind: true},
	"__llgo2_gc_wb_range":                     {sig: "vpq", preserveMost: true, noUnwind: true},
	"__llgo2_gc_register_global":              {sig: "vpqq"},
	"__llgo2_gc_register_globals_ptr_batch":   {sig: "vpq"},
	"__llgo2_gc_register_globals_batch":       {sig: "vpq"},
	"__llgo2_gc_register_globals_ptr_batch_rel": {sig: "vpq"},
	"__llgo2_gc_register_globals_batch_rel":     {sig: "vpq"},
	"__llgo2_rtype_set_methods":               {sig: "vppq"},
	"__llgo2_rtype_set_methods_batch":         {sig: "vppq"},
	"__llgo2_rtype_set_methods_batch_rel":     {sig: "vppq"},
	"__llgo2_rtype_set_ptr":                   {sig: "vpp"},
	"__llgo2_rtype_set_type_off":              {sig: "vpp"},
	"__llgo2_rtype_set_ptr_batch":             {sig: "vpq"},
	"__llgo2_rtype_set_type_off_batch":        {sig: "vpq"},
	"__llgo2_typelinks_add_batch":             {sig: "vpq"},
	"__llgo2_rtype_set_ptr_batch_rel":         {sig: "vpq"},
	"__llgo2_rtype_set_type_off_batch_rel":    {sig: "vpq"},
	"__llgo2_typelinks_add_batch_rel":         {sig: "vpq"},
	"__llgo2_rtype_eq":                        {sig: "bpp"},
	"__llgo2_type_equal":                      {sig: "bppp"},
	"__llgo2_iface_eq":                        {sig: "bppppqq"},
	"__llgo2_iface_assert":                    {sig: "bppppqp"},
	"__llgo2_iface_assert_cached":             {sig: "bppppqpp"},
	"__llgo2_chan_make":                       {sig: "pqqq"},
	"__llgo2_chan_send_blocking":              {sig: "vpp"},
	"__llgo2_chan_recv_blocking":              {sig: "vppp"},
	"__llgo2_chan_try_send":                   {sig: "bpp"},
	"__llgo2_chan_try_send_nb":                {sig: "bpp"},
	"__llgo2_chan_try_recv":                   {sig: "bppp"},
	"__llgo2_chan_try_recv_nb":                {sig: "bppp"},
	"__llgo2_selectgo":                        {sig: "qpqb"},
	"__llgo2_chan_close":                      {sig: "vp"},
	"__llgo2_chan_len":                        {sig: "qp"},
	"__llgo2_chan_cap":                        {sig: "qp"},
	"__llgo2_memclr":                          {sig: "vpq"},
	"__llgo2_memequal":                        {sig: "cppq"},
	"__llgo2_memmove":                         {sig: "vppq"},
	"__llgo2_str_concat":                      {sig: "vppqpq"},
	"__llgo2_str_eq":                          {sig: "bpqpq"},
	"__llgo2_str_cmp":                         {sig: "qpqpq"},
	"__llgo2_utf8_next":                       {sig: "qpqqp"},
	"__llgo2_bytes_to_str":                    {sig: "vppq"},
	"__llgo2_str_to_bytes":                    {sig: "vppq"},
	"__llgo2_runes_to_str":                    {sig: "vppq"},
	"__llgo2_str_to_runes":                    {sig: "vppq"},
	"__llgo2_rune_to_str":                     {sig: "vpq"},
	"__llgo2_slice_make":                      {sig: "vpqqq"},
	"__llgo2_slice_make_data":                 {sig: "pqqq"},
	"__llgo2_slice_make_data_typed":           {sig: "ppqqq"},
	"__llgo2_slice_grow":                      {sig: "vpqq"},
	"__llgo2_slice_grow_typed":                {sig: "vppqq"},
	"__llgo2_slice_append_slice":              {sig: "vppqq"},
	"__llgo2_slice_append_slice_typed":        {sig: "vpppqq"},
	"__llgo2_copy":                            {sig: "qpqpqq"},
	"__llgo2_slice_clear":                     {sig: "vpqq"},
	"__llgo2_complex128_div":                  {sig: "vddddpp"},
	"__llgo2_unsafe_slice_check":              {sig: "vpqqq"},
	"__llgo2_unsafe_string_check":             {sig: "vpqq"},
	"__llgo2_println_space":                   {sig: "v"},
	"__llgo2_println_nl":                      {sig: "v"},
	"__llgo2_println_int":                     {sig: "vq"},
	"__llgo2_println_uint":                    {sig: "vq"},
	"__llgo2_println_bool":                    {sig: "vb"},
	"__llgo2_println_float":                   {sig: "vd"},
	"__llgo2_println_complex":                 {sig: "vdd"},
	"__llgo2_println_str":                     {sig: "vpq"},
	"__llgo2_println_ptr":                     {sig: "vp"},
	"__llgo2_println_slice":                   {sig: "vpqq"},
	"__llgo2_println_iface":                   {sig: "vpp"},
	"runtime.makemap_small":                   {sig: "p"},
	"runtime.makemap64":                       {sig: "ppqp"},
	"runtime.makemap_stack":                   {sig: "ppqpp"},
	"runtime.mapaccess1":                      {sig: "pppp"},
	"runtime.mapassign":                       {sig: "pppp"},
	"runtime.mapaccess2":                      {sig: "Rppp"},
	"runtime.mapaccess1_fast32":               {sig: "pppi"},
	"runtime.mapassign_fast32":                {sig: "pppi"},
	"runtime.mapaccess2_fast32":               {sig: "Rppi"},
	"runtime.mapassign_fast32ptr":             {sig: "pppp"},
	"runtime.mapassign_fast64ptr":             {sig: "pppp"},
	"runtime.mapaccess1_fast64":               {sig: "pppq"},
	"runtime.mapassign_fast64":                {sig: "pppq"},
	"runtime.mapaccess2_fast64":               {sig: "Rppq"},
	"runtime.mapaccess1_faststr":              {sig: "ppps"},
	"runtime.mapassign_faststr":               {sig: "ppps"},
	"runtime.mapaccess2_faststr":              {sig: "Rpps"},
	"runtime.mapdelete":                       {sig: "vppp"},
	"runtime.mapdelete_fast32":                {sig: "vppi"},
	"runtime.mapdelete_fast64":                {sig: "vppq"},
	"runtime.mapdelete_faststr":               {sig: "vpps"},
	"runtime.mapclear":                        {sig: "vpp"},
	"runtime.llgo2MapIterInit":                {sig: "ppp"},
	"runtime.llgo2MapIterInitInPlace":         {sig: "pppp"},
	"runtime.llgo2MapIterNext":                {sig: "Pp"},
	"__llgo2_panic_throw":                     {sig: "vpp"},
	"__llgo2_panic_nil":                       {sig: "v"},
	"__llgo2_panic_simd_imm":                  {sig: "v"},
	"__llgo2_panic_div0":                      {sig: "v"},
	"__llgo2_panic_wrap":                      {sig: "v"},
	"__llgo2_panic_shift":                     {sig: "v"},
	"__llgo2_panic_bounds":                    {sig: "vqq"},
	"__llgo2_panic_bounds_u":                  {sig: "vqq"},
	"__llgo2_panic_makeslice":                 {sig: "vqq"},
	"__llgo2_panic_slice_to_array":            {sig: "vqq"},
	"__llgo2_panic_slice_bounds":              {sig: "vqqqqq"},
	"__llgo2_panic_type_assert":               {sig: "vpppppqp"},
	"__llgo2_panic_push":                      {sig: "pp"},
	"__llgo2_panic_push_resume":               {sig: "pp"},
	"__llgo2_coro_panic_enter":                {sig: "ppp"},
	"__llgo2_coro_panic_suspend":              {sig: "vpp"},
	"__llgo2_panic_pop":                       {sig: "vp"},
	"__llgo2_panic_finish":                    {sig: "vp"},
	"__llgo2_defer_drain":                     {sig: "vp"},
	"__llgo2_recover":                         {sig: "vpp"},
	"__llgo2_recover_deferred":                {sig: "vpp"},
	"__llgo2_recover_inline":                  {sig: "vpp"},
	"__llgo2_sjlj_set_inline_defer":           {sig: "vpq"},
	"__llgo2_defer_push":                      {sig: "vpp"},
	"__llgo2_defer_pop":                       {sig: "pp"},
	"__llgo2_eh_personality":                  {sig: "i*"},
	"__llgo2_eh_enter_lpad":                   {sig: "vpppi"},
	"__llgo2_eh_defer_push":                   {sig: "vpp"},
	"__llgo2_eh_coro_defer_push":              {sig: "vpp"},
	"__llgo2_eh_foreign_defer_push":           {sig: "vpp"},
	"__llgo2_eh_end_catch":                    {sig: "vp"},
	"__llgo2_eh_coro_handle_exit":             {sig: "vp"},
	"__llgo2_eh_defer_pop":                    {sig: "pp"},
	"__llgo2_eh_coro_defer_pop":               {sig: "pp"},
	"__llgo2_eh_dyn_defer_save":               {sig: "pp", noUnwind: true},
	"__llgo2_eh_dyn_defer_restore":            {sig: "vpp", noUnwind: true},
	"setjmp":                                  {sig: "ip", returnsTwice: true},
	"_setjmp":                                 {sig: "ip", returnsTwice: true},
	"__llgo2_setjmp":                          {sig: "ip", returnsTwice: true},
	"memcmp":                                  {sig: "ippq", noUnwind: true},
}

type llEmitter struct {
	unit         *backend.Unit
	tp           targetProps
	layouts      []typeLayout
	llTypeCache  []string
	declBySym    map[string]*backend.FuncDecl
	declByGoName map[string]*backend.FuncDecl
	protos       map[string]*funcProto
	definedSyms  map[string]bool
	declaredSyms map[string]bool
	globalSyms   map[string]bool

	strConsts     map[string]string
	strOrder      []string
	extDecls      []string
	extGlobDecls  []string
	intrDecls     map[string]string
	intrDeclOrder []string
}

func newLLEmitter(unit *backend.Unit) *llEmitter {
	tp := computeTargetProps(unit.Target)
	e := &llEmitter{
		unit:         unit,
		tp:           tp,
		llTypeCache:  make([]string, len(unit.Types)),
		declBySym:    make(map[string]*backend.FuncDecl, len(unit.Decls)),
		declByGoName: make(map[string]*backend.FuncDecl, len(unit.Decls)),
		protos:       make(map[string]*funcProto, len(unit.Decls)+32),
		definedSyms:  make(map[string]bool, len(unit.Funcs)),
		declaredSyms: make(map[string]bool, len(unit.Decls)+32),
		globalSyms:   make(map[string]bool, len(unit.Globals)+16),
		strConsts:    make(map[string]string),
		intrDecls:    make(map[string]string),
	}
	e.layouts = e.computeAllLayouts()
	for _, fn := range unit.Funcs {
		if fn != nil {
			e.definedSyms[fn.Name] = true
		}
	}
	for i := range unit.Decls {
		d := &unit.Decls[i]
		if _, ok := e.declBySym[d.Sym]; !ok {
			e.declBySym[d.Sym] = d
		}
		if d.GoName != "" {
			if _, ok := e.declByGoName[d.GoName]; !ok {
				e.declByGoName[d.GoName] = d
			}
		}
	}
	for i := range unit.Globals {
		e.globalSyms[unit.Globals[i].Sym] = true
	}
	return e
}

func alignUp(v, a int64) int64 {
	if a <= 1 {
		return v
	}
	return (v + a - 1) &^ (a - 1)
}

func (e *llEmitter) computeAllLayouts() []typeLayout {
	n := len(e.unit.Types)
	out := make([]typeLayout, n)
	done := make([]bool, n)
	var calc func(tid hir.TypeID, depth int) typeLayout
	calc = func(tid hir.TypeID, depth int) typeLayout {
		if tid == 0 || int(tid) >= n || depth > 64 {
			return typeLayout{0, 1}
		}
		if done[tid] {
			return out[tid]
		}
		td := &e.unit.Types[tid]
		wa := e.tp.wordSize
		if wa == 8 && e.tp.i64Align < 8 {
			wa = e.tp.i64Align
		}
		var l typeLayout
		switch td.Kind {
		case hir.TypeVoid, hir.TypeInvalid:
			l = typeLayout{0, 1}
		case hir.TypeBool, hir.TypeInt8, hir.TypeUint8:
			l = typeLayout{1, 1}
		case hir.TypeInt16, hir.TypeUint16:
			l = typeLayout{2, 2}
		case hir.TypeInt32, hir.TypeUint32, hir.TypeFloat32:
			l = typeLayout{4, 4}
		case hir.TypeInt64, hir.TypeUint64, hir.TypeFloat64:
			l = typeLayout{8, e.tp.i64Align}
		case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
			l = typeLayout{e.tp.wordSize, wa}
		case hir.TypeComplex64:
			l = typeLayout{8, 4}
		case hir.TypeComplex128:
			l = typeLayout{16, e.tp.i64Align}
		case hir.TypeString:
			al := e.tp.ptrSize
			if wa > al {
				al = wa
			}
			l = typeLayout{alignUp(alignUp(e.tp.ptrSize, wa)+e.tp.wordSize, al), al}
		case hir.TypeSlice:
			al := e.tp.ptrSize
			if wa > al {
				al = wa
			}
			off1 := alignUp(e.tp.ptrSize, wa)
			off2 := alignUp(off1+e.tp.wordSize, wa)
			l = typeLayout{alignUp(off2+e.tp.wordSize, al), al}
		case hir.TypeInterface:
			l = typeLayout{2 * e.tp.ptrSize, e.tp.ptrSize}
		case hir.TypeSignature, hir.TypeUnsafePtr, hir.TypePointer, hir.TypeMap, hir.TypeChan:
			l = typeLayout{e.tp.ptrSize, e.tp.ptrSize}
		case hir.TypeArray:
			if td.Size == 0 && td.Len > 65536 {
				l = typeLayout{0, 1}
			} else if td.Len <= 0 {
				el := calc(td.Elem, depth+1)
				l = typeLayout{0, el.align}
			} else {
				el := calc(td.Elem, depth+1)
				l = typeLayout{td.Len * el.size, el.align}
			}
		case hir.TypeVector:
			el := calc(td.Elem, depth+1)
			lanes := td.Len
			if lanes <= 0 {
				lanes = 1
			}
			sz := lanes * el.size
			al := sz
			if al <= 0 {
				al = 1
			}
			l = typeLayout{sz, al}
		case hir.TypeStruct, hir.TypeTuple:
			var off int64
			al := int64(1)
			for _, f := range td.Fields {
				fl := calc(f.Type, depth+1)
				if fl.align > al {
					al = fl.align
				}
				off = alignUp(off, fl.align) + fl.size
			}
			l = typeLayout{alignUp(off, al), al}
		default:
			l = typeLayout{e.tp.wordSize, wa}
		}
		if l.align <= 0 {
			l.align = 1
		}
		out[tid] = l
		done[tid] = true
		return l
	}
	for i := 1; i < n; i++ {
		calc(hir.TypeID(i), 0)
	}
	return out
}

func (e *llEmitter) layoutOf(tid hir.TypeID) typeLayout {
	if int(tid) > 0 && int(tid) < len(e.layouts) {
		return e.layouts[tid]
	}
	return typeLayout{0, 1}
}

func (e *llEmitter) isAggregateType(tid hir.TypeID) bool {
	if tid == 0 || int(tid) >= len(e.unit.Types) {
		return false
	}
	switch e.unit.Types[tid].Kind {
	case hir.TypeStruct, hir.TypeTuple, hir.TypeArray, hir.TypeString, hir.TypeSlice,
		hir.TypeInterface, hir.TypeComplex64, hir.TypeComplex128:
		return true
	}
	return false
}

func (e *llEmitter) goTypeUsesIndirectParam(tid hir.TypeID) bool {
	return e.isAggregateType(tid) && e.layoutOf(tid).size > 256
}

func (e *llEmitter) countAmd64RetRegs(tid hir.TypeID, iregs, fregs *uint32, forceSRet *bool, depth int) {
	if *forceSRet || tid == 0 || int(tid) >= len(e.unit.Types) || depth > 32 {
		return
	}
	if e.layoutOf(tid).size == 0 {
		return
	}
	td := &e.unit.Types[tid]
	switch td.Kind {
	case hir.TypeFloat32, hir.TypeFloat64:
		*fregs++
	case hir.TypeComplex64, hir.TypeComplex128:
		*fregs += 2
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		*iregs++
	case hir.TypeBool, hir.TypeInt8, hir.TypeUint8, hir.TypeInt16, hir.TypeUint16,
		hir.TypeInt32, hir.TypeUint32, hir.TypeInt64, hir.TypeUint64,
		hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		*iregs++
	case hir.TypeString:
		*iregs += 2
	case hir.TypeSlice:
		*iregs += 3
	case hir.TypeInterface:
		*iregs += 2
	case hir.TypeStruct, hir.TypeTuple:
		for _, f := range td.Fields {
			e.countAmd64RetRegs(f.Type, iregs, fregs, forceSRet, depth+1)
			if *forceSRet {
				return
			}
		}
	case hir.TypeArray:
		if td.Len == 0 {
			return
		}
		if td.Len == 1 {
			e.countAmd64RetRegs(td.Elem, iregs, fregs, forceSRet, depth+1)
			return
		}
		*forceSRet = true
	default:
		*forceSRet = true
	}
}

func (e *llEmitter) goResultsUseSRet(rts []hir.TypeID) bool {
	if len(rts) == 0 {
		return false
	}
	if len(rts) == 1 {
		tid := rts[0]
		if !e.isAggregateType(tid) {
			return false
		}
		if e.layoutOf(tid).size > 128 {
			return true
		}
		if e.tp.isX86_64 {
			var iregs, fregs uint32
			var force bool
			e.countAmd64RetRegs(tid, &iregs, &fregs, &force, 0)
			return force || iregs > 3 || fregs > 2
		}
		return false
	}
	// Multi-return tuple struct.
	var off int64
	al := int64(1)
	for _, rt := range rts {
		fl := e.layoutOf(rt)
		if fl.align > al {
			al = fl.align
		}
		off = alignUp(off, fl.align) + fl.size
	}
	sz := alignUp(off, al)
	if sz > 128 {
		return true
	}
	if e.tp.isX86_64 {
		var iregs, fregs uint32
		var force bool
		for _, rt := range rts {
			e.countAmd64RetRegs(rt, &iregs, &fregs, &force, 0)
		}
		return force || iregs > 3 || fregs > 2
	}
	return false
}

func (e *llEmitter) llType(tid hir.TypeID) string {
	if tid == 0 || int(tid) >= len(e.unit.Types) {
		return "void"
	}
	if int(tid) < len(e.llTypeCache) {
		if s := e.llTypeCache[tid]; s != "" {
			return s
		}
	}
	s := e.formatTypeUncached(tid)
	if int(tid) < len(e.llTypeCache) {
		e.llTypeCache[tid] = s
	}
	return s
}

func (e *llEmitter) formatTypeUncached(tid hir.TypeID) string {
	td := &e.unit.Types[tid]
	switch td.Kind {
	case hir.TypeVoid:
		return "void"
	case hir.TypeBool:
		return "i1"
	case hir.TypeInt8, hir.TypeUint8:
		return "i8"
	case hir.TypeInt16, hir.TypeUint16:
		return "i16"
	case hir.TypeInt32, hir.TypeUint32:
		return "i32"
	case hir.TypeInt64, hir.TypeUint64:
		return "i64"
	case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		return e.tp.wordTy
	case hir.TypeFloat32:
		return "float"
	case hir.TypeFloat64:
		return "double"
	case hir.TypeComplex64:
		return "%llgo2.complex64"
	case hir.TypeComplex128:
		return "%llgo2.complex128"
	case hir.TypeString:
		return "%llgo2.string"
	case hir.TypeSlice:
		return "%llgo2.slice"
	case hir.TypeInterface:
		return "%llgo2.iface"
	case hir.TypeSignature, hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan:
		return "ptr"
	case hir.TypeArray:
		if td.Size == 0 && td.Len > 65536 {
			return "[0 x i8]"
		}
		return fmt.Sprintf("[%d x %s]", td.Len, e.llType(td.Elem))
	case hir.TypeVector:
		lanes := td.Len
		if lanes <= 0 {
			lanes = 1
		}
		return fmt.Sprintf("<%d x %s>", lanes, e.llType(td.Elem))
	case hir.TypeStruct, hir.TypeTuple:
		if len(td.Fields) == 0 {
			return "{}"
		}
		var sb strings.Builder
		sb.WriteString("{ ")
		for i, f := range td.Fields {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(e.llType(f.Type))
		}
		sb.WriteString(" }")
		return sb.String()
	default:
		return e.tp.wordTy
	}
}

func (e *llEmitter) declRetType(rts []hir.TypeID) string {
	if len(rts) == 0 {
		return "void"
	}
	if len(rts) == 1 {
		return e.llType(rts[0])
	}
	var sb strings.Builder
	sb.WriteString("{ ")
	for i, rt := range rts {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(e.llType(rt))
	}
	sb.WriteString(" }")
	return sb.String()
}

func (e *llEmitter) internStr(s string) string {
	if name, ok := e.strConsts[s]; ok {
		return name
	}
	name := fmt.Sprintf("@.str.%d", len(e.strOrder))
	e.strConsts[s] = name
	e.strOrder = append(e.strOrder, s)
	return name
}

func (e *llEmitter) ensureIntrinsicDecl(name, declLine string) {
	if _, ok := e.intrDecls[name]; !ok {
		e.intrDecls[name] = declLine
		e.intrDeclOrder = append(e.intrDeclOrder, name)
	}
}

func (e *llEmitter) ensureExternGlobal(sym, ty string) {
	if e.globalSyms[sym] {
		return
	}
	e.globalSyms[sym] = true
	e.extGlobDecls = append(e.extGlobDecls, fmt.Sprintf("@%s = external global %s", quoteSym(sym), ty))
}

func (e *llEmitter) buildDeclProto(d *backend.FuncDecl) *funcProto {
	isC := d.CallConv == cabi.CallConvC || d.CallConv == cabi.CallConvStdcall
	fp := &funcProto{
		sym:      d.Sym,
		variadic: d.VariadicC,
		noUnwind: d.NoUnwind,
	}
	if d.CallConv == cabi.CallConvStdcall && e.tp.isX86_32 {
		fp.cc = "x86_stdcallcc"
	}
	if spec, ok := runtimeSigTable[d.Sym]; ok {
		if e.tp.usePreserveMost {
			if spec.preserveAll {
				fp.cc = "preserve_allcc"
			} else if spec.preserveMost {
				fp.cc = "preserve_mostcc"
			}
		}
		if spec.returnsTwice {
			fp.returnsTwice = true
		}
	}
	if d.IsExternal && (d.Sym == "setjmp" || d.Sym == "_setjmp" || d.Sym == "sigsetjmp" ||
		d.Sym == "__sigsetjmp" || d.Sym == "_setjmpex" || d.Sym == "__llgo2_setjmp") {
		fp.returnsTwice = true
	}

	origRet := e.declRetType(d.ResultTypes)
	fp.origRetTy = origRet
	if len(d.ResultTypes) == 1 {
		fp.origRetTid = d.ResultTypes[0]
	}

	var pTys []string
	var pAttrs []string
	var indMask []bool

	for _, pt := range d.ParamTypes {
		if !isC && e.goTypeUsesIndirectParam(pt) {
			pTys = append(pTys, "ptr")
			pAttrs = append(pAttrs, "")
			indMask = append(indMask, true)
		} else {
			pTys = append(pTys, e.llType(pt))
			pAttrs = append(pAttrs, "")
			indMask = append(indMask, false)
		}
	}

	if d.CSRetType != 0 && len(pTys) > 0 {
		fp.cSRet = true
		fp.retTy = "void"
		pAttrs[0] = fmt.Sprintf("sret(%s)", e.llType(d.CSRetType))
	} else if !isC && e.goResultsUseSRet(d.ResultTypes) {
		fp.goSRet = true
		fp.retTy = "void"
		pTys = append([]string{"ptr"}, pTys...)
		pAttrs = append([]string{fmt.Sprintf("sret(%s)", origRet)}, pAttrs...)
		indMask = append([]bool{false}, indMask...)
	} else {
		fp.retTy = origRet
	}

	for idx, bvTid := range d.CByValTypes {
		if bvTid != 0 && idx < len(pAttrs) {
			pAttrs[idx] = fmt.Sprintf("byval(%s)", e.llType(bvTid))
		}
	}

	if d.HasClosureEnv && e.tp.useSwiftSelf {
		envIdx := 0
		if fp.goSRet {
			envIdx = 1
		}
		if envIdx < len(pAttrs) {
			if pAttrs[envIdx] != "" {
				pAttrs[envIdx] += " swiftself"
			} else {
				pAttrs[envIdx] = "swiftself"
			}
		}
	}

	fp.paramTys = pTys
	fp.paramAttrs = pAttrs
	fp.goIndirectMask = indMask
	return fp
}

func (e *llEmitter) getOrDeclareRuntime(sym string) *funcProto {
	if fp, ok := e.protos[sym]; ok {
		return fp
	}
	if d := e.declBySym[sym]; d != nil {
		fp := e.buildDeclProto(d)
		e.protos[sym] = fp
		if !e.definedSyms[sym] && !e.declaredSyms[sym] {
			e.declaredSyms[sym] = true
			e.extDecls = append(e.extDecls, formatDeclareLine(fp))
		}
		return fp
	}
	if d := e.declByGoName[sym]; d != nil {
		return e.getOrDeclareRuntime(d.Sym)
	}
	spec, ok := runtimeSigTable[sym]
	if !ok {
		return nil
	}
	decode := func(ch byte) string {
		switch ch {
		case 'v':
			return "void"
		case 'b':
			return "i1"
		case 'c':
			return "i8"
		case 'i':
			return "i32"
		case 'q':
			return "i64"
		case 'd':
			return "double"
		case 'p':
			return "ptr"
		case 's':
			return "%llgo2.string"
		case 'R':
			return "{ ptr, i1 }"
		case 'P':
			return "{ ptr, ptr }"
		default:
			return "void"
		}
	}
	fp := &funcProto{
		sym:          sym,
		retTy:        decode(spec.sig[0]),
		origRetTy:    decode(spec.sig[0]),
		returnsTwice: spec.returnsTwice,
		noUnwind:     spec.noUnwind,
	}
	if e.tp.usePreserveMost {
		if spec.preserveAll {
			fp.cc = "preserve_allcc"
		} else if spec.preserveMost {
			fp.cc = "preserve_mostcc"
		}
	}
	for i := 1; i < len(spec.sig); i++ {
		if spec.sig[i] == '*' {
			fp.variadic = true
			break
		}
		fp.paramTys = append(fp.paramTys, decode(spec.sig[i]))
		fp.paramAttrs = append(fp.paramAttrs, "")
		fp.goIndirectMask = append(fp.goIndirectMask, false)
	}
	e.protos[sym] = fp
	if !e.definedSyms[sym] && !e.declaredSyms[sym] {
		e.declaredSyms[sym] = true
		e.extDecls = append(e.extDecls, formatDeclareLine(fp))
	}
	return fp
}

func formatDeclareLine(fp *funcProto) string {
	var ps []string
	for i, pt := range fp.paramTys {
		if i < len(fp.paramAttrs) && fp.paramAttrs[i] != "" {
			ps = append(ps, pt+" "+fp.paramAttrs[i])
		} else {
			ps = append(ps, pt)
		}
	}
	if fp.variadic {
		ps = append(ps, "...")
	}
	cc := ""
	if fp.cc != "" {
		cc = fp.cc + " "
	}
	attrs := ""
	if fp.returnsTwice {
		attrs += " returns_twice"
	}
	if fp.noUnwind {
		attrs += " nounwind"
	}
	return fmt.Sprintf("declare %s%s @%s(%s)%s", cc, fp.retTy, quoteSym(fp.sym), strings.Join(ps, ", "), attrs)
}

func (e *llEmitter) ensureRelocTargetDeclared(sym string, isFunc bool) {
	if sym == "" || e.definedSyms[sym] || e.declaredSyms[sym] || e.globalSyms[sym] {
		return
	}
	if d := e.declBySym[sym]; d != nil {
		e.getOrDeclareRuntime(d.Sym)
		return
	}
	if _, isRT := runtimeSigTable[sym]; isRT {
		e.getOrDeclareRuntime(sym)
		return
	}
	if isFunc {
		fp := &funcProto{sym: sym, retTy: "void", origRetTy: "void"}
		e.protos[sym] = fp
		e.declaredSyms[sym] = true
		e.extDecls = append(e.extDecls, formatDeclareLine(fp))
	} else {
		e.ensureExternGlobal(sym, "i8")
	}
}

func (e *llEmitter) formatSymPtrConst(sym string, addend int64, isFunc bool) string {
	if sym == "" {
		return "null"
	}
	e.ensureRelocTargetDeclared(sym, isFunc)
	base := "@" + quoteSym(sym)
	if addend == 0 {
		return base
	}
	return fmt.Sprintf("getelementptr inbounds (i8, ptr %s, i64 %d)", base, addend)
}

func (e *llEmitter) formatRelocTargetConst(rel backend.GlobalReloc) string {
	if rel.TargetStr != "" {
		return e.internStr(rel.TargetStr)
	}
	return e.formatSymPtrConst(rel.TargetSym, rel.Addend, rel.TargetIsFunc)
}

func (e *llEmitter) formatRel32Const(targetExpr, baseExpr string) string {
	if e.tp.ptrSize == 4 {
		return fmt.Sprintf("sub (i32 ptrtoint (ptr %s to i32), i32 ptrtoint (ptr %s to i32))", targetExpr, baseExpr)
	}
	return fmt.Sprintf("trunc (i64 sub (i64 ptrtoint (ptr %s to i64), i64 ptrtoint (ptr %s to i64)) to i32)", targetExpr, baseExpr)
}

func formatRawBytesConst(b []byte) (string, string, bool) {
	ty := fmt.Sprintf("[%d x i8]", len(b))
	if len(b) == 0 {
		return ty, "zeroinitializer", true
	}
	allZero := true
	for _, x := range b {
		if x != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ty, "zeroinitializer", true
	}
	return ty, "c" + escapeLLVMRawBytes(b), false
}

func (e *llEmitter) emitGlobalDecl(g *backend.GlobalDecl) string {
	symQ := quoteSym(g.Sym)
	if g.IsExternal {
		gty := "i8"
		if g.Type != 0 {
			gty = e.llType(g.Type)
		}
		kw := "global"
		if g.ReadOnly {
			kw = "constant"
		}
		return fmt.Sprintf("@%s = external %s %s", symQ, kw, gty)
	}

	var tyStr, initStr string
	isZero := true

	if g.Type == 0 {
		if len(g.InitRelocs) == 0 {
			tyStr, initStr, isZero = formatRawBytesConst(g.InitBytes)
		} else {
			relocs := append([]backend.GlobalReloc(nil), g.InitRelocs...)
			sort.Slice(relocs, func(i, j int) bool { return relocs[i].Offset < relocs[j].Offset })
			var elemTys, elemVals []string
			pos := uint32(0)
			for _, rel := range relocs {
				if rel.Offset > pos {
					span := rel.Offset - pos
					var slice []byte
					if int(pos+span) <= len(g.InitBytes) {
						slice = g.InitBytes[pos : pos+span]
					} else {
						slice = make([]byte, span)
					}
					sty, sval, sz := formatRawBytesConst(slice)
					if !sz {
						isZero = false
					}
					elemTys = append(elemTys, sty)
					elemVals = append(elemVals, sty+" "+sval)
				}
				targetC := e.formatRelocTargetConst(rel)
				isZero = false
				if rel.Kind == backend.RelocRel32 {
					baseSym := rel.RelBaseSym
					if baseSym == "" {
						baseSym = g.Sym
					}
					baseC := e.formatSymPtrConst(baseSym, rel.RelBaseAddend, false)
					elemTys = append(elemTys, "i32")
					elemVals = append(elemVals, "i32 "+e.formatRel32Const(targetC, baseC))
					pos = rel.Offset + 4
				} else {
					elemTys = append(elemTys, "ptr")
					elemVals = append(elemVals, "ptr "+targetC)
					pos = rel.Offset + uint32(e.tp.ptrSize)
				}
			}
			if int(pos) < len(g.InitBytes) {
				sty, sval, sz := formatRawBytesConst(g.InitBytes[pos:])
				if !sz {
					isZero = false
				}
				elemTys = append(elemTys, sty)
				elemVals = append(elemVals, sty+" "+sval)
			}
			tyStr = "<{ " + strings.Join(elemTys, ", ") + " }>"
			initStr = "<{ " + strings.Join(elemVals, ", ") + " }>"
		}
	} else {
		tyStr = e.llType(g.Type)
		if len(g.InitBytes) > 0 {
			relocMap := make(map[uint32]backend.GlobalReloc, len(g.InitRelocs))
			for _, rel := range g.InitRelocs {
				relocMap[rel.Offset] = rel
			}
			initStr, isZero = e.buildTypedConst(g.Type, g.InitBytes, 0, relocMap)
		} else {
			initStr = "zeroinitializer"
			isZero = true
		}
	}

	var quals []string
	if g.CoalesceLink && isZero {
		if e.tp.isCOFF && e.layoutOf(g.Type).size > 0 {
			quals = append(quals, "common")
		} else {
			quals = append(quals, "weak")
		}
	} else {
		switch g.Linkage {
		case backend.GlobalInternal:
			quals = append(quals, "internal")
		case backend.GlobalPrivate:
			quals = append(quals, "private")
		case backend.GlobalLinkOnceODR:
			quals = append(quals, "linkonce_odr")
		}
	}
	if g.Hidden {
		quals = append(quals, "hidden")
	}
	if g.UnnamedAddr {
		quals = append(quals, "unnamed_addr")
	}
	if g.ReadOnly {
		quals = append(quals, "constant")
	} else {
		quals = append(quals, "global")
	}
	alignSuffix := ""
	if g.Align != 0 {
		alignSuffix = fmt.Sprintf(", align %d", g.Align)
	}
	return fmt.Sprintf("@%s = %s %s %s%s", symQ, strings.Join(quals, " "), tyStr, initStr, alignSuffix)
}

func (e *llEmitter) buildTypedConst(tid hir.TypeID, data []byte, baseOff uint32, relocs map[uint32]backend.GlobalReloc) (string, bool) {
	if tid == 0 || int(tid) >= len(e.unit.Types) {
		return "zeroinitializer", true
	}
	td := &e.unit.Types[tid]
	readU := func(off uint32, n int) uint64 {
		var v uint64
		for i := 0; i < n && int(off)+i < len(data); i++ {
			v |= uint64(data[int(off)+i]) << uint(i*8)
		}
		return v
	}
	switch td.Kind {
	case hir.TypeBool:
		if readU(baseOff, 1) != 0 {
			return "true", false
		}
		return "false", true
	case hir.TypeInt8, hir.TypeUint8:
		v := readU(baseOff, 1)
		return strconv.FormatUint(v, 10), v == 0
	case hir.TypeInt16, hir.TypeUint16:
		v := readU(baseOff, 2)
		return strconv.FormatUint(v, 10), v == 0
	case hir.TypeInt32, hir.TypeUint32:
		v := readU(baseOff, 4)
		return strconv.FormatUint(v, 10), v == 0
	case hir.TypeInt64, hir.TypeUint64:
		v := readU(baseOff, 8)
		return strconv.FormatInt(int64(v), 10), v == 0
	case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		v := readU(baseOff, int(e.tp.wordSize))
		return strconv.FormatInt(int64(v), 10), v == 0
	case hir.TypeFloat32:
		bits := uint32(readU(baseOff, 4))
		f := float64(math.Float32frombits(bits))
		return fmt.Sprintf("0x%016X", math.Float64bits(f)), bits == 0
	case hir.TypeFloat64:
		bits := readU(baseOff, 8)
		return fmt.Sprintf("0x%016X", bits), bits == 0
	case hir.TypeComplex64:
		r := uint32(readU(baseOff, 4))
		im := uint32(readU(baseOff+4, 4))
		if r == 0 && im == 0 {
			return "zeroinitializer", true
		}
		return fmt.Sprintf("{ float 0x%016X, float 0x%016X }",
			math.Float64bits(float64(math.Float32frombits(r))),
			math.Float64bits(float64(math.Float32frombits(im)))), false
	case hir.TypeComplex128:
		r := readU(baseOff, 8)
		im := readU(baseOff+8, 8)
		if r == 0 && im == 0 {
			return "zeroinitializer", true
		}
		return fmt.Sprintf("{ double 0x%016X, double 0x%016X }", r, im), false
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		if rel, ok := relocs[baseOff]; ok {
			return e.formatRelocTargetConst(rel), false
		}
		v := readU(baseOff, int(e.tp.ptrSize))
		if v == 0 {
			return "null", true
		}
		return fmt.Sprintf("inttoptr (%s %d to ptr)", e.tp.ptrIntTy, v), false
	case hir.TypeString:
		pStr := "null"
		pZero := true
		if rel, ok := relocs[baseOff]; ok {
			pStr = e.formatRelocTargetConst(rel)
			pZero = false
		}
		wa := e.tp.wordSize
		if wa == 8 && e.tp.i64Align < 8 {
			wa = e.tp.i64Align
		}
		lenOff := baseOff + uint32(alignUp(e.tp.ptrSize, wa))
		lv := readU(lenOff, int(e.tp.wordSize))
		if pZero && lv == 0 {
			return "zeroinitializer", true
		}
		return fmt.Sprintf("{ ptr %s, %s %d }", pStr, e.tp.wordTy, int64(lv)), false
	case hir.TypeSlice:
		pStr := "null"
		pZero := true
		if rel, ok := relocs[baseOff]; ok {
			pStr = e.formatRelocTargetConst(rel)
			pZero = false
		}
		wa := e.tp.wordSize
		if wa == 8 && e.tp.i64Align < 8 {
			wa = e.tp.i64Align
		}
		off1 := uint32(alignUp(e.tp.ptrSize, wa))
		off2 := uint32(alignUp(int64(off1)+e.tp.wordSize, wa))
		lv := readU(baseOff+off1, int(e.tp.wordSize))
		cv := readU(baseOff+off2, int(e.tp.wordSize))
		if pZero && lv == 0 && cv == 0 {
			return "zeroinitializer", true
		}
		return fmt.Sprintf("{ ptr %s, %s %d, %s %d }", pStr, e.tp.wordTy, int64(lv), e.tp.wordTy, int64(cv)), false
	case hir.TypeInterface:
		p0, z0 := "null", true
		if rel, ok := relocs[baseOff]; ok {
			p0, z0 = e.formatRelocTargetConst(rel), false
		}
		p1, z1 := "null", true
		if rel, ok := relocs[baseOff+uint32(e.tp.ptrSize)]; ok {
			p1, z1 = e.formatRelocTargetConst(rel), false
		}
		if z0 && z1 {
			return "zeroinitializer", true
		}
		return fmt.Sprintf("{ ptr %s, ptr %s }", p0, p1), false
	case hir.TypeArray:
		if td.Len <= 0 || (td.Size == 0 && td.Len > 65536) {
			return "zeroinitializer", true
		}
		el := e.layoutOf(td.Elem)
		ety := e.llType(td.Elem)
		if td.Elem != 0 && int(td.Elem) < len(e.unit.Types) &&
			(e.unit.Types[td.Elem].Kind == hir.TypeUint8 || e.unit.Types[td.Elem].Kind == hir.TypeInt8) {
			end := int(baseOff) + int(td.Len)
			var slice []byte
			if end <= len(data) {
				slice = data[baseOff:end]
			} else {
				slice = make([]byte, td.Len)
				if int(baseOff) < len(data) {
					copy(slice, data[baseOff:])
				}
			}
			_, s, z := formatRawBytesConst(slice)
			return s, z
		}
		elems := make([]string, td.Len)
		allZero := true
		for i := int64(0); i < td.Len; i++ {
			ev, ez := e.buildTypedConst(td.Elem, data, baseOff+uint32(i*el.size), relocs)
			if !ez {
				allZero = false
			}
			elems[i] = ety + " " + ev
		}
		if allZero {
			return "zeroinitializer", true
		}
		return "[ " + strings.Join(elems, ", ") + " ]", false
	case hir.TypeStruct, hir.TypeTuple:
		if len(td.Fields) == 0 {
			return "zeroinitializer", true
		}
		var off int64
		elems := make([]string, len(td.Fields))
		allZero := true
		for i, f := range td.Fields {
			fl := e.layoutOf(f.Type)
			off = alignUp(off, fl.align)
			fty := e.llType(f.Type)
			fv, fz := e.buildTypedConst(f.Type, data, baseOff+uint32(off), relocs)
			if !fz {
				allZero = false
			}
			elems[i] = fty + " " + fv
			off += fl.size
		}
		if allZero {
			return "zeroinitializer", true
		}
		return "{ " + strings.Join(elems, ", ") + " }", false
	default:
		return "zeroinitializer", true
	}
}

// EmitPortableLL renders a Low-MIR backend.Unit into clean, opaque-pointer
// portable LLVM IR (.ll) compatible with LLVM 18–22 and vendor forks.
func EmitPortableLL(unit *backend.Unit) string {
	e := newLLEmitter(unit)

	// 1. Pre-register prototypes for all unit declarations.
	for i := range unit.Decls {
		d := &unit.Decls[i]
		if _, ok := e.protos[d.Sym]; ok {
			continue
		}
		fp := e.buildDeclProto(d)
		e.protos[d.Sym] = fp
		if d.IsExternal && !e.definedSyms[d.Sym] && !e.declaredSyms[d.Sym] {
			e.declaredSyms[d.Sym] = true
			e.extDecls = append(e.extDecls, formatDeclareLine(fp))
		}
	}

	// 2. Pre-intern all OpConstString literals across functions.
	for _, fn := range unit.Funcs {
		if fn == nil {
			continue
		}
		for i := range fn.Values {
			if fn.Values[i].Op == mir.OpConstString && fn.Values[i].AuxSym != "" {
				e.internStr(fn.Values[i].AuxSym)
			}
		}
	}

	// 3. Emit all unit globals (may lazily intern .str constants and declare extern reloc targets).
	globalLines := make([]string, 0, len(unit.Globals))
	for i := range unit.Globals {
		globalLines = append(globalLines, e.emitGlobalDecl(&unit.Globals[i]))
	}

	// 4. Emit all defined functions into a body buffer (may lazily add runtime/intrinsic decls).
	var funcBuf strings.Builder
	emittedFn := make(map[string]bool, len(unit.Funcs))
	var ctors []backend.FuncDecl
	for i := range unit.Decls {
		d := &unit.Decls[i]
		if d.CtorPriority != 0 && !d.IsExternal {
			ctors = append(ctors, *d)
		}
	}

	for _, fn := range unit.Funcs {
		if fn == nil || emittedFn[fn.Name] {
			continue
		}
		emittedFn[fn.Name] = true
		d := e.declBySym[fn.Name]
		if d == nil {
			d = e.declByGoName[fn.Name]
		}
		e.emitFunction(&funcBuf, fn, d)
	}

	// Legacy EntryMain synthesis when unit was passed without LowerRTTI.
	if unit.EntryMain != "" && !emittedFn["main"] {
		e.getOrDeclareRuntime("__llgo2_rt_init")
		if unit.EntryMainIsCoro {
			e.getOrDeclareRuntime("__llgo2_sched_run")
		}
		funcBuf.WriteString("define i32 @main(i32 %argc, ptr %argv) {\nentry:\n")
		funcBuf.WriteString("  call void @__llgo2_rt_init()\n")
		for _, isym := range unit.InitSyms {
			fmt.Fprintf(&funcBuf, "  call void @%s()\n", quoteSym(isym))
		}
		fmt.Fprintf(&funcBuf, "  call void @%s()\n", quoteSym(unit.EntryMain))
		if unit.EntryMainIsCoro {
			funcBuf.WriteString("  call void @__llgo2_sched_run()\n")
		}
		funcBuf.WriteString("  ret i32 0\n}\n\n")
	}

	// 5. Stitch final LLVM IR module in clean top-down order.
	var sb strings.Builder
	sb.WriteString("; Generated by llgo2 Tier-0 Pure-Go Portable IR Emitter\n")
	fmt.Fprintf(&sb, "source_filename = %q\n", unit.PkgPath)
	if unit.Target != nil && unit.Target.Triple != "" {
		fmt.Fprintf(&sb, "target triple = %q\n", unit.Target.Triple)
	}
	fmt.Fprintf(&sb, "\n%%llgo2.string = type { ptr, %s }\n", e.tp.wordTy)
	fmt.Fprintf(&sb, "%%llgo2.slice = type { ptr, %s, %s }\n", e.tp.wordTy, e.tp.wordTy)
	sb.WriteString("%llgo2.iface = type { ptr, ptr }\n")
	sb.WriteString("%llgo2.complex64 = type { float, float }\n")
	sb.WriteString("%llgo2.complex128 = type { double, double }\n\n")

	for _, s := range e.strOrder {
		fmt.Fprintf(&sb, "%s = private unnamed_addr constant [%d x i8] c%s, align 1\n",
			e.strConsts[s], len(s)+1, escapeLLVMString(s))
	}
	if len(e.strOrder) > 0 {
		sb.WriteByte('\n')
	}

	for _, line := range e.extGlobDecls {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	for _, line := range globalLines {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	if len(e.extGlobDecls) > 0 || len(globalLines) > 0 {
		sb.WriteByte('\n')
	}

	if len(ctors) > 0 {
		entries := make([]string, len(ctors))
		for i, cd := range ctors {
			entries[i] = fmt.Sprintf("{ i32, ptr, ptr } { i32 %d, ptr @%s, ptr null }", cd.CtorPriority, quoteSym(cd.Sym))
		}
		fmt.Fprintf(&sb, "@llvm.global_ctors = appending global [%d x { i32, ptr, ptr }] [ %s ]\n\n",
			len(entries), strings.Join(entries, ", "))
	}

	for _, line := range e.extDecls {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	for _, k := range e.intrDeclOrder {
		sb.WriteString(e.intrDecls[k])
		sb.WriteByte('\n')
	}
	if len(e.extDecls) > 0 || len(e.intrDeclOrder) > 0 {
		sb.WriteByte('\n')
	}

	sb.WriteString(funcBuf.String())
	return sb.String()
}

const hexDigits = "0123456789ABCDEF"

func quoteSym(s string) string {
	if s == "" {
		return `""`
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$') {
			return fmt.Sprintf("%q", s)
		}
	}
	if s[0] >= '0' && s[0] <= '9' {
		return fmt.Sprintf("%q", s)
	}
	return s
}

func escapeLLVMString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + 8)
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 32 && c <= 126 && c != '"' && c != '\\' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('\\')
			sb.WriteByte(hexDigits[c>>4])
			sb.WriteByte(hexDigits[c&0xF])
		}
	}
	sb.WriteString("\\00\"")
	return sb.String()
}

func escapeLLVMRawBytes(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b)*2 + 4)
	sb.WriteByte('"')
	for _, c := range b {
		if c >= 32 && c <= 126 && c != '"' && c != '\\' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('\\')
			sb.WriteByte(hexDigits[c>>4])
			sb.WriteByte(hexDigits[c&0xF])
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func formatFloatHex(ty string, f float64) string {
	if ty == "float" {
		f = float64(float32(f))
	}
	return fmt.Sprintf("0x%016X", math.Float64bits(f))
}

// Unused helper guard for binary import kept ready for future extensions.
var _ = binary.LittleEndian
