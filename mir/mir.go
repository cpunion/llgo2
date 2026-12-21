// Package mir implements llgo2's Flat Arena Go-MIR: the single SSA IR used
// across all Go-semantic optimizations, loop strip-mining preemption, stackless
// coroutine lowering, GC write barriers, ABI lowering, and backend codegen
// (Pure-Go Tier-0 and Self-Owned LLVM 22 C++20 Shim).
//
// Design principles (aligned with Go's cmd/compile/internal/ssa):
//   - Flat value/block arenas indexed by ValueID/BlockID (uint32) — zero boxed
//     instruction interfaces, minimal GC pressure, cache-friendly traversal.
//   - Flat argument pool ([]ValueID) — zero per-instruction slice allocations.
//   - Explicit memory order token (Mem ValueID) threaded through all side-effect
//     and memory operations.
package mir

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// ValueID is a 0-based index into Func.Values. NoValue represents an absent value.
type ValueID uint32

const NoValue ValueID = ^ValueID(0)

// BlockID is a 0-based index into Func.Blocks.
type BlockID uint32

const NoBlock BlockID = ^BlockID(0)

// Op identifies a Go-MIR operation (High-MIR Go-semantic ops + Low-MIR scalar/mem ops).
type Op uint16

const (
	OpInvalid Op = iota

	// Initial state & SSA control.
	OpInitMem // Entry memory token (always ValueID 0)
	OpParam   // Function parameter (AuxInt = param index)
	OpPhi     // SSA phi node (args correspond 1:1 with block Preds)

	// Constants.
	OpConstInt
	OpConstFloat
	OpConstBool
	OpConstString
	OpConstNil

	// Scalar arithmetic & comparisons.
	OpAdd
	OpSub
	OpMul
	OpDiv
	OpRem
	OpCmpEq
	OpCmpNeq
	OpCmpLt
	OpCmpLeq
	OpCmpGt
	OpCmpGeq
	OpBitAnd
	OpBitOr
	OpBitXor
	OpShl
	OpShr
	OpNeg
	OpNot
	OpConvert // Numeric / pointer / bool type conversion

	// Memory & allocation (all carry an explicit Mem token as last arg and produce/thread Mem).
	OpAlloc        // Stack allocation (Flags: FlagNoScan, FlagEscapes)
	OpHeapAlloc    // Heap allocation of AuxInt bytes via runtime allocator (ptr, mem)
	OpGlobalAddr   // Address of package-level global variable (AuxSym = symbol)
	OpFieldAddr    // Address of struct field (arg0=structPtr, AuxInt=fieldIdx)
	OpFieldExtract // Extract field from struct value (arg0=structVal, AuxInt=fieldIdx)
	OpLoad         // Load(ptr, mem)
	OpStore        // Store(ptr, val, mem) -> mem
	OpWriteBarrier // Hybrid WB(dst, val, mem) -> mem

	// High-MIR Go semantic operations.
	OpSliceIndex    // Bounds-checked slice/array/string index preserving original index width
	OpStringLen     // Extract length of Go string
	OpStringConcat  // Concatenate two Go strings (a, b, mem)
	OpStringEq      // Compare two Go strings for equality (a, b, mem)
	OpNilCheck      // Explicit nil check
	OpMakeInterface // Box concrete value into interface
	OpIfaceInvoke   // Dynamic interface method invocation
	OpDeferPush     // Defer registration (eligible for OpenDefer lowering)
	OpDeferRun      // Execute deferred calls on exit/panic
	OpGoSpawn       // Spawn goroutine / stackless coroutine

	// Calls & intrinsics (all thread explicit Mem token as last arg).
	OpCall        // Direct Go call(args..., mem)
	OpForeignCall // C / stdcall / wasmimport call(args..., mem); Flags: FlagCWrapSafe / FlagNonBlocking / FlagVariadicC
	OpIntrinsic   // Compiler builtin (llgo.*) or portable hardware intrinsic (llvm.*)

	// Preemption & stackless coroutine operations.
	OpPreemptCheck // Cooperative safepoint check: if unlikely(g.preempt != 0) { yield }
	OpCoroSuspend  // Explicit stackless coroutine suspension point

	// M3 Core Go aggregate/runtime operations (ordinals 51..64).
	OpPackTuple     // Pack tuple values (v0, v1, ...) -> TypeTuple
	OpExtractTuple  // Extract element AuxInt from TypeTuple value
	OpSliceCap      // Extract cap from Go slice {ptr, len, cap}
	OpSliceMake     // make([]T, len, cap, mem) -> slice (AuxInt = elemSize)
	OpSliceAppend   // append(slice, elem, mem) -> slice (AuxInt = elemSize)
	OpSliceSub      // subslice/substring(base, lo, hi) -> slice/string (AuxInt = elemSize)
	OpSliceElemAddr // Bounds-checked element address for s[i]=v / a[i]=v (respects FlagInBounds)
	OpMakeClosure   // Build closure {code=@AuxSym, env=arg0}
	OpCallClosure   // Indirect call closure(arg0=closure, arg1..=args, last=mem) (AuxInt = sigTypeID)
	OpMapMake       // make(map[K]V, mem) (AuxInt = valSize)
	OpMapGet        // m[k] (AuxInt=0) or v,ok:=m[k] (AuxInt=1) (args: m, key, mem)
	OpMapSet        // m[k] = v (args: m, key, val, mem) (AuxInt = valSize)
	OpMapDelete     // delete(m, k) (args: m, key, mem)
	OpMapLen        // len(m) (args: m, mem)

	// M4 Concurrency & stackless coroutine channel operations (ordinals 65..70).
	OpChanMake    // make(chan T, cap, mem) (AuxInt = elemSize)
	OpChanSend    // High-MIR blocking ch <- val (args: ch, val, mem) (AuxInt = elemSize)
	OpChanRecv    // High-MIR blocking <-ch / v,ok:=<-ch (args: ch, mem) (AuxInt = elemSize, AuxSym="ok" if comma-ok)
	OpChanClose   // close(ch) (args: ch, mem)
	OpChanTrySend // Low-MIR non-blocking try-send (args: ch, valPtr, mem) (AuxInt = elemSize) -> bool
	OpChanTryRecv // Low-MIR non-blocking try-recv (args: ch, outValPtr, outOkPtr, mem) (AuxInt = elemSize) -> bool
	OpTypeAssert  // Interface type assertion (args: iface, mem) (AuxInt = typeHash, AuxSym="ok" if comma-ok)

	// M7 Language Long-Tail operations (ordinals 72..82).
	OpCopy             // copy(dst, src, mem) (AuxInt = elemSize) -> int
	OpClear            // clear(s or m, mem) (AuxInt = elemSize, AuxSym="map" if map)
	OpSliceAppendSlice // append(dst, src..., mem) (AuxInt = elemSize) -> slice
	OpUnsafeAdd        // unsafe.Add(ptr, offset) -> ptr
	OpUnsafeSlice      // unsafe.Slice(ptr, len) -> slice
	OpUnsafeData       // unsafe.SliceData(s) / unsafe.StringData(s) -> ptr
	OpUnsafeString     // unsafe.String(ptr, len) -> string
	OpPanic            // panic(ifaceVal, mem)
	OpRecover          // recover(mem) -> ifaceVal
	OpMapIterInit      // mapIterInit(m, mem) -> iterPtr
	OpMapIterNext      // mapIterNext(iterPtr, mem) (AuxInt = keyKind) -> TypeTuple{K, V, ok}

	// M8 Complex number operations (ordinals 83..86).
	OpConstComplex // Constant complex (AuxSym = "re,im")
	OpComplexMake  // complex(r, i) -> complex64 / complex128
	OpComplexReal  // real(c) -> float32 / float64
	OpComplexImag  // imag(c) -> float32 / float64

	// M22 Native SIMD vector operation (ordinal 87; ADR-07).
	// AuxInt encodes SIMDOp (low 16 bits) | immediate (bits 16..63).
	OpSIMD

	// M27 Native 1-phase blocking multi-channel select (ordinal 88).
	// Args: (ch_0, valOrElemSlot_0, nilOrOkSlot_0, ..., ch_{N-1}, valOrElemSlot_{N-1}, nilOrOkSlot_{N-1}, mem).
	// AuxInt: bitmask of isSend (bit i == 1 => case i is send; bit i == 0 => case i is recv).
	// Returns chosen case index (int64, 0..N-1).
	OpChanSelect

	// Core-IR primitives for pure-Go mir/lower (ordinals 89..91).
	OpSelect       // Pure SSA branchless select(cond, trueVal, falseVal) -> T
	OpCallIndirect // Indirect call(fnPtr, arg0..., mem) (AuxInt = sigTypeID, AuxSym = optional WPD key)
	OpPtrIndex     // Pointer GEP(basePtr, idx) -> ptr (AuxInt=0: inbounds elem[Type]; AuxInt=1: raw byte; AuxInt=2: inbounds byte)
)

func (o Op) String() string {
	names := [...]string{
		OpInvalid:          "invalid",
		OpInitMem:          "initmem",
		OpParam:            "param",
		OpPhi:              "phi",
		OpConstInt:         "const.int",
		OpConstFloat:       "const.float",
		OpConstBool:        "const.bool",
		OpConstString:      "const.str",
		OpConstNil:         "const.nil",
		OpAdd:              "add",
		OpSub:              "sub",
		OpMul:              "mul",
		OpDiv:              "div",
		OpRem:              "rem",
		OpCmpEq:            "cmp.eq",
		OpCmpNeq:           "cmp.neq",
		OpCmpLt:            "cmp.lt",
		OpCmpLeq:           "cmp.leq",
		OpCmpGt:            "cmp.gt",
		OpCmpGeq:           "cmp.geq",
		OpBitAnd:           "and",
		OpBitOr:            "or",
		OpBitXor:           "xor",
		OpShl:              "shl",
		OpShr:              "shr",
		OpNeg:              "neg",
		OpNot:              "not",
		OpConvert:          "convert",
		OpAlloc:            "alloc",
		OpHeapAlloc:        "heap.alloc",
		OpGlobalAddr:       "global.addr",
		OpFieldAddr:        "field.addr",
		OpFieldExtract:     "field.extract",
		OpLoad:             "load",
		OpStore:            "store",
		OpWriteBarrier:     "wb",
		OpSliceIndex:       "go.slice_index",
		OpStringLen:        "go.str_len",
		OpStringConcat:     "go.str_concat",
		OpStringEq:         "go.str_eq",
		OpNilCheck:         "go.nil_check",
		OpMakeInterface:    "go.make_iface",
		OpIfaceInvoke:      "go.iface_invoke",
		OpDeferPush:        "go.defer_push",
		OpDeferRun:         "go.defer_run",
		OpGoSpawn:          "go.spawn",
		OpCall:             "call",
		OpForeignCall:      "foreign.call",
		OpIntrinsic:        "intrinsic",
		OpPreemptCheck:     "coro.preempt_check",
		OpCoroSuspend:      "coro.suspend",
		OpPackTuple:        "tuple.pack",
		OpExtractTuple:     "tuple.extract",
		OpSliceCap:         "go.slice_cap",
		OpSliceMake:        "go.slice_make",
		OpSliceAppend:      "go.slice_append",
		OpSliceSub:         "go.slice_sub",
		OpSliceElemAddr:    "go.slice_elem_addr",
		OpMakeClosure:      "go.make_closure",
		OpCallClosure:      "go.call_closure",
		OpMapMake:          "go.map_make",
		OpMapGet:           "go.map_get",
		OpMapSet:           "go.map_set",
		OpMapDelete:        "go.map_delete",
		OpMapLen:           "go.map_len",
		OpChanMake:         "go.chan_make",
		OpChanSend:         "go.chan_send",
		OpChanRecv:         "go.chan_recv",
		OpChanClose:        "go.chan_close",
		OpChanTrySend:      "coro.chan_try_send",
		OpChanTryRecv:      "coro.chan_try_recv",
		OpTypeAssert:       "go.type_assert",
		OpCopy:             "go.copy",
		OpClear:            "go.clear",
		OpSliceAppendSlice: "go.slice_append_slice",
		OpUnsafeAdd:        "unsafe.add",
		OpUnsafeSlice:      "unsafe.slice",
		OpUnsafeData:       "unsafe.data",
		OpUnsafeString:     "unsafe.string",
		OpPanic:            "go.panic",
		OpRecover:          "go.recover",
		OpMapIterInit:      "go.map_iter_init",
		OpMapIterNext:      "go.map_iter_next",
		OpConstComplex:     "const.complex",
		OpComplexMake:      "complex.make",
		OpComplexReal:      "complex.real",
		OpComplexImag:      "complex.imag",
		OpSIMD:             "simd",
		OpChanSelect:       "go.chan_select",
		OpSelect:           "select",
		OpCallIndirect:     "call.indirect",
		OpPtrIndex:         "ptr.index",
	}
	if int(o) < len(names) && names[o] != "" {
		return names[o]
	}
	return fmt.Sprintf("op(%d)", o)
}

// RequiresMem reports whether an op must carry a valid memory token as its last argument.
func (o Op) RequiresMem() bool {
	switch o {
	case OpAlloc, OpHeapAlloc, OpLoad, OpStore, OpWriteBarrier,
		OpStringConcat, OpStringEq,
		OpIfaceInvoke, OpDeferPush, OpDeferRun, OpGoSpawn,
		OpCall, OpForeignCall, OpCallIndirect, OpIntrinsic, OpSIMD, OpPreemptCheck, OpCoroSuspend,
		OpSliceMake, OpSliceAppend, OpCallClosure,
		OpMapMake, OpMapGet, OpMapSet, OpMapDelete, OpMapLen,
		OpChanMake, OpChanSend, OpChanRecv, OpChanClose, OpChanTrySend, OpChanTryRecv, OpChanSelect, OpTypeAssert,
		OpCopy, OpClear, OpSliceAppendSlice, OpUnsafeSlice, OpUnsafeString, OpPanic, OpRecover, OpMapIterInit, OpMapIterNext:
		return true
	default:
		return false
	}
}

// ProducesMem reports whether an op produces a new memory state token.
func (o Op) ProducesMem() bool {
	switch o {
	case OpInitMem, OpAlloc, OpHeapAlloc, OpStore, OpWriteBarrier,
		OpStringConcat, OpStringEq,
		OpIfaceInvoke, OpDeferPush, OpDeferRun, OpGoSpawn,
		OpCall, OpForeignCall, OpCallIndirect, OpIntrinsic, OpSIMD, OpPreemptCheck, OpCoroSuspend,
		OpSliceMake, OpSliceAppend, OpCallClosure,
		OpMapMake, OpMapGet, OpMapSet, OpMapDelete, OpMapLen,
		OpChanMake, OpChanSend, OpChanRecv, OpChanClose, OpChanTrySend, OpChanTryRecv, OpChanSelect, OpTypeAssert,
		OpCopy, OpClear, OpSliceAppendSlice, OpUnsafeSlice, OpUnsafeString, OpPanic, OpRecover, OpMapIterInit, OpMapIterNext:
		return true
	default:
		return false
	}
}

// ValueFlags attach analysis and lowering facts directly to a flat Value.
type ValueFlags uint32

const (
	FlagNonNil       ValueFlags = 1 << iota // Proven non-nil
	FlagInBounds                            // Proven in-bounds (BCE elided)
	FlagNoScan                              // Allocation contains no GC pointers
	FlagEscapes                             // Allocation escapes to heap
	_                                       // Reserved bit (wire compatibility with cshim_internal.h)
	FlagCWrapSafe                           // ForeignCall wrapped with default enterC/exitC
	FlagNonBlocking                         // ForeignCall proven/declared non-blocking (unwrapped)
	FlagVariadicC                           // C ABI variadic call
	FlagInLoop                              // Instruction resides inside a loop SCC
	FlagIsMem                               // Value represents a memory token
	FlagVolatile                            // Volatile load/store (e.g. defer active flag across setjmp/longjmp)
	FlagStackSlice                          // Non-escaping small OpSliceMake promoted to stack alloca
	FlagNoEnterC                            // Coalesced Tier-1 OpForeignCall: elide TLS enter (already in C)
	FlagNoExitC                             // Coalesced Tier-1 OpForeignCall: elide TLS exit (next call exits)
	FlagZeroAppend                          // OpSliceMake only consumed as src of OpSliceAppendSlice (zero-fill without temp alloc)
	FlagStackBox                            // Non-escaping OpMakeInterface value boxed on stack alloca (0 heap alloc)
	FlagZeroCopyBytes                       // Non-escaping read-only []byte(s) aliases string backing bytes directly (0 alloc, 0 copy)
	FlagStackAppend                         // Non-escaping append(nil, ...) uses a 32-byte stack buffer fast path before heap growth
	FlagBoundedLoop                         // OpPreemptCheck belongs to a bounded counted loop (GC safepoint only, not coroutine suspend site)
	FlagStackMap                            // Non-escaping small OpMapMake promoted to stack Map + 1 inline 8-slot Swiss group
	FlagNoZeroInit                          // OpAlloc: skip entry-block zero initialization (scratch / non-pointer stack buffers)
	FlagNoGCRoot                            // OpAlloc: runtime metadata slot (e.g. .eh.catch, .panic.frame, .gc.frame), excluded from GC root scanning
	FlagDStackBox                           // Non-escaping OpMakeInterface value boxed in a Per-G dstack slot (args[1] = slot ptr; 0 heap alloc)
)

// TermKind identifies how a basic block transfers control.
type TermKind uint8

const (
	TermInvalid     TermKind = iota
	TermJump                 // Unconditional jump to Succs[0]
	TermBranch               // Conditional branch on Cond: true -> Succs[0], false -> Succs[1]
	TermReturn               // Return RetVal (or NoValue) with final Mem token
	TermUnreachable          // Unreachable / panic exit
	TermSwitch               // Pure constant-integer multi-way switch on Cond (default = Succs[0], SwitchKeys/SwitchTargets)
)

// Value is a compact flat-arena SSA node.
type Value struct {
	ID     ValueID
	Block  BlockID
	Op     Op
	Type   hir.TypeID
	AuxInt int64
	AuxSym string
	ArgOff uint32
	ArgLen uint16
	Flags  ValueFlags
	Line   uint32
}

// Block is a flat-arena basic block.
type Block struct {
	ID            BlockID
	Label         string
	Preds         []BlockID
	Succs         []BlockID
	Values        []ValueID
	Term          TermKind
	Cond          ValueID   // For TermBranch and TermSwitch (scrutinee)
	RetVal        ValueID   // For TermReturn (NoValue if void)
	TermMem       ValueID   // Memory token exiting the block (for TermReturn)
	SwitchKeys    []int64   // Constant integer keys for TermSwitch (parallel 1:1 with SwitchTargets)
	SwitchTargets []BlockID // Target blocks for TermSwitch (Succs[0] is default; Succs holds deduplicated targets)
}

// FrameDbgVar describes a source-level local variable or formal parameter stored
// at a known byte offset inside a coroutine frame pointer (used to emit DWARF
// DW_OP_plus_uconst location expressions when DebugInfo is enabled).
type FrameDbgVar struct {
	Name           string     // Original Go source variable name
	Type           hir.TypeID // Original Go variable HIR type
	FrameParam     uint32     // OpParam index holding *Frame (0 for F$resume, 1 for F$coro/F$rescoro)
	FrameOffset    int64      // Exact byte offset inside *Frame matching FrameLayout
	IndirectOffset int64      // Secondary byte offset after deref (non-zero for dstack-promoted slots)
	ArgIndex       uint16     // 1-based parameter index for original Go params, 0 for auto locals
	Line           uint32     // Packed (fileIdx<<20)|relLine source location
	IsIndirect     bool       // True when frame slot stores a pointer to the variable
}

// Func is the flat-arena Go-MIR container for one compiled function.
type Func struct {
	Name           string
	Line           uint32 // Packed (fileIdx<<20)|relLine from HIR FuncSummary
	Target         *target.Spec
	TargetFeatures string // ADR-07 MIR FMV: LLVM "target-features" attribute (e.g. "+avx2,+avx")
	NoInline       bool   // Prevent LLVM from hoisting FMV-outlined instructions above feature guards
	IsCoro         bool   // Stackless native coroutine body (extra tls/frame prefix args)
	IsCoroResume   bool   // Coroutine uniform resume trampoline
	ParamTypes     []hir.TypeID
	ResultTypes    []hir.TypeID
	FrameDbgVars   []FrameDbgVar // Optional coroutine frame variable DWARF mappings (nil unless DebugInfo)
	Blocks         []Block
	Values         []Value
	Args           []ValueID
}

// NewFunc initializes an empty flat-arena Func with an entry block and OpInitMem.
func NewFunc(name string, spec *target.Spec) *Func {
	f := &Func{
		Name:   name,
		Target: spec,
	}
	entry := f.NewBlock("entry")
	f.Emit(entry, OpInitMem, 0, 0, "", FlagIsMem, 0)
	return f
}

// NewBlock appends a new basic block and returns its BlockID.
func (f *Func) NewBlock(label string) BlockID {
	id := BlockID(len(f.Blocks))
	f.Blocks = append(f.Blocks, Block{
		ID:      id,
		Label:   label,
		Cond:    NoValue,
		RetVal:  NoValue,
		TermMem: NoValue,
	})
	return id
}

// Emit appends a new SSA Value into block b using the flat argument pool.
func (f *Func) Emit(b BlockID, op Op, typ hir.TypeID, auxInt int64, auxSym string, flags ValueFlags, line uint32, args ...ValueID) ValueID {
	if op.ProducesMem() {
		flags |= FlagIsMem
	}
	id := ValueID(len(f.Values))
	argOff := uint32(len(f.Args))
	if len(args) > 0 {
		f.Args = append(f.Args, args...)
	}
	f.Values = append(f.Values, Value{
		ID:     id,
		Block:  b,
		Op:     op,
		Type:   typ,
		AuxInt: auxInt,
		AuxSym: auxSym,
		ArgOff: argOff,
		ArgLen: uint16(len(args)),
		Flags:  flags,
		Line:   line,
	})
	f.Blocks[b].Values = append(f.Blocks[b].Values, id)
	return id
}

// ValueArgs returns the argument slice for v from the flat pool.
func (f *Func) ValueArgs(v ValueID) []ValueID {
	val := &f.Values[v]
	if val.ArgLen == 0 {
		return nil
	}
	return f.Args[val.ArgOff : val.ArgOff+uint32(val.ArgLen)]
}

// SetJump terminates block b with an unconditional jump to dst.
func (f *Func) SetJump(b, dst BlockID) {
	blk := &f.Blocks[b]
	blk.Term = TermJump
	blk.Succs = []BlockID{dst}
	f.Blocks[dst].Preds = append(f.Blocks[dst].Preds, b)
}

// SetBranch terminates block b with a conditional branch on cond.
func (f *Func) SetBranch(b BlockID, cond ValueID, thenBlk, elseBlk BlockID) {
	blk := &f.Blocks[b]
	blk.Term = TermBranch
	blk.Cond = cond
	blk.Succs = []BlockID{thenBlk, elseBlk}
	f.Blocks[thenBlk].Preds = append(f.Blocks[thenBlk].Preds, b)
	f.Blocks[elseBlk].Preds = append(f.Blocks[elseBlk].Preds, b)
}

// SetSwitch terminates block b with a multi-way constant-integer switch on scrut.
// Succs[0] is defBlk followed by deduplicated unique case targets so Preds and OpPhi
// edges remain 1:1 without duplicate predecessor entries.
func (f *Func) SetSwitch(b BlockID, scrut ValueID, defBlk BlockID, keys []int64, targets []BlockID) {
	blk := &f.Blocks[b]
	blk.Term = TermSwitch
	blk.Cond = scrut
	blk.SwitchKeys = append([]int64(nil), keys...)
	blk.SwitchTargets = append([]BlockID(nil), targets...)
	succs := make([]BlockID, 0, 1+len(targets))
	succs = append(succs, defBlk)
	seen := make(map[BlockID]bool, 1+len(targets))
	seen[defBlk] = true
	for _, tgt := range targets {
		if !seen[tgt] {
			seen[tgt] = true
			succs = append(succs, tgt)
		}
	}
	blk.Succs = succs
	for _, s := range succs {
		f.Blocks[s].Preds = append(f.Blocks[s].Preds, b)
	}
}

// SetReturn terminates block b with a return value (or NoValue) and final Mem token.
func (f *Func) SetReturn(b BlockID, retVal, mem ValueID) {
	blk := &f.Blocks[b]
	blk.Term = TermReturn
	blk.RetVal = retVal
	blk.TermMem = mem
}

// Format returns a human-readable textual dump of the flat-arena MIR function.
func (f *Func) Format() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "func %s {\n", f.Name)
	for i := range f.Blocks {
		b := &f.Blocks[i]
		fmt.Fprintf(&sb, "b%d (%s):\n", b.ID, b.Label)
		for _, vid := range b.Values {
			v := &f.Values[vid]
			args := f.ValueArgs(vid)
			argStrs := make([]string, len(args))
			for j, a := range args {
				argStrs[j] = fmt.Sprintf("v%d", a)
			}
			extra := ""
			if v.AuxSym != "" {
				extra += fmt.Sprintf(" sym=%q", v.AuxSym)
			}
			if v.AuxInt != 0 || v.Op == OpConstInt || v.Op == OpParam {
				extra += fmt.Sprintf(" aux=%d", v.AuxInt)
			}
			if v.Flags&FlagCWrapSafe != 0 {
				extra += " [cwrap]"
			}
			if v.Flags&FlagNonBlocking != 0 {
				extra += " [nonblocking]"
			}
			if v.Flags&FlagNoEnterC != 0 {
				extra += " [noenterc]"
			}
			if v.Flags&FlagNoExitC != 0 {
				extra += " [noexitc]"
			}
			fmt.Fprintf(&sb, "  v%d = %s(%s)%s\n", v.ID, v.Op, strings.Join(argStrs, ", "), extra)
		}
		switch b.Term {
		case TermJump:
			fmt.Fprintf(&sb, "  jmp b%d\n", b.Succs[0])
		case TermBranch:
			fmt.Fprintf(&sb, "  br v%d ? b%d : b%d\n", b.Cond, b.Succs[0], b.Succs[1])
		case TermReturn:
			if b.RetVal != NoValue {
				fmt.Fprintf(&sb, "  ret v%d (mem=v%d)\n", b.RetVal, b.TermMem)
			} else {
				fmt.Fprintf(&sb, "  ret void (mem=v%d)\n", b.TermMem)
			}
		case TermSwitch:
			fmt.Fprintf(&sb, "  switch v%d default b%d [", b.Cond, b.Succs[0])
			for k := 0; k < len(b.SwitchKeys) && k < len(b.SwitchTargets); k++ {
				if k > 0 {
					sb.WriteString(", ")
				}
				fmt.Fprintf(&sb, "%d: b%d", b.SwitchKeys[k], b.SwitchTargets[k])
			}
			sb.WriteString("]\n")
		case TermUnreachable:
			sb.WriteString("  unreachable\n")
		}
	}
	sb.WriteString("}\n")
	return sb.String()
}
