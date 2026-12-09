// Zero-libffi reflect.Value.Call, reflect.MakeFunc, reflect.Value.Method,
// and funcval{cfunc_ptr} dispatcher (ADR-08).
//
// Because ADR-08 Option 2 passes *funcval in LLVM's swiftself register
// (X20 on arm64, R13 on amd64) — disjoint from all C ABI argument registers —
// __llgo2_reflectcall invokes Go closures, Go top-level functions, MakeFunc
// closures, bound methods, and raw funcval{cfunc_ptr} uniformly with zero
// wrapper thunks and zero libffi dependency.

#if defined(__aarch64__) || defined(__arm64__)
#define LLGO2_ABI_INT_REGS   16
#define LLGO2_ABI_FLOAT_REGS 16
#elif defined(__x86_64__)
#define LLGO2_ABI_INT_REGS   9
#define LLGO2_ABI_FLOAT_REGS 15
#else
#define LLGO2_ABI_INT_REGS   8
#define LLGO2_ABI_FLOAT_REGS 8
#endif

typedef struct {
    uintptr_t Ints[LLGO2_ABI_INT_REGS];
    uint64_t  Floats[LLGO2_ABI_FLOAT_REGS];
    void*     Ptrs[LLGO2_ABI_INT_REGS];
    uint8_t   ReturnIsPtr[(LLGO2_ABI_INT_REGS + 7) / 8];
} llgo2_abi_regargs;

typedef struct {
    uintptr_t fn;
    void*     stack;
    uintptr_t argLen;
    uint8_t   regPtrs[(LLGO2_ABI_INT_REGS + 7) / 8];
} llgo2_makefunc_ctxt;

typedef void (*llgo2_reflect_hook_t)(void* ctxt, void* frame, bool* retValid, void* regs, void* sret_buf);

static llgo2_reflect_hook_t g_llgo2_call_reflect = NULL;
static llgo2_reflect_hook_t g_llgo2_call_method  = NULL;

void __llgo2_register_reflect_hooks(void* call_reflect_fn, void* call_method_fn) {
    g_llgo2_call_reflect = (llgo2_reflect_hook_t)call_reflect_fn;
    g_llgo2_call_method  = (llgo2_reflect_hook_t)call_method_fn;
}

LLGO2_VIS_DEFAULT
void __llgo2_dispatch_makefunc(void* ctxt, void* caller_sp, void* sret_buf, void* regs, int is_method) {
    llgo2_reflect_hook_t hook = is_method ? g_llgo2_call_method : g_llgo2_call_reflect;
    if (!hook) {
        fprintf(stderr, "fatal error: reflect %s hook not registered\n",
                is_method ? "callMethod" : "callReflect");
        abort();
    }
    llgo2_abi_regargs* ra = (llgo2_abi_regargs*)regs;
    if (ra) {
        memset(ra->Ptrs, 0, sizeof(ra->Ptrs));
        memset(ra->ReturnIsPtr, 0, sizeof(ra->ReturnIsPtr));
    }
    struct {
        llgo2_gc_frame      hdr;
        void*               slot0;
        llgo2_gc_range_root ranges[2];
    } gcf;
    gcf.hdr.prev = __llgo2_tls.gc_frame;
    gcf.hdr.nslots = 1;
    gcf.hdr.nranges = ra ? 2u : 0u;
    gcf.slot0 = ctxt;
    if (ra) {
        gcf.ranges[0].base = ra->Ints;
        gcf.ranges[0].ptrdata = sizeof(ra->Ints);
        gcf.ranges[0].bitmap = ~0ULL;
        gcf.ranges[1].base = ra->Ptrs;
        gcf.ranges[1].ptrdata = sizeof(ra->Ptrs);
        gcf.ranges[1].bitmap = ~0ULL;
    }
    __llgo2_tls.gc_frame = &gcf.hdr;
    bool retValid = false;
    hook(ctxt, caller_sp, &retValid, regs, sret_buf);
    __llgo2_tls.gc_frame = gcf.hdr.prev;
}

#ifdef __APPLE__
#define LLGO2_ASM_SYM(name) "_" name
#else
#define LLGO2_ASM_SYM(name) name
#endif
#ifdef __linux__
#define LLGO2_ELF_FUNC_TYPE(name) ".type " LLGO2_ASM_SYM(name) ", %function\n"
#define LLGO2_ELF_FUNC_SIZE(name) ".size " LLGO2_ASM_SYM(name) ", .-" LLGO2_ASM_SYM(name) "\n"
#else
#define LLGO2_ELF_FUNC_TYPE(name) ""
#define LLGO2_ELF_FUNC_SIZE(name) ""
#endif
#ifdef _WIN32
#define LLGO2_CFI(dir) ""
#if defined(__aarch64__) || defined(__arm64__)
#define LLGO2_SEH(dir) "  " dir "\n"
#else
#define LLGO2_SEH(dir) ""
#endif
#else
#define LLGO2_CFI(dir) "  " dir "\n"
#define LLGO2_SEH(dir) ""
#endif

#if defined(__aarch64__) || defined(__arm64__)

extern void __llgo2_reflectcall_arm64(
    void*    fv,
    void*    code,
    void*    regs,
    void*    stack_args,
    uint32_t stack_arg_bytes,
    void*    stack_ret_ptr);

__asm__(
    ".text\n"
    ".p2align 2\n"
    LLGO2_ELF_FUNC_TYPE("__llgo2_reflectcall_arm64")
    ".globl " LLGO2_ASM_SYM("__llgo2_reflectcall_arm64") "\n"
    LLGO2_SEH(".seh_proc __llgo2_reflectcall_arm64")
    LLGO2_ASM_SYM("__llgo2_reflectcall_arm64") ":\n"
    LLGO2_CFI(".cfi_startproc")
    "  stp x29, x30, [sp, #-64]!\n"
    LLGO2_SEH(".seh_save_fplr_x 64")
    LLGO2_CFI(".cfi_def_cfa_offset 64")
    LLGO2_CFI(".cfi_offset x29, -64")
    LLGO2_CFI(".cfi_offset x30, -56")
    "  stp x19, x20, [sp, #16]\n"
    LLGO2_SEH(".seh_save_regp x19, 16")
    LLGO2_CFI(".cfi_offset x19, -48")
    LLGO2_CFI(".cfi_offset x20, -40")
    "  stp x21, x22, [sp, #32]\n"
    LLGO2_SEH(".seh_save_regp x21, 32")
    LLGO2_CFI(".cfi_offset x21, -32")
    LLGO2_CFI(".cfi_offset x22, -24")
    "  stp x23, x24, [sp, #48]\n"
    LLGO2_SEH(".seh_save_regp x23, 48")
    LLGO2_CFI(".cfi_offset x23, -16")
    LLGO2_CFI(".cfi_offset x24, -8")
    "  mov x29, sp\n"
    LLGO2_SEH(".seh_set_fp")
    LLGO2_SEH(".seh_endprologue")
    LLGO2_CFI(".cfi_def_cfa x29, 64")
    "  mov x20, x0\n"             // swiftself = fv
    "  mov x21, x1\n"             // code = *(void**)fv
    "  mov x19, x2\n"             // regs = &regArgs
    "  mov x22, x5\n"             // stack_ret_ptr -> x8
    "  cbz w4, 2f\n"
    "  add w9, w4, #15\n"
    "  and w9, w9, #-16\n"
    "  sub sp, sp, x9\n"
    "  mov x10, #0\n"
    "1:\n"
    "  cmp w10, w4\n"
    "  b.hs 2f\n"
    "  ldrb w11, [x3, x10]\n"
    "  strb w11, [sp, x10]\n"
    "  add x10, x10, #1\n"
    "  b 1b\n"
    "2:\n"
    "  ldp x0, x1, [x19, #0]\n"
    "  ldp x2, x3, [x19, #16]\n"
    "  ldp x4, x5, [x19, #32]\n"
    "  ldp x6, x7, [x19, #48]\n"
    "  ldp d0, d1, [x19, #128]\n"
    "  ldp d2, d3, [x19, #144]\n"
    "  ldp d4, d5, [x19, #160]\n"
    "  ldp d6, d7, [x19, #176]\n"
    "  mov x8, x22\n"
    "  blr x21\n"
    "  stp x0, x1, [x19, #0]\n"
    "  stp x2, x3, [x19, #16]\n"
    "  stp x4, x5, [x19, #32]\n"
    "  stp x6, x7, [x19, #48]\n"
    "  stp d0, d1, [x19, #128]\n"
    "  stp d2, d3, [x19, #144]\n"
    "  stp d4, d5, [x19, #160]\n"
    "  stp d6, d7, [x19, #176]\n"
    LLGO2_SEH(".seh_startepilogue")
    "  mov sp, x29\n"
    LLGO2_SEH(".seh_set_fp")
    "  ldp x23, x24, [sp, #48]\n"
    LLGO2_SEH(".seh_save_regp x23, 48")
    "  ldp x21, x22, [sp, #32]\n"
    LLGO2_SEH(".seh_save_regp x21, 32")
    "  ldp x19, x20, [sp, #16]\n"
    LLGO2_SEH(".seh_save_regp x19, 16")
    "  ldp x29, x30, [sp], #64\n"
    LLGO2_SEH(".seh_save_fplr_x 64")
    LLGO2_SEH(".seh_endepilogue")
    LLGO2_CFI(".cfi_def_cfa sp, 0")
    "  ret\n"
    LLGO2_CFI(".cfi_endproc")
    LLGO2_SEH(".seh_endproc")
    LLGO2_ELF_FUNC_SIZE("__llgo2_reflectcall_arm64")
);

// reflect.makeFuncStub & reflect.methodValueCall (ARM64)
// Entered with x20 = *makeFuncImpl / *methodValue (swiftself),
// x0..x7 / d0..d7 = register args, x8 = indirect return buffer, [sp] = stack args.
// Each entry has its own .cfi_startproc/.cfi_endproc so DWARF EH unwinds cleanly
// through panics inside MakeFunc / Method wrappers and dladdr reports exact symbol names.
#define LLGO2_ARM64_MAKEFUNC_BODY(sym_name, is_method_imm) \
    LLGO2_SEH(".seh_proc " sym_name) \
    LLGO2_ASM_SYM(sym_name) ":\n" \
    LLGO2_CFI(".cfi_startproc") \
    "  stp x29, x30, [sp, #-48]!\n" \
    LLGO2_SEH(".seh_save_fplr_x 48") \
    LLGO2_CFI(".cfi_def_cfa_offset 48") \
    LLGO2_CFI(".cfi_offset x29, -48") \
    LLGO2_CFI(".cfi_offset x30, -40") \
    "  stp x19, x20, [sp, #16]\n" \
    LLGO2_SEH(".seh_save_regp x19, 16") \
    LLGO2_CFI(".cfi_offset x19, -32") \
    LLGO2_CFI(".cfi_offset x20, -24") \
    "  stp x21, x22, [sp, #32]\n" \
    LLGO2_SEH(".seh_save_regp x21, 32") \
    LLGO2_CFI(".cfi_offset x21, -16") \
    LLGO2_CFI(".cfi_offset x22, -8") \
    "  mov x29, sp\n" \
    LLGO2_SEH(".seh_set_fp") \
    LLGO2_SEH(".seh_endprologue") \
    LLGO2_CFI(".cfi_def_cfa x29, 48") \
    "  add x22, sp, #48\n" \
    "  mov x21, x8\n" \
    "  mov w19, #" is_method_imm "\n" \
    "  sub sp, sp, #416\n" \
    "  stp x0, x1, [sp, #0]\n" \
    "  stp x2, x3, [sp, #16]\n" \
    "  stp x4, x5, [sp, #32]\n" \
    "  stp x6, x7, [sp, #48]\n" \
    "  stp xzr, xzr, [sp, #64]\n" \
    "  stp xzr, xzr, [sp, #80]\n" \
    "  stp xzr, xzr, [sp, #96]\n" \
    "  stp xzr, xzr, [sp, #112]\n" \
    "  stp d0, d1, [sp, #128]\n" \
    "  stp d2, d3, [sp, #144]\n" \
    "  stp d4, d5, [sp, #160]\n" \
    "  stp d6, d7, [sp, #176]\n" \
    "  stp xzr, xzr, [sp, #192]\n" \
    "  stp xzr, xzr, [sp, #208]\n" \
    "  stp xzr, xzr, [sp, #224]\n" \
    "  stp xzr, xzr, [sp, #240]\n" \
    "  mov x0, x20\n" \
    "  mov x1, x22\n" \
    "  mov x2, x21\n" \
    "  mov x3, sp\n" \
    "  mov w4, w19\n" \
    "  bl " LLGO2_ASM_SYM("__llgo2_dispatch_makefunc") "\n" \
    "  ldp x0, x1, [sp, #0]\n" \
    "  ldp x2, x3, [sp, #16]\n" \
    "  ldp x4, x5, [sp, #32]\n" \
    "  ldp x6, x7, [sp, #48]\n" \
    "  ldp d0, d1, [sp, #128]\n" \
    "  ldp d2, d3, [sp, #144]\n" \
    "  ldp d4, d5, [sp, #160]\n" \
    "  ldp d6, d7, [sp, #176]\n" \
    LLGO2_SEH(".seh_startepilogue") \
    "  mov sp, x29\n" \
    LLGO2_SEH(".seh_set_fp") \
    "  ldp x21, x22, [sp, #32]\n" \
    LLGO2_SEH(".seh_save_regp x21, 32") \
    "  ldp x19, x20, [sp, #16]\n" \
    LLGO2_SEH(".seh_save_regp x19, 16") \
    "  ldp x29, x30, [sp], #48\n" \
    LLGO2_SEH(".seh_save_fplr_x 48") \
    LLGO2_SEH(".seh_endepilogue") \
    LLGO2_CFI(".cfi_def_cfa sp, 0") \
    "  ret\n" \
    LLGO2_CFI(".cfi_endproc") \
    LLGO2_SEH(".seh_endproc")

__asm__(
    ".text\n"
    ".p2align 2\n"
    LLGO2_ELF_FUNC_TYPE("reflect.makeFuncStub")
    ".globl " LLGO2_ASM_SYM("reflect.makeFuncStub") "\n"
    LLGO2_ARM64_MAKEFUNC_BODY("reflect.makeFuncStub", "0")
    LLGO2_ELF_FUNC_SIZE("reflect.makeFuncStub")
    ".p2align 2\n"
    LLGO2_ELF_FUNC_TYPE("reflect.methodValueCall")
    ".globl " LLGO2_ASM_SYM("reflect.methodValueCall") "\n"
    LLGO2_ARM64_MAKEFUNC_BODY("reflect.methodValueCall", "1")
    LLGO2_ELF_FUNC_SIZE("reflect.methodValueCall")
);

#elif defined(__x86_64__) && defined(_WIN32)

extern void __llgo2_reflectcall_amd64(
    void*    fv,
    void*    code,
    void*    regs,
    void*    stack_args,
    uint32_t stack_arg_bytes,
    void*    stack_ret_ptr);

__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl __llgo2_reflectcall_amd64\n"
    ".seh_proc __llgo2_reflectcall_amd64\n"
    "__llgo2_reflectcall_amd64:\n"
    "  pushq %rbp\n"
    "  .seh_pushreg %rbp\n"
    "  movq %rsp, %rbp\n"
    "  .seh_setframe %rbp, 0\n"
    "  pushq %rbx\n"
    "  .seh_pushreg %rbx\n"
    "  pushq %rdi\n"
    "  .seh_pushreg %rdi\n"
    "  pushq %rsi\n"
    "  .seh_pushreg %rsi\n"
    "  pushq %r12\n"
    "  .seh_pushreg %r12\n"
    "  pushq %r13\n"
    "  .seh_pushreg %r13\n"
    "  pushq %r14\n"
    "  .seh_pushreg %r14\n"
    "  .seh_endprologue\n"
    "  movq %rcx, %r13\n"         // swiftself = fv
    "  movq %rdx, %r12\n"         // code = *(void**)fv
    "  movq %r8, %rbx\n"          // regs = &regArgs
    "  movq %r9, %rsi\n"          // stack_args
    "  movl 48(%rbp), %edi\n"     // stack_arg_bytes
    "  movq 56(%rbp), %r14\n"     // stack_ret_ptr (hidden sret if non-NULL)
    "  movl %edi, %eax\n"
    "  addq $47, %rax\n"          // 32B Win64 shadow space + 15 for 16B alignment
    "  andq $-16, %rax\n"
    "  subq %rax, %rsp\n"
    "  testq %rdi, %rdi\n"
    "  jz 2f\n"
    "  xorq %r10, %r10\n"
    "1:\n"
    "  cmpq %rdi, %r10\n"
    "  jae 2f\n"
    "  movb (%rsi,%r10,1), %r11b\n"
    "  movb %r11b, 32(%rsp,%r10,1)\n"
    "  incq %r10\n"
    "  jmp 1b\n"
    "2:\n"
    "  movq 0(%rbx), %rcx\n"
    "  testq %r14, %r14\n"
    "  cmovnzq %r14, %rcx\n"      // hidden sret in %rcx when stack_ret_ptr != NULL
    "  movq 8(%rbx), %rdx\n"
    "  movq 16(%rbx), %r8\n"
    "  movq 24(%rbx), %r9\n"
    "  movsd 72(%rbx), %xmm0\n"
    "  movsd 80(%rbx), %xmm1\n"
    "  movsd 88(%rbx), %xmm2\n"
    "  movsd 96(%rbx), %xmm3\n"
    "  callq *%r12\n"
    "  movq %rax, 0(%rbx)\n"
    "  movq %rdx, 8(%rbx)\n"
    "  movq %rcx, 16(%rbx)\n"
    "  movsd %xmm0, 72(%rbx)\n"
    "  movsd %xmm1, 80(%rbx)\n"
    "  leaq -48(%rbp), %rsp\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rsi\n"
    "  popq %rdi\n"
    "  popq %rbx\n"
    "  popq %rbp\n"
    "  retq\n"
    "  .seh_endproc\n"
);

#define LLGO2_WIN64_MAKEFUNC_BODY(sym, is_method_imm) \
    ".seh_proc " sym "\n" \
    sym ":\n" \
    "  pushq %rbp\n" \
    "  .seh_pushreg %rbp\n" \
    "  movq %rsp, %rbp\n" \
    "  .seh_setframe %rbp, 0\n" \
    "  subq $352, %rsp\n" \
    "  .seh_stackalloc 352\n" \
    "  .seh_endprologue\n" \
    "  movq %rcx, 48(%rsp)\n" \
    "  movq %rdx, 56(%rsp)\n" \
    "  movq %r8,  64(%rsp)\n" \
    "  movq %r9,  72(%rsp)\n" \
    "  movq $0,   80(%rsp)\n" \
    "  movq $0,   88(%rsp)\n" \
    "  movq $0,   96(%rsp)\n" \
    "  movq $0,  104(%rsp)\n" \
    "  movq $0,  112(%rsp)\n" \
    "  movsd %xmm0, 120(%rsp)\n" \
    "  movsd %xmm1, 128(%rsp)\n" \
    "  movsd %xmm2, 136(%rsp)\n" \
    "  movsd %xmm3, 144(%rsp)\n" \
    "  movq %r13, %rcx\n" \
    "  leaq 48(%rbp), %rdx\n" \
    "  xorq %r8, %r8\n" \
    "  leaq 48(%rsp), %r9\n" \
    "  movl $" is_method_imm ", 32(%rsp)\n" \
    "  callq __llgo2_dispatch_makefunc\n" \
    "  movq 48(%rsp), %rax\n" \
    "  movq 56(%rsp), %rdx\n" \
    "  movq 64(%rsp), %rcx\n" \
    "  movsd 120(%rsp), %xmm0\n" \
    "  movsd 128(%rsp), %xmm1\n" \
    "  movq %rbp, %rsp\n" \
    "  popq %rbp\n" \
    "  retq\n" \
    "  .seh_endproc\n"

__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl reflect.makeFuncStub\n"
    LLGO2_WIN64_MAKEFUNC_BODY("reflect.makeFuncStub", "0")
    ".p2align 4\n"
    ".globl reflect.methodValueCall\n"
    LLGO2_WIN64_MAKEFUNC_BODY("reflect.methodValueCall", "1")
);

#elif defined(__x86_64__)

extern void __llgo2_reflectcall_amd64(
    void*    fv,
    void*    code,
    void*    regs,
    void*    stack_args,
    uint32_t stack_arg_bytes,
    void*    stack_ret_ptr);

__asm__(
    ".text\n"
    ".p2align 4\n"
    LLGO2_ELF_FUNC_TYPE("__llgo2_reflectcall_amd64")
    ".globl " LLGO2_ASM_SYM("__llgo2_reflectcall_amd64") "\n"
    LLGO2_ASM_SYM("__llgo2_reflectcall_amd64") ":\n"
    "  .cfi_startproc\n"
    "  pushq %rbp\n"
    "  .cfi_def_cfa_offset 16\n"
    "  .cfi_offset %rbp, -16\n"
    "  movq %rsp, %rbp\n"
    "  .cfi_def_cfa_register %rbp\n"
    "  pushq %rbx\n"
    "  .cfi_offset %rbx, -24\n"
    "  pushq %r12\n"
    "  .cfi_offset %r12, -32\n"
    "  pushq %r13\n"
    "  .cfi_offset %r13, -40\n"
    "  pushq %r14\n"
    "  .cfi_offset %r14, -48\n"
    "  movq %rdi, %r13\n"         // swiftself = fv
    "  movq %rsi, %r12\n"         // code = *(void**)fv
    "  movq %rdx, %rbx\n"         // regs = &regArgs
    "  movq %r9, %r14\n"          // sret buffer (NULL if register return)
    "  movl %r8d, %eax\n"
    "  testl %eax, %eax\n"
    "  jz 2f\n"
    "  addq $15, %rax\n"
    "  andq $-16, %rax\n"
    "  subq %rax, %rsp\n"
    "  xorq %r10, %r10\n"
    "1:\n"
    "  cmpq %r8, %r10\n"
    "  jae 2f\n"
    "  movb (%rcx,%r10,1), %r11b\n"
    "  movb %r11b, (%rsp,%r10,1)\n"
    "  incq %r10\n"
    "  jmp 1b\n"
    "2:\n"
    "  movq 0(%rbx), %rdi\n"
    "  testq %r14, %r14\n"
    "  cmovnzq %r14, %rdi\n"      // hidden sret in %rdi when stack_ret_ptr != NULL
    "  movq 8(%rbx), %rsi\n"
    "  movq 16(%rbx), %rdx\n"
    "  movq 24(%rbx), %rcx\n"
    "  movq 32(%rbx), %r8\n"
    "  movq 40(%rbx), %r9\n"
    "  movsd 72(%rbx), %xmm0\n"
    "  movsd 80(%rbx), %xmm1\n"
    "  movsd 88(%rbx), %xmm2\n"
    "  movsd 96(%rbx), %xmm3\n"
    "  movsd 104(%rbx), %xmm4\n"
    "  movsd 112(%rbx), %xmm5\n"
    "  movsd 120(%rbx), %xmm6\n"
    "  movsd 128(%rbx), %xmm7\n"
    "  callq *%r12\n"
    "  movq %rax, 0(%rbx)\n"
    "  movq %rdx, 8(%rbx)\n"
    "  movq %rcx, 16(%rbx)\n"
    "  movq %r8, 24(%rbx)\n"
    "  movsd %xmm0, 72(%rbx)\n"
    "  movsd %xmm1, 80(%rbx)\n"
    "  movsd %xmm2, 88(%rbx)\n"
    "  movsd %xmm3, 96(%rbx)\n"
    "  leaq -32(%rbp), %rsp\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rbx\n"
    "  popq %rbp\n"
    "  .cfi_def_cfa %rsp, 8\n"
    "  retq\n"
    "  .cfi_endproc\n"
    LLGO2_ELF_FUNC_SIZE("__llgo2_reflectcall_amd64")
);

#define LLGO2_AMD64_MAKEFUNC_BODY(is_method_imm) \
    "  .cfi_startproc\n" \
    "  pushq %rbp\n" \
    "  .cfi_def_cfa_offset 16\n" \
    "  .cfi_offset %rbp, -16\n" \
    "  movq %rsp, %rbp\n" \
    "  .cfi_def_cfa_register %rbp\n" \
    "  subq $288, %rsp\n" \
    "  movq %rdi, 0(%rsp)\n" \
    "  movq %rsi, 8(%rsp)\n" \
    "  movq %rdx, 16(%rsp)\n" \
    "  movq %rcx, 24(%rsp)\n" \
    "  movq %r8, 32(%rsp)\n" \
    "  movq %r9, 40(%rsp)\n" \
    "  movq $0, 48(%rsp)\n" \
    "  movq $0, 56(%rsp)\n" \
    "  movq $0, 64(%rsp)\n" \
    "  movsd %xmm0, 72(%rsp)\n" \
    "  movsd %xmm1, 80(%rsp)\n" \
    "  movsd %xmm2, 88(%rsp)\n" \
    "  movsd %xmm3, 96(%rsp)\n" \
    "  movsd %xmm4, 104(%rsp)\n" \
    "  movsd %xmm5, 112(%rsp)\n" \
    "  movsd %xmm6, 120(%rsp)\n" \
    "  movsd %xmm7, 128(%rsp)\n" \
    "  movq %r13, %rdi\n" \
    "  leaq 16(%rbp), %rsi\n" \
    "  xorq %rdx, %rdx\n" \
    "  movq %rsp, %rcx\n" \
    "  movl $" is_method_imm ", %r8d\n" \
    "  callq " LLGO2_ASM_SYM("__llgo2_dispatch_makefunc") "\n" \
    "  movq 0(%rsp), %rax\n" \
    "  movq 8(%rsp), %rdx\n" \
    "  movq 16(%rsp), %rcx\n" \
    "  movsd 72(%rsp), %xmm0\n" \
    "  movsd 80(%rsp), %xmm1\n" \
    "  movq %rbp, %rsp\n" \
    "  popq %rbp\n" \
    "  .cfi_def_cfa %rsp, 8\n" \
    "  retq\n" \
    "  .cfi_endproc\n"

__asm__(
    ".text\n"
    ".p2align 4\n"
    LLGO2_ELF_FUNC_TYPE("reflect.makeFuncStub")
    ".globl " LLGO2_ASM_SYM("reflect.makeFuncStub") "\n"
    LLGO2_ASM_SYM("reflect.makeFuncStub") ":\n"
    LLGO2_AMD64_MAKEFUNC_BODY("0")
    LLGO2_ELF_FUNC_SIZE("reflect.makeFuncStub")
    ".p2align 4\n"
    LLGO2_ELF_FUNC_TYPE("reflect.methodValueCall")
    ".globl " LLGO2_ASM_SYM("reflect.methodValueCall") "\n"
    LLGO2_ASM_SYM("reflect.methodValueCall") ":\n"
    LLGO2_AMD64_MAKEFUNC_BODY("1")
    LLGO2_ELF_FUNC_SIZE("reflect.methodValueCall")
);

#else

void __attribute__((weak, visibility("default"))) reflect_makeFuncStub_fallback(void) {}
void __attribute__((weak, visibility("default"))) reflect_methodValueCall_fallback(void) {}

#endif

__attribute__((visibility("default")))
void __llgo2_reflectcall(
    const void* stack_args_type,
    void*       fv,
    void*       stack_args,
    uint32_t    stack_args_size,
    uint32_t    stack_ret_offset,
    uint32_t    frame_size,
    void*       reg_args_ptr) {
    (void)stack_args_type;
    (void)frame_size;
    if (!fv) {
        fprintf(stderr, "panic: reflect.Value.Call: call of nil function\n");
        abort();
    }
    void* code = *(void**)fv;
    if (!code) {
        fprintf(stderr, "panic: reflect.Value.Call: call of nil code pointer\n");
        abort();
    }
    llgo2_abi_regargs* regs = (llgo2_abi_regargs*)reg_args_ptr;
    void* stack_ret_ptr = NULL;
    if (stack_args && stack_ret_offset < stack_args_size) {
        stack_ret_ptr = (uint8_t*)stack_args + stack_ret_offset;
    }
    uint32_t stack_arg_bytes = (stack_args && stack_ret_offset > 0) ? stack_ret_offset : 0;

#if defined(__aarch64__) || defined(__arm64__)
    __llgo2_reflectcall_arm64(fv, code, regs, stack_args, stack_arg_bytes, stack_ret_ptr);
#elif defined(__x86_64__)
    __llgo2_reflectcall_amd64(fv, code, regs, stack_args, stack_arg_bytes, stack_ret_ptr);
#else
    (void)stack_arg_bytes;
    (void)stack_ret_ptr;
    llgo2_call_fv0(fv);
#endif

    // Mirror returned pointer registers from Ints[] into Ptrs[] per ReturnIsPtr
    // bitmap, as required by Go 1.27 reflect.Value.call (reflect/value.go:639,660).
    // If the callee suspended stacklessly, return registers are uninitialized:
    // zero Ptrs[] so GC never traces garbage return-register values.
    if (regs) {
        if (__builtin_expect(__llgo2_tls.susp_frame != NULL, 0)) {
            memset(regs->Ptrs, 0, sizeof(regs->Ptrs));
        } else {
            for (int i = 0; i < LLGO2_ABI_INT_REGS; i++) {
                if ((regs->ReturnIsPtr[i >> 3] & (uint8_t)(1u << (i & 7))) != 0) {
                    regs->Ptrs[i] = (void*)regs->Ints[i];
                } else {
                    regs->Ptrs[i] = NULL;
                }
            }
        }
    }
}
