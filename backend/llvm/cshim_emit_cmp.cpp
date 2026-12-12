#include "cshim_internal.h"

#include "llvm/IR/Intrinsics.h"

namespace llgo2 {

// Core-IR scalar comparison emitter. All Go aggregate/string/slice/interface/complex
// comparisons are pre-lowered in pure Go by mir/lower.LowerOps.
void emit_cmp_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv) {
    auto* sess = fctx.sess;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto& builder = fctx.builder;
    auto& llvals = fctx.llvals;

    uint32_t lid = fctx.arg_of(wv, 0);
    uint32_t rid = fctx.arg_of(wv, 1);
    llvm::Value* lhs = llvals[lid];
    llvm::Value* rhs = llvals[rid];
    if (!lhs || !rhs) {
        llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
        return;
    }
    bool isFP = lhs->getType()->isFloatingPointTy();
    bool isUns = ul.isUnsignedType(wf.values[lid].type);
    if (lhs->getType() != rhs->getType()) {
        rhs = ul.coerceValue(builder, rhs, lhs->getType(), isUns);
    }
    if (lhs->getType() != rhs->getType()) {
        llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
        return;
    }
    if (isFP) {
        switch (wv.op) {
            case OpCmpEq:  llvals[vid] = builder.CreateFCmpOEQ(lhs, rhs); break;
            case OpCmpNeq: llvals[vid] = builder.CreateFCmpUNE(lhs, rhs); break;
            case OpCmpLt:  llvals[vid] = builder.CreateFCmpOLT(lhs, rhs); break;
            case OpCmpLeq: llvals[vid] = builder.CreateFCmpOLE(lhs, rhs); break;
            case OpCmpGt:  llvals[vid] = builder.CreateFCmpOGT(lhs, rhs); break;
            case OpCmpGeq: llvals[vid] = builder.CreateFCmpOGE(lhs, rhs); break;
        }
    } else {
        switch (wv.op) {
            case OpCmpEq:  llvals[vid] = builder.CreateICmpEQ(lhs, rhs); break;
            case OpCmpNeq: llvals[vid] = builder.CreateICmpNE(lhs, rhs); break;
            case OpCmpLt:  llvals[vid] = isUns ? builder.CreateICmpULT(lhs, rhs) : builder.CreateICmpSLT(lhs, rhs); break;
            case OpCmpLeq: llvals[vid] = isUns ? builder.CreateICmpULE(lhs, rhs) : builder.CreateICmpSLE(lhs, rhs); break;
            case OpCmpGt:  llvals[vid] = isUns ? builder.CreateICmpUGT(lhs, rhs) : builder.CreateICmpSGT(lhs, rhs); break;
            case OpCmpGeq: llvals[vid] = isUns ? builder.CreateICmpUGE(lhs, rhs) : builder.CreateICmpSGE(lhs, rhs); break;
        }
    }
}

// Core-IR scalar / saturating float->int conversion emitter. All Go high-level
// conversions (string<->[]byte/[]rune, int->string, complex, slice->array) are
// pre-lowered in pure Go by mir/lower.LowerOps.
void emit_convert_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& ul = fctx.ul;
    const auto* opts = fctx.opts;
    const auto& wf = fctx.wf;
    auto& builder = fctx.builder;
    auto& llvals = fctx.llvals;

    uint32_t sid = fctx.arg_of(wv, 0);
    llvm::Value* sv = llvals[sid];
    if (!sv || lty->isVoidTy()) return;
    if (sv->getType()->isFloatingPointTy() && lty->isIntegerTy()) {
        unsigned bw = lty->getIntegerBitWidth();
        if (bw < 32) {
            auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
            llvm::Function* fn = llvm::Intrinsic::getOrInsertDeclaration(
                &mod, llvm::Intrinsic::fptosi_sat, {i32Ty, sv->getType()});
            llvm::Value* v32 = builder.CreateCall(fn, {sv});
            llvals[vid] = builder.CreateTrunc(v32, lty);
        } else if (bw == 32 && ul.isUnsignedType(wv.type) && !(opts && opts->float_to_uint32_sat)) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Function* fn = llvm::Intrinsic::getOrInsertDeclaration(
                &mod, llvm::Intrinsic::fptosi_sat, {i64Ty, sv->getType()});
            llvm::Value* v64 = builder.CreateCall(fn, {sv});
            llvals[vid] = builder.CreateTrunc(v64, lty);
        } else {
            auto intr = ul.isUnsignedType(wv.type) ? llvm::Intrinsic::fptoui_sat : llvm::Intrinsic::fptosi_sat;
            llvm::Function* fn = llvm::Intrinsic::getOrInsertDeclaration(&mod, intr, {lty, sv->getType()});
            llvals[vid] = builder.CreateCall(fn, {sv});
        }
    } else {
        llvals[vid] = ul.coerceValue(builder, sv, lty, ul.isUnsignedType(wf.values[sid].type));
    }
}

} // namespace llgo2
