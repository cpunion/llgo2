// Code synced by cmd/chore/syncplan9asm from github.com/xgo-dev/plan9asm. DO NOT EDIT.

package plan9asm

import (
	"fmt"
	"strconv"
	"strings"
)

func arm64ParseVRegLane(r Reg) (kind byte, lane int, ok bool) {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	dot := strings.IndexByte(s, '.')
	if dot < 0 || dot+1 >= len(s) {
		return 0, 0, false
	}
	rest := s[dot+1:] // e.g. S[0], D[01]
	if len(rest) < 4 || rest[1] != '[' || rest[len(rest)-1] != ']' {
		return 0, 0, false
	}
	k := rest[0]
	n, err := strconv.Atoi(rest[2 : len(rest)-1])
	if err != nil {
		return 0, 0, false
	}
	max := -1
	switch k {
	case 'B':
		max = 16
	case 'H':
		max = 8
	case 'S':
		max = 4
	case 'D':
		max = 2
	default:
		return 0, 0, false
	}
	if n < 0 || n >= max {
		return 0, 0, false
	}
	return k, n, true
}

// Vector/NEON lowering for a small subset used by stdlib asm.
// We model V0..V31 as <16 x i8>.
func (c *arm64Ctx) lowerVec(op Op, postInc bool, ins Instr) (ok bool, terminated bool, err error) {
	switch op {
	case "FMOVQ":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 FMOVQ expects 2 operands: %q", ins.Raw)
		}
		src, dst := ins.Args[0], ins.Args[1]
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		switch {
		case (src.Kind == OpMem || src.Kind == OpSym) && dst.Kind == OpReg:
			if _, ok := arm64ParseFReg(dst.Reg); !ok {
				return true, false, fmt.Errorf("arm64 FMOVQ expects an F register destination: %q", ins.Raw)
			}
			ptr, base, inc, update, err := c.arm64VectorMemoryPointer(src, preInc, postInc)
			if err != nil {
				return true, false, err
			}
			value := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = load <16 x i8>, ptr %s, align 1\n", value, ptr)
			if err := c.storeVReg(dst.Reg, "%"+value); err != nil {
				return true, false, err
			}
			if update {
				if err := c.updatePostInc(base, inc); err != nil {
					return true, false, err
				}
			}
			return true, false, nil
		case src.Kind == OpReg && (dst.Kind == OpMem || dst.Kind == OpSym):
			if _, ok := arm64ParseFReg(src.Reg); !ok {
				return true, false, fmt.Errorf("arm64 FMOVQ expects an F register source: %q", ins.Raw)
			}
			value, err := c.loadVReg(src.Reg)
			if err != nil {
				return true, false, err
			}
			ptr, base, inc, update, err := c.arm64VectorMemoryPointer(dst, preInc, postInc)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %s, align 1\n", value, ptr)
			if update {
				if err := c.updatePostInc(base, inc); err != nil {
					return true, false, err
				}
			}
			return true, false, nil
		default:
			return true, false, fmt.Errorf("arm64 FMOVQ expects memory and F register operands: %q", ins.Raw)
		}

	case "FSTPQ":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpRegList || len(ins.Args[0].RegList) != 2 || (ins.Args[1].Kind != OpMem && ins.Args[1].Kind != OpSym) {
			return true, false, fmt.Errorf("arm64 FSTPQ expects (Freg,Freg), mem: %q", ins.Raw)
		}
		for _, f := range ins.Args[0].RegList {
			if _, ok := arm64ParseFReg(f); !ok {
				return true, false, fmt.Errorf("arm64 FSTPQ expects FP register pair: %q", ins.Raw)
			}
		}
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		ptr, base, inc, update, err := c.arm64VectorMemoryPointer(ins.Args[1], preInc, postInc)
		if err != nil {
			return true, false, err
		}
		for i, f := range ins.Args[0].RegList {
			value, err := c.loadVReg(f)
			if err != nil {
				return true, false, err
			}
			storePtr := ptr
			if i != 0 {
				next := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = getelementptr i8, ptr %s, i64 16\n", next, ptr)
				storePtr = "%" + next
			}
			fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %s, align 1\n", value, storePtr)
		}
		if update {
			if err := c.updatePostInc(base, inc); err != nil {
				return true, false, err
			}
		}
		return true, false, nil

	case "FLDPQ":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpMem || ins.Args[1].Kind != OpRegList || len(ins.Args[1].RegList) != 2 {
			return true, false, fmt.Errorf("arm64 FLDPQ expects mem, (Freg,Freg): %q", ins.Raw)
		}
		mem := ins.Args[0].Mem
		addr, base, inc, err := c.addrI64(mem, postInc)
		if err != nil {
			return true, false, err
		}
		for i, f := range ins.Args[1].RegList {
			idx, ok := arm64ParseFReg(f)
			if !ok {
				return true, false, fmt.Errorf("arm64 FLDPQ expects FP register pair: %q", ins.Raw)
			}
			loadAddr := addr
			if i != 0 {
				next := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = add i64 %s, 16\n", next, addr)
				loadAddr = "%" + next
			}
			ptr := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", ptr, loadAddr)
			value := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = load <16 x i8>, ptr %%%s, align 1\n", value, ptr)
			if err := c.storeVReg(Reg(fmt.Sprintf("V%d", idx)), "%"+value); err != nil {
				return true, false, err
			}
		}
		if postInc {
			if err := c.updatePostInc(base, inc); err != nil {
				return true, false, err
			}
		}
		return true, false, nil

	case "VMOVI":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpImm || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VMOVI expects $imm, Vreg.B8/B16: %q", ins.Raw)
		}
		imm := ins.Args[0].Imm
		if imm < 0 || imm > 255 {
			return true, false, fmt.Errorf("arm64 VMOVI byte immediate out of range: %q", ins.Raw)
		}
		dst := strings.ToUpper(string(ins.Args[1].Reg))
		activeLanes := 16
		switch {
		case strings.Contains(dst, ".B8"):
			activeLanes = 8
		case strings.Contains(dst, ".B16"):
		default:
			return true, false, fmt.Errorf("arm64 VMOVI unsupported vector arrangement: %q", ins.Raw)
		}
		elems := make([]string, 16)
		for i := range elems {
			value := int64(0)
			if i < activeLanes {
				value = imm
			}
			elems[i] = fmt.Sprintf("i8 %d", value)
		}
		return true, false, c.storeVReg(ins.Args[1].Reg, "<"+strings.Join(elems, ", ")+">")

	case "AESE", "AESD":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vn, Vd: %q", op, ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		intr := "llvm.aarch64.crypto.aese"
		if op == "AESD" {
			intr = "llvm.aarch64.crypto.aesd"
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <16 x i8> @%s(<16 x i8> %s, <16 x i8> %s)\n", t, intr, vd, vn)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+t)

	case "AESMC", "AESIMC":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vn, Vd: %q", op, ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		intr := "llvm.aarch64.crypto.aesmc"
		if op == "AESIMC" {
			intr = "llvm.aarch64.crypto.aesimc"
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <16 x i8> @%s(<16 x i8> %s)\n", t, intr, vn)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+t)

	case "SHA256H", "SHA256H2", "SHA256SU1":
		// Plan9: SHA256H Vm.S4, Vn, Vd  =>  Vd = sha256h(Vd, Vn, Vm)
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", op, ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		bm, bn, bd := c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bd, vd)
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		res, out := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <4 x i32> @%s(<4 x i32> %%%s, <4 x i32> %%%s, <4 x i32> %%%s)\n", res, intr, bd, bn, bm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)

	case "SHA256SU0", "SHA1SU1":
		// Plan9: SHA256SU0 Vn.S4, Vd.S4  =>  Vd = sha256su0(Vd, Vn)
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vn, Vd: %q", op, ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		bn, bd := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bd, vd)
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		res, out := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <4 x i32> @%s(<4 x i32> %%%s, <4 x i32> %%%s)\n", res, intr, bd, bn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+out)

	case "SHA1C", "SHA1P", "SHA1M":
		// Plan9: SHA1C Vm.S4, Vn, Vd  =>  Vd = sha1c(Vd, lane0(Vn), Vm)
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", op, ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		bm, bn, bd, n0 := c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = extractelement <4 x i32> %%%s, i32 0\n", n0, bn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bd, vd)
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		res, out := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <4 x i32> @%s(<4 x i32> %%%s, i32 %%%s, <4 x i32> %%%s)\n", res, intr, bd, n0, bm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)

	case "SHA1H":
		// Plan9: SHA1H Vn, Vd  =>  Vd = { sha1h(lane0(Vn)), 0, 0, 0 }
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 SHA1H expects Vn, Vd: %q", ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		bn, n0, h, insV, out := c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = extractelement <4 x i32> %%%s, i32 0\n", n0, bn)
		fmt.Fprintf(c.b, "  %%%s = call i32 @llvm.aarch64.crypto.sha1h(i32 %%%s)\n", h, n0)
		fmt.Fprintf(c.b, "  %%%s = insertelement <4 x i32> zeroinitializer, i32 %%%s, i32 0\n", insV, h)
		fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, insV)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+out)

	case "SHA1SU0":
		// Plan9: SHA1SU0 Vm.S4, Vn.S4, Vd.S4  =>  Vd = sha1su0(Vd, Vn, Vm)
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 SHA1SU0 expects Vm, Vn, Vd: %q", ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		bm, bn, bd := c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bd, vd)
		res, out := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <4 x i32> @llvm.aarch64.crypto.sha1su0(<4 x i32> %%%s, <4 x i32> %%%s, <4 x i32> %%%s)\n", res, bd, bn, bm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)

	case "SHA512H", "SHA512H2", "SHA512SU1":
		// Plan9: SHA512H Vm.D2, Vn, Vd  =>  Vd = sha512h(Vd, Vn, Vm)
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", op, ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		bm, bn, bd := c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bd, vd)
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		res, out := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @%s(<2 x i64> %%%s, <2 x i64> %%%s, <2 x i64> %%%s)\n", res, intr, bd, bn, bm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)

	case "SHA512SU0":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 SHA512SU0 expects Vn, Vd: %q", ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vd, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		bn, bd := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bd, vd)
		res, out := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @llvm.aarch64.crypto.sha512su0(<2 x i64> %%%s, <2 x i64> %%%s)\n", res, bd, bn)
		fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+out)

	case "VPMULL", "VPMULL2":
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", op, ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		lane := 0
		if op == "VPMULL2" {
			lane = 1
		}
		bm, bn, em, en, res := c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 %d\n", em, bm, lane)
		fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 %d\n", en, bn, lane)
		fmt.Fprintf(c.b, "  %%%s = call <16 x i8> @llvm.aarch64.neon.pmull64(i64 %%%s, i64 %%%s)\n", res, en, em)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+res)

	case "VEOR3":
		// Plan9: VEOR3 Va, Vb, Vc, Vd  =>  Vd = Va ^ Vb ^ Vc
		if len(ins.Args) != 4 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg || ins.Args[3].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VEOR3 expects 4 V regs: %q", ins.Raw)
		}
		va, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vb, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vc, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		t1, t2 := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = xor <16 x i8> %s, %s\n", t1, va, vb)
		fmt.Fprintf(c.b, "  %%%s = xor <16 x i8> %%%s, %s\n", t2, t1, vc)
		return true, false, c.storeVReg(ins.Args[3].Reg, "%"+t2)

	case "VBCAX":
		// Plan9: VBCAX Vm, Vn, Va, Vd  =>  Vd = Va ^ (Vn & ~Vm)
		if len(ins.Args) != 4 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg || ins.Args[3].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VBCAX expects 4 V regs: %q", ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		va, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		notM, andV, res := c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = xor <16 x i8> %s, <i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1>\n", notM, vm)
		fmt.Fprintf(c.b, "  %%%s = and <16 x i8> %s, %%%s\n", andV, vn, notM)
		fmt.Fprintf(c.b, "  %%%s = xor <16 x i8> %s, %%%s\n", res, va, andV)
		return true, false, c.storeVReg(ins.Args[3].Reg, "%"+res)

	case "VRAX1":
		// Plan9: VRAX1 Vm.D2, Vn.D2, Vd.D2  =>  Vd = Vn ^ ROL64(Vm, 1)
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VRAX1 expects Vm, Vn, Vd: %q", ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		bm, bn, rot, res, out := c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @llvm.fshl.v2i64(<2 x i64> %%%s, <2 x i64> %%%s, <2 x i64> <i64 1, i64 1>)\n", rot, bm, bm)
		fmt.Fprintf(c.b, "  %%%s = xor <2 x i64> %%%s, %%%s\n", res, bn, rot)
		fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, res)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)

	case "VXAR":
		// Plan9: VXAR $imm, Vm.D2, Vn.D2, Vd.D2  =>  Vd = ROR64(Vn ^ Vm, imm)
		if len(ins.Args) != 4 || ins.Args[0].Kind != OpImm || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg || ins.Args[3].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VXAR expects $imm, Vm, Vn, Vd: %q", ins.Raw)
		}
		imm := ins.Args[0].Imm & 63
		vm, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		bm, bn, xv, rot, out := c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bm, vm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bn, vn)
		fmt.Fprintf(c.b, "  %%%s = xor <2 x i64> %%%s, %%%s\n", xv, bn, bm)
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @llvm.fshr.v2i64(<2 x i64> %%%s, <2 x i64> %%%s, <2 x i64> <i64 %d, i64 %d>)\n", rot, xv, xv, imm, imm)
		fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, rot)
		return true, false, c.storeVReg(ins.Args[3].Reg, "%"+out)

	case "VREV32":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VREV32 expects Vn, Vd: %q", ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		srcUpper := strings.ToUpper(string(ins.Args[0].Reg))
		mask := "<i32 3, i32 2, i32 1, i32 0, i32 7, i32 6, i32 5, i32 4, i32 11, i32 10, i32 9, i32 8, i32 15, i32 14, i32 13, i32 12>"
		if strings.Contains(srcUpper, ".H") {
			mask = "<i32 2, i32 3, i32 0, i32 1, i32 6, i32 7, i32 4, i32 5, i32 10, i32 11, i32 8, i32 9, i32 14, i32 15, i32 12, i32 13>"
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shufflevector <16 x i8> %s, <16 x i8> poison, <16 x i32> %s\n", t, vn, mask)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+t)

	case "VREV64":
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VREV64 expects Vn, Vd: %q", ins.Raw)
		}
		vn, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		srcUpper := strings.ToUpper(string(ins.Args[0].Reg))
		mask := "<i32 7, i32 6, i32 5, i32 4, i32 3, i32 2, i32 1, i32 0, i32 15, i32 14, i32 13, i32 12, i32 11, i32 10, i32 9, i32 8>"
		if strings.Contains(srcUpper, ".S") {
			mask = "<i32 4, i32 5, i32 6, i32 7, i32 0, i32 1, i32 2, i32 3, i32 12, i32 13, i32 14, i32 15, i32 8, i32 9, i32 10, i32 11>"
		} else if strings.Contains(srcUpper, ".H") {
			mask = "<i32 6, i32 7, i32 4, i32 5, i32 2, i32 3, i32 0, i32 1, i32 14, i32 15, i32 12, i32 13, i32 10, i32 11, i32 8, i32 9>"
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shufflevector <16 x i8> %s, <16 x i8> poison, <16 x i32> %s\n", t, vn, mask)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+t)

	case "VEXT":
		// Plan9: VEXT $idx, Vm.B16, Vn.B16, Vd.B16  =>  ext Vd, Vn, Vm, #idx
		if len(ins.Args) != 4 || ins.Args[0].Kind != OpImm || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg || ins.Args[3].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VEXT expects $idx, Vm, Vn, Vd: %q", ins.Raw)
		}
		idx := int(ins.Args[0].Imm) & 15
		vm, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		var parts [16]string
		for i := 0; i < 16; i++ {
			parts[i] = fmt.Sprintf("i32 %d", idx+i)
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shufflevector <16 x i8> %s, <16 x i8> %s, <16 x i32> <%s>\n", t, vn, vm, strings.Join(parts[:], ", "))
		return true, false, c.storeVReg(ins.Args[3].Reg, "%"+t)

	case "VSHL", "VUSHR", "VSRI":
		// Immediate shift on vector lanes: VSHL/VUSHR/VSRI $imm, Vn.D2/S4/H8/B16, Vd
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpImm || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects $imm, Vn, Vd: %q", op, ins.Raw)
		}
		sh := ins.Args[0].Imm
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		arr := strings.ToUpper(string(ins.Args[2].Reg))
		vecTy, elemTy, lanes, bits := "<2 x i64>", "i64", 2, 64
		switch {
		case strings.Contains(arr, ".S"):
			vecTy, elemTy, lanes, bits = "<4 x i32>", "i32", 4, 32
		case strings.Contains(arr, ".H"):
			vecTy, elemTy, lanes, bits = "<8 x i16>", "i16", 8, 16
		case strings.Contains(arr, ".B"):
			vecTy, elemTy, lanes, bits = "<16 x i8>", "i8", 16, 8
		}
		shParts := make([]string, lanes)
		for i := 0; i < lanes; i++ {
			shParts[i] = fmt.Sprintf("%s %d", elemTy, sh)
		}
		shVec := "<" + strings.Join(shParts, ", ") + ">"
		bn := c.newTmp()
		if vecTy == "<16 x i8>" {
			bn = ""
		} else {
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", bn, vn, vecTy)
		}
		srcV := vn
		if bn != "" {
			srcV = "%" + bn
		}
		res := c.newTmp()
		switch op {
		case "VSHL":
			fmt.Fprintf(c.b, "  %%%s = shl %s %s, %s\n", res, vecTy, srcV, shVec)
		case "VUSHR":
			fmt.Fprintf(c.b, "  %%%s = lshr %s %s, %s\n", res, vecTy, srcV, shVec)
		case "VSRI":
			vd, err := c.loadVReg(ins.Args[2].Reg)
			if err != nil {
				return true, false, err
			}
			bd := vd
			if vecTy != "<16 x i8>" {
				tmp := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", tmp, vd, vecTy)
				bd = "%" + tmp
			}
			keepMask := uint64(0)
			if sh > 0 && sh < int64(bits) {
				keepMask = (^uint64(0)) << uint(bits-int(sh))
				if bits < 64 {
					keepMask &= (uint64(1) << uint(bits)) - 1
				}
			}
			mParts := make([]string, lanes)
			for i := 0; i < lanes; i++ {
				mParts[i] = fmt.Sprintf("%s %d", elemTy, int64(keepMask))
			}
			mVec := "<" + strings.Join(mParts, ", ") + ">"
			sTmp, dTmp := c.newTmp(), c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = lshr %s %s, %s\n", sTmp, vecTy, srcV, shVec)
			fmt.Fprintf(c.b, "  %%%s = and %s %s, %s\n", dTmp, vecTy, bd, mVec)
			fmt.Fprintf(c.b, "  %%%s = or %s %%%s, %%%s\n", res, vecTy, dTmp, sTmp)
		}
		outV := "%" + res
		if vecTy != "<16 x i8>" {
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast %s %%%s to <16 x i8>\n", out, vecTy, res)
			outV = "%" + out
		}
		return true, false, c.storeVReg(ins.Args[2].Reg, outV)

	case "VDUP":
		// Plan9: VDUP Vn.S[k], Vd.S4  or  VDUP Rn, Vd.D2/S4/H8/B16
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VDUP expects src, Vd: %q", ins.Raw)
		}
		dstArr := strings.ToUpper(string(ins.Args[1].Reg))
		vecTy, elemTy, lanes := "<4 x i32>", "i32", 4
		switch {
		case strings.Contains(dstArr, ".D"):
			vecTy, elemTy, lanes = "<2 x i64>", "i64", 2
		case strings.Contains(dstArr, ".H"):
			vecTy, elemTy, lanes = "<8 x i16>", "i16", 8
		case strings.Contains(dstArr, ".B"):
			vecTy, elemTy, lanes = "<16 x i8>", "i8", 16
		}
		var elemVal string
		if k, lane, laneOK := arm64ParseVRegLane(ins.Args[0].Reg); laneOK {
			vn, err := c.loadVReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			srcVecTy := "<4 x i32>"
			switch k {
			case 'D':
				srcVecTy = "<2 x i64>"
			case 'H':
				srcVecTy = "<8 x i16>"
			case 'B':
				srcVecTy = "<16 x i8>"
			}
			bv := vn
			if srcVecTy != "<16 x i8>" {
				tmp := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", tmp, vn, srcVecTy)
				bv = "%" + tmp
			}
			ex := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractelement %s %s, i32 %d\n", ex, srcVecTy, bv, lane)
			elemVal = "%" + ex
		} else {
			rv, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			if elemTy == "i64" {
				elemVal = rv
			} else {
				tr := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to %s\n", tr, rv, elemTy)
				elemVal = "%" + tr
			}
		}
		ins0 := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement %s poison, %s %s, i32 0\n", ins0, vecTy, elemTy, elemVal)
		splat := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shufflevector %s %%%s, %s poison, <%d x i32> zeroinitializer\n", splat, vecTy, ins0, vecTy, lanes)
		outV := "%" + splat
		if vecTy != "<16 x i8>" {
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast %s %%%s to <16 x i8>\n", out, vecTy, splat)
			outV = "%" + out
		}
		return true, false, c.storeVReg(ins.Args[1].Reg, outV)

	case "VLD1R":
		// Plan9: VLD1R(.P) (Rm), [Vd.D2/S4/H8/B16]
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpMem || ins.Args[1].Kind != OpRegList || len(ins.Args[1].RegList) == 0 {
			return true, false, fmt.Errorf("arm64 VLD1R expects mem, [Vd]: %q", ins.Raw)
		}
		addr, base, inc, err := c.addrI64(ins.Args[0].Mem, postInc)
		if err != nil {
			return true, false, err
		}
		dstReg := ins.Args[1].RegList[0]
		arr := strings.ToUpper(string(dstReg))
		vecTy, elemTy, lanes := "<2 x i64>", "i64", 2
		switch {
		case strings.Contains(arr, ".S"):
			vecTy, elemTy, lanes = "<4 x i32>", "i32", 4
		case strings.Contains(arr, ".H"):
			vecTy, elemTy, lanes = "<8 x i16>", "i16", 8
		case strings.Contains(arr, ".B"):
			vecTy, elemTy, lanes = "<16 x i8>", "i8", 16
		}
		ptr := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", ptr, addr)
		val := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load %s, ptr %%%s, align 1\n", val, elemTy, ptr)
		ins0 := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement %s poison, %s %%%s, i32 0\n", ins0, vecTy, elemTy, val)
		splat := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shufflevector %s %%%s, %s poison, <%d x i32> zeroinitializer\n", splat, vecTy, ins0, vecTy, lanes)
		outV := "%" + splat
		if vecTy != "<16 x i8>" {
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast %s %%%s to <16 x i8>\n", out, vecTy, splat)
			outV = "%" + out
		}
		if err := c.storeVReg(dstReg, outV); err != nil {
			return true, false, err
		}
		if postInc {
			if err := c.updatePostInc(base, inc); err != nil {
				return true, false, err
			}
		}
		return true, false, nil

	case "VZIP1", "VZIP2":
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", op, ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		arr := strings.ToUpper(string(ins.Args[2].Reg))
		vecTy, lanes := "<16 x i8>", 16
		switch {
		case strings.Contains(arr, ".D"):
			vecTy, lanes = "<2 x i64>", 2
		case strings.Contains(arr, ".S"):
			vecTy, lanes = "<4 x i32>", 4
		case strings.Contains(arr, ".H"):
			vecTy, lanes = "<8 x i16>", 8
		}
		bm, bn := vm, vn
		if vecTy != "<16 x i8>" {
			tm, tn := c.newTmp(), c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", tm, vm, vecTy)
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", tn, vn, vecTy)
			bm, bn = "%"+tm, "%"+tn
		}
		baseOff := 0
		if op == "VZIP2" {
			baseOff = lanes / 2
		}
		mask := make([]string, lanes)
		for i := 0; i < lanes/2; i++ {
			mask[2*i] = fmt.Sprintf("i32 %d", baseOff+i)
			mask[2*i+1] = fmt.Sprintf("i32 %d", lanes+baseOff+i)
		}
		shuf := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shufflevector %s %s, %s %s, <%d x i32> <%s>\n", shuf, vecTy, bn, vecTy, bm, lanes, strings.Join(mask, ", "))
		outV := "%" + shuf
		if vecTy != "<16 x i8>" {
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast %s %%%s to <16 x i8>\n", out, vecTy, shuf)
			outV = "%" + out
		}
		return true, false, c.storeVReg(ins.Args[2].Reg, outV)

	case "VTBL":
		// Plan9: VTBL Vm.B16, [Vn.B16], Vd.B16
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpRegList || len(ins.Args[1].RegList) == 0 || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VTBL expects Vm, [Vn], Vd: %q", ins.Raw)
		}
		vm, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		vn, err := c.loadVReg(ins.Args[1].RegList[0])
		if err != nil {
			return true, false, err
		}
		res := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call <16 x i8> @llvm.aarch64.neon.tbl1.v16i8(<16 x i8> %s, <16 x i8> %s)\n", res, vn, vm)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+res)

	case "VLD4R":
		// Plan9: VLD4R(.P) (Rm), [Va, Vb, Vc, Vd]
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpMem || ins.Args[1].Kind != OpRegList || len(ins.Args[1].RegList) != 4 {
			return true, false, fmt.Errorf("arm64 VLD4R expects mem, [V0,V1,V2,V3]: %q", ins.Raw)
		}
		addr, base, inc, err := c.addrI64(ins.Args[0].Mem, postInc)
		if err != nil {
			return true, false, err
		}
		arr := strings.ToUpper(string(ins.Args[1].RegList[0]))
		vecTy, elemTy, lanes, elemBytes := "<4 x i32>", "i32", 4, int64(4)
		switch {
		case strings.Contains(arr, ".D"):
			vecTy, elemTy, lanes, elemBytes = "<2 x i64>", "i64", 2, 8
		case strings.Contains(arr, ".H"):
			vecTy, elemTy, lanes, elemBytes = "<8 x i16>", "i16", 8, 2
		case strings.Contains(arr, ".B"):
			vecTy, elemTy, lanes, elemBytes = "<16 x i8>", "i8", 16, 1
		}
		for i, dr := range ins.Args[1].RegList {
			curAddr := addr
			if i > 0 {
				a := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = add i64 %s, %d\n", a, addr, int64(i)*elemBytes)
				curAddr = "%" + a
			}
			ptr := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", ptr, curAddr)
			val := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = load %s, ptr %%%s, align 1\n", val, elemTy, ptr)
			ins0 := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = insertelement %s poison, %s %%%s, i32 0\n", ins0, vecTy, elemTy, val)
			splat := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = shufflevector %s %%%s, %s poison, <%d x i32> zeroinitializer\n", splat, vecTy, ins0, vecTy, lanes)
			outV := "%" + splat
			if vecTy != "<16 x i8>" {
				out := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast %s %%%s to <16 x i8>\n", out, vecTy, splat)
				outV = "%" + out
			}
			if err := c.storeVReg(dr, outV); err != nil {
				return true, false, err
			}
		}
		if postInc {
			if err := c.updatePostInc(base, inc); err != nil {
				return true, false, err
			}
		}
		return true, false, nil

	case "VMOV":
		// Patterns used by stdlib:
		// - VMOV Rn, Vm.B16      (broadcast low byte)
		// - VMOV Vm.D[0], Rn     (extract low 64-bit)
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VMOV expects reg, reg: %q", ins.Raw)
		}
		src, dst := ins.Args[0].Reg, ins.Args[1].Reg

		if idx, ok := arm64ParseVReg(dst); ok {
			_ = idx
			// GPR -> V (broadcast).
			if _, ok2 := arm64ParseVReg(src); ok2 {
				// V -> V copy.
				v, err := c.loadVReg(src)
				if err != nil {
					return true, false, err
				}
				return true, false, c.storeVReg(dst, v)
			}
			if k, lane, laneOK := arm64ParseVRegLane(dst); laneOK {
				// GPR -> V lane insert.
				rv, err := c.loadReg(src)
				if err != nil {
					return true, false, err
				}
				v, err := c.loadVReg(dst)
				if err != nil {
					return true, false, err
				}
				switch k {
				case 'D':
					bc := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bc, v)
					insv := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> %%%s, i64 %s, i32 %d\n", insv, bc, rv, lane)
					out := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, insv)
					return true, false, c.storeVReg(dst, "%"+out)
				case 'S':
					w := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i32\n", w, rv)
					bc := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bc, v)
					insv := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = insertelement <4 x i32> %%%s, i32 %%%s, i32 %d\n", insv, bc, w, lane)
					out := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, insv)
					return true, false, c.storeVReg(dst, "%"+out)
				case 'H':
					h := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i16\n", h, rv)
					bc := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <8 x i16>\n", bc, v)
					insv := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = insertelement <8 x i16> %%%s, i16 %%%s, i32 %d\n", insv, bc, h, lane)
					out := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <8 x i16> %%%s to <16 x i8>\n", out, insv)
					return true, false, c.storeVReg(dst, "%"+out)
				case 'B':
					b := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i8\n", b, rv)
					insv := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = insertelement <16 x i8> %s, i8 %%%s, i32 %d\n", insv, v, b, lane)
					return true, false, c.storeVReg(dst, "%"+insv)
				}
			}
			rv, err := c.loadReg(src)
			if err != nil {
				return true, false, err
			}
			ds := strings.ToUpper(string(dst))
			switch {
			case strings.Contains(ds, ".S4"):
				b := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i32\n", b, rv)
				v, err := c.broadcastI32ToV16("%" + b)
				if err != nil {
					return true, false, err
				}
				return true, false, c.storeVReg(dst, v)
			default:
				b := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i8\n", b, rv)
				v, err := c.broadcastI8ToV16("%" + b)
				if err != nil {
					return true, false, err
				}
				return true, false, c.storeVReg(dst, v)
			}
		}

		// V -> GPR (lane extract).
		if _, ok := arm64ParseVReg(src); ok {
			if k, lane, laneOK := arm64ParseVRegLane(src); laneOK {
				v, err := c.loadVReg(src)
				if err != nil {
					return true, false, err
				}
				switch k {
				case 'D':
					bc := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bc, v)
					e := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 %d\n", e, bc, lane)
					return true, false, c.storeReg(dst, "%"+e)
				case 'S':
					bc := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bc, v)
					e := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = extractelement <4 x i32> %%%s, i32 %d\n", e, bc, lane)
					z := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = zext i32 %%%s to i64\n", z, e)
					return true, false, c.storeReg(dst, "%"+z)
				case 'H':
					bc := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <8 x i16>\n", bc, v)
					e := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = extractelement <8 x i16> %%%s, i32 %d\n", e, bc, lane)
					z := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = zext i16 %%%s to i64\n", z, e)
					return true, false, c.storeReg(dst, "%"+z)
				case 'B':
					e := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = extractelement <16 x i8> %s, i32 %d\n", e, v, lane)
					z := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = zext i8 %%%s to i64\n", z, e)
					return true, false, c.storeReg(dst, "%"+z)
				}
			}
			// VMOV Vn, Rm: use low 64-bit lane by default.
			if !strings.Contains(strings.ToUpper(string(src)), ".") {
				v, err := c.loadVReg(src)
				if err != nil {
					return true, false, err
				}
				bc := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bc, v)
				e := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 0\n", e, bc)
				return true, false, c.storeReg(dst, "%"+e)
			}
			return true, false, fmt.Errorf("arm64 VMOV unsupported vreg lane: %q", ins.Raw)
		}
		return true, false, fmt.Errorf("arm64 VMOV unsupported: %q", ins.Raw)

	case "VEOR":
		// VEOR Va, Vb, Vd
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VEOR expects reg, reg, reg: %q", ins.Raw)
		}
		a, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		b, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = xor <16 x i8> %s, %s\n", t, a, b)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+t)

	case "VORR":
		// VORR Va, Vb, Vd
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VORR expects reg, reg, reg: %q", ins.Raw)
		}
		a, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		b, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = or <16 x i8> %s, %s\n", t, a, b)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+t)

	case "VLD1":
		// VLD1 lane form: VLD1(.P) mem, Vn.{B,H,S,D}[lane]
		if len(ins.Args) == 2 && ins.Args[0].Kind == OpMem && ins.Args[1].Kind == OpReg {
			k, lane, ok := arm64ParseVRegLane(ins.Args[1].Reg)
			if !ok {
				return true, false, fmt.Errorf("arm64 VLD1 expects mem, lane or [v,...]: %q", ins.Raw)
			}
			mem := ins.Args[0].Mem
			addr, base, inc, err := c.addrI64(mem, postInc)
			if err != nil {
				return true, false, err
			}
			v, err := c.loadVReg(ins.Args[1].Reg)
			if err != nil {
				return true, false, err
			}
			width := int64(1)
			switch k {
			case 'D':
				width = 8
			case 'S':
				width = 4
			case 'H':
				width = 2
			}
			if postInc && inc == 0 {
				inc = width
			}
			pt := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", pt, addr)
			switch k {
			case 'D':
				e := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load i64, ptr %%%s, align 1\n", e, pt)
				bc := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bc, v)
				insv := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> %%%s, i64 %%%s, i32 %d\n", insv, bc, e, lane)
				out := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, insv)
				if err := c.storeVReg(ins.Args[1].Reg, "%"+out); err != nil {
					return true, false, err
				}
			case 'S':
				e := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load i32, ptr %%%s, align 1\n", e, pt)
				bc := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <4 x i32>\n", bc, v)
				insv := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = insertelement <4 x i32> %%%s, i32 %%%s, i32 %d\n", insv, bc, e, lane)
				out := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", out, insv)
				if err := c.storeVReg(ins.Args[1].Reg, "%"+out); err != nil {
					return true, false, err
				}
			case 'H':
				e := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load i16, ptr %%%s, align 1\n", e, pt)
				bc := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <8 x i16>\n", bc, v)
				insv := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = insertelement <8 x i16> %%%s, i16 %%%s, i32 %d\n", insv, bc, e, lane)
				out := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <8 x i16> %%%s to <16 x i8>\n", out, insv)
				if err := c.storeVReg(ins.Args[1].Reg, "%"+out); err != nil {
					return true, false, err
				}
			case 'B':
				e := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load i8, ptr %%%s, align 1\n", e, pt)
				insv := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = insertelement <16 x i8> %s, i8 %%%s, i32 %d\n", insv, v, e, lane)
				if err := c.storeVReg(ins.Args[1].Reg, "%"+insv); err != nil {
					return true, false, err
				}
			}
			if postInc {
				if err := c.updatePostInc(base, inc); err != nil {
					return true, false, err
				}
			}
			return true, false, nil
		}

		// VLD1.P (R0), [V1.B16, V2.B16] (or 4-reg form for D2 lists)
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpMem || ins.Args[1].Kind != OpRegList {
			return true, false, fmt.Errorf("arm64 VLD1 expects mem, lane or [v,...]: %q", ins.Raw)
		}
		if n := len(ins.Args[1].RegList); n != 1 && n != 2 && n != 3 && n != 4 {
			return true, false, fmt.Errorf("arm64 VLD1 unsupported reglist len=%d: %q", n, ins.Raw)
		}
		mem := ins.Args[0].Mem
		addr, base, inc, err := c.addrI64(mem, postInc)
		if err != nil {
			return true, false, err
		}
		regBytes := int64(16)
		if len(ins.Args[1].RegList) > 0 {
			u0 := strings.ToUpper(string(ins.Args[1].RegList[0]))
			if strings.HasSuffix(u0, ".D1") || strings.HasSuffix(u0, ".S2") || strings.HasSuffix(u0, ".H4") || strings.HasSuffix(u0, ".B8") {
				regBytes = 8
			}
		}
		// Plan9 VLD1.P increments by loaded size even when mem.Off == 0.
		if postInc && inc == 0 {
			inc = regBytes * int64(len(ins.Args[1].RegList))
		}

		for i, r := range ins.Args[1].RegList {
			ai := addr
			if i != 0 {
				at := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = add i64 %s, %d\n", at, addr, regBytes*int64(i))
				ai = "%" + at
			}
			pt := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", pt, ai)
			if regBytes == 8 {
				lv := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load i64, ptr %%%s, align 1\n", lv, pt)
				insv := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> zeroinitializer, i64 %%%s, i32 0\n", insv, lv)
				vt := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", vt, insv)
				if err := c.storeVReg(r, "%"+vt); err != nil {
					return true, false, err
				}
			} else {
				vt := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load <16 x i8>, ptr %%%s, align 1\n", vt, pt)
				if err := c.storeVReg(r, "%"+vt); err != nil {
					return true, false, err
				}
			}
		}
		if postInc {
			if err := c.updatePostInc(base, inc); err != nil {
				return true, false, err
			}
		}
		return true, false, nil

	case "VST1":
		// VST1.P [Vn...], mem
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpRegList || ins.Args[1].Kind != OpMem {
			return true, false, fmt.Errorf("arm64 VST1 expects [v,...], mem: %q", ins.Raw)
		}
		if n := len(ins.Args[0].RegList); n != 1 && n != 2 && n != 3 && n != 4 {
			return true, false, fmt.Errorf("arm64 VST1 unsupported reglist len=%d: %q", n, ins.Raw)
		}
		mem := ins.Args[1].Mem
		addr, base, inc, err := c.addrI64(mem, postInc)
		if err != nil {
			return true, false, err
		}
		regBytes := int64(16)
		if len(ins.Args[0].RegList) > 0 {
			u0 := strings.ToUpper(string(ins.Args[0].RegList[0]))
			if strings.HasSuffix(u0, ".D1") || strings.HasSuffix(u0, ".S2") || strings.HasSuffix(u0, ".H4") || strings.HasSuffix(u0, ".B8") {
				regBytes = 8
			}
		}
		if postInc && inc == 0 {
			inc = regBytes * int64(len(ins.Args[0].RegList))
		}
		for i, r := range ins.Args[0].RegList {
			ai := addr
			if i != 0 {
				at := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = add i64 %s, %d\n", at, addr, regBytes*int64(i))
				ai = "%" + at
			}
			v, err := c.loadVReg(r)
			if err != nil {
				return true, false, err
			}
			pt := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", pt, ai)
			if regBytes == 8 {
				bc := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bc, v)
				ev := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 0\n", ev, bc)
				fmt.Fprintf(c.b, "  store i64 %%%s, ptr %%%s, align 1\n", ev, pt)
			} else {
				fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %%%s, align 1\n", v, pt)
			}
		}
		if postInc {
			if err := c.updatePostInc(base, inc); err != nil {
				return true, false, err
			}
		}
		return true, false, nil

	case "VCMEQ":
		// VCMEQ Va.B16, Vb.B16, Vd.B16 (or D2 lane-wide compare)
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VCMEQ expects reg, reg, reg: %q", ins.Raw)
		}
		s0 := strings.ToUpper(string(ins.Args[0].Reg))
		s1 := strings.ToUpper(string(ins.Args[1].Reg))
		if strings.Contains(s0, ".D2") || strings.Contains(s1, ".D2") {
			a, err := c.loadVReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			b, err := c.loadVReg(ins.Args[1].Reg)
			if err != nil {
				return true, false, err
			}
			ab := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", ab, a)
			bb := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bb, b)
			cmp := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = icmp eq <2 x i64> %%%s, %%%s\n", cmp, ab, bb)
			sext := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = sext <2 x i1> %%%s to <2 x i64>\n", sext, cmp)
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, sext)
			return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)
		}

		a, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		b, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		cmp := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = icmp eq <16 x i8> %s, %s\n", cmp, a, b)
		sext := c.newTmp()
		// sext i1 -> i8 yields 0 or -1 (0xFF), which matches CMEQ's all-ones convention.
		fmt.Fprintf(c.b, "  %%%s = sext <16 x i1> %%%s to <16 x i8>\n", sext, cmp)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+sext)

	case "VAND":
		// VAND Va, Vb, Vd
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VAND expects reg, reg, reg: %q", ins.Raw)
		}
		a, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		b, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = and <16 x i8> %s, %s\n", t, a, b)
		return true, false, c.storeVReg(ins.Args[2].Reg, "%"+t)

	case "VADDP":
		// Pairwise add:
		// - .B16: outputs 16 bytes: 8 from src0 pairs, 8 from src1 pairs.
		// - .D2: outputs 2x i64: sum of each source's two lanes.
		if len(ins.Args) != 3 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg || ins.Args[2].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VADDP expects reg, reg, reg: %q", ins.Raw)
		}
		s0 := strings.ToUpper(string(ins.Args[0].Reg))
		s1 := strings.ToUpper(string(ins.Args[1].Reg))
		if strings.Contains(s0, ".D2") || strings.Contains(s1, ".D2") {
			a, err := c.loadVReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			b, err := c.loadVReg(ins.Args[1].Reg)
			if err != nil {
				return true, false, err
			}
			ab := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", ab, a)
			bb := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", bb, b)
			a0 := c.newTmp()
			a1 := c.newTmp()
			b0 := c.newTmp()
			b1 := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 0\n", a0, ab)
			fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 1\n", a1, ab)
			fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 0\n", b0, bb)
			fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 1\n", b1, bb)
			as := c.newTmp()
			bs := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = add i64 %%%s, %%%s\n", as, a0, a1)
			fmt.Fprintf(c.b, "  %%%s = add i64 %%%s, %%%s\n", bs, b0, b1)
			v0 := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> undef, i64 %%%s, i32 0\n", v0, as)
			v1 := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> %%%s, i64 %%%s, i32 1\n", v1, v0, bs)
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", out, v1)
			return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)
		}

		// Default B16.
		a, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		b, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		cur := "undef"
		for i := 0; i < 16; i++ {
			var src string
			var off int
			if i < 8 {
				// Go/Plan9 asm operand order for VADDP matches sources, but stdlib
				// code expects the low 64 bits to correspond to the first loaded
				// 16-byte lane. Empirically this matches taking the second operand
				// for the low half.
				src = b
				off = i * 2
			} else {
				src = a
				off = (i - 8) * 2
			}
			e0 := c.newTmp()
			e1 := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractelement <16 x i8> %s, i32 %d\n", e0, src, off)
			fmt.Fprintf(c.b, "  %%%s = extractelement <16 x i8> %s, i32 %d\n", e1, src, off+1)
			sum := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = add i8 %%%s, %%%s\n", sum, e0, e1)
			insv := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = insertelement <16 x i8> %s, i8 %%%s, i32 %d\n", insv, cur, sum, i)
			cur = "%" + insv
		}
		return true, false, c.storeVReg(ins.Args[2].Reg, cur)

	case "VUADDLV":
		// VUADDLV Vn.B16, Vd
		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VUADDLV expects reg, reg: %q", ins.Raw)
		}
		v, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		z := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = zext <16 x i8> %s to <16 x i64>\n", z, v)
		sum := "0"
		for i := 0; i < 16; i++ {
			e := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractelement <16 x i64> %%%s, i32 %d\n", e, z, i)
			a := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = add i64 %s, %%%s\n", a, sum, e)
			sum = "%" + a
		}
		vec := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> undef, i64 %s, i32 0\n", vec, sum)
		vec2 := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> %%%s, i64 0, i32 1\n", vec2, vec)
		bc := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", bc, vec2)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+bc)

	case "VADD":
		// VADD Vs, Vd (2-operand accumulate in D[0]) or VADD Va, Vb, Vd (D2/S4/H8/B16 vector add).
		if len(ins.Args) == 3 && ins.Args[0].Kind == OpReg && ins.Args[1].Kind == OpReg && ins.Args[2].Kind == OpReg {
			a, err := c.loadVReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			b, err := c.loadVReg(ins.Args[1].Reg)
			if err != nil {
				return true, false, err
			}
			arr := strings.ToUpper(string(ins.Args[2].Reg))
			vecTy := "<4 x i32>"
			switch {
			case strings.Contains(arr, ".D"):
				vecTy = "<2 x i64>"
			case strings.Contains(arr, ".H"):
				vecTy = "<8 x i16>"
			case strings.Contains(arr, ".B"):
				vecTy = "<16 x i8>"
			}
			if vecTy == "<16 x i8>" {
				sum := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = add <16 x i8> %s, %s\n", sum, a, b)
				return true, false, c.storeVReg(ins.Args[2].Reg, "%"+sum)
			}
			ab := c.newTmp()
			bb := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", ab, a, vecTy)
			fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to %s\n", bb, b, vecTy)
			sum := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = add %s %%%s, %%%s\n", sum, vecTy, ab, bb)
			out := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast %s %%%s to <16 x i8>\n", out, vecTy, sum)
			return true, false, c.storeVReg(ins.Args[2].Reg, "%"+out)
		}

		if len(ins.Args) != 2 || ins.Args[0].Kind != OpReg || ins.Args[1].Kind != OpReg {
			return true, false, fmt.Errorf("arm64 VADD expects reg, reg or reg, reg, reg: %q", ins.Raw)
		}
		sv, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		dv, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		sbc := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", sbc, sv)
		dbc := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <2 x i64>\n", dbc, dv)
		se := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 0\n", se, sbc)
		de := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractelement <2 x i64> %%%s, i32 0\n", de, dbc)
		add := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = add i64 %%%s, %%%s\n", add, de, se)
		vec := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> undef, i64 %%%s, i32 0\n", vec, add)
		vec2 := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement <2 x i64> %%%s, i64 0, i32 1\n", vec2, vec)
		bc := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <2 x i64> %%%s to <16 x i8>\n", bc, vec2)
		return true, false, c.storeVReg(ins.Args[1].Reg, "%"+bc)
	}
	return false, false, nil
}

func (c *arm64Ctx) arm64VectorMemoryPointer(op Operand, preInc, postInc bool) (ptr string, base Reg, inc int64, update bool, err error) {
	if preInc && postInc {
		return "", "", 0, false, fmt.Errorf("arm64: memory operand cannot be both pre- and post-indexed")
	}
	if op.Kind == OpSym {
		if preInc || postInc {
			return "", "", 0, false, fmt.Errorf("arm64: symbol operand cannot be pre- or post-indexed")
		}
		ptr, err := c.ptrFromSB(op.Sym)
		return ptr, "", 0, false, err
	}
	if op.Kind != OpMem {
		return "", "", 0, false, fmt.Errorf("arm64: expected memory operand")
	}
	if err := validateARM64MemoryIndex(op.Mem, 128); err != nil {
		return "", "", 0, false, err
	}
	addr, base, inc, err := c.addrI64(op.Mem, postInc)
	if err != nil {
		return "", "", 0, false, err
	}
	if preInc {
		if err := c.storeReg(base, addr); err != nil {
			return "", "", 0, false, err
		}
	}
	pt := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", pt, addr)
	return "%" + pt, base, inc, postInc, nil
}

func (c *arm64Ctx) broadcastI8ToV16(v8 string) (string, error) {
	ins := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = insertelement <16 x i8> undef, i8 %s, i32 0\n", ins, v8)
	shuf := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = shufflevector <16 x i8> %%%s, <16 x i8> poison, <16 x i32> zeroinitializer\n", shuf, ins)
	return "%" + shuf, nil
}

func (c *arm64Ctx) broadcastI32ToV16(v32 string) (string, error) {
	ins := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = insertelement <4 x i32> undef, i32 %s, i32 0\n", ins, v32)
	shuf := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = shufflevector <4 x i32> %%%s, <4 x i32> poison, <4 x i32> zeroinitializer\n", shuf, ins)
	bc := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = bitcast <4 x i32> %%%s to <16 x i8>\n", bc, shuf)
	return "%" + bc, nil
}
