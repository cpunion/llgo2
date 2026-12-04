// Code synced by cmd/chore/syncplan9asm from github.com/xgo-dev/plan9asm. DO NOT EDIT.

package plan9asm

import "strings"

// funcNeedsAMD64CFG decides whether we need the CFG-based amd64 translator.
// The linear prototype cannot handle labels/branches and most vector ops.
func funcNeedsAMD64CFG(fn Func) bool {
	for _, ins := range fn.Instrs {
		if ins.Op == OpLABEL {
			return true
		}
		op := strings.ToUpper(string(ins.Op))
		switch Op(op) {
		case "JMP", "JL", "JLT", "JLE", "JG", "JGT", "JGE",
			"JB", "JLO", "JBE", "JA", "JHI", "JAE", "JHS",
			"JZ", "JE", "JEQ", "JNZ", "JNE", "JNC", "JC", "JCC", "JLS", "JNA", "JS", "JNS":
			return true
		}
		// A handful of amd64 stdlib asm functions are straight-line, but if we
		// see any obvious vector-ish opcode, route through CFG translator.
		if strings.HasPrefix(op, "MOVO") || strings.HasPrefix(op, "PCLMUL") || strings.HasPrefix(op, "CRC32") || strings.HasPrefix(op, "PXOR") {
			return true
		}
		// Keep the linear path only for the tiny subset it currently lowers.
		switch Op(op) {
		case OpTEXT, OpBYTE, OpMOVQ, OpMOVL, OpADDQ, OpSUBQ, OpXORQ, OpCPUID, OpXGETBV:
			// For MOVQ/MOVL, linear lowering supports immediate/reg/FP value flow.
			// Addressing forms (mem/sym) require CFG lowering.
			if (op == "MOVQ" || op == "MOVL") && len(ins.Args) == 2 {
				for _, a := range ins.Args {
					switch a.Kind {
					case OpImm, OpReg, OpFP:
						// ok
					default:
						return true
					}
				}
			}
		case OpRET:
			if len(ins.Args) != 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}
