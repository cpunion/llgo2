package driver

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
)

func TestComputeHIRNoEscapeAddrCompositeCloneCall(t *testing.T) {
	// Models strconv's syntaxError pattern:
	//   func syntaxError(s string) *NumError {
	//       return &NumError{Num: clone(s)}
	//   }
	// Because clone(s) does not escape s (NoEscapeMask = 1), taking &NumError{clone(s)}
	// and returning it must NOT mark s escaped!
	pkg := hir.NewPackage("example.com/errtest", "errtest", "", "")
	strTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeString, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true})
	errStructTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind: hir.TypeStruct, Name: pkg.Intern("example.com/errtest.NumError"),
		Size: 16, Align: 8, PtrBytes: 8, HasPointers: true,
		Fields: []hir.FieldDesc{{Name: pkg.Intern("Num"), Type: strTid, Offset: 0}},
	})
	errPtrTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypePointer, Elem: errStructTid, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true})

	fs := &hir.FuncSummary{
		Sym:         pkg.Intern("example.com/errtest.syntaxError"),
		ParamTypes:  []hir.TypeID{strTid},
		ParamNames:  []hir.StrID{pkg.Intern("s")},
		ResultTypes: []hir.TypeID{errPtrTid},
	}
	body := &hir.FuncBody{
		Locals: []hir.LocalVar{{Name: pkg.Intern("s"), Type: strTid, IsParam: true}},
		Stmts: []hir.Stmt{
			{
				Kind: hir.StmtReturn,
				Expr: hir.Expr{
					Kind: hir.ExprAddr,
					Type: errPtrTid,
					Args: []hir.Expr{
						{
							Kind: hir.ExprComposite,
							Type: errStructTid,
							Args: []hir.Expr{
								{
									Kind:   hir.ExprExtCall,
									Type:   strTid,
									ExtSym: pkg.Intern("internal/stringslite.Clone"),
									Args: []hir.Expr{
										{Kind: hir.ExprLocal, Type: strTid, LocalIdx: 0},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	knownNoEsc := map[string]uint64{"internal/stringslite.Clone": 1}
	res := computeHIRNoEscapeMask(pkg, fs, body, knownNoEsc, nil, nil, nil, nil, nil, nil, nil)
	if (res.noEsc & 1) == 0 {
		t.Fatalf("expected param s to stay non-escaping through &NumError{Clone(s)}, got noEsc=%#x", res.noEsc)
	}

	// Soundness check: returning &NumError{s} directly (without Clone) MUST escape s!
	bodyDirect := &hir.FuncBody{
		Locals: []hir.LocalVar{{Name: pkg.Intern("s"), Type: strTid, IsParam: true}},
		Stmts: []hir.Stmt{
			{
				Kind: hir.StmtReturn,
				Expr: hir.Expr{
					Kind: hir.ExprAddr,
					Type: errPtrTid,
					Args: []hir.Expr{
						{
							Kind: hir.ExprComposite,
							Type: errStructTid,
							Args: []hir.Expr{
								{Kind: hir.ExprLocal, Type: strTid, LocalIdx: 0},
							},
						},
					},
				},
			},
		},
	}
	resDirect := computeHIRNoEscapeMask(pkg, fs, bodyDirect, knownNoEsc, nil, nil, nil, nil, nil, nil, nil)
	if (resDirect.noEsc & 1) != 0 {
		t.Fatalf("expected direct &NumError{s} return to escape param s, got noEsc=%#x", resDirect.noEsc)
	}
}
