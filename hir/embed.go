package hir

import (
	"crypto/sha256"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

type embedEntry struct {
	name  string
	data  []byte
	isDir bool
}

func isEmbedFSType(t types2.Type) bool {
	if named, ok := types2.Unalias(t).(*types2.Named); ok && named.Obj() != nil {
		if named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "embed" && named.Obj().Name() == "FS" {
			return true
		}
	}
	return false
}

func embedSplit(name string) (dir, elem string) {
	name = strings.TrimSuffix(name, "/")
	i := strings.LastIndexByte(name, '/')
	if i < 0 {
		return ".", name
	}
	return name[:i], name[i+1:]
}

func collectEmbedEntries(pkgDir string, patterns []string) []embedEntry {
	seen := make(map[string]embedEntry)
	addParents := func(rel string) {
		cur := strings.TrimSuffix(rel, "/")
		for {
			i := strings.LastIndexByte(cur, '/')
			if i <= 0 {
				break
			}
			cur = cur[:i]
			key := cur + "/"
			if _, ok := seen[key]; !ok {
				seen[key] = embedEntry{name: key, isDir: true}
			}
		}
	}

	for _, rawPat := range patterns {
		includeHidden := false
		pat := rawPat
		if strings.HasPrefix(pat, "all:") {
			includeHidden = true
			pat = strings.TrimPrefix(pat, "all:")
		}
		pat = path.Clean(pat)
		if pat == "" || pat == "." || strings.HasPrefix(pat, "..") || strings.HasPrefix(pat, "/") {
			continue
		}
		absPat := filepath.Join(pkgDir, filepath.FromSlash(pat))
		matches, err := filepath.Glob(absPat)
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil {
				continue
			}
			relPath, err := filepath.Rel(pkgDir, m)
			if err != nil {
				continue
			}
			rel := filepath.ToSlash(relPath)
			if !info.IsDir() {
				if data, rerr := os.ReadFile(m); rerr == nil {
					seen[rel] = embedEntry{name: rel, data: data}
					addParents(rel)
				}
				continue
			}
			dirKey := rel + "/"
			if _, ok := seen[dirKey]; !ok {
				seen[dirKey] = embedEntry{name: dirKey, isDir: true}
			}
			addParents(dirKey)
			_ = filepath.WalkDir(m, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				if p == m {
					return nil
				}
				base := d.Name()
				if !includeHidden && (strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_")) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				subRel, rerr := filepath.Rel(pkgDir, p)
				if rerr != nil {
					return nil
				}
				subSlash := filepath.ToSlash(subRel)
				if d.IsDir() {
					dk := subSlash + "/"
					if _, ok := seen[dk]; !ok {
						seen[dk] = embedEntry{name: dk, isDir: true}
					}
					addParents(dk)
					return nil
				}
				if data, rerr := os.ReadFile(p); rerr == nil {
					seen[subSlash] = embedEntry{name: subSlash, data: data}
					addParents(subSlash)
				}
				return nil
			})
		}
	}

	out := make([]embedEntry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		di, ei := embedSplit(out[i].name)
		dj, ej := embedSplit(out[j].name)
		if di != dj {
			return di < dj
		}
		return ei < ej
	})
	return out
}

func (b *builder) lowerEmbedFSInit(v *types2.Var, gSym StrID, entries []embedEntry) Stmt {
	vTid := b.internType(v.Type())
	st, ok := v.Type().Underlying().(*types2.Struct)
	if !ok || st.NumFields() != 1 {
		return Stmt{Kind: StmtNop}
	}
	ptrFilesT, ok := st.Field(0).Type().(*types2.Pointer)
	if !ok {
		return Stmt{Kind: StmtNop}
	}
	sliceFilesT, ok := ptrFilesT.Elem().(*types2.Slice)
	if !ok {
		return Stmt{Kind: StmtNop}
	}
	fileT := sliceFilesT.Elem()
	fileSt, ok := fileT.Underlying().(*types2.Struct)
	if !ok || fileSt.NumFields() < 3 {
		return Stmt{Kind: StmtNop}
	}
	fileTid := b.internType(fileT)
	sliceTid := b.internType(sliceFilesT)
	ptrSliceTid := b.internType(ptrFilesT)
	strTid := b.internType(types2.Typ[types2.String])
	hashTid := b.internType(fileSt.Field(2).Type())
	byteTid := b.internType(types2.Typ[types2.Uint8])

	elemExprs := make([]Expr, len(entries))
	elemIdxs := make([]int32, len(entries))
	for i, ent := range entries {
		elemIdxs[i] = int32(i)
		var hashExpr Expr
		if !ent.isDir {
			sum := sha256.Sum256(ent.data)
			hArgs := make([]Expr, 16)
			hIdxs := make([]int32, 16)
			for k := 0; k < 16; k++ {
				hIdxs[k] = int32(k)
				hArgs[k] = Expr{Kind: ExprConstInt, Type: byteTid, IntVal: int64(sum[k])}
			}
			hashExpr = Expr{Kind: ExprComposite, Type: hashTid, Args: hArgs, FieldInits: hIdxs}
		} else {
			hashExpr = Expr{Kind: ExprComposite, Type: hashTid}
		}
		elemExprs[i] = Expr{
			Kind:       ExprComposite,
			Type:       fileTid,
			FieldInits: []int32{0, 1, 2},
			Args: []Expr{
				{Kind: ExprConstString, Type: strTid, StrVal: b.pkg.Intern(ent.name)},
				{Kind: ExprConstString, Type: strTid, StrVal: b.pkg.Intern(string(ent.data))},
				hashExpr,
			},
		}
	}

	sliceLit := Expr{
		Kind:       ExprComposite,
		Type:       sliceTid,
		Args:       elemExprs,
		FieldInits: elemIdxs,
	}
	ptrExpr := Expr{
		Kind: ExprAddr,
		Type: ptrSliceTid,
		Args: []Expr{sliceLit},
	}
	fsExpr := Expr{
		Kind:       ExprComposite,
		Type:       vTid,
		FieldInits: []int32{0},
		Args:       []Expr{ptrExpr},
	}
	return Stmt{
		Kind:   StmtAssignAddr,
		Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym},
		Expr:   fsExpr,
	}
}
