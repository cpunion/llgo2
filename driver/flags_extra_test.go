package driver

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
)

func TestParseLDFlags(t *testing.T) {
	ovs, ft := ParseLDFlags(`-w -s -k=main.fieldTrackInfo -X main.ver=1.2.3 -X 'example.com/pkg.msg=hello world' -X main.legacy val`)
	if ft != "main.fieldTrackInfo" {
		t.Fatalf("fieldTrackSym = %q, want main.fieldTrackInfo", ft)
	}
	want := map[string]string{
		"main.ver":            "1.2.3",
		"example.com/pkg.msg": "hello world",
		"main.legacy":         "val",
	}
	if len(ovs) != len(want) {
		t.Fatalf("len(ovs) = %d, want %d (%v)", len(ovs), len(want), ovs)
	}
	for k, wv := range want {
		if ovs[k] != wv {
			t.Fatalf("ovs[%q] = %q, want %q", k, ovs[k], wv)
		}
	}

	_, ft2 := ParseLDFlags("-k main.other")
	if ft2 != "main.other" {
		t.Fatalf("fieldTrackSym(-k space) = %q, want main.other", ft2)
	}
}

func TestCanonicalFieldTrackTypeName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"main.T", "main.T"},
		{"issue20014.dir/a.T", "issue20014.dir/a.T"},
		{"issue20014.dir\x1fmain.T", "main.T"},
		{"example.com/foo/v2\x1ffoo.Bar", "example.com/foo/v2.Bar"},
	}
	for _, tc := range cases {
		if got := canonicalFieldTrackTypeName(tc.in); got != tc.want {
			t.Fatalf("canonicalFieldTrackTypeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolvePkgStringOverrides(t *testing.T) {
	pkg := hir.NewPackage("issue20014.dir", "main", "go1.26", "darwin/arm64")
	strTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeString, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true})
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	pkg.Globals = append(pkg.Globals,
		hir.GlobalDesc{ID: 0, Name: pkg.Intern("fieldTrackInfo"), Sym: pkg.Intern("issue20014.dir.fieldTrackInfo"), Type: strTid},
		hir.GlobalDesc{ID: 1, Name: pkg.Intern("num"), Sym: pkg.Intern("issue20014.dir.num"), Type: intTid},
	)
	ovs := resolvePkgStringOverrides(pkg, map[string]string{
		"main.fieldTrackInfo": "main.T.X\tmain.f\n",
		"main.num":            "ignored-non-string",
	})
	if len(ovs) != 1 || ovs[0].Sym != "issue20014.dir.fieldTrackInfo" || ovs[0].Value != "main.T.X\tmain.f\n" {
		t.Fatalf("unexpected resolved overrides: %+v", ovs)
	}
}

func TestClangRspFormatting(t *testing.T) {
	got := formatClangRsp([]string{`C:\my build\foo.o`, `-lws2_32`, `arg"with"quote`})
	want := "\"C:/my build/foo.o\"\n\"-lws2_32\"\n\"arg\\\"with\\\"quote\"\n"
	if got != want {
		t.Fatalf("formatClangRsp mismatch:\ngot:\n%q\nwant:\n%q", got, want)
	}
	if !shouldUseClangRsp("windows", []string{"a.o"}) {
		t.Fatal("expected shouldUseClangRsp=true on windows")
	}
	if shouldUseClangRsp("linux", []string{"a.o", "b.o"}) {
		t.Fatal("expected shouldUseClangRsp=false for short linux args")
	}
}
