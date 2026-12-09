package driver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xgo-dev/llgo2/target"
)

func TestResolveDirGoModCacheFallback(t *testing.T) {
	modCache := t.TempDir()
	t.Setenv("GOMODCACHE", modCache)

	oldSub := filepath.Join(modCache, "example.com", "legacy", "net@v0.1.0", "context")
	newSub := filepath.Join(modCache, "example.com", "legacy", "net@v0.2.0", "context")
	for _, dir := range []string{oldSub, newSub} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ctx.go"), []byte("package context\n"), 0o644); err != nil {
			t.Fatalf("write ctx.go: %v", err)
		}
	}

	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	l := NewLoader(&ModuleInfo{Module: "testmod"}, "", spec, nil)
	dir, isStd, err := l.resolveDir("example.com/legacy/net/context")
	if err != nil {
		t.Fatalf("resolveDir failed: %v", err)
	}
	if isStd {
		t.Fatalf("expected non-stdlib module resolution")
	}
	if dir != newSub {
		t.Fatalf("dir = %q, want highest semver %q", dir, newSub)
	}
	if l.Mod.Requires["example.com/legacy/net"] != "v0.2.0" {
		t.Fatalf("Requires = %v, want v0.2.0", l.Mod.Requires)
	}
}

func TestResolveTestPackageIdentityLegacyModCache(t *testing.T) {
	modCache := t.TempDir()
	t.Setenv("GOMODCACHE", modCache)

	rootDir := filepath.Join(modCache, "zombiezen.com", "go", "capnproto2@v2.18.2+incompatible")
	subDir := filepath.Join(rootDir, "schemas")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", subDir, err)
	}

	impRoot, isStdRoot, modRootInfo := resolveTestPackageIdentity(rootDir, "")
	if isStdRoot || impRoot != "zombiezen.com/go/capnproto2" || modRootInfo.Module != "zombiezen.com/go/capnproto2" || modRootInfo.RootDir != rootDir {
		t.Fatalf("root identity = (%q, %v, mod=%q, root=%q)", impRoot, isStdRoot, modRootInfo.Module, modRootInfo.RootDir)
	}

	impSub, isStdSub, modSubInfo := resolveTestPackageIdentity(subDir, "")
	if isStdSub || impSub != "zombiezen.com/go/capnproto2/schemas" || modSubInfo.Module != "zombiezen.com/go/capnproto2" || modSubInfo.RootDir != rootDir {
		t.Fatalf("sub identity = (%q, %v, mod=%q, root=%q)", impSub, isStdSub, modSubInfo.Module, modSubInfo.RootDir)
	}
}
