#!/usr/bin/env python3
"""Build and verify a self-contained llgo2 release archive with bundled LLVM 22 runtime libraries.

Archive layout:
  llgo2-<version>-<goos>-<goarch>/
    bin/
      llgo2 (or llgo2.exe + bundled *.dll on Windows)
    lib/
      libLLVM* + non-system transitive shared libraries (macOS / Linux)
    runtime/c/
      llgo2 C runtime sources & headers
    targets/
      board target definitions
    README.md
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple


LINUX_SYSTEM_LIB_PREFIXES = (
    "linux-vdso.so",
    "linux-gate.so",
    "ld-linux",
    "ld-musl",
    "libc.so",
    "libm.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libresolv.so",
    "libgcc_s.so",
    "libstdc++.so",
    "libutil.so",
    "libanl.so",
    "libnsl.so",
    "libcrypt.so",
    "libmvec.so",
)


def run(cmd: List[str], *, cwd: Optional[Path] = None, env: Optional[Dict[str, str]] = None, capture: bool = False) -> subprocess.CompletedProcess:
    print("+", " ".join(str(x) for x in cmd), flush=True)
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def git_short_sha(repo_root: Path) -> str:
    res = run(["git", "rev-parse", "--short=7", "HEAD"], cwd=repo_root, capture=True)
    return res.stdout.strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# macOS dylib bundling (otool + install_name_tool + ad-hoc codesign)
# ---------------------------------------------------------------------------

def darwin_otool_deps(binary: Path) -> List[str]:
    res = run(["otool", "-L", str(binary)], capture=True)
    deps: List[str] = []
    for idx, line in enumerate(res.stdout.splitlines()):
        if idx == 0:
            continue
        s = line.strip()
        if not s:
            continue
        dep = s.split(" (", 1)[0].strip()
        if dep:
            deps.append(dep)
    return deps


def darwin_otool_rpaths(binary: Path) -> List[str]:
    res = run(["otool", "-l", str(binary)], capture=True)
    rpaths: List[str] = []
    lines = res.stdout.splitlines()
    for i, line in enumerate(lines):
        if "cmd LC_RPATH" in line:
            for j in range(i + 1, min(i + 6, len(lines))):
                m = re.search(r"path\s+(.+?)\s+\(offset", lines[j])
                if m:
                    rpaths.append(m.group(1).strip())
                    break
    return rpaths


def darwin_is_system_dep(dep: str) -> bool:
    return dep.startswith("/usr/lib/") or dep.startswith("/System/Library/")


def darwin_resolve_dep(dep: str, loader: Path, search_rpaths: List[str]) -> Path:
    if dep.startswith("@loader_path/"):
        cand = loader.parent / dep[len("@loader_path/") :]
        if cand.exists():
            return cand
    elif dep.startswith("@executable_path/"):
        cand = loader.parent / dep[len("@executable_path/") :]
        if cand.exists():
            return cand
    elif dep.startswith("@rpath/"):
        rel = dep[len("@rpath/") :]
        for rp in search_rpaths:
            if rp.startswith("@"):
                continue
            cand = Path(rp) / rel
            if cand.exists():
                return cand
        for fallback in ("/opt/homebrew/opt/llvm@22/lib", "/opt/homebrew/lib", "/usr/local/opt/llvm@22/lib", "/usr/local/lib"):
            cand = Path(fallback) / rel
            if cand.exists():
                return cand
    else:
        cand = Path(dep)
        if cand.exists():
            return cand
    raise RuntimeError(f"macOS: unable to resolve dynamic library {dep!r} needed by {loader}")


def bundle_darwin_libs(bin_path: Path, lib_dir: Path) -> None:
    lib_dir.mkdir(parents=True, exist_ok=True)
    base_rpaths = darwin_otool_rpaths(bin_path)
    # Map realpath -> canonical bundled filename inside lib_dir
    bundled_by_real: Dict[Path, str] = {}
    # Map bundled filename -> original source realpath (to inspect its deps)
    queue: List[Tuple[Path, Path]] = [(bin_path, bin_path)]
    rewrites: Dict[Path, List[Tuple[str, str]]] = {}

    visited_targets: Set[Path] = set()
    while queue:
        target_file, orig_file = queue.pop(0)
        if target_file in visited_targets:
            continue
        visited_targets.add(target_file)

        local_rpaths = list(base_rpaths) + darwin_otool_rpaths(orig_file)
        deps = darwin_otool_deps(orig_file)
        file_rewrites: List[Tuple[str, str]] = []
        for idx, dep in enumerate(deps):
            # First entry of a dylib in `otool -L` is its own install_name id.
            if target_file != bin_path and idx == 0:
                continue
            if darwin_is_system_dep(dep):
                continue
            resolved = darwin_resolve_dep(dep, orig_file, local_rpaths)
            real = resolved.resolve()
            if real not in bundled_by_real:
                # Prefer the referenced basename (e.g. libLLVM.dylib, libzstd.1.dylib)
                base_name = Path(dep).name
                if base_name in bundled_by_real.values():
                    base_name = real.name
                dst = lib_dir / base_name
                shutil.copy2(real, dst)
                dst.chmod(dst.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
                bundled_by_real[real] = base_name
                queue.append((dst, real))
            target_name = bundled_by_real[real]
            file_rewrites.append((dep, f"@rpath/{target_name}"))
        rewrites[target_file] = file_rewrites

    # Rewrite dylibs first, then the main executable.
    for dylib_name in sorted(bundled_by_real.values()):
        dylib = lib_dir / dylib_name
        args = ["install_name_tool", "-id", f"@rpath/{dylib_name}"]
        for old, new in rewrites.get(dylib, []):
            args.extend(["-change", old, new])
        for rp in darwin_otool_rpaths(dylib):
            if rp.startswith("/opt/homebrew") or rp.startswith("/usr/local"):
                args.extend(["-delete_rpath", rp])
        if "@loader_path" not in darwin_otool_rpaths(dylib):
            args.extend(["-add_rpath", "@loader_path"])
        args.append(str(dylib))
        run(args)
        run(["codesign", "--force", "--sign", "-", str(dylib)])

    bin_args = ["install_name_tool"]
    for old, new in rewrites.get(bin_path, []):
        bin_args.extend(["-change", old, new])
    existing_rpaths = darwin_otool_rpaths(bin_path)
    for rp in existing_rpaths:
        if rp.startswith("/opt/homebrew") or rp.startswith("/usr/local"):
            bin_args.extend(["-delete_rpath", rp])
    if "@loader_path/../lib" not in existing_rpaths:
        bin_args.extend(["-add_rpath", "@loader_path/../lib"])
    bin_args.append(str(bin_path))
    run(bin_args)
    run(["codesign", "--force", "--sign", "-", str(bin_path)])

    # Audit: verify zero Homebrew/local references remain anywhere.
    for check_file in [bin_path] + [lib_dir / n for n in sorted(bundled_by_real.values())]:
        for dep in darwin_otool_deps(check_file):
            if "/opt/homebrew" in dep or "/usr/local" in dep:
                raise RuntimeError(f"macOS leak: {check_file} still references {dep}")
        for rp in darwin_otool_rpaths(check_file):
            if "/opt/homebrew" in rp or "/usr/local" in rp:
                raise RuntimeError(f"macOS leak: {check_file} still has LC_RPATH {rp}")
    print(f"Bundled {len(bundled_by_real)} macOS dylib(s): {sorted(bundled_by_real.values())}", flush=True)


# ---------------------------------------------------------------------------
# Linux shared library bundling (readelf + ldd + patchelf)
# ---------------------------------------------------------------------------

def linux_is_system_soname(soname: str) -> bool:
    return any(soname.startswith(pfx) for pfx in LINUX_SYSTEM_LIB_PREFIXES)


def linux_ldd_map(binary: Path) -> Dict[str, Path]:
    res = run(["ldd", str(binary)], capture=True)
    mapping: Dict[str, Path] = {}
    for line in res.stdout.splitlines():
        s = line.strip()
        if "=>" in s:
            left, right = s.split("=>", 1)
            soname = left.strip()
            target = right.strip().split(" ", 1)[0].strip()
            if target == "not":
                raise RuntimeError(f"Linux ldd reported missing library for {binary}: {s}")
            if target.startswith("/"):
                mapping[soname] = Path(target)
    return mapping


def linux_needed_sonames(binary: Path) -> List[str]:
    res = run(["readelf", "-d", str(binary)], capture=True)
    needed: List[str] = []
    for line in res.stdout.splitlines():
        m = re.search(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", line)
        if m:
            needed.append(m.group(1))
    return needed


def bundle_linux_libs(bin_path: Path, lib_dir: Path) -> None:
    lib_dir.mkdir(parents=True, exist_ok=True)
    # Full closure resolved by the dynamic loader on the build host.
    ldd_resolved = linux_ldd_map(bin_path)
    bundled_real_to_name: Dict[Path, str] = {}
    bundled_files: List[Path] = []
    seen_sonames: Set[str] = set()
    queue: List[Path] = [bin_path]

    while queue:
        cur = queue.pop(0)
        cur_ldd = linux_ldd_map(cur)
        for soname in linux_needed_sonames(cur):
            if soname in seen_sonames or linux_is_system_soname(soname):
                continue
            seen_sonames.add(soname)
            src = cur_ldd.get(soname) or ldd_resolved.get(soname)
            if src is None or not src.exists():
                raise RuntimeError(f"Linux: unable to resolve NEEDED {soname!r} for {cur}")
            real = src.resolve()
            dst = lib_dir / soname
            if real in bundled_real_to_name:
                # Alias SONAME to already-copied real file using a relative symlink.
                existing_name = bundled_real_to_name[real]
                if existing_name != soname and not dst.exists():
                    os.symlink(existing_name, dst)
            else:
                shutil.copy2(real, dst)
                dst.chmod(dst.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
                bundled_real_to_name[real] = soname
                bundled_files.append(dst)
                queue.append(real)

    for so_file in bundled_files:
        run(["patchelf", "--set-rpath", "$ORIGIN", str(so_file)])
    run(["patchelf", "--set-rpath", "$ORIGIN/../lib", str(bin_path)])

    # Audit: verify RUNPATH has no build-host /usr/lib/llvm-22 leak and ldd resolves into lib_dir.
    rd = run(["readelf", "-d", str(bin_path)], capture=True).stdout
    if "/usr/lib/llvm-22" in rd:
        raise RuntimeError(f"Linux leak: {bin_path} still references /usr/lib/llvm-22 in dynamic section")
    clean_env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    ldd_after = run(["ldd", str(bin_path)], env=clean_env, capture=True).stdout
    if "not found" in ldd_after:
        raise RuntimeError(f"Linux ldd has unresolved libraries after bundling:\n{ldd_after}")
    lib_dir_real = lib_dir.resolve()
    resolved_in_lib = 0
    for line in ldd_after.splitlines():
        if "=>" not in line:
            continue
        right = line.split("=>", 1)[1].strip().split(" ", 1)[0].strip()
        if right.startswith("/"):
            p = Path(right).resolve()
            if p.parent == lib_dir_real:
                resolved_in_lib += 1
    if resolved_in_lib == 0:
        raise RuntimeError(f"Linux ldd did not resolve bundled libraries from {lib_dir_real}:\n{ldd_after}")
    print(f"Bundled {len(bundled_files)} Linux shared lib(s) ({resolved_in_lib} resolved from lib/): {[p.name for p in bundled_files]}", flush=True)


# ---------------------------------------------------------------------------
# Windows DLL bundling (llvm-objdump -p import closure from MSYS2 bin dir)
# ---------------------------------------------------------------------------

def windows_pe_imports(pe_path: Path, objdump: str) -> List[str]:
    res = run([objdump, "-p", str(pe_path)], capture=True)
    dlls: List[str] = []
    for line in res.stdout.splitlines():
        m = re.match(r"^\s*DLL Name:\s+(\S+)\s*$", line)
        if m:
            dlls.append(m.group(1))
    return dlls


def bundle_windows_dlls(bin_path: Path, msys_bin_dir: Path) -> None:
    if not msys_bin_dir.is_dir():
        raise RuntimeError(f"Windows: MSYS2 bin directory does not exist: {msys_bin_dir}")
    objdump = shutil.which("llvm-objdump") or str(msys_bin_dir / "llvm-objdump.exe")
    # Case-insensitive lookup of all DLLs shipped by the MSYS2 toolchain.
    msys_dlls: Dict[str, Path] = {}
    for entry in msys_bin_dir.iterdir():
        if entry.is_file() and entry.suffix.lower() == ".dll":
            msys_dlls[entry.name.lower()] = entry

    copied: Dict[str, Path] = {}
    queue: List[Path] = [bin_path]
    seen_pe: Set[Path] = set()
    while queue:
        cur = queue.pop(0)
        if cur in seen_pe:
            continue
        seen_pe.add(cur)
        for dll_name in windows_pe_imports(cur, objdump):
            key = dll_name.lower()
            if key in copied:
                continue
            src = msys_dlls.get(key)
            if src is None:
                # Windows system DLL (KERNEL32.dll, ucrtbase.dll, api-ms-win-*, etc.)
                continue
            dst = bin_path.parent / src.name
            shutil.copy2(src, dst)
            copied[key] = dst
            queue.append(dst)

    if not any("llvm" in k for k in copied):
        raise RuntimeError(f"Windows: expected libLLVM-22.dll to be bundled from {msys_bin_dir}, got {sorted(copied.keys())}")
    print(f"Bundled {len(copied)} Windows DLL(s): {sorted(p.name for p in copied.values())}", flush=True)


# ---------------------------------------------------------------------------
# Archive creation & isolated verification
# ---------------------------------------------------------------------------

def create_archive(stage_parent: Path, bundle_name: str, out_dir: Path, goos: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    bundle_dir = stage_parent / bundle_name
    if goos == "windows":
        archive = out_dir / f"{bundle_name}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for root, dirs, files in os.walk(bundle_dir):
                dirs.sort()
                files.sort()
                for fn in files:
                    full = Path(root) / fn
                    arcname = full.relative_to(stage_parent).as_posix()
                    zf.write(full, arcname)
    else:
        archive = out_dir / f"{bundle_name}.tar.gz"
        with tarfile.open(archive, "w:gz", compresslevel=6) as tf:
            tf.add(bundle_dir, arcname=bundle_name)
    digest = sha256_file(archive)
    (out_dir / f"{archive.name}.sha256").write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(f"Created {archive} ({archive.stat().st_size / (1024 * 1024):.1f} MiB, sha256={digest})", flush=True)
    return archive


def verify_archive(archive: Path, bundle_name: str, version: str, goos: str, msys_bin_dir: Optional[Path]) -> None:
    with tempfile.TemporaryDirectory(prefix="llgo2-rel-verify-") as tmp:
        tmp_path = Path(tmp)
        extract_dir = tmp_path / "extracted"
        extract_dir.mkdir()
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive, "r") as zf:
                zf.extractall(extract_dir)
        else:
            with tarfile.open(archive, "r:gz") as tf:
                tf.extractall(extract_dir)

        exe_name = "llgo2.exe" if goos == "windows" else "llgo2"
        exe_path = extract_dir / bundle_name / "bin" / exe_name
        if not exe_path.is_file():
            raise RuntimeError(f"Extracted archive missing {exe_path}")

        base_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("LLGO2_ROOT", "LLGO_ROOT", "LLGO2_TARGETS_DIR", "LLGO_TARGETS_DIR", "DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH")
        }
        base_env["GOWORK"] = "off"
        base_env["GOMEMLIMIT"] = "2GiB"

        # 1. Verify `llgo2 version` loads bundled libs cleanly WITHOUT host LLVM library paths.
        ver_env = dict(base_env)
        if goos == "windows" and msys_bin_dir is not None:
            msys_norm = os.path.normcase(os.path.normpath(str(msys_bin_dir)))
            path_parts = [
                p for p in ver_env.get("PATH", "").split(os.pathsep)
                if os.path.normcase(os.path.normpath(p)) != msys_norm
            ]
            ver_env["PATH"] = os.pathsep.join(path_parts)
        ver_res = run([str(exe_path), "version"], cwd=tmp_path, env=ver_env, capture=True)
        print("version =>", ver_res.stdout.strip(), flush=True)
        if version not in ver_res.stdout:
            raise RuntimeError(f"Expected version {version!r} in output: {ver_res.stdout!r}")

        # 2. Verify portable root resolution (via symlink on Unix) with LLGO2_ROOT unset.
        invoke = exe_path
        if goos != "windows":
            sym = tmp_path / "llgo2-symlink"
            os.symlink(exe_path, sym)
            invoke = sym
        env_res = run([str(invoke), "env", "LLGO2_ROOT"], cwd=tmp_path, env=base_env, capture=True)
        got_root = Path(env_res.stdout.strip()).resolve()
        want_root = (extract_dir / bundle_name).resolve()
        if got_root != want_root:
            raise RuntimeError(f"Portable LLGO2_ROOT mismatch: got {got_root}, want {want_root}")

        # 3. End-to-end compile + execute of a real Go module (fmt + goroutine + channel).
        demo_dir = tmp_path / "hello"
        demo_dir.mkdir()
        (demo_dir / "go.mod").write_text("module example.com/relcheck\n\ngo 1.24\n", encoding="utf-8")
        (demo_dir / "main.go").write_text(
            'package main\n'
            'import "fmt"\n'
            'func main() {\n'
            '    ch := make(chan int, 1)\n'
            '    go func() { ch <- 42 }()\n'
            '    fmt.Println("REL_SMOKE_OK", <-ch)\n'
            '}\n',
            encoding="utf-8",
        )
        run_env = dict(base_env)
        run_env["LLGO2_CACHE"] = str(tmp_path / "cache")
        run_res = run([str(invoke), "run", "-O", "2", "."], cwd=demo_dir, env=run_env, capture=True)
        print("smoke =>", run_res.stdout.strip(), flush=True)
        if "REL_SMOKE_OK 42" not in run_res.stdout:
            raise RuntimeError(f"Unexpected smoke test output: {run_res.stdout!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Package a self-contained llgo2 release archive.")
    ap.add_argument("--version", required=True, help="Release tag/version, e.g. v0.1.0")
    ap.add_argument("--goos", required=True, choices=("darwin", "linux", "windows"))
    ap.add_argument("--goarch", required=True, choices=("amd64", "arm64"))
    ap.add_argument("--out-dir", default="dist", help="Output directory for archive and sha256")
    ap.add_argument("--commit", default="", help="Short git commit SHA (default: git rev-parse --short=7 HEAD)")
    ap.add_argument("--msys-bin", default="", help="Windows MSYS2 bin directory containing LLVM 22 DLLs")
    ap.add_argument("--skip-verify", action="store_true", help="Skip isolated extraction smoke test")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()
    commit = args.commit.strip() or git_short_sha(repo_root)
    bundle_name = f"llgo2-{args.version}-{args.goos}-{args.goarch}"

    with tempfile.TemporaryDirectory(prefix="llgo2-rel-stage-") as stage_tmp:
        stage_parent = Path(stage_tmp)
        bundle_dir = stage_parent / bundle_name
        bin_dir = bundle_dir / "bin"
        lib_dir = bundle_dir / "lib"
        bin_dir.mkdir(parents=True, exist_ok=True)

        exe_name = "llgo2.exe" if args.goos == "windows" else "llgo2"
        bin_path = bin_dir / exe_name

        # Build CLI binary with release version & commit injected via -ldflags.
        ldflags = f"-s -w -X main.llgo2Version={args.version} -X main.llgo2Commit={commit}"
        build_env = dict(os.environ)
        build_env["GOWORK"] = "off"
        build_env["CGO_ENABLED"] = "1"
        build_env["GOMEMLIMIT"] = "2GiB"
        run(
            ["go", "build", "-trimpath", "-ldflags", ldflags, "-o", str(bin_path), "./llgo2"],
            cwd=repo_root / "cmd",
            env=build_env,
        )

        # Copy runtime C sources/headers, board target specs, and README.
        shutil.copytree(repo_root / "runtime" / "c", bundle_dir / "runtime" / "c")
        shutil.copytree(repo_root / "targets", bundle_dir / "targets")
        if (repo_root / "README.md").is_file():
            shutil.copy2(repo_root / "README.md", bundle_dir / "README.md")

        # Bundle dynamic libraries per platform.
        msys_bin_path: Optional[Path] = None
        if args.goos == "darwin":
            bundle_darwin_libs(bin_path, lib_dir)
        elif args.goos == "linux":
            bundle_linux_libs(bin_path, lib_dir)
        elif args.goos == "windows":
            if args.msys_bin:
                msys_bin_path = Path(args.msys_bin)
            else:
                sub = "clang64" if args.goarch == "amd64" else "clangarm64"
                msys_bin_path = Path(f"C:/msys64/{sub}/bin")
            bundle_windows_dlls(bin_path, msys_bin_path)

        archive = create_archive(stage_parent, bundle_name, out_dir, args.goos)
        if not args.skip_verify:
            verify_archive(archive, bundle_name, args.version, args.goos, msys_bin_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())
