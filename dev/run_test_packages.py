#!/usr/bin/env python3
"""Cross-platform runner for llgo2 integration test packages under test/."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import subprocess
import sys
import time
from pathlib import Path


def normalize_rel(p: Path, root: Path) -> str:
    rel = p.relative_to(root).as_posix()
    return "." if rel == "" else rel


def matches_prefix(rel: str, prefix: str) -> bool:
    p = prefix.strip().rstrip("/").removeprefix("./")
    if not p:
        return True
    return rel == p or rel.startswith(p + "/")


def discover_packages(
    root: Path,
    include_prefixes: list[str],
    exclude_prefixes: list[str],
) -> list[str]:
    test_root = root / "test"
    if not test_root.is_dir():
        raise SystemExit(f"test directory not found under {root}")

    dirs: set[str] = set()
    for dirpath, _, filenames in os.walk(test_root):
        if any(name.endswith("_test.go") for name in filenames):
            dirs.add(normalize_rel(Path(dirpath), root))

    is_windows = sys.platform == "win32" or os.name == "nt"
    selected: list[str] = []
    for rel in sorted(dirs):
        if include_prefixes:
            if not any(matches_prefix(rel, pref) for pref in include_prefixes):
                continue
        else:
            if matches_prefix(rel, "test/goroot") or matches_prefix(rel, "test/wasm"):
                continue
            if not is_windows and matches_prefix(rel, "test/windows"):
                continue
        if any(matches_prefix(rel, pref) for pref in exclude_prefixes):
            continue
        selected.append(rel)
    return selected


def main() -> int:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Run llgo2 test across test/ packages")
    parser.add_argument("--root", type=Path, default=default_root, help="Repository root")
    parser.add_argument("--llgo2", type=str, default="", help="Path to built llgo2 binary")
    parser.add_argument(
        "--include-prefix",
        action="append",
        default=[],
        help="Only run packages matching this repo-relative prefix (repeatable)",
    )
    parser.add_argument(
        "--exclude-prefix",
        action="append",
        default=[],
        help="Exclude packages matching this repo-relative prefix (repeatable)",
    )
    parser.add_argument("--timeout", type=int, default=180, help="Per-package timeout in seconds")
    parser.add_argument("--opt", type=str, default="2", help="Optimization level passed to -O")
    parser.add_argument("--jobs", type=int, default=1, help="Parallel worker processes (default 1)")
    parser.add_argument("--pkg-jobs", type=int, default=0, help="Per-process -p package parallelism (0 = default)")
    parser.add_argument("--shard-index", type=int, default=0, help="Zero-based shard index (default 0)")
    parser.add_argument("--shard-total", type=int, default=1, help="Total shard count (default 1)")
    args = parser.parse_args()

    root = args.root.resolve()
    llgo2_bin = args.llgo2
    if not llgo2_bin:
        exe = "llgo2.exe" if sys.platform == "win32" else "llgo2"
        llgo2_bin = str(root / exe)
    llgo2_bin = str(Path(llgo2_bin).resolve())
    if not os.path.exists(llgo2_bin):
        raise SystemExit(f"llgo2 binary not found: {llgo2_bin}")

    packages = discover_packages(root, args.include_prefix, args.exclude_prefix)
    if args.shard_total > 1:
        if args.shard_index < 0 or args.shard_index >= args.shard_total:
            raise SystemExit(f"invalid shard {args.shard_index}/{args.shard_total}")
        packages = [p for i, p in enumerate(packages) if i % args.shard_total == args.shard_index]
    if not packages:
        raise SystemExit("no matching test packages found")

    env = os.environ.copy()
    env["GOWORK"] = "off"
    env["LLGO2_ROOT"] = str(root)

    passed: list[str] = []
    failed: list[tuple[str, int, str]] = []
    t0 = time.monotonic()

    jobs = max(1, args.jobs)
    test_go_mod = (root / "test" / "go.mod").is_file()
    print(
        f"Running {len(packages)} test packages with {llgo2_bin} (-O {args.opt}, jobs={jobs}, timeout={args.timeout}s)",
        flush=True,
    )

    def run_one(pkg: str, pkg_jobs: int = args.pkg_jobs) -> tuple[str, int, str]:
        if test_go_mod and (pkg == "test" or pkg.startswith("test/")):
            run_cwd = root / "test"
            sub = pkg.removeprefix("test/") if pkg.startswith("test/") else ""
            pkg_arg = "./" + sub if sub else "."
        else:
            run_cwd = root
            pkg_arg = "./" + pkg
        cmd = [llgo2_bin, "test", "-O", args.opt]
        if pkg_jobs > 0:
            cmd.extend(["-p", str(pkg_jobs)])
        cmd.append(pkg_arg)
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(run_cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=args.timeout,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode == 0:
                return pkg, 0, ""
            combined = (proc.stdout + "\n" + proc.stderr).strip()
            fail_hdrs = [ln for ln in combined.splitlines() if "--- FAIL:" in ln]
            tail = combined[-8000:]
            if fail_hdrs and len(combined) > 8000:
                tail = "Failing tests:\n" + "\n".join(fail_hdrs) + "\n\n...tail:\n" + tail
            return pkg, proc.returncode, tail
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
            err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace")
            tail = (out + "\n" + err + f"\n[TIMEOUT after {args.timeout}s]").strip()[-8000:]
            return pkg, -1, tail

    completed = 0

    def record(pkg: str, rc: int, tail: str) -> None:
        nonlocal completed
        completed += 1
        if rc == 0:
            passed.append(pkg)
        else:
            failed.append((pkg, rc, tail))
            if rc == -1:
                print(f"TIMEOUT [{completed}/{len(packages)}] {pkg} ({args.timeout}s)", flush=True)
            else:
                print(f"FAIL [{completed}/{len(packages)}] {pkg} (rc={rc})", flush=True)
        if completed % 20 == 0 or completed == len(packages):
            dt = time.monotonic() - t0
            print(
                f"Progress {completed}/{len(packages)}: {len(passed)} passed, {len(failed)} failed ({dt:.1f}s)",
                flush=True,
            )

    if jobs == 1 or len(packages) <= 1:
        for pkg in packages:
            record(*run_one(pkg))
    else:
        # Warm up shared stdlib/runtime build cache serially (preferring test/go so
        # runtime/testing/fmt/os/reflect/sync/time are compiled once at full width
        # and test/go runs without CPU/memory contention) before fanning out.
        warm_idx = packages.index("test/go") if "test/go" in packages else 0
        warm_pkg = packages[warm_idx]
        rest = [p for i, p in enumerate(packages) if i != warm_idx]
        record(*run_one(warm_pkg, pkg_jobs=0))
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futs = [pool.submit(run_one, pkg) for pkg in rest]
            for fut in as_completed(futs):
                record(*fut.result())

    failed.sort(key=lambda item: item[0])

    dt = time.monotonic() - t0
    print(f"Summary: {len(passed)}/{len(packages)} passed, {len(failed)} failed in {dt:.1f}s", flush=True)
    if failed:
        for pkg, rc, tail in failed:
            print(f"\n=== FAILED: {pkg} (rc={rc}) ===\n{tail}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
