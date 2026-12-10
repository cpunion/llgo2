#!/usr/bin/env python3
"""Runner for llgo2 ported _cmptest comparison fixtures and _demo suites."""

import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CaseSpec:
    suite: str
    name: str
    rel_dir: str
    kind: str  # "cmptest", "run", "build", "skip"
    target: str = ""
    skip_reason: str = ""
    tags: str = ""


@dataclass
class CaseResult:
    spec: CaseSpec
    status: str  # "PASS", "FAIL", "SKIP"
    elapsed: float
    detail: str = ""


def has_pkg_config(pkg: str) -> bool:
    try:
        r = subprocess.run(
            ["pkg-config", "--exists", pkg],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        return r.returncode == 0
    except Exception:
        return False


def has_py_module(mod: str) -> bool:
    py = os.environ.get("PYTHON3", "python3")
    try:
        r = subprocess.run(
            [py, "-c", f"import {mod}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def has_xtensa_toolchain() -> bool:
    env_clang = os.environ.get("LLGO2_ESP_CLANG", "")
    if env_clang and Path(env_clang).exists():
        return True
    for tool in ("xtensa-esp32-elf-clang", "esp-clang"):
        if shutil.which(tool):
            return True
    if any(Path.home().glob(".espressif/tools/esp-clang/*/esp-clang/bin/clang")):
        return True
    return False


def has_top_level_go(d: Path) -> bool:
    return d.is_dir() and any(p.is_file() and p.suffix == ".go" for p in d.iterdir())


def discover_cases(root: Path, suites: set[str]) -> list[CaseSpec]:
    cases: list[CaseSpec] = []
    is_windows = sys.platform == "win32" or os.name == "nt"

    if "cmptest" in suites:
        cmproot = root / "_cmptest"
        if cmproot.is_dir():
            for d in sorted(cmproot.iterdir()):
                if has_top_level_go(d):
                    cases.append(
                        CaseSpec(
                            suite="cmptest",
                            name=d.name,
                            rel_dir=f"_cmptest/{d.name}",
                            kind="cmptest",
                        )
                    )

    if "go" in suites:
        goroot = root / "_demo" / "go"
        if goroot.is_dir():
            for d in sorted(goroot.iterdir()):
                if has_top_level_go(d):
                    cases.append(
                        CaseSpec(
                            suite="go",
                            name=d.name,
                            rel_dir=f"_demo/go/{d.name}",
                            kind="run",
                        )
                    )

    if "c" in suites:
        croot = root / "_demo" / "c"
        if croot.is_dir():
            has_cargs = has_pkg_config("cargs")
            has_py_pc = has_pkg_config("python3-embed")
            for d in sorted(croot.iterdir()):
                if not has_top_level_go(d):
                    continue
                if d.name == "llama2-c" and os.environ.get("LLGO_RUN_MODEL_DEMOS", "0") != "1":
                    cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "skip", skip_reason="model demo"))
                elif d.name == "helloc":
                    if shutil.which("wasmtime"):
                        cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "run", target="wasi"))
                    else:
                        cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "run"))
                elif is_windows and d.name == "thread":
                    cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "skip", skip_reason="POSIX pthread on Windows"))
                elif d.name == "cargs" and not has_cargs:
                    cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "skip", skip_reason="pkg-config cargs not installed"))
                elif d.name == "cgofull" and not has_py_pc:
                    cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "skip", skip_reason="pkg-config python3-embed not installed"))
                elif d.name in ("cppintf", "thread"):
                    cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "run", tags="nogc"))
                else:
                    cases.append(CaseSpec("c", d.name, f"_demo/c/{d.name}", "run"))

    if "py" in suites:
        pyroot = root / "_demo" / "py"
        if pyroot.is_dir():
            has_py = bool(os.environ.get("LLGO_LIB_PYTHON")) or has_pkg_config("python3-embed")
            for d in sorted(pyroot.iterdir()):
                if not has_top_level_go(d):
                    continue
                if not has_py:
                    cases.append(CaseSpec("py", d.name, f"_demo/py/{d.name}", "skip", skip_reason="python3-embed not installed"))
                elif d.name == "matrix" and not has_py_module("numpy"):
                    cases.append(CaseSpec("py", d.name, f"_demo/py/{d.name}", "skip", skip_reason="python3 numpy not installed"))
                elif d.name == "tensor" and not has_py_module("torch"):
                    cases.append(CaseSpec("py", d.name, f"_demo/py/{d.name}", "skip", skip_reason="python3 torch not installed"))
                else:
                    cases.append(CaseSpec("py", d.name, f"_demo/py/{d.name}", "run"))

    if "embed" in suites:
        has_xtensa = has_xtensa_toolchain()
        has_esp_sysroot = bool(os.environ.get("ESP_IDF_PATH") or os.environ.get("LLGO_ESP32C3_SYSROOT"))
        embed_specs = [
            ("_demo/embed/targetsbuild/empty", "esp32"),
            ("_demo/embed/targetsbuild/defer", "esp32"),
            ("_demo/embed/targetsbuild/empty", "esp32c3"),
            ("_demo/embed/targetsbuild/defer", "esp32c3"),
            ("_demo/embed/esp32/hello", "esp32"),
            ("_demo/embed/esp32/libc", "esp32"),
            ("_demo/embed/esp32/rt", "esp32"),
            ("_demo/embed/esp32c3/float-1664", "esp32c3"),
            ("_demo/embed/esp32c3/print-float-1723", "esp32c3"),
        ]
        for rel, tgt in embed_specs:
            d = root / rel
            if not has_top_level_go(d):
                continue
            short = rel.removeprefix("_demo/embed/")
            name = f"{short}@{tgt}"
            if tgt == "esp32" and not has_xtensa:
                cases.append(CaseSpec("embed", name, rel, "skip", target=tgt, skip_reason="LLVM xtensa backend not installed"))
            elif tgt == "esp32c3" and rel != "_demo/embed/targetsbuild/empty" and not has_esp_sysroot:
                cases.append(CaseSpec("embed", name, rel, "skip", target=tgt, skip_reason="ESP-IDF/newlib sysroot not configured"))
            else:
                cases.append(CaseSpec("embed", name, rel, "build", target=tgt))

    return cases


def build_binary(llgo2: str, root: Path, case_dir: Path, out_bin: Path, opt: str, target: str, tags: str = "") -> tuple[bool, str]:
    env = os.environ.copy()
    env["GOWORK"] = "off"
    env["GOTOOLCHAIN"] = "local"
    env["LLGO2_ROOT"] = str(root)
    env["LLGO2_SHARED_STD_CACHE"] = "1"
    cmd = [llgo2, "build", "-O", opt]
    if target:
        cmd.extend(["-target", target])
    if tags:
        cmd.extend(["-tags", tags])
    cmd.extend(["-o", str(out_bin), "."])
    r = subprocess.run(cmd, cwd=case_dir, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if r.returncode != 0:
        msg = (r.stderr or r.stdout or "").strip()
        return False, f"build failed (exit {r.returncode}):\n{msg}"
    return True, ""


def run_case(spec: CaseSpec, llgo2: str, go_bin: str, root: Path, tmp_root: Path, idx: int, opt: str, timeout: int) -> CaseResult:
    t0 = time.monotonic()
    if spec.kind == "skip":
        return CaseResult(spec, "SKIP", 0.0, spec.skip_reason)

    case_dir = root / spec.rel_dir
    work = tmp_root / f"case_{idx:04d}"
    work.mkdir(parents=True, exist_ok=True)
    ext = ".exe" if (sys.platform == "win32" or os.name == "nt") and not spec.target else ""
    out_bin = work / ("prog" + ext)

    try:
        ok, err = build_binary(llgo2, root, case_dir, out_bin, opt, spec.target, spec.tags)
        if not ok:
            return CaseResult(spec, "FAIL", time.monotonic() - t0, err)
        if spec.kind == "build":
            return CaseResult(spec, "PASS", time.monotonic() - t0)

        run_env = os.environ.copy()
        run_env["GOWORK"] = "off"
        exec_cmd = [str(out_bin)]
        if spec.target == "wasi":
            wasmtime = shutil.which("wasmtime")
            if not wasmtime:
                return CaseResult(spec, "SKIP", time.monotonic() - t0, "wasmtime not installed")
            exec_cmd = [wasmtime, str(out_bin)]
        rr = subprocess.run(exec_cmd, cwd=work, env=run_env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)

        if spec.kind == "run":
            if rr.returncode != 0:
                out = (rr.stderr or rr.stdout or "").strip()
                return CaseResult(spec, "FAIL", time.monotonic() - t0, f"run failed (exit {rr.returncode}):\n{out}")
            return CaseResult(spec, "PASS", time.monotonic() - t0)

        # cmptest comparison
        expect_file = case_dir / "llgo.expect"
        if expect_file.is_file():
            want_out = expect_file.read_text()
            if rr.returncode != 0 or rr.stdout != want_out:
                return CaseResult(
                    spec,
                    "FAIL",
                    time.monotonic() - t0,
                    f"expect mismatch (rc={rr.returncode}):\ngot:\n{rr.stdout}\nwant:\n{want_out}\nstderr:\n{rr.stderr}",
                )
            return CaseResult(spec, "PASS", time.monotonic() - t0)

        go_bin_out = work / ("go_prog" + ext)
        gb = subprocess.run([go_bin, "build", "-o", str(go_bin_out), "."], cwd=case_dir, env=run_env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        if gb.returncode != 0:
            return CaseResult(spec, "FAIL", time.monotonic() - t0, f"`go build .` failed (rc={gb.returncode}):\n{gb.stderr}")
        gr = subprocess.run([str(go_bin_out)], cwd=work, env=run_env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        if rr.returncode != gr.returncode or rr.stdout != gr.stdout or rr.stderr != gr.stderr:
            return CaseResult(
                spec,
                "FAIL",
                time.monotonic() - t0,
                f"mismatch vs `go build && run`:\nllgo2 rc={rr.returncode}\ngo    rc={gr.returncode}\n"
                f"llgo2 stdout:\n{rr.stdout[:800]}\ngo stdout:\n{gr.stdout[:800]}\n"
                f"llgo2 stderr:\n{rr.stderr[:400]}\ngo stderr:\n{gr.stderr[:400]}",
            )
        return CaseResult(spec, "PASS", time.monotonic() - t0)
    except subprocess.TimeoutExpired as exc:
        return CaseResult(spec, "FAIL", time.monotonic() - t0, f"timeout after {exc.timeout}s")
    except Exception as exc:
        return CaseResult(spec, "FAIL", time.monotonic() - t0, f"exception: {exc}")


def main() -> int:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Run llgo2 _cmptest and _demo suites")
    parser.add_argument("--root", type=Path, default=default_root, help="Repository root")
    parser.add_argument("--llgo2", type=str, required=True, help="Path to built llgo2 binary")
    parser.add_argument("--opt", type=str, default="2", help="Optimization level (0,1,2,3,s,z)")
    parser.add_argument("--timeout", type=int, default=60, help="Per-case run timeout in seconds")
    parser.add_argument("--jobs", type=int, default=4, help="Parallel worker count")
    parser.add_argument(
        "--suite",
        action="append",
        choices=["all", "cmptest", "go", "c", "py", "embed"],
        help="Suites to run (repeatable; default all)",
    )
    args = parser.parse_args()

    suites = {"cmptest", "go", "c", "py", "embed"}
    if args.suite and "all" not in args.suite:
        suites = set(args.suite)

    root = args.root.resolve()
    go_bin = shutil.which("go") or "go"
    cases = discover_cases(root, suites)
    if not cases:
        print("No cases discovered.")
        return 1

    print(f"Running {len(cases)} demo/cmptest cases with {args.llgo2} (-O {args.opt}, jobs={args.jobs})")
    results: list[CaseResult] = []
    with tempfile.TemporaryDirectory(prefix="llgo2-demos-") as tmp:
        tmp_root = Path(tmp)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
            futs = [
                ex.submit(run_case, c, args.llgo2, go_bin, root, tmp_root, i, args.opt, args.timeout)
                for i, c in enumerate(cases)
            ]
            for f in futs:
                results.append(f.result())

    by_suite: dict[str, dict[str, int]] = {}
    failures: list[CaseResult] = []
    for r in results:
        s = by_suite.setdefault(r.spec.suite, {"PASS": 0, "FAIL": 0, "SKIP": 0})
        s[r.status] += 1
        if r.status == "FAIL":
            failures.append(r)
        elif r.status == "SKIP":
            print(f"[SKIP] {r.spec.suite}/{r.spec.name}: {r.detail}")

    print("\n=== Suite Summary ===")
    total_pass = total_fail = total_skip = 0
    for suite in ("cmptest", "go", "c", "py", "embed"):
        if suite not in by_suite:
            continue
        c = by_suite[suite]
        total_pass += c["PASS"]
        total_fail += c["FAIL"]
        total_skip += c["SKIP"]
        print(f"  {suite:8s}: {c['PASS']} passed, {c['FAIL']} failed, {c['SKIP']} skipped")
    print(f"  TOTAL   : {total_pass} passed, {total_fail} failed, {total_skip} skipped")

    if failures:
        print("\n=== Failures ===")
        for r in failures:
            print(f"\n[FAIL] {r.spec.suite}/{r.spec.name} ({r.spec.rel_dir}) [{r.elapsed:.2f}s]")
            print(r.detail)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
