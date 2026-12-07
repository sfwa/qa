"""Universal Clang & GCC 14 source/condition coverage (including MC/DC) engine for SFWA repos.

Supports:
  - Clang (`-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc`) + `llvm-cov`
  - GCC 14+ (`--coverage -fcondition-coverage`) + `gcov-14 --json-format --conditions`
  - `ctest` mode (GoogleTest suites & CTest-registered custom runners with zero CMake changes)
  - `executable_target` mode (e.g. unified whole-archive test binary)
  - `cmake_target` mode (repo-provided CMake `coverage` target)
  - `--from-dir` offline analysis without a compiler toolchain on PATH
"""

from __future__ import annotations

import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .clang_ast import collect_templates_from_ccdb
from .manifest import CoverageMatrixEntry, Manifest, resolve_project_files

COMPILED_SOURCE_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})
HEADER_SOURCE_EXTS = frozenset({".h", ".hpp", ".hh", ".hxx"})


def _run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=capture,
        text=True,
    )
    if res.returncode != 0:
        detail = ""
        if capture:
            if res.stdout:
                detail += f"\n--- stdout ---\n{res.stdout.strip()}"
            if res.stderr:
                detail += f"\n--- stderr ---\n{res.stderr.strip()}"
        raise RuntimeError(f"Command failed (exit {res.returncode}): {' '.join(cmd)}{detail}")
    return res


def get_git_commit(root: Path) -> str | None:
    try:
        res = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def is_git_dirty(root: Path) -> bool:
    """Return True if tracked files have uncommitted modifications (ignores untracked build dirs, N17)."""
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return False
    return res.returncode == 0 and bool(res.stdout.strip())


def commits_match(expected: str | None, observed: str | None) -> bool:
    """Compare two git commit identifiers (supporting short/full prefix equality)."""
    if expected is None:
        return True
    if not observed:
        return False
    a = expected.strip().lower()
    b = observed.strip().lower()
    if a == b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return len(shorter) >= 7 and longer.startswith(shorter)


def probe_tool_version(binary: str | None) -> str | None:
    if not binary:
        return None
    resolved = shutil.which(binary) or (binary if Path(binary).is_file() else None)
    if resolved is None:
        return None
    try:
        res = subprocess.run([resolved, "--version"], capture_output=True, text=True)
    except OSError:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return res.stdout.splitlines()[0].strip()


def resolve_llvm_tool(tool_name: str, compiler_bin: str | None = None) -> str | None:
    """Find llvm-cov / llvm-profdata / llvm-cxxfilt matching the selected Clang major version."""
    hints: list[Path] = []
    major: str | None = None
    if compiler_bin:
        resolved_cc = shutil.which(compiler_bin) or (compiler_bin if Path(compiler_bin).is_file() else None)
        if resolved_cc:
            try:
                ver_res = subprocess.run([resolved_cc, "--version"], capture_output=True, text=True)
                if ver_res.returncode == 0:
                    m_dir = re.search(r"InstalledDir:\s*([^\r\n]+)", ver_res.stdout)
                    if m_dir:
                        d = Path(m_dir.group(1).strip())
                        if d.is_dir():
                            hints.append(d)
                    m_maj = re.search(r"clang version\s+(\d+)", ver_res.stdout)
                    if m_maj:
                        major = m_maj.group(1)
            except OSError:
                pass
            cc_dir = Path(resolved_cc).parent
            if not (sys.platform == "darwin" and str(cc_dir) == "/usr/bin"):
                hints.append(cc_dir)

    names = [f"{tool_name}-{major}", tool_name] if major else [tool_name]
    for hint in hints:
        for name in names:
            cand = hint / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    if sys.platform == "darwin":
        try:
            r = subprocess.run(["xcrun", "--find", tool_name], capture_output=True, text=True)
            if r.returncode == 0 and Path(r.stdout.strip()).is_file():
                return r.stdout.strip()
        except OSError:
            pass
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _check_mcdc_support(compiler: str, lang_flag: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="sfwa-mcdc-probe-") as tmp:
        src = Path(tmp) / ("probe.c" if lang_flag == "c" else "probe.cpp")
        out = Path(tmp) / "probe"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        res = subprocess.run(
            [
                compiler,
                "-fprofile-instr-generate",
                "-fcoverage-mapping",
                "-fcoverage-mcdc",
                str(src),
                "-o",
                str(out),
            ],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0


def _check_gcc_mcdc_support(compiler: str, lang_flag: str) -> bool:
    """Verify GCC >= 14 supports `-fcondition-coverage` MC/DC instrumentation (N22)."""
    with tempfile.TemporaryDirectory(prefix="sfwa-gcc-mcdc-probe-") as tmp:
        src = Path(tmp) / ("probe.c" if lang_flag == "c" else "probe.cpp")
        out = Path(tmp) / "probe"
        src.write_text("int main(void) { int a = 1, b = 0; return (a && b) ? 1 : 0; }\n", encoding="utf-8")
        res = subprocess.run(
            [compiler, "-O0", "--coverage", "-fcondition-coverage", str(src), "-o", str(out)],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0


def resolve_gcov_tool(compiler_bin: str | None = None) -> str | None:
    """Find `gcov-14` (or version-matched `gcov`) corresponding to the selected GCC compiler."""
    major: str | None = None
    hints: list[Path] = []
    if compiler_bin:
        resolved = shutil.which(compiler_bin) or (compiler_bin if Path(compiler_bin).is_file() else None)
        if resolved:
            hints.append(Path(resolved).parent)
            m = re.search(r"-(\d+)$", Path(resolved).name)
            if m:
                major = m.group(1)
            else:
                try:
                    dv = subprocess.run([resolved, "-dumpversion"], capture_output=True, text=True)
                    if dv.returncode == 0 and dv.stdout.strip():
                        major = dv.stdout.strip().split(".")[0]
                except OSError:
                    pass
    names = [f"gcov-{major}", "gcov-14", "gcov"] if major else ["gcov-14", "gcov"]
    for hint in hints:
        for name in names:
            cand = hint / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _demangle_names(names: list[str], cxxfilt: str | None = None) -> dict[str, str]:
    """Batch-demangle C++ symbol names using llvm-cxxfilt or c++filt."""
    unique = [n for n in dict.fromkeys(names) if n]
    if not unique:
        return {}
    tool = cxxfilt or shutil.which("llvm-cxxfilt-20") or shutil.which("llvm-cxxfilt") or shutil.which("c++filt")
    if not tool:
        return {n: n for n in unique}
    try:
        res = subprocess.run([tool], input="\n".join(unique) + "\n", capture_output=True, text=True)
        if res.returncode == 0:
            lines = res.stdout.splitlines()
            if len(lines) == len(unique):
                return dict(zip(unique, lines))
    except OSError:
        pass
    return {n: n for n in unique}


def load_coverage_metadata(cov_dir: Path) -> dict[str, Any]:
    meta_path = cov_dir / "metadata.json"
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def parse_cmake_cache(cache_path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    if not cache_path.is_file():
        return vals
    for raw in cache_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(("//", "#")):
            continue
        m = re.match(r"^([^:=]+):[^=]+=(.*)$", line)
        if m:
            vals[m.group(1)] = m.group(2)
    return vals


def normalize_rel_path(path_str: str, root: Path, source_roots: tuple[Path, ...] = ()) -> str:
    raw = Path(path_str)
    for base in (root, *source_roots):
        try:
            return raw.relative_to(base).as_posix()
        except ValueError:
            pass
    p = raw.resolve()
    try:
        return p.relative_to(root.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def extract_source_snippet(
    root: Path, rel_path: str, ls: int, cs: int, le: int, ce: int, cache: dict[str, list[str]]
) -> str:
    lines = cache.get(rel_path)
    if lines is None:
        full = root / rel_path
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines() if full.is_file() else []
        cache[rel_path] = lines
    if ls < 1 or le < ls or le > len(lines):
        return ""
    if ls == le:
        seg = lines[ls - 1][max(0, cs - 1) : max(0, ce - 1)] if ce > cs else lines[ls - 1].strip()
    else:
        parts = [lines[ls - 1][max(0, cs - 1) :]]
        for ln in range(ls + 1, le):
            parts.append(lines[ln - 1].strip())
        parts.append(lines[le - 1][: max(0, ce - 1)].strip())
        seg = " ".join(p.strip() for p in parts if p.strip())
    return re.sub(r"\s+", " ", seg).strip()


def floor_percent(covered: int, count: int) -> float | None:
    """Compute coverage percentage rounded down so `missed > 0` NEVER displays as 100.00% (N23)."""
    if count <= 0:
        return None
    if covered >= count:
        return 100.0
    if covered <= 0:
        return 0.0
    floored = math.floor((10000.0 * covered) / count) / 100.0
    return min(99.99, floored)


def clean_metric(m: dict[str, Any] | None) -> dict[str, Any]:
    if not m:
        return {"count": 0, "covered": 0, "missed": 0, "percent": None}
    count = int(m.get("count", 0))
    covered = int(m.get("covered", 0))
    missed = max(0, count - covered)
    pct = floor_percent(covered, count)
    return {"count": count, "covered": covered, "missed": missed, "percent": pct}


def _metric_meets_threshold(m: dict[str, Any], threshold: float) -> bool:
    """Compare raw coverage counts against threshold without rounding loss (R6, R10)."""
    count = int(m.get("count", 0))
    if count == 0:
        return True
    missed = int(m.get("missed", max(0, count - int(m.get("covered", 0)))))
    if threshold >= 100.0:
        return missed == 0
    covered = int(m.get("covered", 0))
    return (100.0 * covered / count) + 1e-12 >= threshold


def _metric_regressed(bm: dict[str, Any], cm: dict[str, Any]) -> bool:
    """Return True if current metric `cm` regressed relative to baseline `bm` using exact ratios (R10)."""
    b_cnt = int(bm.get("count", 0))
    c_cnt = int(cm.get("count", 0))
    if b_cnt == 0:
        return False
    if c_cnt == 0:
        return True
    b_cov = int(bm.get("covered", 0))
    c_cov = int(cm.get("covered", 0))
    b_miss = int(bm.get("missed", max(0, b_cnt - b_cov)))
    c_miss = int(cm.get("missed", max(0, c_cnt - c_cov)))
    if b_miss == 0 and c_miss > 0:
        return True
    return c_cov * b_cnt < b_cov * c_cnt


def parse_functions_report(
    text: str, root: Path, source_roots: tuple[Path, ...] = ()
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    cur_file: str | None = None
    row_re = re.compile(
        r"^(.+?)\s+"
        r"(\d+)\s+(\d+)\s+([0-9.]+%|-)\s+"
        r"(\d+)\s+(\d+)\s+([0-9.]+%|-)\s+"
        r"(\d+)\s+(\d+)\s+([0-9.]+%|-)"
        r"(?:\s+(\d+)\s+(\d+)\s+([0-9.]+%|-))?\s*$"
    )
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("File '") and line.endswith("':"):
            cur_file = normalize_rel_path(line[6:-2], root, source_roots)
            out.setdefault(cur_file, [])
            continue
        if cur_file is None or not line or line.startswith(("Name ", "---", "TOTAL")):
            continue
        m = row_re.match(line)
        if not m:
            continue
        reg_tot, reg_miss = int(m.group(2)), int(m.group(3))
        lin_tot, lin_miss = int(m.group(5)), int(m.group(6))
        br_tot, br_miss = int(m.group(8)), int(m.group(9))
        mcdc_tot = int(m.group(11)) if m.group(11) is not None else 0
        mcdc_miss = int(m.group(12)) if m.group(12) is not None else 0
        out[cur_file].append(
            {
                "name": m.group(1).strip(),
                "regions": clean_metric({"count": reg_tot, "covered": reg_tot - reg_miss}),
                "lines": clean_metric({"count": lin_tot, "covered": lin_tot - lin_miss}),
                "branches": clean_metric({"count": br_tot, "covered": br_tot - br_miss}),
                "mcdc": clean_metric({"count": mcdc_tot, "covered": mcdc_tot - mcdc_miss}),
            }
        )
    return out


def summarize_mcdc_decisions(decisions: list[dict[str, Any]]) -> dict[str, int]:
    total = len(decisions)
    fully_covered = sum(1 for d in decisions if d["missed"] == 0)
    uncovered = sum(1 for d in decisions if d["covered"] == 0)
    partially_covered = total - fully_covered - uncovered
    return {
        "total": total,
        "fully_covered": fully_covered,
        "partially_covered": partially_covered,
        "uncovered": uncovered,
    }


_NATIVE_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)


def _is_native_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            hdr = fh.read(4)
        return any(hdr.startswith(m) for m in _NATIVE_MAGICS)
    except OSError:
        return False


def _has_llvm_cov_section(path: Path) -> bool:
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return b"__llvm_covmap" in data or b"__llvm_prf_" in data


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _resolve_ctest_executable(command: list[str], work_dir: Path, build_dir: Path) -> Path | None:
    """Unwrap common CTest wrappers (`cmake -E env`, `env`, `timeout`, shell scripts) to find the test binary."""
    if not command:
        return None

    idx = 0
    while idx < len(command):
        base = Path(command[idx]).name
        if base == "cmake" and idx + 2 < len(command) and command[idx + 1] == "-E" and command[idx + 2] == "env":
            idx += 3
            while idx < len(command):
                tok = command[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok.startswith("--unset="):
                    idx += 1
                    continue
                if tok == "-u" and idx + 1 < len(command):
                    idx += 2
                    continue
                if "=" in tok and not tok.startswith(("/", "./", "../")):
                    idx += 1
                    continue
                break
            continue
        if base == "env":
            idx += 1
            while idx < len(command):
                tok = command[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-i", "--ignore-environment") or tok.startswith("--unset="):
                    idx += 1
                    continue
                if tok in ("-u", "-C") and idx + 1 < len(command):
                    idx += 2
                    continue
                if "=" in tok and not tok.startswith(("/", "./", "../")):
                    idx += 1
                    continue
                break
            continue
        if base == "timeout":
            idx += 1
            while idx < len(command) and command[idx].startswith("-"):
                if command[idx] in ("-s", "--signal", "-k", "--kill-after") and idx + 1 < len(command):
                    idx += 2
                else:
                    idx += 1
            if idx < len(command):
                idx += 1  # duration argument
            continue
        break

    tokens = list(command[idx:]) if idx < len(command) else list(command)
    # Also expand shell `-c "<cmd>"` payloads for wrapped invocations.
    expanded: list[str] = []
    for t_i, tok in enumerate(tokens):
        expanded.append(tok)
        if t_i > 0 and tokens[t_i - 1] == "-c" and (" " in tok or "/" in tok):
            try:
                expanded.extend(shlex.split(tok))
            except ValueError:
                pass

    ranked: list[tuple[int, int, Path]] = []
    seen_cands: set[Path] = set()
    for pos, tok in enumerate(expanded):
        if not tok or tok.startswith("-"):
            continue
        if "=" in tok and not tok.startswith(("/", "./", "../")):
            continue
        raw = Path(tok)
        cand: Path | None = None
        if raw.is_absolute():
            if raw.is_file() and os.access(raw, os.X_OK):
                cand = raw.resolve()
        else:
            for base_dir in (work_dir, build_dir):
                c = (base_dir / raw).resolve()
                if c.is_file() and os.access(c, os.X_OK):
                    cand = c
                    break
            if cand is None and "/" not in tok:
                found = shutil.which(tok)
                if found:
                    cand = Path(found).resolve()
        if cand is None or cand in seen_cands:
            continue
        seen_cands.add(cand)
        native = _is_native_binary(cand)
        in_build = _is_relative_to(cand, build_dir)
        has_cov = native and _has_llvm_cov_section(cand)
        if has_cov and in_build:
            tier = 0
        elif has_cov:
            tier = 1
        elif native and in_build:
            tier = 2
        elif native:
            tier = 3
        elif in_build:
            tier = 4
        else:
            tier = 5
        ranked.append((tier, pos, cand))

    if not ranked:
        return None
    ranked.sort(key=lambda x: (x[0], x[1]))
    return ranked[0][2]


def _discover_ctest_binaries(ctest_bin: str, build_dir: Path, ctest_regex: str | None) -> list[Path]:
    cmd = [ctest_bin, "--test-dir", str(build_dir), "--show-only=json-v1"]
    if ctest_regex:
        cmd.extend(["-R", ctest_regex])
    res = _run(cmd, capture=True)
    data = json.loads(res.stdout)
    bins: list[Path] = []
    seen: set[Path] = set()
    for test in data.get("tests", []):
        command = test.get("command") or []
        if not command:
            continue
        work_dir = build_dir
        for prop in test.get("properties") or []:
            if prop.get("name") == "WORKING_DIRECTORY" and isinstance(prop.get("value"), str):
                work_dir = Path(prop["value"])
                break
        cand = _resolve_ctest_executable(command, work_dir, build_dir)
        if cand is not None and cand not in seen:
            seen.add(cand)
            bins.append(cand)
    return bins


def _find_built_executable(build_dir: Path, target_name: str) -> Path:
    exact = build_dir / target_name
    if exact.is_file() and os.access(exact, os.X_OK):
        return exact.resolve()
    for cand in sorted(build_dir.rglob(target_name)):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    exe_cand = target_name + ".exe"
    for cand in sorted(build_dir.rglob(exe_cand)):
        if cand.is_file():
            return cand.resolve()
    raise RuntimeError(f"Could not find built executable target {target_name!r} under {build_dir}")


def _export_llvm_cov_dir(
    *,
    manifest: Manifest,
    cov_dir: Path,
    profraw_files: list[Path],
    binaries: list[Path],
    cov_files: list[Path],
    llvm_profdata: str,
    llvm_cov: str,
    cxxfilt: str | None,
    compiler_ver: str,
    mcdc: bool,
    no_html: bool,
) -> None:
    if not profraw_files:
        raise RuntimeError(f"No raw .profraw files created under {cov_dir / 'profraw'}")
    if not binaries:
        raise RuntimeError("No instrumented test binaries found for llvm-cov analysis")
    if not cov_files:
        raise RuntimeError(f"No source files matched {list(manifest.project.sources)}")

    profdata = cov_dir / "coverage.profdata"
    _run([llvm_profdata, "merge", "-sparse", *[str(p) for p in sorted(profraw_files)], "-o", str(profdata)])

    primary_bin = str(binaries[0])
    extra_objs: list[str] = []
    for extra in binaries[1:]:
        extra_objs.extend(["-object", str(extra)])

    report_flags = ["--show-branch-summary"]
    show_flags = ["--show-line-counts-or-regions", "--show-branches=count", "--show-branch-summary"]
    if mcdc:
        report_flags.append("--show-mcdc-summary")
        show_flags.extend(["--show-mcdc", "--show-mcdc-summary"])
    demangle_flags = [f"-Xdemangler={cxxfilt}"] if cxxfilt and Path(cxxfilt).is_file() else []
    src_args = [str(p) for p in cov_files]

    def _run_llvm_cov(args: list[str], *, output_file: Path | None = None) -> str:
        res = subprocess.run([llvm_cov, *args], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"llvm-cov {' '.join(args[:2])} failed (exit {res.returncode}):\n{res.stderr}")
        if res.stderr.strip():
            raise RuntimeError(f"llvm-cov {' '.join(args[:2])} emitted warnings:\n{res.stderr.strip()}")
        if output_file is not None:
            output_file.write_text(res.stdout, encoding="utf-8")
        return res.stdout

    report_out = _run_llvm_cov(
        ["report", f"-instr-profile={profdata}", *report_flags, primary_bin, *extra_objs, "--", *src_args],
        output_file=cov_dir / "report.txt",
    )
    print(report_out, end="" if report_out.endswith("\n") else "\n")

    _run_llvm_cov(
        [
            "report",
            f"-instr-profile={profdata}",
            "--show-functions",
            *report_flags,
            *demangle_flags,
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "functions.txt",
    )
    _run_llvm_cov(
        [
            "export",
            "-format=text",
            "--summary-only",
            f"-instr-profile={profdata}",
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "summary.json",
    )
    _run_llvm_cov(
        [
            "export",
            "-format=text",
            f"-instr-profile={profdata}",
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "coverage.json",
    )
    _run_llvm_cov(
        [
            "show",
            "-format=text",
            "--use-color=false",
            f"-instr-profile={profdata}",
            *show_flags,
            *demangle_flags,
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "mcdc.txt",
    )
    if not no_html:
        html_dir = cov_dir / "html"
        if html_dir.exists():
            shutil.rmtree(html_dir)
        html_dir.mkdir(parents=True, exist_ok=True)
        _run_llvm_cov(
            [
                "show",
                "-format=html",
                f"-output-dir={html_dir}",
                f"-project-title={manifest.project.name}",
                f"-instr-profile={profdata}",
                *show_flags,
                *demangle_flags,
                primary_bin,
                *extra_objs,
                "--",
                *src_args,
            ]
        )

    llvm_cov_ver = probe_tool_version(llvm_cov) or "unknown"
    (cov_dir / "metadata.json").write_text(
        json.dumps(
            {
                "compiler": compiler_ver,
                "llvm_cov": llvm_cov_ver,
                "mcdc_enabled": mcdc,
                "source_dir": str(manifest.root.resolve()),
                "git_commit": get_git_commit(manifest.root),
                "git_dirty": is_git_dirty(manifest.root),
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _template_span_matches(tmpl: dict[str, Any], span: tuple[int, int, int, int]) -> bool:
    """Match an instantiated coverage function region `(r_ls, r_cs, r_le, r_ce)` to a template inventory entry (N14, N27)."""
    r_ls, r_cs, r_le, r_ce = span
    dline = int(tmpl.get("decl_line", 0))
    dcol = int(tmpl.get("decl_col", 0))
    b1 = int(tmpl.get("body_start", dline))
    b1_col = int(tmpl.get("body_start_col", 0))
    b2 = int(tmpl.get("body_end", b1))
    b2_col = int(tmpl.get("body_end_col", 0))
    if b1_col > 0 and b2_col > 0 and r_cs > 0 and r_ce > 0:
        body_start = (b1, b1_col)
        body_end = (b2, b2_col + 2)
        r_start = (r_ls, r_cs)
        r_end = (r_le, r_ce)
        if r_end < body_start or r_start > body_end:
            return False
        # Out-of-line GCC spans start at the class qualifier before the method name (N27)
        # while still containing the body start `{` and ending at/before body_end; same-line
        # sibling methods (N14) remain disjoint because their body ranges do not overlap.
        if r_start <= body_start <= r_end and r_end <= body_end:
            return True
        decl_pos = (dline, dcol if dcol > 0 else 1)
        return decl_pos <= r_start <= body_end and body_start <= r_end <= body_end
    return dline <= r_ls <= b2 and b1 <= r_le <= b2


def _count_fn_lines_from_regions(regions: list[Any], target_fid: int) -> dict[int, int]:
    """Compute per-line execution counts for one Clang function instantiation via LLVM segment sweep (N38)."""
    recs: list[tuple[int, int, int, int, int, int]] = []
    for r in regions:
        if not isinstance(r, list) or len(r) < 8 or int(r[5]) != target_fid:
            continue
        kind = int(r[7])
        if kind not in (0, 1, 2, 3):  # Code, Expansion, Skipped, Gap
            continue
        recs.append((int(r[0]), int(r[1]), int(r[2]), int(r[3]), int(r[4]), kind))
    if not recs:
        return {}
    # Sort by start ascending, end descending so enclosing regions precede nested regions.
    recs.sort(key=lambda x: (x[0], x[1], -x[2], -x[3]))
    active: list[tuple[int, int, int, int, int, int]] = []
    segments: list[tuple[int, int, int, bool, bool, bool]] = []  # (line, col, count, has_count, is_entry, is_gap)

    def _emit(line: int, col: int, reg: tuple[int, int, int, int, int, int] | None, is_entry: bool) -> None:
        if reg is None or reg[5] == 2:  # SkippedRegion
            segments.append((line, col, 0, False, False, False))
        else:
            segments.append((line, col, reg[4], True, is_entry, reg[5] == 3))

    def _pop_until(pos: tuple[int, int]) -> None:
        while active and (active[-1][2], active[-1][3]) <= pos:
            popped = active.pop()
            end_pos = (popped[2], popped[3])
            while active and (active[-1][2], active[-1][3]) == end_pos:
                active.pop()
            _emit(end_pos[0], end_pos[1], active[-1] if active else None, False)

    for reg in recs:
        _pop_until((reg[0], reg[1]))
        active.append(reg)
        _emit(reg[0], reg[1], reg, True)
    while active:
        popped = active.pop()
        end_pos = (popped[2], popped[3])
        while active and (active[-1][2], active[-1][3]) == end_pos:
            active.pop()
        _emit(end_pos[0], end_pos[1], active[-1] if active else None, False)

    dedup: list[tuple[int, int, int, bool, bool, bool]] = []
    for seg in segments:
        if dedup and dedup[-1][0] == seg[0] and dedup[-1][1] == seg[1]:
            dedup[-1] = seg
        else:
            dedup.append(seg)
    if not dedup:
        return {}

    by_line: dict[int, list[tuple[int, int, int, bool, bool, bool]]] = {}
    for seg in dedup:
        by_line.setdefault(seg[0], []).append(seg)

    line_counts: dict[int, int] = {}
    wrapped: tuple[int, int, int, bool, bool, bool] | None = None
    for lno in range(dedup[0][0], dedup[-1][0] + 1):
        segs = by_line.get(lno, [])
        starts_at_col1 = bool(segs and segs[0][1] == 1)
        eff_wrapped = None if starts_at_col1 else wrapped
        non_gap_entries = [s for s in segs if s[3] and s[4] and not s[5]]
        has_mapped_wrapped = eff_wrapped is not None and eff_wrapped[3] and not eff_wrapped[5]
        if non_gap_entries:
            cnt = max(s[2] for s in non_gap_entries)
            if has_mapped_wrapped:
                cnt = max(cnt, eff_wrapped[2])
            line_counts[lno] = cnt
        elif has_mapped_wrapped:
            line_counts[lno] = eff_wrapped[2]
        if segs:
            wrapped = segs[-1]
    return line_counts


def load_coverage_dir(
    cov_dir: Path,
    *,
    manifest: Manifest,
    config_name: str,
    config_description: str,
    compiler_ver: str,
    llvm_cov_ver: str,
    mcdc_enabled: bool,
    source_roots: tuple[Path, ...] = (),
) -> dict[str, Any]:
    cov_json_path = cov_dir / "coverage.json"
    if not cov_json_path.is_file():
        raise RuntimeError(f"Expected full coverage JSON not found: {cov_json_path}")

    exported = json.loads(cov_json_path.read_text(encoding="utf-8"))
    is_gcov_export = str(exported.get("type") or "") == "sfwa.gcov.export"
    d0 = exported["data"][0]

    src_cache: dict[str, list[str]] = {}
    files_summary: list[dict[str, Any]] = []
    mcdc_decisions: list[dict[str, Any]] = []

    included_files = {
        normalize_rel_path(fentry["filename"], manifest.root, source_roots)
        for fentry in d0["files"]
    }

    # Per-instantiation MC/DC aggregation (N11): aggregate strictly per (file, mangled_instantiation, decision_span)
    # so identical instantiations across multiple binaries merge, while distinct template instantiations
    # (e.g. band<int> vs band<float>) must EACH satisfy MC/DC in both the gate and the report.
    per_inst_raw: dict[tuple[str, str, int, int, int, int], list[bool]] = {}
    has_func_mcdc = False

    # Per-instantiation branch aggregation (N30): aggregate strictly per
    # (file, mangled_instantiation, branch_span, occurrence) from `functions[].branches` so
    # Clang does not collapse template branches onto the best-tested instantiation.
    per_inst_branches: dict[tuple[str, str, int, int, int, int, int], list[int]] = {}
    has_func_branches = False

    # Per-instantiation statement (region + line) aggregation for Clang (N38):
    # aggregate CodeRegions (kind == 0) and per-function lines strictly per `mangled` instantiation
    # so Clang and GCC apply the exact same per-instantiation rule across statements, branches, and MC/DC.
    per_inst_regions: dict[tuple[str, str, int, int, int, int, int], int] = {}
    per_inst_lines: dict[tuple[str, str, int], int] = {}
    has_func_regions = False
    has_func_lines = False

    for fn_entry in d0.get("functions") or []:
        fnames = fn_entry.get("filenames") or []
        mangled = str(fn_entry.get("name") or "<unknown>")

        if not is_gcov_export:
            fn_regions = fn_entry.get("regions")
            if isinstance(fn_regions, list) and fn_regions:
                reg_occ: dict[tuple[str, int, int, int, int], int] = {}
                owned_fids: dict[int, str] = {}
                for fid_i, raw_fn in enumerate(fnames):
                    frel_i = normalize_rel_path(raw_fn, manifest.root, source_roots)
                    if frel_i in included_files:
                        owned_fids[fid_i] = frel_i
                for reg in fn_regions:
                    if not isinstance(reg, list) or len(reg) < 8:
                        continue
                    if int(reg[7]) != 0:  # CodeRegion only
                        continue
                    fid = int(reg[5])
                    frel = owned_fids.get(fid)
                    if frel is None:
                        continue
                    has_func_regions = True
                    rspan = (frel, int(reg[0]), int(reg[1]), int(reg[2]), int(reg[3]))
                    occ = reg_occ.get(rspan, 0)
                    reg_occ[rspan] = occ + 1
                    rkey = (frel, mangled, rspan[1], rspan[2], rspan[3], rspan[4], occ)
                    per_inst_regions[rkey] = per_inst_regions.get(rkey, 0) + int(reg[4])
                if owned_fids:
                    fn_line_max: dict[tuple[str, int], int] = {}
                    for fid_i, frel_i in owned_fids.items():
                        for lno, lcnt in _count_fn_lines_from_regions(fn_regions, fid_i).items():
                            lk = (frel_i, lno)
                            if lk not in fn_line_max or lcnt > fn_line_max[lk]:
                                fn_line_max[lk] = lcnt
                    for (frel_i, lno), lcnt in fn_line_max.items():
                        has_func_lines = True
                        lkey = (frel_i, mangled, lno)
                        per_inst_lines[lkey] = per_inst_lines.get(lkey, 0) + lcnt

        fn_branches = fn_entry.get("branches")
        if isinstance(fn_branches, list) and fn_branches:
            span_occ: dict[tuple[str, int, int, int, int], int] = {}
            for br in fn_branches:
                if not isinstance(br, list) or len(br) < 9:
                    continue
                kind = int(br[8])
                if kind not in (4, 6):  # BranchRegion (4) or MCDCBranchRegion (6)
                    continue
                fid = int(br[6])
                if not (0 <= fid < len(fnames)):
                    continue
                frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
                if frel not in included_files:
                    continue
                has_func_branches = True
                span_k = (frel, int(br[0]), int(br[1]), int(br[2]), int(br[3]))
                occ = span_occ.get(span_k, 0)
                span_occ[span_k] = occ + 1
                bkey = (frel, mangled, span_k[1], span_k[2], span_k[3], span_k[4], occ)
                tc, fc = int(br[4]), int(br[5])
                if bkey not in per_inst_branches:
                    per_inst_branches[bkey] = [tc, fc]
                else:
                    per_inst_branches[bkey][0] += tc
                    per_inst_branches[bkey][1] += fc

        if not mcdc_enabled:
            continue
        fn_recs = fn_entry.get("mcdc_records")
        if not isinstance(fn_recs, list) or not fn_recs:
            continue
        for rec in fn_recs:
            if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                continue
            fid = int(rec[4]) if isinstance(rec[4], int) else 0
            if not (0 <= fid < len(fnames)):
                continue
            frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
            if frel not in included_files:
                continue
            has_func_mcdc = True
            key = (frel, mangled, int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3]))
            conds = [bool(c) for c in rec[-1]]
            if key not in per_inst_raw:
                per_inst_raw[key] = conds
            elif len(per_inst_raw[key]) == len(conds):
                per_inst_raw[key] = [a or b for a, b in zip(per_inst_raw[key], conds)]

    per_inst_reg_by_file: dict[str, list[int]] = {}
    for (frel, *_), cnt in per_inst_regions.items():
        per_inst_reg_by_file.setdefault(frel, []).append(cnt)

    per_inst_line_by_file: dict[str, list[int]] = {}
    for (frel, *_), cnt in per_inst_lines.items():
        per_inst_line_by_file.setdefault(frel, []).append(cnt)

    per_inst_br_by_file: dict[str, list[list[int]]] = {}
    for (frel, *_), counts in per_inst_branches.items():
        per_inst_br_by_file.setdefault(frel, []).append(counts)

    demangled_map = _demangle_names([k[1] for k in per_inst_raw]) if per_inst_raw else {}
    per_inst_by_file: dict[str, list[dict[str, Any]]] = {}
    for (frel, mangled, ls, cs, le, ce), conds in sorted(per_inst_raw.items()):
        cov_n = sum(1 for b in conds if b)
        per_inst_by_file.setdefault(frel, []).append(
            {
                "file": frel,
                "function": demangled_map.get(mangled, mangled),
                "mangled_function": mangled,
                "start_line": ls,
                "start_col": cs,
                "end_line": le,
                "end_col": ce,
                "conditions": len(conds),
                "covered": cov_n,
                "missed": len(conds) - cov_n,
                "condition_covered": conds,
                "expression": extract_source_snippet(manifest.root, frel, ls, cs, le, ce, src_cache),
            }
        )

    total_mcdc_count = 0
    total_mcdc_covered = 0
    total_br_count = 0
    total_br_covered = 0
    total_reg_count = 0
    total_reg_covered = 0
    total_line_count = 0
    total_line_covered = 0
    used_file_records_mcdc = False

    for fentry in sorted(d0["files"], key=lambda x: normalize_rel_path(x["filename"], manifest.root, source_roots)):
        rel = normalize_rel_path(fentry["filename"], manifest.root, source_roots)
        fs = fentry["summary"]
        line_cnt = int(fs.get("lines", {}).get("count", 0))
        fn_cnt = int(fs.get("functions", {}).get("count", 0))
        if line_cnt == 0 and fn_cnt == 0:
            continue

        file_decisions: list[dict[str, Any]] = []
        if mcdc_enabled:
            if has_func_mcdc:
                file_decisions = per_inst_by_file.get(rel, [])
                f_mcdc_cnt = sum(d["conditions"] for d in file_decisions)
                f_mcdc_cov = sum(d["covered"] for d in file_decisions)
                file_mcdc = clean_metric({"count": f_mcdc_cnt, "covered": f_mcdc_cov})
                total_mcdc_count += f_mcdc_cnt
                total_mcdc_covered += f_mcdc_cov
            elif "mcdc_records" in fentry and fentry["mcdc_records"]:
                # Fallback when `functions[].mcdc_records` is absent (e.g. synthetic JSON):
                # keep each instantiation record separate (never OR-merge distinct records at the same span, N11).
                used_file_records_mcdc = True
                for idx_r, rec in enumerate(fentry["mcdc_records"]):
                    if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                        continue
                    ls, cs, le, ce = int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3])
                    conds = [bool(c) for c in rec[-1]]
                    cov_n = sum(1 for b in conds if b)
                    file_decisions.append(
                        {
                            "file": rel,
                            "function": f"<instantiation #{idx_r + 1}>",
                            "start_line": ls,
                            "start_col": cs,
                            "end_line": le,
                            "end_col": ce,
                            "conditions": len(conds),
                            "covered": cov_n,
                            "missed": len(conds) - cov_n,
                            "condition_covered": conds,
                            "expression": extract_source_snippet(manifest.root, rel, ls, cs, le, ce, src_cache),
                        }
                    )
                f_mcdc_cnt = sum(d["conditions"] for d in file_decisions)
                f_mcdc_cov = sum(d["covered"] for d in file_decisions)
                file_mcdc = clean_metric({"count": f_mcdc_cnt, "covered": f_mcdc_cov})
                total_mcdc_count += f_mcdc_cnt
                total_mcdc_covered += f_mcdc_cov
            else:
                file_mcdc = clean_metric(fs.get("mcdc"))
        else:
            file_mcdc = clean_metric(None)

        if has_func_regions:
            f_regs = per_inst_reg_by_file.get(rel, [])
            f_reg_cnt = len(f_regs)
            f_reg_cov = sum(1 for c in f_regs if c > 0)
            file_regions = clean_metric({"count": f_reg_cnt, "covered": f_reg_cov})
            total_reg_count += f_reg_cnt
            total_reg_covered += f_reg_cov
        else:
            file_regions = clean_metric(fs.get("regions"))

        if has_func_lines:
            f_lns = per_inst_line_by_file.get(rel, [])
            f_ln_cnt = len(f_lns)
            f_ln_cov = sum(1 for c in f_lns if c > 0)
            file_lines_metric = clean_metric({"count": f_ln_cnt, "covered": f_ln_cov})
            total_line_count += f_ln_cnt
            total_line_covered += f_ln_cov
        else:
            file_lines_metric = clean_metric(fs.get("lines"))

        if has_func_branches:
            f_brs = per_inst_br_by_file.get(rel, [])
            f_br_cnt = 2 * len(f_brs)
            f_br_cov = sum((1 if tc > 0 else 0) + (1 if fc > 0 else 0) for tc, fc in f_brs)
            file_branches = clean_metric({"count": f_br_cnt, "covered": f_br_cov})
            total_br_count += f_br_cnt
            total_br_covered += f_br_cov
        else:
            file_branches = clean_metric(fs.get("branches"))

        mcdc_decisions.extend(file_decisions)

        files_summary.append(
            {
                "file": rel,
                "regions": file_regions,
                "functions": clean_metric(fs.get("functions")),
                "instantiations": clean_metric(fs.get("instantiations")),
                "lines": file_lines_metric,
                "branches": file_branches,
                "mcdc": file_mcdc,
                "mcdc_decisions": summarize_mcdc_decisions(file_decisions),
            }
        )

    fn_txt_path = cov_dir / "functions.txt"
    functions_by_file = (
        parse_functions_report(fn_txt_path.read_text(encoding="utf-8"), manifest.root, source_roots)
        if fn_txt_path.is_file()
        else {}
    )

    instantiated_spans: dict[str, list[tuple[int, int, int, int]]] = {}
    for fn_entry in d0.get("functions") or []:
        fnames = fn_entry.get("filenames") or []
        regions = fn_entry.get("regions") or []
        if not fnames or not regions:
            continue
        r0 = regions[0]
        if not isinstance(r0, list) or len(r0) < 6:
            continue
        fid = int(r0[5])
        if 0 <= fid < len(fnames):
            frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
            instantiated_spans.setdefault(frel, []).append((int(r0[0]), int(r0[1]), int(r0[2]), int(r0[3])))

    uninstantiated_templates: list[dict[str, Any]] = []
    inv_path = cov_dir / "template_inventory.json"
    if inv_path.is_file():
        try:
            inv_data = json.loads(inv_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Corrupt template inventory file '{inv_path}': {exc}") from exc
        for tmpl in inv_data.get("templates") or []:
            tfile = str(tmpl.get("file", ""))
            spans = instantiated_spans.get(tfile, [])
            if not any(_template_span_matches(tmpl, sp) for sp in spans):
                uninstantiated_templates.append(tmpl)

    totals_raw = d0["totals"]
    if mcdc_enabled and (has_func_mcdc or used_file_records_mcdc):
        totals_mcdc = clean_metric({"count": total_mcdc_count, "covered": total_mcdc_covered})
    elif mcdc_enabled:
        totals_mcdc = clean_metric(totals_raw.get("mcdc"))
    else:
        totals_mcdc = clean_metric(None)

    totals_regions = (
        clean_metric({"count": total_reg_count, "covered": total_reg_covered})
        if has_func_regions
        else clean_metric(totals_raw.get("regions"))
    )
    totals_lines = (
        clean_metric({"count": total_line_count, "covered": total_line_covered})
        if has_func_lines
        else clean_metric(totals_raw.get("lines"))
    )
    totals_branches = (
        clean_metric({"count": total_br_count, "covered": total_br_covered})
        if has_func_branches
        else clean_metric(totals_raw.get("branches"))
    )

    totals = {
        "regions": totals_regions,
        "functions": clean_metric(totals_raw.get("functions")),
        "instantiations": clean_metric(totals_raw.get("instantiations")),
        "lines": totals_lines,
        "branches": totals_branches,
        "mcdc": totals_mcdc,
    }

    return {
        "name": config_name,
        "description": config_description or f"SFWA coverage config ({config_name})",
        "defines": [],
        "ldflags": [],
        "totals": totals,
        "files": files_summary,
        "functions": functions_by_file,
        "mcdc_decisions": mcdc_decisions,
        "mcdc_decisions_summary": summarize_mcdc_decisions(mcdc_decisions),
        "uninstantiated_templates": uninstantiated_templates,
    }


def _metric_display_pct(m: dict[str, Any]) -> float | None:
    count = int(m.get("count", 0))
    if count <= 0:
        return None
    return floor_percent(int(m.get("covered", 0)), count)


def _fmt_metric(m: dict[str, Any]) -> str:
    pct = _metric_display_pct(m)
    if pct is None:
        return "—"
    return f"{m['covered']} / {m['count']} ({pct:.2f}%)"


def _fmt_compact(m: dict[str, Any]) -> str:
    pct = _metric_display_pct(m)
    if pct is None:
        return "—"
    return f"{m['covered']}/{m['count']} ({pct:.2f}%)"


def _loc(d: dict[str, Any]) -> str:
    if d["start_line"] == d["end_line"]:
        return f"`{d['file']}:{d['start_line']}`"
    return f"`{d['file']}:{d['start_line']}-{d['end_line']}`"


def build_baseline_payload(summary: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "project": summary["project"],
        "suite": summary["suite"],
        "toolchain": summary.get("toolchain", "clang"),
        "mcdc_enabled": summary["mcdc_enabled"],
        "mcdc_policy": "per-instantiation",
        "git_commit": summary["git_commit"],
        "compiler": summary["compiler"],
        "llvm_cov": summary["llvm_cov"],
        "primary_config": summary["primary_config"],
        "configs": {},
    }
    for name, cfg in summary["configs"].items():
        payload["configs"][name] = {
            "description": cfg["description"],
            "defines": cfg["defines"],
            "ldflags": cfg["ldflags"],
            "totals": cfg["totals"],
            "files": cfg["files"],
            "mcdc_decisions_summary": cfg["mcdc_decisions_summary"],
        }
    return payload


def render_markdown(summary: dict[str, Any]) -> str:
    project_name = summary["project"]
    primary = summary["configs"][summary["primary_config"]]
    pt = primary["totals"]
    ds = primary["mcdc_decisions_summary"]
    toolchain = summary.get("toolchain", "clang")
    tc_label = "GCC 14 + -fcondition-coverage MC/DC" if toolchain == "gcc" else "Clang + MC/DC"
    inst_flags = (
        "-O0 -g --coverage -fcondition-coverage"
        if (toolchain == "gcc" and summary["mcdc_enabled"])
        else ("-O0 -g --coverage" if toolchain == "gcc" else (
            "-O0 -g -fprofile-instr-generate -fcoverage-mapping"
            + (" -fcoverage-mcdc" if summary["mcdc_enabled"] else "")
        ))
    )

    lines: list[str] = []
    lines.append(f"# {project_name} — Code Coverage Baseline ({tc_label})")
    lines.append("")
    lines.append("## Capture Metadata")
    lines.append("")
    lines.append(f"- **Git commit:** `{summary.get('git_commit') or 'unknown'}`")
    lines.append(f"- **Test suite:** `{summary['suite']}`")
    lines.append(f"- **Compiler & tools:** `{summary['compiler']}` / `{summary['llvm_cov']}`")
    lines.append(f"- **Instrumentation flags:** `{inst_flags}`")
    lines.append(
        "- **Template coverage policy:** `per-instantiation` (every template instantiation must independently "
        "satisfy statement (region/line), decision/branch, and MC/DC coverage; compile-time-only `constexpr` "
        "functions count as uncovered unless called at runtime)"
    )
    lines.append(f"- **Primary config:** `{summary['primary_config']}` — {primary['description']}")
    lines.append("- **Machine-readable snapshot:** [`docs/coverage_baseline.json`](coverage_baseline.json)")
    lines.append("")
    lines.append("### Reproduction")
    lines.append("")
    lines.append("```sh")
    lines.append("sfwa-qa coverage --no-html")
    lines.append("sfwa-qa coverage --write-baseline")
    lines.append("```")
    lines.append("")

    lines.append("## Summary Table")
    lines.append("")
    lines.append("| File | Regions | Functions | Lines | Branches | MC/DC Conditions |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
    for f in primary["files"]:
        lines.append(
            f"| `{f['file']}` | {_fmt_metric(f['regions'])} | {_fmt_metric(f['functions'])} | "
            f"{_fmt_metric(f['lines'])} | {_fmt_metric(f['branches'])} | {_fmt_metric(f['mcdc'])} |"
        )
    lines.append(
        f"| **TOTAL** | **{_fmt_metric(pt['regions'])}** | **{_fmt_metric(pt['functions'])}** | "
        f"**{_fmt_metric(pt['lines'])}** | **{_fmt_metric(pt['branches'])}** | **{_fmt_metric(pt['mcdc'])}** |"
    )
    lines.append("")

    lines.append("## MC/DC Decision Breakdown (Per Instantiation)")
    lines.append("")
    lines.append(
        f"Across `{project_name}` there are **{ds['total']}** instrumented multi-condition decision instantiation(s) "
        f"comprising **{pt['mcdc']['count']}** conditions "
        f"(**{ds['fully_covered']}** fully covered, **{ds['partially_covered']}** partially covered, "
        f"**{ds['uncovered']}** at 0%):"
    )
    lines.append("")
    lines.append("| File | Decisions | Fully Covered | Partially Covered | 0% Covered | Conditions Covered |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
    for f in primary["files"]:
        fd = f["mcdc_decisions"]
        if fd["total"] == 0:
            continue
        lines.append(
            f"| `{f['file']}` | {fd['total']} | {fd['fully_covered']} | "
            f"{fd['partially_covered']} | {fd['uncovered']} | {_fmt_metric(f['mcdc'])} |"
        )
    lines.append(
        f"| **TOTAL** | **{ds['total']}** | **{ds['fully_covered']}** | "
        f"**{ds['partially_covered']}** | **{ds['uncovered']}** | **{_fmt_metric(pt['mcdc'])}** |"
    )
    lines.append("")

    uncov_mcdc = [d for d in primary["mcdc_decisions"] if d["missed"] > 0]
    lines.append("## Uncovered MC/DC Decisions")
    lines.append("")
    lines.append(
        f"**{len(uncov_mcdc)}** decision instantiation(s) have uncovered MC/DC independence pairs "
        f"(**{pt['mcdc']['missed']}** missed conditions)."
    )
    lines.append("")
    if uncov_mcdc:
        lines.append("| Location | Instantiation / Function | Covered / Total | Vector | Decision Expression |")
        lines.append("| :--- | :--- | ---: | :---: | :--- |")
        for d in uncov_mcdc:
            vec = "".join("C" if b else "." for b in d["condition_covered"])
            expr = d["expression"].replace("|", "\\|").replace("`", "'")
            if len(expr) > 100:
                expr = expr[:97] + "..."
            fn_disp = str(d.get("function") or "—").replace("|", "\\|").replace("`", "'")
            lines.append(f"| {_loc(d)} | `{fn_disp}` | {d['covered']} / {d['conditions']} | `{vec}` | `{expr}` |")
        lines.append("")
    return "\n".join(lines)


def check_against_baseline(
    current: dict[str, Any],
    baseline_path: Path,
    *,
    config_map: dict[str, str] | None = None,
    single_config_mode: bool = False,
) -> bool:
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    base_configs = baseline.get("configs", {})
    primary_base = baseline.get("primary_config")
    ok = True
    print(f"\nBaseline comparison against {baseline_path}:")
    print(f"{'Config':18s} | {'Metric':9s} | {'Baseline':>18s} | {'Current':>18s} | {'Delta':>10s}")
    print("-" * 85)

    checked_base_keys: set[str] = set()
    for name, cfg in current["configs"].items():
        base_key = (config_map or {}).get(name, name)
        if base_key not in base_configs and single_config_mode and primary_base in base_configs:
            base_key = primary_base
        if base_key not in base_configs:
            print(f"{name:18s} | (not in baseline)")
            continue
        checked_base_keys.add(base_key)
        b_cfg = base_configs[base_key]
        b_totals = b_cfg["totals"]
        c_totals = cfg["totals"]
        for key in ("regions", "functions", "lines", "branches", "mcdc"):
            bm = b_totals.get(key) or clean_metric(None)
            cm = c_totals.get(key) or clean_metric(None)
            b_cnt = int(bm.get("count", 0))
            c_cnt = int(cm.get("count", 0))
            if b_cnt == 0 and c_cnt == 0:
                delta_str = "n/a"
            elif b_cnt == 0:
                delta_str = "new"
            elif c_cnt == 0:
                ok = False
                delta_str = "MISSING"
            else:
                b_raw = 100.0 * int(bm["covered"]) / b_cnt
                c_raw = 100.0 * int(cm["covered"]) / c_cnt
                delta = c_raw - b_raw
                delta_str = f"{delta:+.2f}%"
                if _metric_regressed(bm, cm):
                    ok = False
                    delta_str += " REGR"
            print(f"{name:18s} | {key:9s} | {_fmt_compact(bm):>18s} | {_fmt_compact(cm):>18s} | {delta_str:>10s}")

        # Per-file regression & missing-file checks (C2).
        base_files = {f["file"]: f for f in b_cfg.get("files") or [] if isinstance(f, dict) and "file" in f}
        cur_files = {f["file"]: f for f in cfg.get("files") or [] if isinstance(f, dict) and "file" in f}
        for rel_file, bf in sorted(base_files.items()):
            cf = cur_files.get(rel_file)
            if cf is None:
                ok = False
                print(f"{name:18s} | file      | {rel_file} MISSING from current coverage")
                continue
            for key in ("regions", "functions", "lines", "branches", "mcdc"):
                bm = bf.get(key) or clean_metric(None)
                cm = cf.get(key) or clean_metric(None)
                if _metric_regressed(bm, cm):
                    ok = False
                    print(
                        f"{name:18s} | {key:9s} | {_fmt_compact(bm):>18s} | "
                        f"{_fmt_compact(cm):>18s} | REGR ({rel_file})"
                    )

    unchecked = [name for name in base_configs if name not in checked_base_keys]
    if unchecked:
        if not single_config_mode:
            ok = False
            for name in unchecked:
                print(f"{name:18s} | (missing from current coverage)")
        else:
            print(f"[COV] Note: single-config mode skipped baseline comparison for config(s): {unchecked}")
    return ok


_HEADER_FUNC_BODY_RE = re.compile(
    r"\)\s*"
    r"(?:(?:const|volatile|noexcept(?:\s*\([^)]*\))?|override|final|mutable|&|&&|try"
    r"|__attribute__\s*\(\([^)]*\)\))\s*)*"
    r"(?:->\s*[^{;=]+|:\s*[^{;]+)?"
    r"\s*\{"
)


def _strip_comments_strings_and_pp(text: str) -> str:
    """Strip C/C++ comments, string/char literals, and preprocessor directives."""
    # Remove block comments, line comments, and string/char literals first.
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)

    # Drop preprocessor directive lines (including backslash continuations).
    clean_lines: list[str] = []
    in_pp = False
    for line in no_comments.splitlines():
        stripped = line.lstrip()
        if in_pp:
            in_pp = line.rstrip().endswith("\\")
            continue
        if stripped.startswith("#"):
            in_pp = line.rstrip().endswith("\\")
            continue
        clean_lines.append(line)
    return "\n".join(clean_lines)


def _header_has_executable_code(path: Path) -> bool:
    """Return True if a C/C++ header defines at least one inline/constexpr/template function body."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    stripped = _strip_comments_strings_and_pp(raw)
    return bool(_HEADER_FUNC_BODY_RE.search(stripped))


def _check_all_sources_mapped(manifest: Manifest, cfg_summary: dict[str, Any]) -> list[str]:
    """Ensure every compiled source and every header with executable code appears in llvm-cov files (R1)."""
    root_res = manifest.root.resolve()
    expected: list[str] = []
    for p in resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude):
        ext = p.suffix.lower()
        rel = p.relative_to(root_res).as_posix()
        if ext in COMPILED_SOURCE_EXTS:
            expected.append(rel)
        elif ext in HEADER_SOURCE_EXTS and _header_has_executable_code(p):
            expected.append(rel)
    present = {f["file"] for f in cfg_summary["files"]}
    return [rel for rel in expected if rel not in present]


def _collect_template_inventory(
    manifest: Manifest,
    *,
    build_dir: Path,
    cov_dir: Path,
    cxx_bin: str | None,
) -> None:
    """Use in-process libclang (fallback Clang JSON AST) to inventory all template bodies in owned files (N1, N14, N20)."""
    root_res = manifest.root.resolve()
    owned_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    owned_abs: dict[str, str] = {}
    for p in owned_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    mapped_owned: set[str] = set()
    cov_json = cov_dir / "coverage.json"
    if cov_json.is_file():
        try:
            exp = json.loads(cov_json.read_text(encoding="utf-8"))
            for fe in exp.get("data", [{}])[0].get("files", []):
                rel = normalize_rel_path(fe["filename"], manifest.root, (root_res,))
                if rel in owned_abs.values():
                    mapped_owned.add(rel)
        except (OSError, json.JSONDecodeError, KeyError, IndexError):
            pass

    templates = collect_templates_from_ccdb(
        ccdb_path=build_dir / "compile_commands.json",
        owned_abs=owned_abs,
        mapped_owned=mapped_owned,
        cxx_bin=cxx_bin,
    )
    inv_payload = {
        "schema_version": 2,
        "templates": templates,
    }
    (cov_dir / "template_inventory.json").write_text(json.dumps(inv_payload, indent=2) + "\n", encoding="utf-8")


def _export_gcc_gcov_dir(
    *,
    manifest: Manifest,
    build_dir: Path,
    cov_dir: Path,
    cov_files: list[Path],
    gcov_bin: str,
    compiler_ver: str,
    mcdc: bool,
) -> str:
    """Parse `gcov-14 --json-format --conditions --branch-probabilities` and emit standard `coverage.json` (N22)."""
    gcnos = sorted(build_dir.rglob("*.gcno"))
    if not gcnos:
        raise RuntimeError(f"No .gcno coverage graph files found under {build_dir}")
    if not cov_files:
        raise RuntimeError(f"No source files matched {list(manifest.project.sources)}")

    cov_dir.mkdir(parents=True, exist_ok=True)
    root_res = manifest.root.resolve()
    owned_abs: dict[str, str] = {}
    for p in cov_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    # Aggregated per-file maps (merging identical instantiations across multiple TUs/binaries,
    # while keeping distinct template instantiations separate by `function_name`, N11).
    # lines: rel -> (fn_name, line_no) -> {count, seen_clean, tus_seen, has_branches}
    file_lines: dict[str, dict[tuple[str, int], dict[str, Any]]] = {}
    # functions: rel -> mangled_name -> {demangled, start_line, start_col, end_line, end_col, count}
    file_funcs: dict[str, dict[str, dict[str, Any]]] = {}
    # branches: rel -> (fn_name, line_no, branch_idx) -> count
    file_branches: dict[str, dict[tuple[str, int, int], int]] = {}
    # conditions (MC/DC): rel -> (fn_name, line_no, cond_idx) -> {count, not_true: set[int], not_false: set[int]}
    file_conds: dict[str, dict[tuple[str, int, int], dict[str, Any]]] = {}

    for gcno in gcnos:
        cmd = [gcov_bin, "--json-format", "--stdout", "--branch-probabilities"]
        if mcdc:
            cmd.append("--conditions")
        cmd.append(str(gcno))
        res = subprocess.run(cmd, cwd=str(gcno.parent), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"gcov failed on {gcno} (exit {res.returncode}):\n{res.stderr}")
        if not res.stdout.strip():
            continue
        data = json.loads(res.stdout)
        gcov_cwd = Path(data.get("current_working_directory") or gcno.parent)
        for fentry in data.get("files") or []:
            raw_fname = fentry.get("file")
            if not raw_fname:
                continue
            cand = Path(raw_fname)
            if not cand.is_absolute():
                cand = (gcov_cwd / cand).resolve()
            else:
                cand = cand.resolve()
            rel = owned_abs.get(str(cand)) or owned_abs.get(raw_fname)
            if rel is None:
                continue

            fl = file_lines.setdefault(rel, {})
            ff = file_funcs.setdefault(rel, {})
            fb = file_branches.setdefault(rel, {})
            fc = file_conds.setdefault(rel, {})

            for fn in fentry.get("functions") or []:
                mangled = str(fn.get("name") or "")
                if not mangled:
                    continue
                cnt = int(fn.get("execution_count", 0))
                if mangled not in ff:
                    ff[mangled] = {
                        "name": mangled,
                        "demangled": str(fn.get("demangled_name") or mangled),
                        "start_line": int(fn.get("start_line", 0)),
                        "start_col": int(fn.get("start_column", 0)),
                        "end_line": int(fn.get("end_line", 0)),
                        "end_col": int(fn.get("end_column", 0)),
                        "count": cnt,
                    }
                else:
                    ff[mangled]["count"] += cnt

            for ln in fentry.get("lines") or []:
                lno = int(ln.get("line_number", 0))
                if lno <= 0:
                    continue
                lcnt = int(ln.get("count", 0))
                unexec_blk = bool(ln.get("unexecuted_block", False))
                fn_name = str(ln.get("function_name") or "<global>")
                lkey = (fn_name, lno)
                l_info = fl.setdefault(
                    lkey,
                    {"count": 0, "seen_clean": False, "tus_seen": 0, "branch_count": 0},
                )
                l_info["count"] += lcnt
                l_info["tus_seen"] += 1
                if lcnt > 0 and not unexec_blk:
                    l_info["seen_clean"] = True

                b_idx = 0
                for br in ln.get("branches") or []:
                    if br.get("throw"):
                        continue
                    bkey = (fn_name, lno, b_idx)
                    fb[bkey] = fb.get(bkey, 0) + int(br.get("count", 0))
                    b_idx += 1
                if b_idx > l_info["branch_count"]:
                    l_info["branch_count"] = b_idx

                if mcdc:
                    for c_idx, cond in enumerate(ln.get("conditions") or []):
                        c_tot = int(cond.get("count", 0))
                        if c_tot <= 0:
                            continue
                        n_true = {int(x) for x in (cond.get("not_covered_true") or [])}
                        n_false = {int(x) for x in (cond.get("not_covered_false") or [])}
                        ckey = (fn_name, lno, c_idx)
                        if ckey not in fc:
                            fc[ckey] = {"count": c_tot, "not_true": n_true, "not_false": n_false}
                        else:
                            # Same instantiation across two TUs: an outcome covered in either TU is covered.
                            fc[ckey]["not_true"] &= n_true
                            fc[ckey]["not_false"] &= n_false

    # Build llvm-cov-compatible `coverage.json` payload so downstream pipeline is unified.
    files_json: list[dict[str, Any]] = []
    functions_json: list[dict[str, Any]] = []
    tot_lines = [0, 0]
    tot_funcs = [0, 0]
    tot_insts = [0, 0]
    tot_branches = [0, 0]
    tot_mcdc = [0, 0]

    report_lines = [
        f"{'Filename':40s} {'Funcs':>12s} {'Lines':>14s} {'Branches':>14s} {'MC/DC Conds':>14s}",
        "-" * 100,
    ]

    for rel in sorted(set(file_lines) | set(file_funcs)):
        abs_file = str((root_res / rel).resolve())
        fl = file_lines.get(rel, {})
        ff = file_funcs.get(rel, {})
        fb = file_branches.get(rel, {})
        fc = file_conds.get(rel, {})

        # Count statement/line coverage per function/template instantiation `(fn_name, lno)`
        # (matching Clang's per-instantiation region/line policy and handling multi-TU inline functions, N28, N38).
        l_cnt = 0
        l_cov = 0
        for (fn_name, lno), info in fl.items():
            l_cnt += 1
            if info["count"] <= 0:
                inst_cov = False
            elif info["seen_clean"]:
                inst_cov = True
            elif info["tus_seen"] > 1 and info["branch_count"] > 0:
                inst_cov = all(fb.get((fn_name, lno, bi), 0) > 0 for bi in range(info["branch_count"]))
            else:
                inst_cov = False
            if inst_cov:
                l_cov += 1
        # Group functions by (start_line, start_col) for `functions` vs individual `instantiations`.
        fn_locs: dict[tuple[int, int], int] = {}
        for fobj in ff.values():
            loc_k = (fobj["start_line"], fobj["start_col"])
            fn_locs[loc_k] = fn_locs.get(loc_k, 0) + fobj["count"]
        f_cnt = len(fn_locs)
        f_cov = sum(1 for c in fn_locs.values() if c > 0)
        i_cnt = len(ff)
        i_cov = sum(1 for fobj in ff.values() if fobj["count"] > 0)
        b_cnt = len(fb)
        b_cov = sum(1 for c in fb.values() if c > 0)

        # Build per-instantiation mcdc_records for each function.
        fn_mcdc_map: dict[str, list[list[Any]]] = {}
        file_mcdc_records: list[list[Any]] = []
        m_cnt = 0
        m_cov = 0
        for (fn_name, lno, _c_idx), cinfo in sorted(fc.items()):
            c_tot = int(cinfo["count"])
            n_atoms = max(1, c_tot // 2)
            # Represent each condition outcome (atom_0_T, atom_0_F, atom_1_T, atom_1_F, ...)
            # so `len(vec) == c_tot` and `sum(vec) == c_cov` matches GCC's exact condition count!
            vec: list[bool] = []
            for atom in range(n_atoms):
                vec.append(atom not in cinfo["not_true"])
                vec.append(atom not in cinfo["not_false"])
            vec = vec[:c_tot]
            cov_n = sum(1 for b in vec if b)
            m_cnt += len(vec)
            m_cov += cov_n
            rec = [lno, 1, lno, 1, 0, 5, vec]
            fn_mcdc_map.setdefault(fn_name, []).append(rec)
            file_mcdc_records.append(rec)

        for mangled, fobj in sorted(ff.items()):
            sl, sc, el, ec = fobj["start_line"], fobj["start_col"], fobj["end_line"], fobj["end_col"]
            functions_json.append(
                {
                    "name": mangled,
                    "count": fobj["count"],
                    "filenames": [abs_file],
                    "regions": [[sl, max(1, sc), max(sl, el), max(1, ec), fobj["count"], 0, 0, 0]],
                    "mcdc_records": fn_mcdc_map.get(mangled, []),
                }
            )
        # Also attach any conditions whose function_name wasn't in `ff`.
        for fn_name, recs in sorted(fn_mcdc_map.items()):
            if fn_name not in ff:
                functions_json.append(
                    {
                        "name": fn_name,
                        "count": 1,
                        "filenames": [abs_file],
                        "regions": [],
                        "mcdc_records": recs,
                    }
                )

        tot_lines[0] += l_cnt
        tot_lines[1] += l_cov
        tot_funcs[0] += f_cnt
        tot_funcs[1] += f_cov
        tot_insts[0] += i_cnt
        tot_insts[1] += i_cov
        tot_branches[0] += b_cnt
        tot_branches[1] += b_cov
        tot_mcdc[0] += m_cnt
        tot_mcdc[1] += m_cov

        files_json.append(
            {
                "filename": abs_file,
                "segments": [],
                "mcdc_records": file_mcdc_records,
                "summary": {
                    "regions": {"count": 0, "covered": 0, "notcovered": 0, "percent": 0.0},
                    "functions": {"count": f_cnt, "covered": f_cov, "percent": floor_percent(f_cov, f_cnt) or 0.0},
                    "instantiations": {"count": i_cnt, "covered": i_cov, "percent": floor_percent(i_cov, i_cnt) or 0.0},
                    "lines": {"count": l_cnt, "covered": l_cov, "percent": floor_percent(l_cov, l_cnt) or 0.0},
                    "branches": {
                        "count": b_cnt,
                        "covered": b_cov,
                        "notcovered": b_cnt - b_cov,
                        "percent": floor_percent(b_cov, b_cnt) or 0.0,
                    },
                    "mcdc": {
                        "count": m_cnt,
                        "covered": m_cov,
                        "notcovered": m_cnt - m_cov,
                        "percent": floor_percent(m_cov, m_cnt) or 0.0,
                    },
                },
            }
        )
        report_lines.append(
            f"{rel:40s} {f_cov:5d}/{f_cnt:<6d} {l_cov:6d}/{l_cnt:<7d} {b_cov:6d}/{b_cnt:<7d} {m_cov:6d}/{m_cnt:<7d}"
        )

    totals_obj = {
        "regions": {"count": 0, "covered": 0, "notcovered": 0, "percent": 0.0},
        "functions": {"count": tot_funcs[0], "covered": tot_funcs[1], "percent": floor_percent(tot_funcs[1], tot_funcs[0]) or 0.0},
        "instantiations": {"count": tot_insts[0], "covered": tot_insts[1], "percent": floor_percent(tot_insts[1], tot_insts[0]) or 0.0},
        "lines": {"count": tot_lines[0], "covered": tot_lines[1], "percent": floor_percent(tot_lines[1], tot_lines[0]) or 0.0},
        "branches": {
            "count": tot_branches[0],
            "covered": tot_branches[1],
            "notcovered": tot_branches[0] - tot_branches[1],
            "percent": floor_percent(tot_branches[1], tot_branches[0]) or 0.0,
        },
        "mcdc": {
            "count": tot_mcdc[0],
            "covered": tot_mcdc[1],
            "notcovered": tot_mcdc[0] - tot_mcdc[1],
            "percent": floor_percent(tot_mcdc[1], tot_mcdc[0]) or 0.0,
        },
    }

    cov_payload = {
        "type": "sfwa.gcov.export",
        "version": "1.0.0",
        "data": [{"files": files_json, "functions": functions_json, "totals": totals_obj}],
    }
    (cov_dir / "coverage.json").write_text(json.dumps(cov_payload, indent=2) + "\n", encoding="utf-8")
    (cov_dir / "summary.json").write_text(
        json.dumps({"data": [{"totals": totals_obj}]}, indent=2) + "\n", encoding="utf-8"
    )
    report_text = "\n".join(report_lines) + "\n"
    (cov_dir / "report.txt").write_text(report_text, encoding="utf-8")
    print(report_text, end="")

    gcov_ver = probe_tool_version(gcov_bin) or "unknown"
    (cov_dir / "metadata.json").write_text(
        json.dumps(
            {
                "toolchain": "gcc",
                "compiler": compiler_ver,
                "llvm_cov": gcov_ver,
                "gcov": gcov_ver,
                "mcdc_enabled": mcdc,
                "mcdc_policy": "per-instantiation",
                "source_dir": str(root_res),
                "git_commit": get_git_commit(manifest.root),
                "git_dirty": is_git_dirty(manifest.root),
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return gcov_ver


def _clean_stale_cmake_cache(
    build_dir: Path,
    *,
    expected_c: str | None,
    expected_cxx: str | None,
) -> None:
    """Remove CMakeCache.txt and CMakeFiles when switching compilers so CMake does not drop coverage flags (N36)."""
    cache_path = build_dir / "CMakeCache.txt"
    if not cache_path.is_file():
        return
    cache = parse_cmake_cache(cache_path)

    def _same_tool(cached: str | None, expected: str | None) -> bool:
        if not cached or not expected:
            return True
        try:
            return Path(cached).resolve() == Path(expected).resolve()
        except OSError:
            return cached == expected

    c_mismatch = not _same_tool(cache.get("CMAKE_C_COMPILER"), expected_c)
    cxx_mismatch = not _same_tool(cache.get("CMAKE_CXX_COMPILER"), expected_cxx)
    if c_mismatch or cxx_mismatch:
        print(f"[COV] Compiler changed in {build_dir}; clearing stale CMake cache to preserve coverage flags.")
        try:
            cache_path.unlink()
        except OSError:
            pass
        cmf = build_dir / "CMakeFiles"
        if cmf.is_dir():
            shutil.rmtree(cmf, ignore_errors=True)


def _run_single_config_build(
    manifest: Manifest,
    entry: CoverageMatrixEntry,
    *,
    build_dir: Path,
    cmake: str,
    ctest: str,
    cc: str,
    cxx: str,
    toolchain: str,
    mcdc: bool,
    no_html: bool,
    extra_cmake_args: list[str],
    parallel_jobs: int | None = None,
) -> tuple[Path, str, str]:
    cov_cfg = manifest.coverage
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake executable not found: {cmake!r}")
    jobs = str(parallel_jobs or cov_cfg.parallel_jobs or os.cpu_count() or 2)

    if toolchain == "gcc":
        # Auto-pick gcc-14/g++-14 if caller left the default clang compiler names.
        eff_cc = "gcc-14" if cc in ("clang-20", "clang") else cc
        eff_cxx = "g++-14" if cxx in ("clang++-20", "clang++") else cxx
        cc_bin = shutil.which(eff_cc) or (eff_cc if Path(eff_cc).is_file() else None) or shutil.which("gcc")
        cxx_bin = shutil.which(eff_cxx) or (eff_cxx if Path(eff_cxx).is_file() else None) or shutil.which("g++")
        if manifest.project.has_c and cc_bin is None:
            raise RuntimeError(f"GCC 14 C compiler not found: {eff_cc!r}")
        if manifest.project.has_cpp and cxx_bin is None:
            raise RuntimeError(f"GCC 14 C++ compiler not found: {eff_cxx!r}")

        probe_bin = cxx_bin or cc_bin
        assert probe_bin is not None
        if mcdc:
            if manifest.project.has_c and cc_bin and not _check_gcc_mcdc_support(cc_bin, "c"):
                raise RuntimeError(f"GCC MC/DC coverage requires GCC >= 14 with -fcondition-coverage ({cc_bin})")
            if manifest.project.has_cpp and cxx_bin and not _check_gcc_mcdc_support(cxx_bin, "cxx"):
                raise RuntimeError(f"GCC MC/DC coverage requires GCC >= 14 with -fcondition-coverage ({cxx_bin})")

        gcov_bin = resolve_gcov_tool(probe_bin)
        if not gcov_bin:
            raise RuntimeError("gcov-14 (or matching gcov) is required for GCC coverage")
        compiler_ver = probe_tool_version(probe_bin) or "unknown"

        cov_flags = "-O0 -g --coverage"
        if mcdc:
            cov_flags += " -fcondition-coverage"

        _clean_stale_cmake_cache(build_dir, expected_c=cc_bin, expected_cxx=cxx_bin)

        # Clean stale .gcda files from prior runs in build_dir before executing tests.
        if build_dir.exists():
            for old_gcda in build_dir.rglob("*.gcda"):
                try:
                    old_gcda.unlink()
                except OSError:
                    pass

        cfg_cmd = [
            cmake_bin,
            "-S",
            str(manifest.root),
            "-B",
            str(build_dir),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
            "-DCMAKE_BUILD_TYPE=Debug",
        ]
        # Always pass both C and C++ compilers when available so subprojects calling `project(foo)`
        # without `LANGUAGES CXX` never pick a mismatched compiler (N29).
        if cc_bin:
            cfg_cmd.extend([f"-DCMAKE_C_COMPILER={cc_bin}", f"-DCMAKE_C_FLAGS={cov_flags}"])
        if cxx_bin:
            cfg_cmd.extend([f"-DCMAKE_CXX_COMPILER={cxx_bin}", f"-DCMAKE_CXX_FLAGS={cov_flags}"])
        cfg_cmd.extend(
            [
                "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
                *manifest.build_cmake_args,
                *cov_cfg.cmake_args,
                *entry.cmake_args,
                *extra_cmake_args,
            ]
        )
        _run(cfg_cmd, capture=False)

        if cov_cfg.runner == "executable_target":
            assert cov_cfg.target is not None
            _run([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], capture=False)
            exe = _find_built_executable(build_dir, cov_cfg.target)
            _run([str(exe)], cwd=manifest.root, capture=False)
        elif cov_cfg.runner == "cmake_target":
            assert cov_cfg.target is not None
            _run([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], capture=False)
        else:
            build_cmd = [cmake_bin, "--build", str(build_dir), "--parallel", jobs]
            targets = entry.build_targets or cov_cfg.build_targets
            for t in targets:
                build_cmd.extend(["--target", t])
            _run(build_cmd, capture=False)
            ctest_bin = shutil.which(ctest) or (ctest if Path(ctest).is_file() else None)
            if ctest_bin is None:
                raise RuntimeError(f"ctest executable not found: {ctest!r}")
            regex = entry.ctest_regex or cov_cfg.ctest_regex
            test_cmd = [ctest_bin, "--test-dir", str(build_dir), "--output-on-failure", "--no-tests=error"]
            if regex:
                test_cmd.extend(["-R", regex])
            _run(test_cmd, capture=False)

        cov_dir = build_dir / "coverage"
        cov_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
        gcov_ver = _export_gcc_gcov_dir(
            manifest=manifest,
            build_dir=build_dir,
            cov_dir=cov_dir,
            cov_files=cov_files,
            gcov_bin=gcov_bin,
            compiler_ver=compiler_ver,
            mcdc=mcdc,
        )
        if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates:
            clang_cxx = shutil.which("clang++-20") or shutil.which("clang++")
            _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=clang_cxx)
        return cov_dir, compiler_ver, gcov_ver

    # Default Clang source-based coverage toolchain
    cc_bin = shutil.which(cc) or (cc if Path(cc).is_file() else None) or shutil.which("clang")
    cxx_bin = shutil.which(cxx) or (cxx if Path(cxx).is_file() else None) or shutil.which("clang++")
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError(f"Clang C compiler not found: {cc!r}")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError(f"Clang C++ compiler not found: {cxx!r}")

    probe_bin = cxx_bin or cc_bin
    assert probe_bin is not None
    if mcdc:
        if manifest.project.has_c and cc_bin and not _check_mcdc_support(cc_bin, "c"):
            raise RuntimeError(f"MC/DC coverage requires Clang >= 18 with -fcoverage-mcdc ({cc_bin})")
        if manifest.project.has_cpp and cxx_bin and not _check_mcdc_support(cxx_bin, "cxx"):
            raise RuntimeError(f"MC/DC coverage requires Clang >= 18 with -fcoverage-mcdc ({cxx_bin})")

    llvm_profdata = resolve_llvm_tool("llvm-profdata", probe_bin)
    llvm_cov = resolve_llvm_tool("llvm-cov", probe_bin)
    cxxfilt = resolve_llvm_tool("llvm-cxxfilt", probe_bin) or shutil.which("c++filt")
    if cov_cfg.runner != "cmake_target" and (not llvm_profdata or not llvm_cov):
        raise RuntimeError("llvm-profdata and llvm-cov are required for Clang coverage")

    compiler_ver = probe_tool_version(probe_bin) or "unknown"
    llvm_cov_ver = probe_tool_version(llvm_cov) or "unknown"

    cov_flags = "-O0 -g -fprofile-instr-generate -fcoverage-mapping"
    if mcdc:
        cov_flags += " -fcoverage-mcdc"

    _clean_stale_cmake_cache(build_dir, expected_c=cc_bin, expected_cxx=cxx_bin)

    cfg_cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(build_dir),
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ]
    # Always pass both C and C++ Clang compilers when installed so subprojects calling `project(unittest)`
    # without `LANGUAGES CXX` do not probe GCC with Clang's `-fprofile-instr-generate` link flag (N29).
    if cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")

    if cov_cfg.runner == "cmake_target":
        cfg_cmd.extend(
            [
                *manifest.build_cmake_args,
                *cov_cfg.cmake_args,
                *entry.cmake_args,
                *extra_cmake_args,
            ]
        )
        _run(cfg_cmd, capture=False)
        assert cov_cfg.target is not None
        _run([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], capture=False)
        cov_dir = build_dir / "coverage"
        if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates and cxx_bin:
            _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=cxx_bin)
        return cov_dir, compiler_ver, llvm_cov_ver

    # `executable_target` or `ctest`: sfwa-qa injects coverage flags and orchestrates llvm-cov directly.
    cfg_cmd.append("-DCMAKE_BUILD_TYPE=Debug")
    if cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_FLAGS={cov_flags}")
    if cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_FLAGS={cov_flags}")
    cfg_cmd.extend(
        [
            "-DCMAKE_EXE_LINKER_FLAGS=-fprofile-instr-generate",
            *manifest.build_cmake_args,
            *cov_cfg.cmake_args,
            *entry.cmake_args,
            *extra_cmake_args,
        ]
    )
    _run(cfg_cmd, capture=False)

    cov_dir = build_dir / "coverage"
    profraw_dir = cov_dir / "profraw"
    if profraw_dir.exists():
        shutil.rmtree(profraw_dir)
    profraw_dir.mkdir(parents=True, exist_ok=True)

    run_env = os.environ.copy()

    if cov_cfg.runner == "executable_target":
        assert cov_cfg.target is not None
        _run([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], capture=False)
        exe = _find_built_executable(build_dir, cov_cfg.target)
        run_env["LLVM_PROFILE_FILE"] = str(profraw_dir / f"{cov_cfg.target}_%m_%p.profraw")
        _run([str(exe)], env=run_env, cwd=manifest.root, capture=False)
        binaries = [exe]
    else:
        # runner == "ctest" (works out-of-the-box for GoogleTest and CTest suites)
        build_cmd = [cmake_bin, "--build", str(build_dir), "--parallel", jobs]
        targets = entry.build_targets or cov_cfg.build_targets
        for t in targets:
            build_cmd.extend(["--target", t])
        _run(build_cmd, capture=False)

        ctest_bin = shutil.which(ctest) or (ctest if Path(ctest).is_file() else None)
        if ctest_bin is None:
            raise RuntimeError(f"ctest executable not found: {ctest!r}")
        regex = entry.ctest_regex or cov_cfg.ctest_regex
        run_env["LLVM_PROFILE_FILE"] = str(profraw_dir / "ctest_%m_%p.profraw")
        test_cmd = [ctest_bin, "--test-dir", str(build_dir), "--output-on-failure", "--no-tests=error"]
        if regex:
            test_cmd.extend(["-R", regex])
        _run(test_cmd, env=run_env, capture=False)

        if cov_cfg.objects:
            binaries = []
            seen_b: set[Path] = set()
            for pat in cov_cfg.objects:
                for cand in sorted(build_dir.glob(pat)):
                    rp = cand.resolve()
                    if rp.is_file() and os.access(rp, os.X_OK) and rp not in seen_b:
                        seen_b.add(rp)
                        binaries.append(rp)
        else:
            binaries = _discover_ctest_binaries(ctest_bin, build_dir, regex)

    cov_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    profraw_files = sorted(profraw_dir.glob("*.profraw"))
    assert llvm_profdata is not None and llvm_cov is not None
    _export_llvm_cov_dir(
        manifest=manifest,
        cov_dir=cov_dir,
        profraw_files=profraw_files,
        binaries=binaries,
        cov_files=cov_files,
        llvm_profdata=llvm_profdata,
        llvm_cov=llvm_cov,
        cxxfilt=cxxfilt,
        compiler_ver=compiler_ver,
        mcdc=mcdc,
        no_html=no_html,
    )
    if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates and cxx_bin:
        _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=cxx_bin)
    return cov_dir, compiler_ver, llvm_cov_ver


def run_coverage(
    manifest: Manifest,
    *,
    config_names: list[str] | None = None,
    build_dir: Path | None = None,
    from_dir: Path | None = None,
    cmake: str = "cmake",
    ctest: str = "ctest",
    cc: str = "clang-20",
    cxx: str = "clang++-20",
    toolchain: str | None = None,
    parallel_jobs: int | None = None,
    no_mcdc: bool = False,
    no_html: bool = False,
    extra_cmake_args: list[str] | None = None,
    write_baseline: Path | None = None,
    write_baseline_md: Path | None = None,
    check_baseline: Path | None = None,
    no_check_baseline: bool = False,
    min_region: float | None = None,
    min_line: float | None = None,
    min_branch: float | None = None,
    min_mcdc: float | None = None,
) -> int:
    cov_cfg = manifest.coverage
    if not cov_cfg.enabled:
        print(f"[COV] Disabled in {manifest.path}; skipping.")
        return 0

    eff_toolchain = toolchain or cov_cfg.toolchain
    mcdc_requested = cov_cfg.mcdc and not no_mcdc
    eff_min_region = min_region if min_region is not None else cov_cfg.min_region
    eff_min_line = min_line if min_line is not None else cov_cfg.min_line
    eff_min_branch = min_branch if min_branch is not None else cov_cfg.min_branch
    eff_min_mcdc = min_mcdc if min_mcdc is not None else cov_cfg.min_mcdc

    if no_check_baseline:
        eff_baseline: Path | None = None
    elif check_baseline is not None:
        if not check_baseline.is_file():
            raise RuntimeError(f"Coverage baseline not found: {check_baseline}")
        eff_baseline = check_baseline
    elif cov_cfg.baseline:
        cand_base = manifest.root / cov_cfg.baseline
        if cand_base.is_file():
            eff_baseline = cand_base
        elif cov_cfg.mode == "ratchet" and write_baseline is None:
            raise RuntimeError(
                f"Coverage ratchet mode requires baseline file '{cov_cfg.baseline}', which was not found "
                "(generate with '--write-baseline' or explicitly pass '--no-check-baseline')."
            )
        else:
            eff_baseline = None
    else:
        if cov_cfg.mode == "ratchet" and write_baseline is None:
            raise RuntimeError("Coverage ratchet mode requires 'coverage.baseline' to be configured and present.")
        eff_baseline = None

    configs_summary: dict[str, Any] = {}
    config_baseline_map: dict[str, str] = {}
    cov_dirs_written: list[Path] = []
    compiler_ver = "unknown"
    llvm_cov_ver = "unknown"
    mcdc_effective = mcdc_requested
    single_config_mode = False
    recorded_git_commit: str | None = None
    recorded_git_dirty: bool | None = None

    if from_dir is not None:
        single_config_mode = True
        cov_dir = from_dir.resolve()
        cov_dirs_written.append(cov_dir)
        metadata = load_coverage_metadata(cov_dir)
        cache = parse_cmake_cache(cov_dir.parent / "CMakeCache.txt")
        if isinstance(metadata.get("toolchain"), str):
            eff_toolchain = metadata["toolchain"]
        rec_cc = metadata.get("compiler")
        rec_lc = metadata.get("llvm_cov")
        if isinstance(metadata.get("git_commit"), str):
            recorded_git_commit = metadata["git_commit"]
        if isinstance(metadata.get("git_dirty"), bool):
            recorded_git_dirty = metadata["git_dirty"]
        compiler_ver = (
            rec_cc
            if isinstance(rec_cc, str) and rec_cc and rec_cc != "unknown"
            else (probe_tool_version(cache.get("CMAKE_CXX_COMPILER") or cache.get("CMAKE_C_COMPILER")) or "unknown")
        )
        llvm_cov_ver = (
            rec_lc
            if isinstance(rec_lc, str) and rec_lc and rec_lc != "unknown"
            else (probe_tool_version(cache.get("SFWA_QA_LLVM_COV") or cache.get("SFWA_PROTOCOL_LLVM_COV")) or "unknown")
        )
        if not no_mcdc and isinstance(metadata.get("mcdc_enabled"), bool):
            mcdc_effective = metadata["mcdc_enabled"]
        extra_roots: list[Path] = []
        for cand in (metadata.get("source_dir"), cache.get("CMAKE_HOME_DIRECTORY")):
            if isinstance(cand, str) and cand:
                extra_roots.append(Path(cand))
        cfg_name = config_names[0] if config_names else cov_cfg.configs[0].name
        entry_match = next((c for c in cov_cfg.configs if c.name == cfg_name), cov_cfg.configs[0])
        if entry_match.baseline_config:
            config_baseline_map[cfg_name] = entry_match.baseline_config
        configs_summary[cfg_name] = load_coverage_dir(
            cov_dir,
            manifest=manifest,
            config_name=cfg_name,
            config_description=entry_match.description,
            compiler_ver=compiler_ver,
            llvm_cov_ver=llvm_cov_ver,
            mcdc_enabled=mcdc_effective,
            source_roots=tuple(extra_roots),
        )
    else:
        selected = list(cov_cfg.configs)
        if config_names:
            wanted = set(config_names)
            selected = [c for c in cov_cfg.configs if c.name in wanted]
            if not selected:
                valid = [c.name for c in cov_cfg.configs]
                raise RuntimeError(f"Unknown coverage config(s) {sorted(wanted)} (valid: {valid})")
            single_config_mode = len(selected) < len(cov_cfg.configs) or len(selected) == 1
        elif len(selected) == 1:
            single_config_mode = True

        for entry in selected:
            if build_dir is not None:
                bdir = build_dir.resolve() if len(selected) == 1 else (build_dir.resolve() / entry.name)
            else:
                tc_tag = "gcc-" if eff_toolchain == "gcc" else ""
                bdir = (manifest.root / f"build-coverage-{tc_tag}{entry.name}").resolve()
            cov_dir, c_ver, lc_ver = _run_single_config_build(
                manifest,
                entry,
                build_dir=bdir,
                cmake=cmake,
                ctest=ctest,
                cc=cc,
                cxx=cxx,
                toolchain=eff_toolchain,
                mcdc=mcdc_requested,
                no_html=no_html,
                extra_cmake_args=extra_cmake_args or [],
                parallel_jobs=parallel_jobs,
            )
            cov_dirs_written.append(cov_dir)
            metadata = load_coverage_metadata(cov_dir)
            compiler_ver = metadata.get("compiler") or c_ver
            llvm_cov_ver = metadata.get("llvm_cov") or lc_ver
            if isinstance(metadata.get("git_commit"), str):
                recorded_git_commit = metadata["git_commit"]
            if isinstance(metadata.get("git_dirty"), bool):
                recorded_git_dirty = metadata["git_dirty"]
            if entry.baseline_config:
                config_baseline_map[entry.name] = entry.baseline_config
            configs_summary[entry.name] = load_coverage_dir(
                cov_dir,
                manifest=manifest,
                config_name=entry.name,
                config_description=entry.description,
                compiler_ver=compiler_ver,
                llvm_cov_ver=llvm_cov_ver,
                mcdc_enabled=mcdc_effective,
                source_roots=(manifest.root.resolve(),),
            )

    primary_cfg = next(iter(configs_summary))
    eff_git_commit = recorded_git_commit if recorded_git_commit is not None else get_git_commit(manifest.root)
    eff_git_dirty = recorded_git_dirty if recorded_git_dirty is not None else is_git_dirty(manifest.root)
    summary = {
        "schema_version": 1,
        "project": manifest.project.name,
        "suite": "unit",
        "toolchain": eff_toolchain,
        "mcdc_enabled": mcdc_effective,
        "mcdc_policy": "per-instantiation",
        "git_commit": eff_git_commit,
        "git_dirty": eff_git_dirty,
        "compiler": compiler_ver,
        "llvm_cov": llvm_cov_ver,
        "primary_config": primary_cfg,
        "configs": configs_summary,
    }

    for cfg_name, cfg in configs_summary.items():
        t = cfg["totals"]
        print(
            f"[COV] {cfg_name:18s} | "
            f"Regions {_fmt_compact(t['regions']):>18s} | "
            f"Funcs {_fmt_compact(t['functions']):>14s} | "
            f"Lines {_fmt_compact(t['lines']):>18s} | "
            f"Branches {_fmt_compact(t['branches']):>18s} | "
            f"MC/DC {_fmt_compact(t['mcdc']):>15s}"
        )

    if write_baseline is not None:
        write_baseline.parent.mkdir(parents=True, exist_ok=True)
        write_baseline.write_text(
            json.dumps(build_baseline_payload(summary), indent=2) + "\n", encoding="utf-8"
        )
        print(f"Wrote JSON baseline    : {write_baseline}")

    if write_baseline_md is not None:
        write_baseline_md.parent.mkdir(parents=True, exist_ok=True)
        write_baseline_md.write_text(render_markdown(summary), encoding="utf-8")
        print(f"Wrote Markdown baseline: {write_baseline_md}")

    exit_code = 0
    missing_sources_by_cfg: dict[str, list[str]] = {}
    uninstantiated_by_cfg: dict[str, list[dict[str, Any]]] = {}
    threshold_failures: list[str] = []
    baseline_ok: bool | None = None

    if cov_cfg.require_all_sources_mapped:
        for cfg_name, cfg in configs_summary.items():
            missing = _check_all_sources_mapped(manifest, cfg)
            if missing:
                missing_sources_by_cfg[cfg_name] = missing
                print(
                    f"ERROR: [{cfg_name}] source/header file(s) with executable code missing from coverage mapping: "
                    f"{missing}",
                    file=sys.stderr,
                )
                exit_code = 1

    if cov_cfg.check_uninstantiated_templates:
        for cfg_name, cfg in configs_summary.items():
            uninst = cfg.get("uninstantiated_templates") or []
            if uninst:
                uninstantiated_by_cfg[cfg_name] = uninst
                names = [f"{u['file']}:{u['decl_line']} ({u['name']})" for u in uninst]
                print(
                    f"ERROR: [{cfg_name}] uninstantiated template function/method(s) absent from coverage: "
                    f"{names}. Add explicit template instantiation(s) or call them in tests.",
                    file=sys.stderr,
                )
                exit_code = 1

    if eff_baseline is not None:
        baseline_ok = check_against_baseline(
            summary,
            eff_baseline,
            config_map=config_baseline_map,
            single_config_mode=single_config_mode,
        )
        if not baseline_ok:
            print("\nERROR: Coverage regressed below baseline.", file=sys.stderr)
            exit_code = 1

    for cfg_name, cfg in configs_summary.items():
        t = cfg["totals"]
        for metric, threshold in (
            ("regions", eff_min_region),
            ("lines", eff_min_line),
            ("branches", eff_min_branch),
            ("mcdc", eff_min_mcdc if mcdc_effective else None),
        ):
            if threshold is None:
                continue
            m = t[metric]
            if int(m["count"]) == 0:
                print(
                    f"[COV] [{cfg_name}] {metric}: n/a (0 instrumented items); "
                    f"threshold {threshold:.2f}% vacuously met."
                )
                continue
            if not _metric_meets_threshold(m, threshold):
                disp_pct = floor_percent(int(m["covered"]), int(m["count"]))
                raw_pct = min(99.9999, 100.0 * int(m["covered"]) / int(m["count"])) if int(m["missed"]) > 0 else 100.0
                msg = (
                    f"[{cfg_name}] {metric} coverage {m['covered']}/{m['count']} "
                    f"({raw_pct:.4f}%, floored={disp_pct:.2f}%, missed={m['missed']}) < required {threshold:.2f}%"
                )
                threshold_failures.append(msg)
                print(f"ERROR: {msg}", file=sys.stderr)
                exit_code = 1

    # Emit live coverage_result.json into every coverage output directory for scorecard & release-pack (S3).
    result_payload = {
        "schema_version": 2,
        "project": manifest.project.name,
        "mode": cov_cfg.mode,
        "toolchain": eff_toolchain,
        "status": "PASS" if exit_code == 0 else "FAIL",
        "git_commit": eff_git_commit,
        "git_dirty": eff_git_dirty,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "compiler": compiler_ver,
        "llvm_cov": llvm_cov_ver,
        "mcdc_enabled": mcdc_effective,
        "mcdc_policy": "per-instantiation",
        "primary_config": primary_cfg,
        "thresholds": {
            "min_region": eff_min_region,
            "min_line": eff_min_line,
            "min_branch": eff_min_branch,
            "min_mcdc": eff_min_mcdc if mcdc_effective else None,
        },
        "missing_sources": missing_sources_by_cfg,
        "uninstantiated_templates": uninstantiated_by_cfg,
        "baseline_ok": baseline_ok,
        "threshold_failures": threshold_failures,
        "configs": build_baseline_payload(summary)["configs"],
    }
    for cdir in cov_dirs_written:
        try:
            cdir.mkdir(parents=True, exist_ok=True)
            (cdir / "coverage_result.json").write_text(
                json.dumps(result_payload, indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            pass

    return exit_code
