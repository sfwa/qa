"""Universal Clang source-based code coverage (including MC/DC) engine for SFWA repos.

Supports:
  - `ctest` mode (GoogleTest suites & CTest-registered custom runners with zero CMake changes)
  - `executable_target` mode (e.g. unified whole-archive test binary)
  - `cmake_target` mode (repo-provided CMake `coverage` target)
  - `--from-dir` offline analysis without a compiler toolchain on PATH
"""

from __future__ import annotations

import json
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
    try:
        res = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True)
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
        seg = lines[ls - 1][max(0, cs - 1) : max(0, ce - 1)]
    else:
        parts = [lines[ls - 1][max(0, cs - 1) :]]
        for ln in range(ls + 1, le):
            parts.append(lines[ln - 1].strip())
        parts.append(lines[le - 1][: max(0, ce - 1)].strip())
        seg = " ".join(p.strip() for p in parts if p.strip())
    return re.sub(r"\s+", " ", seg).strip()


def clean_metric(m: dict[str, Any] | None) -> dict[str, Any]:
    if not m:
        return {"count": 0, "covered": 0, "missed": 0, "percent": None}
    count = int(m.get("count", 0))
    covered = int(m.get("covered", 0))
    missed = max(0, count - covered)
    pct = round((100.0 * covered / count), 2) if count > 0 else None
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
    d0 = exported["data"][0]

    src_cache: dict[str, list[str]] = {}
    files_summary: list[dict[str, Any]] = []
    mcdc_decisions: list[dict[str, Any]] = []

    for fentry in sorted(d0["files"], key=lambda x: normalize_rel_path(x["filename"], manifest.root, source_roots)):
        rel = normalize_rel_path(fentry["filename"], manifest.root, source_roots)
        fs = fentry["summary"]
        line_cnt = int(fs.get("lines", {}).get("count", 0))
        fn_cnt = int(fs.get("functions", {}).get("count", 0))
        if line_cnt == 0 and fn_cnt == 0:
            continue

        file_decisions: list[dict[str, Any]] = []
        if mcdc_enabled and "mcdc_records" in fentry:
            dedup: dict[tuple[int, int, int, int], list[bool]] = {}
            for rec in fentry["mcdc_records"]:
                if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                    continue
                key = (int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3]))
                conds = [bool(c) for c in rec[-1]]
                if key not in dedup:
                    dedup[key] = conds
                elif len(dedup[key]) == len(conds):
                    dedup[key] = [a or b for a, b in zip(dedup[key], conds)]
            for (ls, cs, le, ce), conds in sorted(dedup.items()):
                cov_n = sum(1 for b in conds if b)
                file_decisions.append(
                    {
                        "file": rel,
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
        mcdc_decisions.extend(file_decisions)

        files_summary.append(
            {
                "file": rel,
                "regions": clean_metric(fs.get("regions")),
                "functions": clean_metric(fs.get("functions")),
                "instantiations": clean_metric(fs.get("instantiations")),
                "lines": clean_metric(fs.get("lines")),
                "branches": clean_metric(fs.get("branches")),
                "mcdc": clean_metric(fs.get("mcdc")) if mcdc_enabled else clean_metric(None),
                "mcdc_decisions": summarize_mcdc_decisions(file_decisions),
            }
        )

    fn_txt_path = cov_dir / "functions.txt"
    functions_by_file = (
        parse_functions_report(fn_txt_path.read_text(encoding="utf-8"), manifest.root, source_roots)
        if fn_txt_path.is_file()
        else {}
    )

    instantiated_spans: dict[str, list[tuple[int, int]]] = {}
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
            instantiated_spans.setdefault(frel, []).append((int(r0[0]), int(r0[2])))

    uninstantiated_templates: list[dict[str, Any]] = []
    inv_path = cov_dir / "template_inventory.json"
    if inv_path.is_file():
        try:
            inv_data = json.loads(inv_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            inv_data = {}
        for tmpl in inv_data.get("templates") or []:
            tfile = str(tmpl.get("file", ""))
            dline = int(tmpl.get("decl_line", 0))
            b1 = int(tmpl.get("body_start", dline))
            b2 = int(tmpl.get("body_end", b1))
            spans = instantiated_spans.get(tfile, [])
            matched = any(dline <= rs <= b2 and b1 <= re_ <= b2 for rs, re_ in spans)
            if not matched:
                uninstantiated_templates.append(tmpl)

    totals_raw = d0["totals"]
    totals = {
        "regions": clean_metric(totals_raw.get("regions")),
        "functions": clean_metric(totals_raw.get("functions")),
        "instantiations": clean_metric(totals_raw.get("instantiations")),
        "lines": clean_metric(totals_raw.get("lines")),
        "branches": clean_metric(totals_raw.get("branches")),
        "mcdc": clean_metric(totals_raw.get("mcdc")) if mcdc_enabled else clean_metric(None),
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


def _fmt_metric(m: dict[str, Any]) -> str:
    if m["count"] == 0 or m["percent"] is None:
        return "—"
    return f"{m['covered']} / {m['count']} ({m['percent']:.2f}%)"


def _fmt_compact(m: dict[str, Any]) -> str:
    if m["count"] == 0 or m["percent"] is None:
        return "—"
    return f"{m['covered']}/{m['count']} ({m['percent']:.2f}%)"


def _loc(d: dict[str, Any]) -> str:
    if d["start_line"] == d["end_line"]:
        return f"`{d['file']}:{d['start_line']}`"
    return f"`{d['file']}:{d['start_line']}-{d['end_line']}`"


def build_baseline_payload(summary: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "project": summary["project"],
        "suite": summary["suite"],
        "mcdc_enabled": summary["mcdc_enabled"],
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

    lines: list[str] = []
    lines.append(f"# {project_name} — Code Coverage Baseline (Clang + MC/DC)")
    lines.append("")
    lines.append("## Capture Metadata")
    lines.append("")
    lines.append(f"- **Git commit:** `{summary.get('git_commit') or 'unknown'}`")
    lines.append(f"- **Test suite:** `{summary['suite']}`")
    lines.append(f"- **Compiler & tools:** `{summary['compiler']}` / `{summary['llvm_cov']}`")
    lines.append(
        "- **Instrumentation flags:** `-O0 -g -fprofile-instr-generate -fcoverage-mapping"
        + (" -fcoverage-mcdc`" if summary["mcdc_enabled"] else "`")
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

    lines.append("## MC/DC Decision Breakdown")
    lines.append("")
    lines.append(
        f"Across `{project_name}` there are **{ds['total']}** instrumented multi-condition decisions "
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
        f"**{len(uncov_mcdc)}** decisions have uncovered MC/DC independence pairs "
        f"(**{pt['mcdc']['missed']}** missed conditions)."
    )
    lines.append("")
    if uncov_mcdc:
        lines.append("| Location | Covered / Total | Vector | Decision Expression |")
        lines.append("| :--- | ---: | :---: | :--- |")
        for d in uncov_mcdc:
            vec = "".join("C" if b else "." for b in d["condition_covered"])
            expr = d["expression"].replace("|", "\\|").replace("`", "'")
            if len(expr) > 100:
                expr = expr[:97] + "..."
            lines.append(f"| {_loc(d)} | {d['covered']} / {d['conditions']} | `{vec}` | `{expr}` |")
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


def _extract_ast_templates(
    ast: dict[str, Any],
    *,
    owned_abs: dict[str, str],
) -> tuple[list[dict[str, Any]], set[str]]:
    """Walk a Clang `-Xclang -ast-dump=json` tree and list template function/method bodies in owned files."""
    state: dict[str, Any] = {"file": None, "line": 0}
    seen_files: set[str] = set()
    template_record_ids: set[str] = set()
    found: dict[tuple[str, str, int, int], dict[str, Any]] = {}

    def _update_loc(loc_obj: Any) -> None:
        if not isinstance(loc_obj, dict):
            return
        if "expansionLoc" in loc_obj and isinstance(loc_obj["expansionLoc"], dict):
            loc_obj = loc_obj["expansionLoc"]
        if "file" in loc_obj and isinstance(loc_obj["file"], str):
            state["file"] = loc_obj["file"]
        if "line" in loc_obj and isinstance(loc_obj["line"], int):
            state["line"] = loc_obj["line"]

    def _resolve_owned(raw_file: str | None) -> str | None:
        if not raw_file:
            return None
        if raw_file in owned_abs:
            return owned_abs[raw_file]
        try:
            rp = str(Path(raw_file).resolve())
        except OSError:
            return None
        return owned_abs.get(rp)

    def _walk(node: dict[str, Any], in_template: bool, class_stack: tuple[str, ...]) -> None:
        r = node.get("range") or {}
        _update_loc(r.get("begin"))
        _update_loc(node.get("loc"))
        cur_rel = _resolve_owned(state["file"])
        cur_line = int(state["line"] or 0)
        if cur_rel is not None:
            seen_files.add(cur_rel)

        kind = node.get("kind")
        if kind == "ClassTemplateSpecializationDecl":
            # Do not treat instantiated specializations as primary templates.
            _update_loc(r.get("end"))
            return

        now_tmpl = in_template or kind in (
            "ClassTemplateDecl",
            "FunctionTemplateDecl",
            "ClassTemplatePartialSpecializationDecl",
        )
        new_stack = class_stack
        if kind == "CXXRecordDecl":
            if node.get("name"):
                new_stack = (*class_stack, str(node["name"]))
            if now_tmpl and isinstance(node.get("id"), str):
                template_record_ids.add(node["id"])

        is_out_of_line_tmpl = (
            isinstance(node.get("parentDeclContextId"), str)
            and node["parentDeclContextId"] in template_record_ids
        )
        if (
            cur_rel is not None
            and (now_tmpl or is_out_of_line_tmpl)
            and kind in ("FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "CXXConversionDecl")
            and not node.get("isImplicit")
            and not node.get("isDeleted")
            and not node.get("isDefaulted")
            and not node.get("isConsteval")
            and not node.get("pure")
        ):
            inner = node.get("inner") or []
            body = next((c for c in inner if isinstance(c, dict) and c.get("kind") in ("CompoundStmt", "CXXTryStmt")), None)
            if body is not None:
                br = body.get("range") or {}
                b1 = (br.get("begin") or {}).get("line")
                b2 = (br.get("end") or {}).get("line")
                decl_line = cur_line
                body_start = int(b1) if isinstance(b1, int) else decl_line
                body_end = int(b2) if isinstance(b2, int) else body_start
                # Walk children to keep delta-encoded line/file state accurate, then find true end line if needed
                qual = "::".join((*class_stack, str(node.get("name") or "<anonymous>")))
                key = (cur_rel, qual, body_start, body_end)
                if key not in found:
                    found[key] = {
                        "file": cur_rel,
                        "name": qual,
                        "kind": kind,
                        "decl_line": decl_line,
                        "body_start": body_start,
                        "body_end": body_end,
                    }

        for child in node.get("inner") or []:
            if isinstance(child, dict):
                _walk(child, now_tmpl, new_stack)
        _update_loc(r.get("end"))

    _walk(ast, False, ())
    return sorted(found.values(), key=lambda x: (x["file"], x["decl_line"], x["name"])), seen_files


def _ccdb_entry_to_ast_cmd(entry: dict[str, Any], cxx_bin: str) -> tuple[list[str], Path] | None:
    file_str = entry.get("file")
    dir_str = entry.get("directory")
    if not file_str or not dir_str:
        return None
    if Path(file_str).suffix.lower() not in (".cpp", ".cc", ".cxx"):
        return None
    if "arguments" in entry and isinstance(entry["arguments"], list):
        raw_args = [str(a) for a in entry["arguments"]]
    elif "command" in entry and isinstance(entry["command"], str):
        raw_args = shlex.split(entry["command"])
    else:
        return None
    if not raw_args:
        return None

    filtered: list[str] = [cxx_bin]
    skip_next = False
    for tok in raw_args[1:]:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-o", "-MF", "-MT", "-MQ", "-MJ"):
            skip_next = True
            continue
        if tok in (
            "-c",
            "-MD",
            "-MMD",
            "-MP",
            "-fprofile-instr-generate",
            "-fcoverage-mapping",
            "-fcoverage-mcdc",
        ):
            continue
        if tok.startswith(("-fprofile-instr-generate=", "-fcoverage-")):
            continue
        filtered.append(tok)
    filtered.extend(["-Xclang", "-ast-dump=json", "-fsyntax-only"])
    return filtered, Path(dir_str)


def _collect_template_inventory(
    manifest: Manifest,
    *,
    build_dir: Path,
    cov_dir: Path,
    cxx_bin: str,
) -> None:
    """Use Clang JSON AST over build TUs to inventory all template functions/methods in owned sources (R1)."""
    ccdb_path = build_dir / "compile_commands.json"
    if not ccdb_path.is_file():
        return
    try:
        entries = json.loads(ccdb_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(entries, list) or not entries:
        return

    root_res = manifest.root.resolve()
    owned_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    owned_abs: dict[str, str] = {}
    for p in owned_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    # Determine which owned files appear in coverage.json so we can stop inspecting test TUs early.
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

    owned_tus: list[dict[str, Any]] = []
    other_tus: list[dict[str, Any]] = []
    for e in entries:
        f = e.get("file")
        if not isinstance(f, str):
            continue
        if Path(f).suffix.lower() not in (".cpp", ".cc", ".cxx"):
            continue
        fp = str(Path(f).resolve())
        if fp in owned_abs:
            owned_tus.append(e)
        else:
            other_tus.append(e)

    all_templates: dict[tuple[str, str, int, int], dict[str, Any]] = {}
    seen_owned: set[str] = set()

    def _inspect_entry(e: dict[str, Any]) -> None:
        parsed = _ccdb_entry_to_ast_cmd(e, cxx_bin)
        if parsed is None:
            return
        cmd, cwd = parsed
        res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
        if not res.stdout.strip():
            return
        try:
            ast = json.loads(res.stdout)
        except json.JSONDecodeError:
            return
        tmpls, seen = _extract_ast_templates(ast, owned_abs=owned_abs)
        seen_owned.update(seen)
        for t in tmpls:
            key = (t["file"], t["name"], t["body_start"], t["body_end"])
            all_templates.setdefault(key, t)

    for e in owned_tus:
        _inspect_entry(e)
    for e in other_tus:
        if mapped_owned and mapped_owned.issubset(seen_owned):
            break
        _inspect_entry(e)

    inv_payload = {
        "schema_version": 1,
        "templates": sorted(all_templates.values(), key=lambda x: (x["file"], x["decl_line"], x["name"])),
    }
    (cov_dir / "template_inventory.json").write_text(json.dumps(inv_payload, indent=2) + "\n", encoding="utf-8")


def _run_single_config_build(
    manifest: Manifest,
    entry: CoverageMatrixEntry,
    *,
    build_dir: Path,
    cmake: str,
    ctest: str,
    cc: str,
    cxx: str,
    mcdc: bool,
    no_html: bool,
    extra_cmake_args: list[str],
) -> tuple[Path, str, str]:
    cov_cfg = manifest.coverage
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake executable not found: {cmake!r}")

    cc_bin = shutil.which(cc) or (cc if Path(cc).is_file() else None)
    cxx_bin = shutil.which(cxx) or (cxx if Path(cxx).is_file() else None)
    if manifest.project.has_c and cc_bin is None:
        cc_bin = shutil.which("clang")
    if manifest.project.has_cpp and cxx_bin is None:
        cxx_bin = shutil.which("clang++")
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

    cfg_cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(build_dir),
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ]
    if manifest.project.has_c and cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if manifest.project.has_cpp and cxx_bin:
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
        _run([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target], capture=False)
        cov_dir = build_dir / "coverage"
        if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates and cxx_bin:
            _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=cxx_bin)
        return cov_dir, compiler_ver, llvm_cov_ver

    # `executable_target` or `ctest`: sfwa-qa injects coverage flags and orchestrates llvm-cov directly.
    cfg_cmd.append("-DCMAKE_BUILD_TYPE=Debug")
    if manifest.project.has_c:
        cfg_cmd.append(f"-DCMAKE_C_FLAGS={cov_flags}")
    if manifest.project.has_cpp:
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

    jobs = str(os.cpu_count() or 2)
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
                bdir = (manifest.root / f"build-coverage-{entry.name}").resolve()
            cov_dir, c_ver, lc_ver = _run_single_config_build(
                manifest,
                entry,
                build_dir=bdir,
                cmake=cmake,
                ctest=ctest,
                cc=cc,
                cxx=cxx,
                mcdc=mcdc_requested,
                no_html=no_html,
                extra_cmake_args=extra_cmake_args or [],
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
        "mcdc_enabled": mcdc_effective,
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
                raw_pct = 100.0 * int(m["covered"]) / int(m["count"])
                msg = (
                    f"[{cfg_name}] {metric} coverage {m['covered']}/{m['count']} "
                    f"({raw_pct:.4f}%, missed={m['missed']}) < required {threshold:.2f}%"
                )
                threshold_failures.append(msg)
                print(f"ERROR: {msg}", file=sys.stderr)
                exit_code = 1

    # Emit live coverage_result.json into every coverage output directory for scorecard & release-pack (S3).
    result_payload = {
        "schema_version": 2,
        "project": manifest.project.name,
        "mode": cov_cfg.mode,
        "status": "PASS" if exit_code == 0 else "FAIL",
        "git_commit": eff_git_commit,
        "git_dirty": eff_git_dirty,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "compiler": compiler_ver,
        "llvm_cov": llvm_cov_ver,
        "mcdc_enabled": mcdc_effective,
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
