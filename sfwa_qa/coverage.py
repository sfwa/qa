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
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .manifest import CoverageMatrixEntry, Manifest, resolve_project_files

COMPILED_SOURCE_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})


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
        cand = Path(command[0])
        if not cand.is_absolute():
            cand = (build_dir / cand).resolve()
        else:
            cand = cand.resolve()
        if cand.is_file() and os.access(cand, os.X_OK) and cand not in seen:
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
        b_totals = base_configs[base_key]["totals"]
        c_totals = cfg["totals"]
        for key in ("regions", "functions", "lines", "branches", "mcdc"):
            bm = b_totals.get(key) or clean_metric(None)
            cm = c_totals.get(key) or clean_metric(None)
            bp = bm["percent"]
            cp = cm["percent"]
            if bp is None and cp is None:
                delta_str = "n/a"
            elif bp is None:
                delta_str = "new"
            elif cp is None:
                ok = False
                delta_str = "MISSING"
            else:
                delta = cp - bp
                delta_str = f"{delta:+.2f}%"
                if cp + 1e-9 < bp:
                    ok = False
                    delta_str += " REGR"
            print(f"{name:18s} | {key:9s} | {_fmt_compact(bm):>18s} | {_fmt_compact(cm):>18s} | {delta_str:>10s}")

    if not single_config_mode:
        for name in base_configs:
            if name not in checked_base_keys:
                ok = False
                print(f"{name:18s} | (missing from current coverage)")
    return ok


def _check_all_sources_mapped(manifest: Manifest, cfg_summary: dict[str, Any]) -> list[str]:
    expected_compiled = [
        p.relative_to(manifest.root.resolve()).as_posix()
        for p in resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
        if p.suffix.lower() in COMPILED_SOURCE_EXTS
    ]
    present = {f["file"] for f in cfg_summary["files"]}
    return [rel for rel in expected_compiled if rel not in present]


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
        return build_dir / "coverage", compiler_ver, llvm_cov_ver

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
        test_cmd = [ctest_bin, "--test-dir", str(build_dir), "--output-on-failure"]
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
    min_line: float | None = None,
    min_branch: float | None = None,
    min_mcdc: float | None = None,
) -> int:
    cov_cfg = manifest.coverage
    if not cov_cfg.enabled:
        print(f"[COV] Disabled in {manifest.path}; skipping.")
        return 0

    mcdc_requested = cov_cfg.mcdc and not no_mcdc
    eff_min_line = min_line if min_line is not None else cov_cfg.min_line
    eff_min_branch = min_branch if min_branch is not None else cov_cfg.min_branch
    eff_min_mcdc = min_mcdc if min_mcdc is not None else cov_cfg.min_mcdc
    if no_check_baseline:
        eff_baseline: Path | None = None
    elif check_baseline is not None:
        eff_baseline = check_baseline
    elif cov_cfg.baseline:
        cand_base = manifest.root / cov_cfg.baseline
        eff_baseline = cand_base if cand_base.is_file() else None
    else:
        eff_baseline = None

    configs_summary: dict[str, Any] = {}
    config_baseline_map: dict[str, str] = {}
    compiler_ver = "unknown"
    llvm_cov_ver = "unknown"
    mcdc_effective = mcdc_requested
    single_config_mode = False

    if from_dir is not None:
        single_config_mode = True
        cov_dir = from_dir.resolve()
        metadata = load_coverage_metadata(cov_dir)
        cache = parse_cmake_cache(cov_dir.parent / "CMakeCache.txt")
        rec_cc = metadata.get("compiler")
        rec_lc = metadata.get("llvm_cov")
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
            metadata = load_coverage_metadata(cov_dir)
            compiler_ver = metadata.get("compiler") or c_ver
            llvm_cov_ver = metadata.get("llvm_cov") or lc_ver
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
    summary = {
        "schema_version": 1,
        "project": manifest.project.name,
        "suite": "unit",
        "mcdc_enabled": mcdc_effective,
        "git_commit": get_git_commit(manifest.root),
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

    if cov_cfg.require_all_sources_mapped:
        for cfg_name, cfg in configs_summary.items():
            missing = _check_all_sources_mapped(manifest, cfg)
            if missing:
                print(
                    f"ERROR: [{cfg_name}] compiled source file(s) missing from coverage mapping: {missing}",
                    file=sys.stderr,
                )
                exit_code = 1

    if eff_baseline is not None:
        if not check_against_baseline(
            summary,
            eff_baseline,
            config_map=config_baseline_map,
            single_config_mode=single_config_mode,
        ):
            print("\nERROR: Coverage regressed below baseline.", file=sys.stderr)
            exit_code = 1

    for cfg_name, cfg in configs_summary.items():
        t = cfg["totals"]
        for metric, threshold in (
            ("lines", eff_min_line),
            ("branches", eff_min_branch),
            ("mcdc", eff_min_mcdc),
        ):
            if threshold is None:
                continue
            pct = t[metric]["percent"]
            if pct is None or pct + 1e-9 < threshold:
                print(
                    f"ERROR: [{cfg_name}] {metric} coverage {pct}% < required {threshold:.2f}%",
                    file=sys.stderr,
                )
                exit_code = 1

    return exit_code
