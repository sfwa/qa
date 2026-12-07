"""MISRA-C (cppcheck --addon=misra), MISRA-C++ (clang-tidy), and structural checks."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import CONFIGS_DIR
from .manifest import Deviation, Manifest, load_deviations, resolve_project_files
from .sync import build_header_filter_regex, render_clang_tidy_config

C_SOURCE_EXTS = frozenset({".c"})
CPP_SOURCE_EXTS = frozenset({".cpp", ".cc", ".cxx"})
HEADER_EXTS = frozenset({".h", ".hpp", ".hh", ".hxx"})

# Concise built-in summaries for common MISRA C:2012 rules when cppcheck --rule-texts is absent.
MISRA_C_RULE_SUMMARIES: dict[str, str] = {
    "misra-c2012-7.2": "Unsigned integer literal >= 0x80000000 must have 'U' suffix (Required)",
    "misra-c2012-8.4": "Compatible declaration shall be visible when object/function with external linkage is defined (Required)",
    "misra-c2012-8.7": "Objects/functions should not have external linkage if only used in one TU (Advisory)",
    "misra-c2012-8.9": "Object should be defined at block scope if only accessed within one function (Advisory)",
    "misra-c2012-9.3": "Arrays shall not be partially initialized (Required)",
    "misra-c2012-10.1": "Operands shall not be of an inappropriate essential type (Required)",
    "misra-c2012-10.3": "Value of an expression shall not be assigned to narrower/different essential type (Required)",
    "misra-c2012-10.4": "Both operands of usual arithmetic conversions shall have same essential type category (Required)",
    "misra-c2012-11.5": "Conversion should not be performed from pointer to void into pointer to object (Advisory)",
    "misra-c2012-12.1": "Precedence of operators within expressions should be made explicit (Advisory)",
    "misra-c2012-12.3": "The comma operator should not be used (Advisory)",
    "misra-c2012-13.3": "Full expression with ++/-- should have no other side effects (Advisory)",
    "misra-c2012-15.5": "A function should have a single point of exit at the end (Advisory)",
    "misra-c2012-15.6": "Body of an iteration/selection statement shall be a compound statement (Required)",
    "misra-c2012-15.7": "All if...else if constructs shall be terminated with an else statement (Required)",
    "misra-c2012-16.4": "Every switch statement shall have a default label (Required)",
    "misra-c2012-17.7": "Value returned by a function having non-void return type shall be used (Required)",
    "misra-c2012-17.8": "A function parameter should not be modified (Advisory)",
    "misra-c2012-18.4": "The +, -, += and -= operators should not be applied to pointer expressions (Advisory)",
}


@dataclass(frozen=True)
class Finding:
    tool: str
    file: str
    line: int
    column: int
    severity: str
    rule: str
    message: str


def _resolve_tool(preferred: str, fallbacks: tuple[str, ...] = ()) -> str | None:
    for candidate in (preferred, *fallbacks):
        if not candidate:
            continue
        found = shutil.which(candidate) or (candidate if Path(candidate).is_file() else None)
        if found:
            return found
    return None


def _normalize_rel(raw_path: str, root: Path) -> str | None:
    p = Path(raw_path)
    if not p.is_absolute():
        p = (root / p).resolve()
    else:
        p = p.resolve()
    try:
        return p.relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def _generate_compile_commands(
    manifest: Manifest,
    *,
    build_dir: Path,
    cmake: str,
    cc: str,
    cxx: str,
) -> Path:
    cmake_bin = _resolve_tool(cmake)
    if cmake_bin is None:
        raise RuntimeError(f"CMake not found: {cmake!r}")
    cc_bin = _resolve_tool(cc, ("clang-20", "clang", "gcc"))
    cxx_bin = _resolve_tool(cxx, ("clang++-20", "clang++", "g++"))
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError(f"C compiler not found: {cc!r}")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError(f"C++ compiler not found: {cxx!r}")

    cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(build_dir),
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ]
    if manifest.project.has_c and cc_bin:
        cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if manifest.project.has_cpp and cxx_bin:
        cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
    cmd.extend(manifest.build_cmake_args)
    cmd.extend(manifest.misra.cmake_args)

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"CMake configure for MISRA failed (exit {res.returncode}):\n{res.stdout}\n{res.stderr}"
        )
    ccdb = build_dir / "compile_commands.json"
    if not ccdb.is_file():
        raise RuntimeError(f"Expected compile_commands.json not created at {ccdb}")
    return ccdb


def _extract_c_flags(entry: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Extract -I/-isystem and -D flags from a compile_commands entry for cppcheck."""
    if "arguments" in entry and isinstance(entry["arguments"], list):
        tokens = [str(x) for x in entry["arguments"]]
    else:
        tokens = shlex.split(str(entry.get("command", "")))
    includes: list[str] = []
    defines: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-I", "-isystem") and i + 1 < len(tokens):
            includes.append(f"-I{tokens[i + 1]}")
            i += 2
            continue
        if tok.startswith("-I") and len(tok) > 2:
            includes.append(tok)
        elif tok.startswith("-isystem") and len(tok) > 8:
            includes.append(f"-I{tok[8:]}")
        elif tok == "-D" and i + 1 < len(tokens):
            defines.append(f"-D{tokens[i + 1]}")
            i += 2
            continue
        elif tok.startswith("-D") and len(tok) > 2:
            defines.append(tok)
        i += 1
    return includes, defines


def run_cppcheck_misra(
    manifest: Manifest,
    *,
    ccdb_entries: list[dict[str, Any]],
    allowed_files: set[str],
    work_dir: Path,
    cppcheck: str = "cppcheck",
    rule_texts: Path | None = None,
) -> list[Finding]:
    if manifest.misra.c_standard == "none":
        return []

    c_entries: list[tuple[str, Path, dict[str, Any]]] = []
    seen_c: set[str] = set()
    for entry in ccdb_entries:
        raw_file = str(entry.get("file", ""))
        rel = _normalize_rel(raw_file, manifest.root)
        if rel is None or rel not in allowed_files or rel in seen_c:
            continue
        p = (manifest.root / rel).resolve()
        if p.suffix.lower() in C_SOURCE_EXTS:
            seen_c.add(rel)
            c_entries.append((rel, p, entry))

    if not c_entries:
        return []

    cppcheck_bin = _resolve_tool(cppcheck)
    if cppcheck_bin is None:
        raise RuntimeError(f"cppcheck executable not found: {cppcheck!r}")

    cc_build_dir = work_dir / "cppcheck-cache"
    if cc_build_dir.exists():
        shutil.rmtree(cc_build_dir)
    cc_build_dir.mkdir(parents=True, exist_ok=True)

    addon_path = CONFIGS_DIR / "cppcheck-misra.json"
    if rule_texts is not None:
        custom_addon = work_dir / "cppcheck-misra-texts.json"
        custom_addon.write_text(
            json.dumps({"script": "misra.py", "args": [f"--rule-texts={rule_texts.resolve()}"]}, indent=2),
            encoding="utf-8",
        )
        addon_path = custom_addon

    c_std = manifest.project.c_std or "c99"
    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, int, str, str]] = set()

    for rel, path, entry in c_entries:
        includes, defines = _extract_c_flags(entry)
        cmd = [
            cppcheck_bin,
            f"--addon={addon_path}",
            f"--std={c_std}",
            "--enable=all",
            "--suppress=missingIncludeSystem",
            "--suppress=unmatchedSuppression",
            f"--cppcheck-build-dir={cc_build_dir}",
            "--template={file}|{line}|{column}|{severity}|{id}|{message}",
            *includes,
            *defines,
            str(path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cppcheck failed on {rel} (exit {res.returncode}):\n{res.stderr}")
        for raw_line in res.stderr.splitlines():
            parts = raw_line.split("|", 5)
            if len(parts) != 6:
                continue
            f_raw, ln_s, col_s, sev, rule_id, msg = parts
            f_rel = _normalize_rel(f_raw, manifest.root)
            if f_rel is None or f_rel not in allowed_files:
                continue
            # Keep all MISRA addon findings plus genuine error/warning diagnostics.
            if not rule_id.startswith("misra-") and sev not in ("error", "warning"):
                continue
            try:
                ln = int(ln_s)
                col = int(col_s)
            except ValueError:
                ln, col = 0, 0
            clean_msg = msg.strip()
            if "use --rule-texts=" in clean_msg and rule_id in MISRA_C_RULE_SUMMARIES:
                clean_msg = MISRA_C_RULE_SUMMARIES[rule_id]
            key = (f_rel, ln, col, rule_id, clean_msg)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            findings.append(
                Finding(
                    tool="cppcheck",
                    file=f_rel,
                    line=ln,
                    column=col,
                    severity=sev,
                    rule=rule_id,
                    message=clean_msg,
                )
            )
    return findings


def run_clang_tidy_misra(
    manifest: Manifest,
    *,
    ccdb_path: Path,
    ccdb_entries: list[dict[str, Any]],
    allowed_files: set[str],
    deviations: tuple[Deviation, ...],
    work_dir: Path,
    clang_tidy: str = "clang-tidy-20",
) -> list[Finding]:
    if manifest.misra.cpp_standard == "none":
        return []

    # Collect C++ TUs owned by the project; if header-only (no owned .cpp files),
    # analyze repo C++ TUs (e.g. unit tests) while filtering diagnostics strictly to `allowed_files`.
    owned_cpp: list[Path] = []
    fallback_cpp: list[Path] = []
    seen_tu: set[Path] = set()
    for entry in ccdb_entries:
        raw_file = str(entry.get("file", ""))
        p = Path(raw_file)
        if not p.is_absolute():
            p = (Path(entry.get("directory", manifest.root)) / p).resolve()
        else:
            p = p.resolve()
        if p.suffix.lower() not in CPP_SOURCE_EXTS or p in seen_tu or not p.is_file():
            continue
        seen_tu.add(p)
        rel = _normalize_rel(str(p), manifest.root)
        if rel is None:
            continue
        if rel in allowed_files:
            owned_cpp.append(p)
        else:
            fallback_cpp.append(p)

    target_tus = owned_cpp if owned_cpp else fallback_cpp
    if not target_tus:
        return []

    tidy_bin = _resolve_tool(clang_tidy, ("clang-tidy-20", "clang-tidy"))
    if tidy_bin is None:
        raise RuntimeError(f"clang-tidy executable not found: {clang_tidy!r}")

    # Materialize central policy config (without WarningsAsErrors so ratchet mode can collect all findings).
    cfg_text = render_clang_tidy_config(manifest, deviations, warnings_as_errors=False)
    cfg_file = work_dir / "clang-tidy-policy.yml"
    cfg_file.write_text(cfg_text, encoding="utf-8")

    header_filter = build_header_filter_regex(manifest)
    diag_re = re.compile(r"^(.+?):(\d+):(\d+):\s+(warning|error):\s+(.+?)\s+\[([^\]]+)\]\s*$")

    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, int, str, str]] = set()

    cmd = [
        tidy_bin,
        "-p",
        str(ccdb_path.parent),
        f"--config-file={cfg_file}",
        f"--header-filter={header_filter}",
        *[str(p) for p in sorted(target_tus)],
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    # clang-tidy exits non-zero only on compiler errors or WarningsAsErrors; parse stdout always.
    for raw_line in res.stdout.splitlines():
        m = diag_re.match(raw_line)
        if not m:
            continue
        f_raw, ln_s, col_s, sev, msg, rule_id = m.groups()
        f_rel = _normalize_rel(f_raw, manifest.root)
        if f_rel is None or f_rel not in allowed_files:
            continue
        # clang-tidy sometimes emits comma-separated alias tags like "a,b"
        primary_rule = rule_id.split(",")[0].strip()
        key = (f_rel, int(ln_s), int(col_s), primary_rule, msg.strip())
        if key in seen_keys:
            continue
        seen_keys.add(key)
        findings.append(
            Finding(
                tool="clang-tidy",
                file=f_rel,
                line=int(ln_s),
                column=int(col_s),
                severity=sev,
                rule=primary_rule,
                message=msg.strip(),
            )
        )
    if res.returncode != 0 and not findings:
        raise RuntimeError(
            f"clang-tidy failed (exit {res.returncode}):\n{res.stdout.strip()}\n{res.stderr.strip()}"
        )
    return findings


def _strip_line_comments_and_strings(line: str) -> str:
    """Remove // comments and string literals for lightweight preprocessor token checks."""
    out: list[str] = []
    i = 0
    in_str: str | None = None
    while i < len(line):
        ch = line[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < len(line):
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
            break
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def run_structural_checks(manifest: Manifest, project_files: list[Path]) -> list[Finding]:
    """Deterministic lexical checks for MISRA C++:2023 rules missed by open-source analyzers."""
    if manifest.misra.cpp_standard == "none":
        return []

    findings: list[Finding] = []
    pragma_once_re = re.compile(r"^\s*#\s*pragma\s+once\b")
    ifndef_re = re.compile(r"^\s*#\s*(ifndef\s+[A-Za-z_][A-Za-z0-9_]*|if\s+!\s*defined\b)")
    func_macro_re = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\(")
    any_define_re = re.compile(r"^\s*#\s*define\s+[A-Za-z_][A-Za-z0-9_]*(\([^)]*\))?(.*)$")

    for path in project_files:
        rel = path.relative_to(manifest.root.resolve()).as_posix()
        suffix = path.suffix.lower()
        # Only apply C++ structural rules to C++ sources and headers (skip pure .c files handled by cppcheck).
        if suffix in C_SOURCE_EXTS:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        raw_lines = text.splitlines()

        if suffix in HEADER_EXTS:
            has_ifndef = False
            pragma_line: int | None = None
            for idx, line in enumerate(raw_lines, start=1):
                if pragma_once_re.match(line):
                    pragma_line = idx
                elif ifndef_re.match(line):
                    has_ifndef = True
            if pragma_line is not None:
                findings.append(
                    Finding(
                        tool="structural",
                        file=rel,
                        line=pragma_line,
                        column=1,
                        severity="warning",
                        rule="misra-cpp2023-19.6.1",
                        message="Use portable #ifndef/#define/#endif include guard instead of #pragma once",
                    )
                )
            elif not has_ifndef:
                findings.append(
                    Finding(
                        tool="structural",
                        file=rel,
                        line=1,
                        column=1,
                        severity="warning",
                        rule="misra-cpp2023-19.2.1",
                        message="Header file lacks an #ifndef/#define/#endif include guard",
                    )
                )

        # Join backslash-continued macro definitions to inspect bodies accurately.
        idx = 0
        while idx < len(raw_lines):
            start_line = idx + 1
            logical = raw_lines[idx]
            while logical.rstrip().endswith("\\") and idx + 1 < len(raw_lines):
                idx += 1
                logical = logical.rstrip()[:-1] + " " + raw_lines[idx]
            idx += 1

            fm = func_macro_re.match(logical)
            if fm:
                findings.append(
                    Finding(
                        tool="structural",
                        file=rel,
                        line=start_line,
                        column=1,
                        severity="warning",
                        rule="misra-cpp2023-19.0.2",
                        message=f"Function-like macro '{fm.group(1)}' shall not be defined (prefer constexpr/inline)",
                    )
                )

            dm = any_define_re.match(logical)
            if dm:
                body = _strip_line_comments_and_strings(dm.group(2))
                if "#" in body:
                    findings.append(
                        Finding(
                            tool="structural",
                            file=rel,
                            line=start_line,
                            column=1,
                            severity="warning",
                            rule="misra-cpp2023-19.3.1",
                            message="Preprocessor '#' or '##' operator should not be used in macro definition",
                        )
                    )

    return findings


def _bucket_counts(findings: list[Finding]) -> dict[str, dict[str, int]]:
    grouped: dict[str, Counter[str]] = {}
    for f in findings:
        grouped.setdefault(f.file, Counter())[f.rule] += 1
    return {
        fname: {rule: grouped[fname][rule] for rule in sorted(grouped[fname])}
        for fname in sorted(grouped)
    }


def build_misra_baseline_payload(
    manifest: Manifest,
    *,
    undeviated: list[Finding],
    deviated_counts: dict[str, int],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "project": manifest.project.name,
        "c_standard": manifest.misra.c_standard,
        "cpp_standard": manifest.misra.cpp_standard,
        "total_undeviated": len(undeviated),
        "deviations_applied": {k: deviated_counts[k] for k in sorted(deviated_counts)},
        "findings": _bucket_counts(undeviated),
    }


def check_misra_baseline(
    undeviated: list[Finding],
    baseline_path: Path,
) -> tuple[bool, list[str], int]:
    """Compare current undeviated per-(file, rule) counts against ratchet baseline.

    Returns (ok, regression_messages, total_improved_count).
    """
    if not baseline_path.is_file():
        return False, [f"MISRA ratchet baseline not found: {baseline_path}"], 0
    base_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    base_findings: dict[str, dict[str, int]] = base_data.get("findings", {})
    cur_findings = _bucket_counts(undeviated)

    regressions: list[str] = []
    improved = 0
    all_files = sorted(set(base_findings) | set(cur_findings))
    for fname in all_files:
        b_rules = base_findings.get(fname, {})
        c_rules = cur_findings.get(fname, {})
        for rule in sorted(set(b_rules) | set(c_rules)):
            b_cnt = int(b_rules.get(rule, 0))
            c_cnt = int(c_rules.get(rule, 0))
            if c_cnt > b_cnt:
                regressions.append(
                    f"{fname}: [{rule}] increased from {b_cnt} -> {c_cnt} (+{c_cnt - b_cnt})"
                )
            elif c_cnt < b_cnt:
                improved += b_cnt - c_cnt
    return len(regressions) == 0, regressions, improved


def run_misra_check(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    cmake: str = "cmake",
    cc: str = "clang-20",
    cxx: str = "clang++-20",
    clang_tidy: str = "clang-tidy-20",
    cppcheck: str = "cppcheck",
    rule_texts: Path | None = None,
    strict_override: bool = False,
    write_baseline: bool = False,
    verbose: bool = False,
) -> int:
    if not manifest.misra.enabled:
        print(f"[MISRA] Disabled in {manifest.path}; skipping.")
        return 0

    project_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    if not project_files:
        raise RuntimeError(f"No project files matched sources={list(manifest.project.sources)}")
    allowed_files = {p.relative_to(manifest.root.resolve()).as_posix() for p in project_files}

    deviations: tuple[Deviation, ...] = ()
    if manifest.misra.deviations:
        dev_path = manifest.root / manifest.misra.deviations
        if dev_path.is_file():
            deviations = load_deviations(dev_path)

    bdir = (build_dir or (manifest.root / "build-misra")).resolve()
    bdir.mkdir(parents=True, exist_ok=True)

    ccdb_path = _generate_compile_commands(manifest, build_dir=bdir, cmake=cmake, cc=cc, cxx=cxx)
    ccdb_entries: list[dict[str, Any]] = json.loads(ccdb_path.read_text(encoding="utf-8"))

    all_findings: list[Finding] = []
    all_findings.extend(
        run_cppcheck_misra(
            manifest,
            ccdb_entries=ccdb_entries,
            allowed_files=allowed_files,
            work_dir=bdir,
            cppcheck=cppcheck,
            rule_texts=rule_texts,
        )
    )
    all_findings.extend(
        run_clang_tidy_misra(
            manifest,
            ccdb_path=ccdb_path,
            ccdb_entries=ccdb_entries,
            allowed_files=allowed_files,
            deviations=deviations,
            work_dir=bdir,
            clang_tidy=clang_tidy,
        )
    )
    all_findings.extend(run_structural_checks(manifest, project_files))
    all_findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule, f.tool))

    # Apply documented deviations and track hit counts for stale-deviation detection.
    dev_hits: dict[str, int] = {d.id: 0 for d in deviations}
    undeviated: list[Finding] = []
    for f in all_findings:
        matched_dev: Deviation | None = None
        for dev in deviations:
            if dev.matches(f.file, f.rule, f.line, f.message):
                matched_dev = dev
                dev_hits[dev.id] += 1
                break
        if matched_dev is None:
            undeviated.append(f)

    stale_devs = [
        d for d in deviations if dev_hits[d.id] == 0 and not d.allow_unused and not d.global_clang_tidy_disable
    ]

    by_tool = Counter(f.tool for f in undeviated)
    deviated_total = len(all_findings) - len(undeviated)
    print(
        f"[MISRA] {manifest.project.name}: {len(all_findings)} total finding(s) | "
        f"{deviated_total} covered by {len(deviations)} deviation(s) | "
        f"{len(undeviated)} undeviated "
        f"(cppcheck={by_tool['cppcheck']}, clang-tidy={by_tool['clang-tidy']}, structural={by_tool['structural']})"
    )

    if verbose and undeviated:
        print("\nUndeviated findings:")
        for f in undeviated:
            print(f"  {f.file}:{f.line}:{f.column} [{f.tool}/{f.rule}] {f.message}")

    if write_baseline:
        if not manifest.misra.baseline:
            raise RuntimeError("Cannot --write-baseline: misra.baseline is not set in .sfwa-qa.toml")
        out_path = manifest.root / manifest.misra.baseline
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = build_misra_baseline_payload(manifest, undeviated=undeviated, deviated_counts=dev_hits)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[MISRA] Wrote ratchet baseline: {manifest.misra.baseline}")

    exit_code = 0
    if manifest.misra.fail_on_stale_deviations and stale_devs:
        print("\nERROR: Stale MISRA deviation(s) matched zero findings:", file=sys.stderr)
        for d in stale_devs:
            print(f"  - {d.id} ({d.rule} on {list(d.files)}): remove or set allow_unused = true", file=sys.stderr)
        exit_code = 1

    effective_mode = "strict" if strict_override else manifest.misra.mode
    if effective_mode == "strict":
        if undeviated:
            print(
                f"\nERROR: MISRA strict mode failed with {len(undeviated)} undeviated finding(s):",
                file=sys.stderr,
            )
            for f in undeviated:
                print(f"  {f.file}:{f.line}:{f.column} [{f.tool}/{f.rule}] {f.message}", file=sys.stderr)
            exit_code = 1
        elif exit_code == 0:
            print("[MISRA] PASS (strict mode: 0 undeviated findings).")
    else:
        assert manifest.misra.baseline is not None
        ok, regressions, improved = check_misra_baseline(undeviated, manifest.root / manifest.misra.baseline)
        if not ok:
            print("\nERROR: MISRA ratchet check failed (new or increased violations):", file=sys.stderr)
            for msg in regressions:
                print(f"  - {msg}", file=sys.stderr)
            regressed_pairs = set()
            for msg in regressions:
                m = re.match(r"^([^:]+): \[([^\]]+)\]", msg)
                if m:
                    regressed_pairs.add((m.group(1), m.group(2)))
            if regressed_pairs:
                print("\nMatching finding details:", file=sys.stderr)
                for f in undeviated:
                    if (f.file, f.rule) in regressed_pairs:
                        print(f"  {f.file}:{f.line}:{f.column} [{f.tool}/{f.rule}] {f.message}", file=sys.stderr)
            exit_code = 1
        elif exit_code == 0:
            note = (
                f" ({improved} fewer finding(s) than baseline — run `sfwa-qa misra --write-baseline` to tighten!)"
                if improved > 0
                else ""
            )
            print(f"[MISRA] PASS (ratchet mode against {manifest.misra.baseline}){note}")

    return exit_code
