"""MISRA-C (whole-program cppcheck --addon=misra), C++ clang-tidy safety checks, and structural checks."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import CONFIGS_DIR
from .coverage import get_git_commit, is_git_dirty
from .manifest import (
    Deviation,
    Manifest,
    is_mandatory_misra_rule,
    load_deviations,
    resolve_project_files,
)
from .sync import build_header_filter_regex, render_clang_tidy_config

C_SOURCE_EXTS = frozenset({".c"})
CPP_SOURCE_EXTS = frozenset({".cpp", ".cc", ".cxx"})
HEADER_EXTS = frozenset({".h", ".hpp", ".hh", ".hxx"})

# Official MISRA C:2012 Advisory rules (subset checked by cppcheck misra addon)
# used to classify findings for the MISRA Compliance:2020 summary.
MISRA_C_2012_ADVISORY_RULES: frozenset[str] = frozenset(
    {
        "1.5",
        "2.3",
        "2.4",
        "2.5",
        "2.6",
        "2.7",
        "4.2",
        "5.9",
        "8.7",
        "8.9",
        "8.13",
        "11.4",
        "11.5",
        "12.1",
        "12.3",
        "12.4",
        "13.3",
        "13.4",
        "15.1",
        "15.4",
        "15.5",
        "17.8",
        "18.4",
        "18.5",
        "19.2",
        "20.1",
        "20.5",
        "20.10",
    }
)

# Concise built-in summaries for common MISRA C:2012 rules when cppcheck --rule-texts is absent.
MISRA_C_RULE_SUMMARIES: dict[str, str] = {
    "misra-c2012-7.2": "Unsigned integer literal >= 0x80000000 must have 'U' suffix (Required)",
    "misra-c2012-8.4": "Compatible declaration shall be visible when object/function with external linkage is defined (Required)",
    "misra-c2012-8.6": "An identifier with external linkage shall have exactly one external definition (Required)",
    "misra-c2012-8.7": "Objects/functions should not have external linkage if only used in one TU (Advisory)",
    "misra-c2012-8.9": "Object should be defined at block scope if only accessed within one function (Advisory)",
    "misra-c2012-9.1": "The value of an object with automatic storage duration shall not be read before it has been set (Mandatory)",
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


def classify_misra_c_category(rule_id: str) -> str | None:
    """Classify a MISRA C:2012 rule ID as 'mandatory', 'advisory', or 'required'."""
    norm = rule_id.strip().lower()
    if not norm.startswith("misra-c2012-"):
        return None
    if is_mandatory_misra_rule(norm):
        return "mandatory"
    num = norm[len("misra-c2012-") :]
    if num in MISRA_C_2012_ADVISORY_RULES:
        return "advisory"
    return "required"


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


def _resolve_cppcheck_platform(manifest: Manifest) -> str:
    cfg = manifest.misra.cppcheck_platform.strip()
    if cfg and cfg != "auto":
        return cfg
    if manifest.embedded.enabled:
        return "arm32-wchar_t4"
    return "native"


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
    analyzed_files_out: set[str] | None = None,
) -> list[Finding]:
    """Run whole-program cppcheck MISRA C:2012 analysis across all allowed C TUs (R5, M6)."""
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

    if analyzed_files_out is not None:
        analyzed_files_out.update(seen_c)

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

    # Merge unique include paths and non-conflicting defines across all C TUs so a single
    # whole-program cppcheck invocation checks cross-TU rules (5.x, 8.3, 8.5, 8.6, 8.7).
    merged_includes: list[str] = []
    seen_inc: set[str] = set()
    merged_defines: list[str] = []
    seen_def_names: dict[str, str] = {}
    for _, _, entry in c_entries:
        incs, defs = _extract_c_flags(entry)
        for inc in incs:
            if inc not in seen_inc:
                seen_inc.add(inc)
                merged_includes.append(inc)
        for d in defs:
            dname = d[2:].split("=", 1)[0]
            if dname not in seen_def_names:
                seen_def_names[dname] = d
                merged_defines.append(d)

    c_std = manifest.project.c_std or "c99"
    platform = _resolve_cppcheck_platform(manifest)

    cmd = [
        cppcheck_bin,
        f"--addon={addon_path}",
        f"--std={c_std}",
        f"--platform={platform}",
        "--enable=all",
        "--suppress=missingIncludeSystem",
        "--suppress=unmatchedSuppression",
        f"--cppcheck-build-dir={cc_build_dir}",
        "--template={file}|{line}|{column}|{severity}|{id}|{message}",
        *merged_includes,
        *merged_defines,
        *[str(p) for _, p, _ in sorted(c_entries, key=lambda item: item[0])],
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cppcheck whole-program analysis failed (exit {res.returncode}):\n{res.stderr}")

    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, int, str, str]] = set()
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
    analyzed_files_out: set[str] | None = None,
) -> list[Finding]:
    """Run clang-tidy safety checks across owned C++ TUs; fail on ANY non-zero exit (M6)."""
    if manifest.misra.cpp_standard != "clang-tidy-safety":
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
            if analyzed_files_out is not None:
                analyzed_files_out.add(rel)
        else:
            fallback_cpp.append(p)

    target_tus = owned_cpp if owned_cpp else fallback_cpp
    if not target_tus:
        return []

    if analyzed_files_out is not None and not owned_cpp:
        # Mark fallback TUs analyzed so caller knows header-only C++ analysis actually ran.
        for p in fallback_cpp:
            rel = _normalize_rel(str(p), manifest.root)
            if rel:
                analyzed_files_out.add(rel)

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
    compiler_errors: list[str] = []

    cmd = [
        tidy_bin,
        "-p",
        str(ccdb_path.parent),
        f"--config-file={cfg_file}",
        f"--header-filter={header_filter}",
        *[str(p) for p in sorted(target_tus)],
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    for raw_line in res.stdout.splitlines():
        m = diag_re.match(raw_line)
        if not m:
            continue
        f_raw, ln_s, col_s, sev, msg, rule_id = m.groups()
        primary_rule = rule_id.split(",")[0].strip()
        if sev == "error" or primary_rule == "clang-diagnostic-error":
            compiler_errors.append(raw_line)
        f_rel = _normalize_rel(f_raw, manifest.root)
        if f_rel is None or f_rel not in allowed_files:
            continue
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

    # With warnings_as_errors=False, ANY non-zero exit code indicates a parse/compiler/tool failure (M6).
    if res.returncode != 0 or compiler_errors:
        err_preview = "\n".join(compiler_errors[:10]) if compiler_errors else res.stderr.strip() or res.stdout.strip()
        raise RuntimeError(
            f"clang-tidy failed to complete cleanly (exit {res.returncode}, "
            f"{len(compiler_errors)} compiler error(s)):\n{err_preview}"
        )
    return findings


def _run_external_cpp_checker(
    manifest: Manifest,
    *,
    build_dir: Path,
    ccdb_path: Path,
) -> tuple[bool, int, str]:
    """Execute user-configured external MISRA C++:2023 checker command."""
    raw_cmd = manifest.misra.external_cpp_checker
    if not raw_cmd:
        return False, 1, "external_cpp_checker command not configured"
    subs = {
        "root": str(manifest.root.resolve()),
        "build_dir": str(build_dir.resolve()),
        "compile_commands": str(ccdb_path.resolve()),
    }
    cmd = [tok.format(**subs) for tok in raw_cmd]
    res = subprocess.run(cmd, cwd=str(manifest.root), capture_output=True, text=True)
    output = (res.stdout + "\n" + res.stderr).strip()
    return res.returncode == 0, res.returncode, output


def _strip_comments_preserve_lines(text: str) -> str:
    """Replace C/C++ block/line comments and string/char literal bodies with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("\n" if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if text[i] == quote:
                    out.append(quote)
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _check_header_include_guard(logical_lines: list[tuple[int, str]]) -> bool:
    """Verify exact MISRA C++:2023 19.2.1 include guard shape (#ifndef X / #define X / ... / #endif)."""
    non_empty = [(ln, line.strip()) for ln, line in logical_lines if line.strip()]
    if len(non_empty) < 3:
        return False

    first = non_empty[0][1]
    second = non_empty[1][1]
    last = non_empty[-1][1]

    m_open = re.match(
        r"^#\s*(?:ifndef\s+([A-Za-z_][A-Za-z0-9_]*)|if\s+!\s*defined\s*(?:\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)|([A-Za-z_][A-Za-z0-9_]*)))\s*$",
        first,
    )
    if not m_open:
        return False
    guard_name = m_open.group(1) or m_open.group(2) or m_open.group(3)
    if not guard_name:
        return False

    m_def = re.match(r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s.*)?$", second)
    if not m_def or m_def.group(1) != guard_name:
        return False

    if not re.match(r"^#\s*endif\b", last):
        return False

    # Verify the opening guard stays active all the way until the final non-empty line.
    depth = 1
    open_re = re.compile(r"^#\s*(?:if|ifdef|ifndef)\b")
    close_re = re.compile(r"^#\s*endif\b")
    else_re = re.compile(r"^#\s*(?:else|elif|elifdef|elifndef)\b")
    for idx in range(1, len(non_empty)):
        stmt = non_empty[idx][1]
        if depth == 0:
            # Guard closed before end of file (trailing tokens after #endif)
            return False
        if open_re.match(stmt):
            depth += 1
        elif close_re.match(stmt):
            depth -= 1
            if depth == 0 and idx != len(non_empty) - 1:
                return False
        elif depth == 1 and else_re.match(stmt):
            # Top-level #else/#elif breaks single include-guard shape
            return False
    return depth == 0


def run_structural_checks(manifest: Manifest, project_files: list[Path]) -> list[Finding]:
    """Deterministic lexical checks for C++ preprocessor safety rules (R8)."""
    if manifest.misra.cpp_standard == "none":
        return []

    findings: list[Finding] = []
    pragma_dir_re = re.compile(r"^\s*#\s*pragma\b(.*)$")
    pragma_op_re = re.compile(r"\b_Pragma\s*\(")
    func_macro_re = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\(")
    any_define_re = re.compile(r"^\s*#\s*define\s+[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?(.*)$")

    for path in project_files:
        rel = path.relative_to(manifest.root.resolve()).as_posix()
        suffix = path.suffix.lower()
        # Only apply C++ structural rules to C++ sources and headers (skip pure .c files handled by cppcheck).
        if suffix in C_SOURCE_EXTS:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        stripped_text = _strip_comments_preserve_lines(text)
        raw_lines = stripped_text.splitlines()

        # Join backslash-continued logical lines while keeping starting line numbers.
        logical_lines: list[tuple[int, str]] = []
        idx = 0
        while idx < len(raw_lines):
            start_line = idx + 1
            logical = raw_lines[idx]
            while logical.rstrip().endswith("\\") and idx + 1 < len(raw_lines):
                idx += 1
                logical = logical.rstrip()[:-1] + " " + raw_lines[idx]
            idx += 1
            logical_lines.append((start_line, logical))

        # Check every #pragma directive and _Pragma(...) operator (R8 -> misra-cpp2023-19.6.1).
        for start_line, logical in logical_lines:
            pm = pragma_dir_re.match(logical)
            if pm:
                rest = pm.group(1).strip()
                msg = (
                    "Use portable #ifndef/#define/#endif include guard instead of #pragma once"
                    if rest.startswith("once")
                    else f"The #pragma directive ('#pragma {rest}') shall not be used"
                )
                findings.append(
                    Finding(
                        tool="structural",
                        file=rel,
                        line=start_line,
                        column=1,
                        severity="warning",
                        rule="misra-cpp2023-19.6.1",
                        message=msg,
                    )
                )
            elif pragma_op_re.search(logical):
                findings.append(
                    Finding(
                        tool="structural",
                        file=rel,
                        line=start_line,
                        column=1,
                        severity="warning",
                        rule="misra-cpp2023-19.6.1",
                        message="The _Pragma operator shall not be used",
                    )
                )

        # Verify exact include-guard shape on headers (R8 -> misra-cpp2023-19.2.1).
        if suffix in HEADER_EXTS and not _check_header_include_guard(logical_lines):
            findings.append(
                Finding(
                    tool="structural",
                    file=rel,
                    line=1,
                    column=1,
                    severity="warning",
                    rule="misra-cpp2023-19.2.1",
                    message=(
                        "Header file lacks a valid #ifndef GUARD / #define GUARD / #endif include guard "
                        "enclosing the entire file"
                    ),
                )
            )

        for start_line, logical in logical_lines:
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
                body = dm.group(1)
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


def _finding_fingerprints(root: Path, findings: list[Finding]) -> dict[str, dict[str, dict[str, int]]]:
    """Compute line-content fingerprints per (file, rule) so swap-ins of new findings are caught (M5)."""
    file_cache: dict[str, list[str]] = {}
    grouped: dict[str, dict[str, Counter[str]]] = {}
    for f in findings:
        lines = file_cache.get(f.file)
        if lines is None:
            full = root / f.file
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines() if full.is_file() else []
            file_cache[f.file] = lines
        src_line = lines[f.line - 1] if 1 <= f.line <= len(lines) else ""
        norm_line = re.sub(r"\s+", " ", src_line).strip()
        fp = hashlib.sha256(f"{f.rule}|{norm_line}".encode("utf-8")).hexdigest()[:16]
        grouped.setdefault(f.file, {}).setdefault(f.rule, Counter())[fp] += 1
    return {
        fname: {
            rule: {fp: cnt for fp, cnt in sorted(counter.items())}
            for rule, counter in sorted(rules.items())
        }
        for fname, rules in sorted(grouped.items())
    }


def build_misra_baseline_payload(
    manifest: Manifest,
    *,
    undeviated: list[Finding],
    deviated_counts: dict[str, int],
) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "project": manifest.project.name,
        "c_standard": manifest.misra.c_standard,
        "cpp_standard": manifest.misra.cpp_standard,
        "total_undeviated": len(undeviated),
        "deviations_applied": {k: deviated_counts[k] for k in sorted(deviated_counts)},
        "findings": _bucket_counts(undeviated),
        "fingerprints": _finding_fingerprints(manifest.root, undeviated),
    }


def check_misra_baseline(
    undeviated: list[Finding],
    baseline_path: Path,
    *,
    root: Path | None = None,
) -> tuple[bool, list[str], int]:
    """Compare current undeviated findings against ratchet baseline (counts + content fingerprints, M5).

    Returns (ok, regression_messages, total_improved_count).
    """
    if not baseline_path.is_file():
        return False, [f"MISRA ratchet baseline not found: {baseline_path}"], 0
    base_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    base_findings: dict[str, dict[str, int]] = base_data.get("findings", {})
    base_fps: dict[str, dict[str, dict[str, int]]] = base_data.get("fingerprints", {})
    cur_findings = _bucket_counts(undeviated)
    cur_fps = _finding_fingerprints(root, undeviated) if (root is not None and base_fps) else {}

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
            else:
                if c_cnt < b_cnt:
                    improved += b_cnt - c_cnt
                # Also detect swap-ins (fixed old line, introduced new violation on different line) via fingerprints.
                if base_fps and fname in cur_fps and rule in cur_fps[fname]:
                    b_fp_map = base_fps.get(fname, {}).get(rule, {})
                    c_fp_map = cur_fps[fname][rule]
                    new_fp_hits = sum(
                        max(0, int(cnt) - int(b_fp_map.get(fp, 0)))
                        for fp, cnt in c_fp_map.items()
                    )
                    if new_fp_hits > 0:
                        regressions.append(
                            f"{fname}: [{rule}] introduced {new_fp_hits} new violation location(s) "
                            f"not present in baseline (even though total count is {c_cnt} <= {b_cnt})"
                        )
    return len(regressions) == 0, regressions, improved


def _build_compliance_summary(
    manifest: Manifest,
    *,
    all_findings: list[Finding],
    undeviated: list[Finding],
) -> dict[str, Any]:
    def _tally(items: list[Finding]) -> dict[str, int]:
        counts = {
            "misra_c_mandatory": 0,
            "misra_c_required": 0,
            "misra_c_advisory": 0,
            "clang_tidy_safety": 0,
            "structural_cpp": 0,
            "other": 0,
        }
        for f in items:
            cat = classify_misra_c_category(f.rule)
            if cat == "mandatory":
                counts["misra_c_mandatory"] += 1
            elif cat == "required":
                counts["misra_c_required"] += 1
            elif cat == "advisory":
                counts["misra_c_advisory"] += 1
            elif f.tool == "clang-tidy":
                counts["clang_tidy_safety"] += 1
            elif f.tool == "structural":
                counts["structural_cpp"] += 1
            else:
                counts["other"] += 1
        return counts

    return {
        "standard_c": manifest.misra.c_standard,
        "standard_cpp": manifest.misra.cpp_standard,
        "cpp_full_misra_claim": manifest.misra.cpp_standard == "external-cpp2023",
        "total": _tally(all_findings),
        "undeviated": _tally(undeviated),
    }


def _render_misra_md(report: dict[str, Any]) -> str:
    cs = report["compliance_summary"]
    und = cs["undeviated"]
    lines = [
        f"# {report['project']} — Static Analysis / MISRA Report",
        "",
        f"- **Status:** **{report['status']}**",
        f"- **Mode:** `{report['mode']}`",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}` (dirty: `{report.get('git_dirty')}`)",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **C standard:** `{report['c_standard']}` (cppcheck platform: `{report['cppcheck_platform']}`)",
        f"- **C++ profile:** `{report['cpp_standard']}`",
        "",
        "## Analyzer Completion",
        "",
        "| Analyzer | Enabled | Completed | Return Code | Files Analyzed | Findings |",
        "| :--- | :---: | :---: | ---: | ---: | ---: |",
    ]
    for name, info in report["analyzers"].items():
        lines.append(
            f"| `{name}` | {'yes' if info['enabled'] else 'no'} | "
            f"{'yes' if info['completed'] else 'NO'} | {info['returncode']} | "
            f"{info['files_analyzed']} | {info['findings_count']} |"
        )
    lines.extend(
        [
            "",
            "## MISRA Compliance:2020 & Safety Summary (Undeviated)",
            "",
            "| Category | Undeviated Count |",
            "| :--- | ---: |",
            f"| MISRA C:2012 Mandatory (non-deviable) | {und['misra_c_mandatory']} |",
            f"| MISRA C:2012 Required | {und['misra_c_required']} |",
            f"| MISRA C:2012 Advisory | {und['misra_c_advisory']} |",
            f"| clang-tidy-safety (C++ proxy checks — NOT full MISRA C++:2023) | {und['clang_tidy_safety']} |",
            f"| C++ Preprocessor Structural Rules (19.0.2 / 19.2.1 / 19.3.1 / 19.6.1) | {und['structural_cpp']} |",
            f"| Other diagnostics | {und['other']} |",
            "",
        ]
    )
    if report["mapped_sources_missing"]:
        lines.append("## Unanalyzed Project Sources (M4 Violations)")
        lines.append("")
        for rel in report["mapped_sources_missing"]:
            lines.append(f"- `{rel}`")
        lines.append("")
    if report["deviations_applied"]:
        lines.extend(
            [
                "## Deviations Register",
                "",
                "| ID | Rule | Approved By | Hits | Files |",
                "| :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for d in report["deviations_applied"]:
            lines.append(
                f"| `{d['id']}` | `{d['rule']}` | {d['approved_by']} | {d['hits']} | "
                f"{', '.join(f'`{f}`' for f in d['files'])} |"
            )
        lines.append("")
    if report["errors"]:
        lines.append("## Gate Errors")
        lines.append("")
        for err in report["errors"]:
            lines.append(f"- {err}")
        lines.append("")
    return "\n".join(lines)


def run_misra_check(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    out_dir: Path | None = None,
    cmake: str = "cmake",
    cc: str = "clang-20",
    cxx: str = "clang++-20",
    clang_tidy: str = "clang-tidy-20",
    cppcheck: str = "cppcheck",
    rule_texts: Path | None = None,
    strict_override: bool = False,
    write_baseline: bool = False,
    fail_on_loose_baseline: bool = False,
    verbose: bool = False,
) -> int:
    if not manifest.misra.enabled:
        print(f"[MISRA] Disabled in {manifest.path}; skipping.")
        return 0

    project_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    if not project_files:
        raise RuntimeError(f"No project files matched sources={list(manifest.project.sources)}")
    root_res = manifest.root.resolve()
    allowed_files = {p.relative_to(root_res).as_posix() for p in project_files}

    deviations: tuple[Deviation, ...] = ()
    if manifest.misra.deviations:
        dev_path = manifest.root / manifest.misra.deviations
        if dev_path.is_file():
            deviations = load_deviations(dev_path)

    bdir = (build_dir or (manifest.root / "build-misra")).resolve()
    bdir.mkdir(parents=True, exist_ok=True)
    odir = (out_dir or (bdir / "misra")).resolve()
    odir.mkdir(parents=True, exist_ok=True)

    ccdb_path = _generate_compile_commands(manifest, build_dir=bdir, cmake=cmake, cc=cc, cxx=cxx)
    ccdb_entries: list[dict[str, Any]] = json.loads(ccdb_path.read_text(encoding="utf-8"))

    resolved_platform = _resolve_cppcheck_platform(manifest)
    analyzers: dict[str, dict[str, Any]] = {
        "cppcheck": {
            "enabled": manifest.misra.c_standard != "none",
            "completed": False,
            "returncode": 0,
            "files_analyzed": 0,
            "findings_count": 0,
        },
        "clang_tidy": {
            "enabled": manifest.misra.cpp_standard == "clang-tidy-safety",
            "completed": False,
            "returncode": 0,
            "files_analyzed": 0,
            "findings_count": 0,
        },
        "structural": {
            "enabled": manifest.misra.cpp_standard != "none",
            "completed": False,
            "returncode": 0,
            "files_analyzed": 0,
            "findings_count": 0,
        },
        "external_cpp": {
            "enabled": manifest.misra.cpp_standard == "external-cpp2023",
            "completed": False,
            "returncode": 0,
            "files_analyzed": 0,
            "findings_count": 0,
        },
    }

    all_findings: list[Finding] = []
    errors: list[str] = []
    c_analyzed: set[str] = set()
    cpp_analyzed: set[str] = set()

    if analyzers["cppcheck"]["enabled"]:
        try:
            cc_findings = run_cppcheck_misra(
                manifest,
                ccdb_entries=ccdb_entries,
                allowed_files=allowed_files,
                work_dir=bdir,
                cppcheck=cppcheck,
                rule_texts=rule_texts,
                analyzed_files_out=c_analyzed,
            )
            all_findings.extend(cc_findings)
            analyzers["cppcheck"]["completed"] = True
            analyzers["cppcheck"]["files_analyzed"] = len(c_analyzed)
            analyzers["cppcheck"]["findings_count"] = len(cc_findings)
        except RuntimeError as exc:
            analyzers["cppcheck"]["completed"] = False
            analyzers["cppcheck"]["returncode"] = 1
            errors.append(str(exc))

    if analyzers["clang_tidy"]["enabled"]:
        try:
            ct_findings = run_clang_tidy_misra(
                manifest,
                ccdb_path=ccdb_path,
                ccdb_entries=ccdb_entries,
                allowed_files=allowed_files,
                deviations=deviations,
                work_dir=bdir,
                clang_tidy=clang_tidy,
                analyzed_files_out=cpp_analyzed,
            )
            all_findings.extend(ct_findings)
            analyzers["clang_tidy"]["completed"] = True
            analyzers["clang_tidy"]["files_analyzed"] = len(cpp_analyzed)
            analyzers["clang_tidy"]["findings_count"] = len(ct_findings)
        except RuntimeError as exc:
            analyzers["clang_tidy"]["completed"] = False
            analyzers["clang_tidy"]["returncode"] = 1
            errors.append(str(exc))

    if analyzers["external_cpp"]["enabled"]:
        ext_ok, ext_rc, ext_out = _run_external_cpp_checker(manifest, build_dir=bdir, ccdb_path=ccdb_path)
        analyzers["external_cpp"]["completed"] = ext_ok
        analyzers["external_cpp"]["returncode"] = ext_rc
        if not ext_ok:
            errors.append(f"External MISRA C++:2023 checker failed (exit {ext_rc}): {ext_out}")

    if analyzers["structural"]["enabled"]:
        st_findings = run_structural_checks(manifest, project_files)
        all_findings.extend(st_findings)
        analyzers["structural"]["completed"] = True
        analyzers["structural"]["files_analyzed"] = sum(
            1 for p in project_files if p.suffix.lower() not in C_SOURCE_EXTS
        )
        analyzers["structural"]["findings_count"] = len(st_findings)

    all_findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule, f.tool))

    # Mapped-sources completeness check (M4).
    mapped_missing: list[str] = []
    if manifest.misra.require_all_sources_analyzed:
        if manifest.misra.c_standard != "none":
            expected_c = sorted(rel for rel in allowed_files if Path(rel).suffix.lower() in C_SOURCE_EXTS)
            for rel in expected_c:
                if rel not in c_analyzed:
                    mapped_missing.append(rel)
        if manifest.misra.cpp_standard == "clang-tidy-safety":
            expected_cpp = sorted(rel for rel in allowed_files if Path(rel).suffix.lower() in CPP_SOURCE_EXTS)
            for rel in expected_cpp:
                if rel not in cpp_analyzed:
                    mapped_missing.append(rel)
            if not expected_cpp and any(Path(rel).suffix.lower() in HEADER_EXTS for rel in allowed_files):
                if not cpp_analyzed:
                    mapped_missing.append("<no C++ translation unit in compile_commands.json to analyze headers>")
    if mapped_missing:
        errors.append(f"Project source file(s) missing from MISRA analysis (compile_commands.json): {mapped_missing}")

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

    stale_devs = [d for d in deviations if dev_hits[d.id] == 0 and not d.allow_unused]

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

    exit_code = 1 if errors else 0
    if errors:
        for err in errors:
            print(f"\nERROR: {err}", file=sys.stderr)

    if write_baseline and not errors:
        if not manifest.misra.baseline:
            raise RuntimeError("Cannot --write-baseline: misra.baseline is not set in .sfwa-qa.toml")
        out_path = manifest.root / manifest.misra.baseline
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = build_misra_baseline_payload(manifest, undeviated=undeviated, deviated_counts=dev_hits)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[MISRA] Wrote ratchet baseline: {manifest.misra.baseline}")

    if manifest.misra.fail_on_stale_deviations and stale_devs:
        msg = f"Stale MISRA deviation(s) matched zero findings: {[d.id for d in stale_devs]}"
        errors.append(msg)
        print("\nERROR: Stale MISRA deviation(s) matched zero findings:", file=sys.stderr)
        for d in stale_devs:
            print(f"  - {d.id} ({d.rule} on {list(d.files)}): remove or set allow_unused = true", file=sys.stderr)
        exit_code = 1

    effective_mode = "strict" if strict_override else manifest.misra.mode
    if effective_mode == "strict":
        if undeviated:
            errors.append(f"MISRA strict mode failed with {len(undeviated)} undeviated finding(s)")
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
        ok, regressions, improved = check_misra_baseline(
            undeviated, manifest.root / manifest.misra.baseline, root=manifest.root
        )
        if not ok:
            errors.extend(regressions)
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
        elif improved > 0 and (fail_on_loose_baseline or manifest.misra.fail_on_loose_baseline):
            msg = (
                f"MISRA ratchet baseline is loose by {improved} fixed finding(s); "
                "run `sfwa-qa misra --write-baseline` to tighten"
            )
            errors.append(msg)
            print(f"\nERROR: {msg}", file=sys.stderr)
            exit_code = 1
        elif exit_code == 0:
            note = (
                f" ({improved} fewer finding(s) than baseline — run `sfwa-qa misra --write-baseline` to tighten!)"
                if improved > 0
                else ""
            )
            print(f"[MISRA] PASS (ratchet mode against {manifest.misra.baseline}){note}")

    # Emit live machine-readable MISRA evidence report for scorecard & release-pack (S2, M1, M2).
    report = {
        "schema_version": 2,
        "project": manifest.project.name,
        "git_commit": get_git_commit(manifest.root),
        "git_dirty": is_git_dirty(manifest.root),
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "PASS" if exit_code == 0 else "FAIL",
        "mode": effective_mode,
        "c_standard": manifest.misra.c_standard,
        "cpp_standard": manifest.misra.cpp_standard,
        "cppcheck_platform": resolved_platform,
        "analyzers": analyzers,
        "mapped_sources_missing": mapped_missing,
        "total_findings": len(all_findings),
        "deviated_count": deviated_total,
        "undeviated_count": len(undeviated),
        "stale_deviations": [d.id for d in stale_devs],
        "deviations_applied": [
            {
                "id": d.id,
                "rule": d.rule,
                "files": list(d.files),
                "approved_by": d.approved_by,
                "hits": dev_hits[d.id],
            }
            for d in deviations
        ],
        "compliance_summary": _build_compliance_summary(
            manifest, all_findings=all_findings, undeviated=undeviated
        ),
        "errors": errors,
        "findings": [
            {
                "tool": f.tool,
                "file": f.file,
                "line": f.line,
                "column": f.column,
                "severity": f.severity,
                "rule": f.rule,
                "message": f.message,
            }
            for f in undeviated
        ],
    }
    (odir / "misra.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "misra.md").write_text(_render_misra_md(report), encoding="utf-8")

    return exit_code
