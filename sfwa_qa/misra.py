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
from urllib.parse import unquote

from . import CONFIGS_DIR
from .coverage import get_git_commit, is_git_dirty
from .evidence import evaluate, stamp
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
    if cc_bin:
        cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if cxx_bin:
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


_CPPCHECK_CROSS_TU_RULES: frozenset[str] = frozenset(
    {
        "misra-c2012-5.1",
        "misra-c2012-5.2",
        "misra-c2012-5.3",
        "misra-c2012-5.4",
        "misra-c2012-5.5",
        "misra-c2012-5.6",
        "misra-c2012-5.7",
        "misra-c2012-5.8",
        "misra-c2012-5.9",
        "misra-c2012-8.3",
        "misra-c2012-8.5",
        "misra-c2012-8.6",
        "misra-c2012-8.7",
    }
)


def _extract_tu_flags(entry: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Extract -I/-isystem (resolved against entry directory) and -D flags from a compile_commands entry."""
    if "arguments" in entry and isinstance(entry["arguments"], list):
        tokens = [str(x) for x in entry["arguments"]]
    else:
        tokens = shlex.split(str(entry.get("command", "")))
    work_dir = Path(str(entry.get("directory") or "."))

    def _abs_inc(raw: str) -> str:
        p = Path(raw)
        return str(p if p.is_absolute() else (work_dir / p).resolve())

    includes: list[str] = []
    defines: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-I", "-isystem") and i + 1 < len(tokens):
            includes.append(f"-I{_abs_inc(tokens[i + 1])}")
            i += 2
            continue
        if tok.startswith("-I") and len(tok) > 2:
            includes.append(f"-I{_abs_inc(tok[2:])}")
        elif tok.startswith("-isystem") and len(tok) > 8:
            includes.append(f"-I{_abs_inc(tok[8:])}")
        elif tok == "-D" and i + 1 < len(tokens):
            defines.append(f"-D{tokens[i + 1]}")
            i += 2
            continue
        elif tok.startswith("-D") and len(tok) > 2:
            defines.append(tok)
        i += 1
    return includes, defines


def _common_defines(entries: list[dict[str, Any]]) -> list[str]:
    """Return ONLY -D flags that appear identically in EVERY compile_commands entry (N5)."""
    if not entries:
        return []
    per_entry_sets: list[set[str]] = []
    ordered_first: list[str] = []
    for idx, entry in enumerate(entries):
        _, defs = _extract_tu_flags(entry)
        per_entry_sets.append(set(defs))
        if idx == 0:
            ordered_first = list(dict.fromkeys(defs))
    common = set.intersection(*per_entry_sets) if per_entry_sets else set()
    return [d for d in ordered_first if d in common]


def _collect_included_owned_headers(
    entries: list[dict[str, Any]],
    *,
    root: Path,
    allowed_files: set[str],
) -> set[str]:
    """Query the compiler with `-M` on each TU to list every owned header actually included (N6)."""
    included: set[str] = set()
    for entry in entries:
        if "arguments" in entry and isinstance(entry["arguments"], list):
            tokens = [str(x) for x in entry["arguments"]]
        else:
            tokens = shlex.split(str(entry.get("command", "")))
        if not tokens:
            continue
        cwd = str(entry.get("directory") or root)
        cmd: list[str] = [tokens[0]]
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-o", "-MF", "-MT", "-MQ", "-MJ"):
                i += 2
                continue
            if tok in ("-c", "-MD", "-MMD", "-MP", "-M", "-MM", "-MG"):
                i += 1
                continue
            cmd.append(tok)
            i += 1
        cmd.extend(["-M", "-MG"])
        try:
            res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        except OSError:
            continue
        if res.returncode != 0 or not res.stdout:
            continue
        joined = res.stdout.replace("\\\n", " ")
        body = joined.split(":", 1)[1] if ":" in joined else joined
        for dep in shlex.split(body):
            p = Path(dep)
            if not p.is_absolute():
                p = (Path(cwd) / p).resolve()
            rel = _normalize_rel(str(p), root)
            if rel is not None and rel in allowed_files:
                included.add(rel)
    return included


def _parse_cppcheck_output(
    stderr_text: str,
    *,
    root: Path,
    allowed_files: set[str],
    only_rules: frozenset[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for raw_line in stderr_text.splitlines():
        parts = raw_line.split("|", 5)
        if len(parts) != 6:
            continue
        f_raw, ln_s, col_s, sev, rule_id, msg = parts
        f_rel = _normalize_rel(f_raw, root)
        if f_rel is None or f_rel not in allowed_files:
            continue
        if only_rules is not None:
            if rule_id not in only_rules:
                continue
        elif not rule_id.startswith("misra-") and sev not in ("error", "warning"):
            continue
        try:
            ln = int(ln_s)
            col = int(col_s)
        except ValueError:
            ln, col = 0, 0
        clean_msg = msg.strip()
        if "use --rule-texts=" in clean_msg and rule_id in MISRA_C_RULE_SUMMARIES:
            clean_msg = MISRA_C_RULE_SUMMARIES[rule_id]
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


def _classify_project_headers(
    manifest: Manifest,
    *,
    ccdb_entries: list[dict[str, Any]],
    allowed_files: set[str],
) -> tuple[set[str], set[str], list[str], list[str], set[str], set[str]]:
    """Classify every owned header by which language's TUs include it (N6, N24).

    Returns:
      - c_included: owned headers included by at least one C TU
      - cpp_included: owned headers included by at least one C++ TU
      - unincluded_c: unincluded owned headers to probe as C
      - unincluded_cpp: unincluded owned headers to probe as C++
      - expected_c_headers: owned headers expected to be covered by the C analyzer
      - expected_cpp_headers: owned headers expected to be covered by the C++ analyzer
    """
    c_owned_tus: list[dict[str, Any]] = []
    c_fallback_tus: list[dict[str, Any]] = []
    cpp_owned_tus: list[dict[str, Any]] = []
    cpp_fallback_tus: list[dict[str, Any]] = []
    # The same path can have different -D/-I settings in different targets.
    # Examine all commands when computing dependency closure.
    for entry in ccdb_entries:
        raw_file = str(entry.get("file", ""))
        p = Path(raw_file)
        p = p.resolve() if p.is_absolute() else (Path(entry.get("directory", manifest.root)) / p).resolve()
        if not p.is_file():
            continue
        rel = _normalize_rel(str(p), manifest.root)
        if rel is None:
            continue
        suf = p.suffix.lower()
        if suf in C_SOURCE_EXTS:
            (c_owned_tus if rel in allowed_files else c_fallback_tus).append(entry)
        elif suf in CPP_SOURCE_EXTS:
            (cpp_owned_tus if rel in allowed_files else cpp_fallback_tus).append(entry)

    c_dep_entries = c_owned_tus if c_owned_tus else c_fallback_tus
    cpp_dep_entries = cpp_owned_tus if cpp_owned_tus else cpp_fallback_tus

    c_included = _collect_included_owned_headers(c_dep_entries, root=manifest.root, allowed_files=allowed_files)
    cpp_included = _collect_included_owned_headers(cpp_dep_entries, root=manifest.root, allowed_files=allowed_files)

    owned_headers = sorted(rel for rel in allowed_files if Path(rel).suffix.lower() in HEADER_EXTS)
    unincluded_c: list[str] = []
    unincluded_cpp: list[str] = []
    expected_c_headers: set[str] = set()
    expected_cpp_headers: set[str] = set()

    h_policy = manifest.misra.unincluded_h_language
    for rel in owned_headers:
        suf = Path(rel).suffix.lower()
        in_c = rel in c_included
        in_cpp = rel in cpp_included
        if in_c or in_cpp:
            if in_c:
                expected_c_headers.add(rel)
            if in_cpp:
                expected_cpp_headers.add(rel)
            # In a C-only library (cpp_standard == "none") tested from C++, a `.h` header
            # included only by C++ tests would otherwise bypass all MISRA checks (N43).
            if (
                suf == ".h"
                and in_cpp
                and not in_c
                and manifest.misra.cpp_standard == "none"
                and manifest.misra.c_standard != "none"
                and h_policy != "cpp"
            ):
                unincluded_c.append(rel)
                expected_c_headers.add(rel)
            elif (
                suf == ".h"
                and in_c
                and not in_cpp
                and manifest.misra.c_standard == "none"
                and manifest.misra.cpp_standard != "none"
                and h_policy != "c"
            ):
                unincluded_cpp.append(rel)
                expected_cpp_headers.add(rel)
            continue
        # Truly unincluded header: classify by extension (and manifest setting for `.h`).
        if suf in (".hpp", ".hh", ".hxx"):
            unincluded_cpp.append(rel)
            expected_cpp_headers.add(rel)
        else:  # `.h`
            probe_as_cpp = (h_policy == "cpp") or (h_policy == "auto" and manifest.misra.c_standard == "none")
            if probe_as_cpp:
                unincluded_cpp.append(rel)
                expected_cpp_headers.add(rel)
            else:
                unincluded_c.append(rel)
                expected_c_headers.add(rel)

    return c_included, cpp_included, unincluded_c, unincluded_cpp, expected_c_headers, expected_cpp_headers


def run_cppcheck_misra(
    manifest: Manifest,
    *,
    ccdb_entries: list[dict[str, Any]],
    allowed_files: set[str],
    work_dir: Path,
    cppcheck: str = "cppcheck",
    rule_texts: Path | None = None,
    analyzed_files_out: set[str] | None = None,
    included_headers_override: set[str] | None = None,
    unincluded_headers_override: list[str] | None = None,
) -> list[Finding]:
    """Run two-pass cppcheck MISRA C:2012 analysis: Pass 1 `--project` keeps per-TU flags (N5),
    Pass 2 file-list with common-only defines checks cross-TU rules 5.x/8.3/8.5/8.6/8.7 (R5, N5),
    plus synthetic probes for any unincluded owned C `.h` headers (N6, N24).
    """
    if manifest.misra.c_standard != "c2012":
        return []

    owned_c: list[tuple[str, Path, dict[str, Any]]] = []
    fallback_c: list[tuple[str, Path, dict[str, Any]]] = []
    seen_owned_c: set[str] = set()
    for entry in ccdb_entries:
        raw_file = str(entry.get("file", ""))
        p = Path(raw_file)
        p = p.resolve() if p.is_absolute() else (Path(entry.get("directory", manifest.root)) / p).resolve()
        if p.suffix.lower() not in C_SOURCE_EXTS or not p.is_file():
            continue
        rel = _normalize_rel(str(p), manifest.root)
        if rel is None:
            continue
        if rel in allowed_files:
            seen_owned_c.add(rel)
            owned_c.append((rel, p, entry))
        else:
            fallback_c.append((rel, p, entry))

    # For header-only C libraries (no owned .c TUs), analyze repo C TUs (e.g. unit tests) in Pass 1
    # while filtering findings strictly to `allowed_files`, matching `run_clang_tidy_misra` (N37).
    target_c = owned_c if owned_c else fallback_c
    target_raw_entries = [e for _, _, e in target_c]

    # Detect owned C `.h` headers not included by any analyzed C TU and generate probe `.c` TUs (N6, N24, N37, N43).
    if included_headers_override is not None:
        included_headers = set(included_headers_override)
    else:
        included_headers = _collect_included_owned_headers(
            target_raw_entries, root=manifest.root, allowed_files=allowed_files
        )

    if unincluded_headers_override is not None:
        unincluded_c_headers = list(unincluded_headers_override)
    else:
        owned_c_headers = sorted(rel for rel in allowed_files if Path(rel).suffix.lower() == ".h")
        unincluded_c_headers = [rel for rel in owned_c_headers if rel not in included_headers]

    # Defense-in-depth invariant (N37): never mark a header as included/analyzed if no C TU will run on it.
    if not target_c and included_headers:
        for rel_h in sorted(included_headers):
            if rel_h not in unincluded_c_headers:
                unincluded_c_headers.append(rel_h)
        included_headers.clear()

    if not target_c and not unincluded_c_headers:
        return []

    cppcheck_bin = _resolve_tool(cppcheck)
    if cppcheck_bin is None:
        raise RuntimeError(f"cppcheck executable not found: {cppcheck!r}")

    addon_path = CONFIGS_DIR / "cppcheck-misra.json"
    if rule_texts is not None:
        custom_addon = work_dir / "cppcheck-misra-texts.json"
        custom_addon.write_text(
            json.dumps({"script": "misra.py", "args": [f"--rule-texts={rule_texts.resolve()}"]}, indent=2),
            encoding="utf-8",
        )
        addon_path = custom_addon

    # Collect unique include paths across C TUs and ONLY common defines (never leaking per-TU -D flags, N5).
    merged_includes: list[str] = []
    seen_inc: set[str] = set()
    for _, _, entry in target_c:
        incs, _ = _extract_tu_flags(entry)
        for inc in incs:
            if inc not in seen_inc:
                seen_inc.add(inc)
                merged_includes.append(inc)
    extra_inc_dirs: list[Path] = [manifest.root / "include", manifest.root]
    for rel_h in unincluded_c_headers:
        extra_inc_dirs.append((manifest.root / rel_h).parent)
    for extra_inc in extra_inc_dirs:
        if extra_inc.is_dir():
            flag = f"-I{extra_inc.resolve()}"
            if flag not in seen_inc:
                seen_inc.add(flag)
                merged_includes.append(flag)
    common_defs = _common_defines(target_raw_entries)

    c_std = manifest.project.c_std or "c99"
    platform = _resolve_cppcheck_platform(manifest)

    # Pass 1: filtered compile_commands.json preserving each C TU's exact -D and -I flags (+ unincluded .h probes).
    project_ccdb_entries: list[dict[str, Any]] = [e for _, _, e in sorted(target_c, key=lambda item: item[0])]
    if unincluded_c_headers:
        probe_dir = work_dir / "hdr_probes_c"
        if probe_dir.exists():
            shutil.rmtree(probe_dir)
        probe_dir.mkdir(parents=True, exist_ok=True)
        for idx, rel_h in enumerate(unincluded_c_headers):
            hdr_abs = (manifest.root / rel_h).resolve()
            probe_src = probe_dir / f"probe_{idx}_{hdr_abs.stem}.c"
            probe_src.write_text(f'#include "{hdr_abs}"\n', encoding="utf-8")
            project_ccdb_entries.append(
                {
                    "directory": str(probe_dir),
                    "file": str(probe_src),
                    "arguments": ["cc", f"-std={c_std}", *merged_includes, *common_defs, "-c", str(probe_src)],
                }
            )

    p1_ccdb = work_dir / "cppcheck-c-compile-commands.json"
    p1_ccdb.write_text(json.dumps(project_ccdb_entries, indent=2) + "\n", encoding="utf-8")
    p1_cache = work_dir / "cppcheck-cache-p1"
    if p1_cache.exists():
        shutil.rmtree(p1_cache)
    p1_cache.mkdir(parents=True, exist_ok=True)

    base_flags = [
        cppcheck_bin,
        f"--addon={addon_path}",
        f"--std={c_std}",
        f"--platform={platform}",
        "--enable=all",
        "--suppress=missingIncludeSystem",
        "--suppress=unmatchedSuppression",
        "--template={file}|{line}|{column}|{severity}|{id}|{message}",
    ]

    p1_cmd = [*base_flags, f"--project={p1_ccdb}", f"--cppcheck-build-dir={p1_cache}"]
    p1_res = subprocess.run(p1_cmd, capture_output=True, text=True)
    if p1_res.returncode != 0:
        raise RuntimeError(f"cppcheck per-TU project analysis failed (exit {p1_res.returncode}):\n{p1_res.stderr}")

    all_parsed = _parse_cppcheck_output(p1_res.stderr, root=manifest.root, allowed_files=allowed_files)

    # Pass 2: whole-program file-list pass across owned C TUs with ONLY common defines for cross-TU rules (5.x, 8.3, 8.5, 8.6, 8.7).
    if owned_c:
        owned_raw_entries = [e for _, _, e in owned_c]
        owned_common_defs = _common_defines(owned_raw_entries)
        p2_cache = work_dir / "cppcheck-cache-p2"
        if p2_cache.exists():
            shutil.rmtree(p2_cache)
        p2_cache.mkdir(parents=True, exist_ok=True)
        p2_cmd = [
            *base_flags,
            f"--cppcheck-build-dir={p2_cache}",
            *merged_includes,
            *owned_common_defs,
            *sorted({str(p) for _, p, _ in owned_c}),
        ]
        p2_res = subprocess.run(p2_cmd, capture_output=True, text=True)
        if p2_res.returncode != 0:
            raise RuntimeError(f"cppcheck cross-TU analysis failed (exit {p2_res.returncode}):\n{p2_res.stderr}")
        all_parsed.extend(
            _parse_cppcheck_output(
                p2_res.stderr,
                root=manifest.root,
                allowed_files=allowed_files,
                only_rules=_CPPCHECK_CROSS_TU_RULES,
            )
        )

    if analyzed_files_out is not None:
        analyzed_files_out.update(seen_owned_c)
        analyzed_files_out.update(included_headers)
        analyzed_files_out.update(unincluded_c_headers)

    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, int, str, str]] = set()
    for f in all_parsed:
        key = (f.file, f.line, f.column, f.rule, f.message)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        findings.append(f)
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
    cxx: str = "clang++-20",
    analyzed_files_out: set[str] | None = None,
    included_headers_override: set[str] | None = None,
    unincluded_headers_override: list[str] | None = None,
) -> list[Finding]:
    """Run clang-tidy safety checks across owned C++ TUs and any unincluded owned headers (M6, N6, N24)."""
    if manifest.misra.cpp_standard != "clang-tidy-safety":
        return []

    # Collect C++ TUs owned by the project; if header-only (no owned .cpp files),
    # analyze repo C++ TUs (e.g. unit tests) while filtering diagnostics strictly to `allowed_files`.
    owned_cpp: list[tuple[Path, dict[str, Any]]] = []
    fallback_cpp: list[tuple[Path, dict[str, Any]]] = []
    for entry in ccdb_entries:
        raw_file = str(entry.get("file", ""))
        p = Path(raw_file)
        if not p.is_absolute():
            p = (Path(entry.get("directory", manifest.root)) / p).resolve()
        else:
            p = p.resolve()
        if p.suffix.lower() not in CPP_SOURCE_EXTS or not p.is_file():
            continue
        rel = _normalize_rel(str(p), manifest.root)
        if rel is None:
            continue
        if rel in allowed_files:
            owned_cpp.append((p, entry))
            if analyzed_files_out is not None:
                analyzed_files_out.add(rel)
        else:
            fallback_cpp.append((p, entry))

    target_pairs = owned_cpp if owned_cpp else fallback_cpp
    # clang-tidy retrieves all compile commands for each requested path.
    target_tus = sorted({p for p, _ in target_pairs})
    target_entries = [e for _, e in target_pairs]

    # Identify owned C++ headers not included by any analyzed TU and synthesize self-contained probes (N6, N24).
    if included_headers_override is not None:
        included_headers = set(included_headers_override)
    else:
        included_headers = _collect_included_owned_headers(target_entries, root=manifest.root, allowed_files=allowed_files)
    if analyzed_files_out is not None:
        analyzed_files_out.update(included_headers)

    if unincluded_headers_override is not None:
        unincluded_cpp_headers = list(unincluded_headers_override)
    else:
        cpp_hdr_exts = {".hpp", ".hh", ".hxx"}
        if manifest.misra.c_standard == "none":
            cpp_hdr_exts.add(".h")
        owned_cpp_headers = sorted(rel for rel in allowed_files if Path(rel).suffix.lower() in cpp_hdr_exts)
        unincluded_cpp_headers = [rel for rel in owned_cpp_headers if rel not in included_headers]

    if not target_tus and not unincluded_cpp_headers:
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

    def _run_tidy_batch(p_dir: Path, files: list[Path]) -> None:
        if not files:
            return
        compiler_errors: list[str] = []
        cmd = [
            tidy_bin,
            "-p",
            str(p_dir),
            f"--config-file={cfg_file}",
            f"--header-filter={header_filter}",
            *[str(p) for p in sorted(files)],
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

    _run_tidy_batch(ccdb_path.parent, target_tus)

    if unincluded_cpp_headers:
        cxx_bin = _resolve_tool(cxx, ("clang++-20", "clang++", "g++")) or "clang++"
        cpp_std = manifest.project.cpp_std or "c++17"
        probe_incs: list[str] = []
        seen_inc: set[str] = set()
        for entry in target_entries or ccdb_entries:
            incs, _ = _extract_tu_flags(entry)
            for inc in incs:
                if inc not in seen_inc:
                    seen_inc.add(inc)
                    probe_incs.append(inc)
        for extra_inc in (manifest.root / "include", manifest.root):
            if extra_inc.is_dir():
                flag = f"-I{extra_inc.resolve()}"
                if flag not in seen_inc:
                    seen_inc.add(flag)
                    probe_incs.append(flag)
        common_defs = _common_defines(target_entries)

        probe_dir = work_dir / "hdr_probes_cpp"
        if probe_dir.exists():
            shutil.rmtree(probe_dir)
        probe_dir.mkdir(parents=True, exist_ok=True)
        probe_ccdb: list[dict[str, Any]] = []
        probe_files: list[Path] = []
        for idx, rel_h in enumerate(unincluded_cpp_headers):
            hdr_abs = (manifest.root / rel_h).resolve()
            probe_src = probe_dir / f"probe_{idx}_{hdr_abs.stem}.cpp"
            probe_src.write_text(f'#include "{hdr_abs}"\n', encoding="utf-8")
            probe_files.append(probe_src)
            probe_ccdb.append(
                {
                    "directory": str(probe_dir),
                    "file": str(probe_src),
                    "arguments": [cxx_bin, f"-std={cpp_std}", *probe_incs, *common_defs, "-c", str(probe_src)],
                }
            )
            if analyzed_files_out is not None:
                analyzed_files_out.add(rel_h)
        (probe_dir / "compile_commands.json").write_text(json.dumps(probe_ccdb, indent=2) + "\n", encoding="utf-8")
        _run_tidy_batch(probe_dir, probe_files)

    return findings


def _resolve_external_uri(
    raw_uri: str,
    *,
    root: Path,
    prefix_map: tuple[tuple[str, str], ...] = (),
    uri_base_ids: dict[str, str] | None = None,
    uri_base_id: str | None = None,
) -> str | None:
    """Resolve an external checker file URI/path into a repo-relative path, applying prefix_map if configured (N25)."""
    uri = unquote(raw_uri.strip())
    if not uri:
        return None
    if uri_base_id and (not uri_base_ids or uri_base_id not in uri_base_ids):
        return None
    if uri_base_id and uri_base_ids:
        base = unquote(uri_base_ids[uri_base_id].strip())
        if base.startswith("file://localhost/"):
            base = "/" + base[len("file://localhost/") :]
        elif base.startswith("file://"):
            base = base[len("file://") :]
        if base:
            uri = f"{base.rstrip('/')}/{uri.lstrip('/')}"
    if uri.startswith("file://localhost/"):
        uri = "/" + uri[len("file://localhost/") :]
    elif uri.startswith("file://"):
        uri = uri[len("file://") :]

    # Apply longest-matching prefix rewrite if configured in [misra.external_path_prefix_map].
    for old_p, new_p in sorted(prefix_map, key=lambda kv: len(kv[0]), reverse=True):
        old_norm = old_p.rstrip("/")
        if uri == old_norm or uri.startswith(old_norm + "/"):
            suffix = uri[len(old_norm) :].lstrip("/")
            if new_p in ("", "."):
                uri = suffix
            else:
                uri = f"{new_p.rstrip('/')}/{suffix}" if suffix else new_p
            break

    if "://" in uri:
        return None
    return _normalize_rel(uri, root)


def _sarif_rule_id(result: dict[str, Any], driver: dict[str, Any]) -> str:
    """Resolve SARIF driver rule references, refusing ambiguous or unknown IDs."""
    reference = result.get("rule", {})
    if not isinstance(reference, dict):
        raise RuntimeError("Malformed SARIF rule reference")
    ids = [v for v in (result.get("ruleId"), reference.get("id")) if v is not None]
    for index in (result.get("ruleIndex"), reference.get("index")):
        if index is None or (type(index) is int and index == -1):
            continue
        rules = driver.get("rules", [])
        if (reference.get("toolComponent") or not isinstance(rules, list) or type(index) is not int
                or not 0 <= index < len(rules) or not isinstance(rules[index], dict)):
            raise RuntimeError(f"Unresolved SARIF ruleIndex {index!r}")
        ids.append(rules[index].get("id"))
    if not ids or any(not isinstance(v, str) or not v.strip() for v in ids) or len(set(ids)) != 1:
        raise RuntimeError("Missing or conflicting SARIF rule ID for a finding")
    return ids[0].strip()


def _parse_external_checker_payload(
    payload: Any,
    *,
    root: Path,
    allowed_files: set[str],
    tool_label: str,
    prefix_map: tuple[tuple[str, str], ...] = (),
) -> tuple[str, str, list[Finding], set[str]]:
    """Parse SARIF 2.1.0 or SFWA JSON output from an external MISRA checker (N7, N25).

    Requires explicit tool name and version, checks SARIF `invocations[].executionSuccessful`,
    fails closed if any finding location cannot be mapped inside `root`, and collects
    analyzed files strictly from SARIF `runs[].artifacts` (or JSON `analyzed_files`).
    """
    if not isinstance(payload, dict):
        raise RuntimeError(f"{tool_label}: report must be a SARIF 2.1.0 or JSON object")

    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, int, str, str]] = set()
    analyzed_files: set[str] = set()
    unmapped_results: list[str] = []

    # Format A: SARIF 2.1.0 (`runs[].tool.driver` + `runs[].artifacts[]` + `runs[].results[]`)
    if isinstance(payload.get("runs"), list):
        runs = payload["runs"]
        if payload.get("version") != "2.1.0" or not runs:
            raise RuntimeError(f"{tool_label}: expected SARIF 2.1.0 with at least one run")
        tool_name = ""
        tool_version = ""
        for run in runs:
            if not isinstance(run, dict) or not isinstance(run.get("results"), list):
                raise RuntimeError(f"{tool_label}: expected SARIF run with embedded results array")
            for inv in run.get("invocations", []):
                if not isinstance(inv, dict) or inv.get("executionSuccessful") is not True:
                    raise RuntimeError(f"{tool_label}: SARIF run invocation reported executionSuccessful=false")

            uri_base_ids: dict[str, str] = {}
            for bid, bobj in (run.get("originalUriBaseIds") or {}).items():
                if isinstance(bobj, dict) and isinstance(bobj.get("uri"), str):
                    uri_base_ids[str(bid)] = bobj["uri"]

            driver = (run.get("tool") or {}).get("driver") or {}
            name, version = driver.get("name"), driver.get("version") or driver.get("semanticVersion")
            if not all(isinstance(v, str) and v.strip() for v in (name, version)):
                raise RuntimeError(f"{tool_label}: expected tool.driver.name and tool.driver.version per run")
            if tool_name and (tool_name, tool_version) != (name.strip(), version.strip()):
                raise RuntimeError(f"{tool_label}: inconsistent checker or version across SARIF runs")
            tool_name, tool_version = name.strip(), version.strip()

            # Count analyzed files strictly from SARIF `runs[].artifacts` (N25).
            run_artifacts = run.get("artifacts") if isinstance(run.get("artifacts"), list) else []
            for art in run_artifacts:
                if not isinstance(art, dict):
                    continue
                loc = art.get("location") or {}
                if not isinstance(loc, dict):
                    continue
                a_uri = str(loc.get("uri") or "").strip()
                a_bid = loc.get("uriBaseId") if isinstance(loc.get("uriBaseId"), str) else None
                if not a_uri:
                    continue
                a_rel = _resolve_external_uri(
                    a_uri, root=root, prefix_map=prefix_map, uri_base_ids=uri_base_ids, uri_base_id=a_bid
                )
                if a_rel is not None and a_rel in allowed_files:
                    analyzed_files.add(a_rel)

            for res in run["results"]:
                if not isinstance(res, dict):
                    raise RuntimeError(f"{tool_label}: invalid SARIF result")
                if res.get("kind") in ("pass", "notApplicable", "informational"):
                    continue
                sev = str(res.get("level") or "warning").strip().lower()
                if sev == "none":
                    continue
                rule_id = _sarif_rule_id(res, driver)
                msg_obj = res.get("message") or {}
                msg_text = str(msg_obj.get("text") or msg_obj.get("markdown") or rule_id).strip()
                locations = res.get("locations", [])
                if not isinstance(locations, list) or not all(isinstance(loc, dict) for loc in locations):
                    raise RuntimeError(f"{tool_label}: malformed SARIF locations")
                # Cross-file rules can have multiple primary locations. A
                # non-owned first location must not mask an owned one.
                physical = [loc["physicalLocation"] for loc in locations if "physicalLocation" in loc]
                if any(not isinstance(loc, dict) for loc in physical):
                    raise RuntimeError(f"{tool_label}: malformed SARIF physicalLocation")
                for pl in physical or [None]:
                    if pl is None:
                        # Project-level or directive finding with no physicalLocation (N39):
                        # retain as a `<project>` finding (deviable via `files = ["<project>"]`).
                        f_rel: str | None = "<project>"
                        ln = 0
                        col = 0
                    else:
                        art_loc = pl.get("artifactLocation") if isinstance(pl.get("artifactLocation"), dict) else {}
                        raw_uri = str(art_loc.get("uri") or "").strip()
                        u_bid = art_loc.get("uriBaseId") if isinstance(art_loc.get("uriBaseId"), str) else None
                        art_idx = art_loc.get("index")
                        if not raw_uri and isinstance(art_idx, int) and not isinstance(art_idx, bool):
                            # SARIF 2.1.0 lets `artifactLocation` identify its file solely via `index` into `run.artifacts` (N42).
                            if 0 <= art_idx < len(run_artifacts) and isinstance(run_artifacts[art_idx], dict):
                                a_loc = run_artifacts[art_idx].get("location")
                                if isinstance(a_loc, dict):
                                    raw_uri = str(a_loc.get("uri") or "").strip()
                                    if isinstance(a_loc.get("uriBaseId"), str):
                                        u_bid = a_loc["uriBaseId"]
                        if not raw_uri:
                            idx_desc = (
                                f"artifactIndex={art_idx}"
                                if isinstance(art_idx, int) and not isinstance(art_idx, bool)
                                else "<missing artifactLocation.uri/index>"
                            )
                            unmapped_results.append(f"{rule_id} @ {idx_desc}")
                            continue
                        f_rel = _resolve_external_uri(
                            raw_uri, root=root, prefix_map=prefix_map, uri_base_ids=uri_base_ids, uri_base_id=u_bid
                        )
                        if f_rel is None:
                            unmapped_results.append(f"{rule_id} @ {raw_uri}")
                            continue
                        if f_rel not in allowed_files:
                            continue
                        reg = pl.get("region") if isinstance(pl.get("region"), dict) else {}
                        ln = int(reg.get("startLine") or 0)
                        col = int(reg.get("startColumn") or 0)
                    key = (f_rel, ln, col, rule_id, msg_text)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            tool=tool_label,
                            file=f_rel,
                            line=ln,
                            column=col,
                            severity=sev,
                            rule=rule_id,
                            message=msg_text,
                        )
                    )
        if unmapped_results:
            raise RuntimeError(
                f"{tool_label}: {len(unmapped_results)} finding(s) could not be mapped inside repository root "
                f"'{root.resolve()}' (e.g. {unmapped_results[:3]}). Fix tool paths or configure "
                "[misra.external_path_prefix_map]."
            )
        return tool_name, tool_version, findings, analyzed_files

    # Format B: SFWA structured JSON (`tool: {name, version}, findings: [...], analyzed_files: [...]`)
    if isinstance(payload.get("tool"), dict) and isinstance(payload.get("findings"), list):
        name, version = payload["tool"].get("name"), payload["tool"].get("version")
        if not all(isinstance(v, str) and v.strip() for v in (name, version)):
            raise RuntimeError(f"{tool_label}: JSON report must record non-empty tool.name and tool.version")
        tool_name, tool_version = name.strip(), version.strip()
        if payload.get("execution_successful", True) is not True:
            raise RuntimeError(f"{tool_label}: JSON report indicated execution_successful=false")
        if not isinstance(payload.get("analyzed_files", []), list):
            raise RuntimeError(f"{tool_label}: JSON analyzed_files must be an array")
        for raw_af in payload.get("analyzed_files") or []:
            if isinstance(raw_af, str) and raw_af.strip():
                a_rel = _resolve_external_uri(raw_af, root=root, prefix_map=prefix_map)
                if a_rel is not None and a_rel in allowed_files:
                    analyzed_files.add(a_rel)
        for item in payload["findings"]:
            if not isinstance(item, dict):
                raise RuntimeError(f"{tool_label}: invalid JSON finding")
            sev = str(item.get("severity") or "warning").strip().lower()
            if sev == "none":
                continue
            raw_f = str(item.get("file") or "").strip()
            if not isinstance(item.get("rule"), str) or not item["rule"].strip():
                raise RuntimeError(f"{tool_label}: missing JSON finding rule")
            rule_id = item["rule"].strip()
            if not raw_f:
                f_rel = "<project>"
                ln = 0
                col = 0
            else:
                f_rel = _resolve_external_uri(raw_f, root=root, prefix_map=prefix_map)
                if f_rel is None:
                    unmapped_results.append(f"{rule_id} @ {raw_f}")
                    continue
                if f_rel not in allowed_files:
                    continue
                ln = int(item.get("line") or 0)
                col = int(item.get("column") or 0)
            msg_text = str(item.get("message") or rule_id).strip()
            key = (f_rel, ln, col, rule_id, msg_text)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            findings.append(
                Finding(
                    tool=tool_label,
                    file=f_rel,
                    line=ln,
                    column=col,
                    severity=sev,
                    rule=rule_id,
                    message=msg_text,
                )
            )
        if unmapped_results:
            raise RuntimeError(
                f"{tool_label}: {len(unmapped_results)} finding(s) could not be mapped inside repository root "
                f"'{root.resolve()}' (e.g. {unmapped_results[:3]}). Fix tool paths or configure "
                "[misra.external_path_prefix_map]."
            )
        return tool_name, tool_version, findings, analyzed_files

    raise RuntimeError(
        f"{tool_label}: unrecognized report format (expected SARIF 2.1.0 with 'runs' or JSON with 'tool' + 'findings')"
    )


def _run_external_checker(
    manifest: Manifest,
    *,
    raw_cmd: tuple[str, ...],
    sarif_cfg_path: str | None,
    default_sarif_path: Path,
    build_dir: Path,
    ccdb_path: Path,
    allowed_files: set[str],
    tool_label: str,
    success_codes: tuple[int, ...] = (0,),
) -> tuple[bool, int, str, str | None, str | None, list[Finding], set[str]]:
    """Execute external MISRA checker and require parseable SARIF 2.1.0 / JSON output with tool & version (N7, N25)."""
    if not raw_cmd:
        return False, 1, f"{tool_label}: command not configured", None, None, [], set()

    if sarif_cfg_path:
        sarif_path = Path(sarif_cfg_path)
        if not sarif_path.is_absolute():
            sarif_path = (manifest.root / sarif_path).resolve()
    else:
        sarif_path = default_sarif_path.resolve()

    if sarif_path.exists():
        try:
            sarif_path.unlink()
        except OSError as exc:
            return False, 1, f"{tool_label}: cannot remove stale report: {exc}", None, None, [], set()

    subs = {
        "root": str(manifest.root.resolve()),
        "build_dir": str(build_dir.resolve()),
        "compile_commands": str(ccdb_path.resolve()),
        "sarif_out": str(sarif_path),
    }
    try:
        cmd = [tok.format(**subs) for tok in raw_cmd]
        res = subprocess.run(cmd, cwd=str(manifest.root), capture_output=True, text=True)
    except (OSError, KeyError, ValueError, IndexError) as exc:
        return False, 1, f"{tool_label}: cannot run checker: {exc}", None, None, [], set()
    raw_out = (res.stdout + "\n" + res.stderr).strip()
    if res.returncode not in success_codes:
        return (False, res.returncode, f"{tool_label}: unexpected exit {res.returncode}: {raw_out[:300]}",
                None, None, [], set())

    # Load SARIF/JSON either from configured/default output path or from stdout.
    payload: Any = None
    if sarif_path.is_file():
        try:
            payload = json.loads(sarif_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, res.returncode or 1, f"{tool_label}: failed to parse {sarif_path}: {exc}", None, None, [], set()
    elif res.stdout.strip().startswith("{"):
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            return False, res.returncode or 1, f"{tool_label}: invalid JSON on stdout: {exc}", None, None, [], set()
    else:
        return (
            False,
            res.returncode or 1,
            f"{tool_label}: external checker produced no SARIF/JSON report at '{sarif_path}' or stdout "
            f"(exit {res.returncode}; pass '{{sarif_out}}' or emit SARIF 2.1.0 to stdout). Output: {raw_out[:300]}",
            None,
            None,
            [],
            set(),
        )

    try:
        t_name, t_ver, findings, analyzed_files = _parse_external_checker_payload(
            payload,
            root=manifest.root,
            allowed_files=allowed_files,
            tool_label=tool_label,
            prefix_map=manifest.misra.external_path_prefix_map,
        )
    except (RuntimeError, TypeError, AttributeError, ValueError) as exc:
        return False, res.returncode or 1, str(exc), None, None, [], set()

    # Fail closed if the tool returned non-zero with 0 findings parsed (crashed after partial/empty report).
    if res.returncode != 0 and not findings:
        return (
            False,
            res.returncode,
            f"{tool_label}: external checker exited {res.returncode} with 0 parsed findings: {raw_out[:300]}",
            t_name,
            t_ver,
            [],
            set(),
        )
    return True, res.returncode, raw_out, t_name, t_ver, findings, analyzed_files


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


def run_structural_checks(
    manifest: Manifest,
    project_files: list[Path],
    *,
    cpp_headers: set[str] | None = None,
) -> list[Finding]:
    """Deterministic lexical checks for C++ preprocessor safety rules (R8, N24)."""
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
        # Only apply C++ structural rules to C++ sources and C++-classified headers (skip pure C files/headers).
        if suffix in C_SOURCE_EXTS:
            continue
        if cpp_headers is not None and suffix in HEADER_EXTS and rel not in cpp_headers:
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
        if f.file == "<project>":
            norm_line = re.sub(r"\s+", " ", f.message).strip()
        else:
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
    try:
        base_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        return False, [f"Cannot read MISRA baseline {baseline_path}: {exc}"], 0
    if (not isinstance(base_data, dict) or base_data.get("schema_version") != 2
            or not isinstance(base_data.get("findings"), dict)
            or not isinstance(base_data.get("fingerprints"), dict)):
        return False, ["Expected a schema 2 MISRA baseline with line fingerprints. Run misra --write-baseline."], 0
    base_findings: dict[str, dict[str, int]] = base_data.get("findings", {})
    base_fps: dict[str, dict[str, dict[str, int]]] = base_data.get("fingerprints", {})
    for filename, rules in base_findings.items():
        fingerprints = base_fps.get(filename)
        if not isinstance(rules, dict) or not isinstance(fingerprints, dict):
            return False, [f"Invalid MISRA baseline for {filename}"], 0
        for rule, count in rules.items():
            hits = fingerprints.get(rule)
            if (type(count) is not int or count < 1 or not isinstance(hits, dict)
                    or any(type(n) is not int or n < 1 for n in hits.values())
                    or sum(hits.values()) != count):
                return False, [f"Invalid MISRA baseline counts or fingerprints for {filename} [{rule}]"], 0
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
    analyzers: dict[str, dict[str, Any]],
    source_coverage_complete: bool,
) -> dict[str, Any]:
    def _tally(items: list[Finding]) -> dict[str, int]:
        counts = {
            "misra_c_mandatory": 0,
            "misra_c_required": 0,
            "misra_c_advisory": 0,
            "clang_tidy_safety": 0,
            "structural_cpp": 0,
            "external_c": 0,
            "external_cpp": 0,
            "other": 0,
        }
        for f in items:
            if f.tool == "external-c2012":
                counts["external_c"] += 1
                continue
            if f.tool == "external-cpp2023":
                counts["external_cpp"] += 1
                continue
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

    ext_c = analyzers.get("external_c") or {}
    ext_cpp = analyzers.get("external_cpp") or {}
    return {
        "standard_c": manifest.misra.c_standard,
        "standard_cpp": manifest.misra.cpp_standard,
        "c_full_misra_claim": (
            manifest.misra.c_standard == "external-c2012"
            and source_coverage_complete
            and bool(ext_c.get("sarif_parsed"))
            and bool(ext_c.get("tool_name"))
            and bool(ext_c.get("tool_version"))
        ),
        "cpp_full_misra_claim": (
            manifest.misra.cpp_standard == "external-cpp2023"
            and source_coverage_complete
            and bool(ext_cpp.get("sarif_parsed"))
            and bool(ext_cpp.get("tool_name"))
            and bool(ext_cpp.get("tool_version"))
        ),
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
        f"- **All project sources analyzed** {report['source_coverage_complete']}",
        "",
        "## Analyzer Completion",
        "",
        "| Analyzer | Enabled | Completed | Tool / Version | Return Code | Files Analyzed | Findings |",
        "| :--- | :---: | :---: | :--- | ---: | ---: | ---: |",
    ]
    for name, info in report["analyzers"].items():
        tinfo = (
            f"`{info['tool_name']} {info['tool_version']}`"
            if info.get("tool_name") and info.get("tool_version")
            else "—"
        )
        lines.append(
            f"| `{name}` | {'yes' if info['enabled'] else 'no'} | "
            f"{'yes' if info['completed'] else 'NO'} | {tinfo} | {info['returncode']} | "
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
            f"| External MISRA C:2012 checker (SARIF/JSON) | {und.get('external_c', 0)} |",
            f"| clang-tidy-safety (C++ proxy checks — NOT full MISRA C++:2023) | {und['clang_tidy_safety']} |",
            f"| External MISRA C++:2023 checker (SARIF/JSON) | {und.get('external_cpp', 0)} |",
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
            "enabled": manifest.misra.c_standard == "c2012",
            "completed": False,
            "returncode": 0,
            "files_analyzed": 0,
            "findings_count": 0,
        },
        "external_c": {
            "enabled": manifest.misra.c_standard == "external-c2012",
            "completed": False,
            "returncode": 0,
            "files_analyzed": 0,
            "findings_count": 0,
            "sarif_parsed": False,
            "tool_name": None,
            "tool_version": None,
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
            "sarif_parsed": False,
            "tool_name": None,
            "tool_version": None,
        },
    }

    all_findings: list[Finding] = []
    errors: list[str] = []
    c_analyzed: set[str] = set()
    cpp_analyzed: set[str] = set()

    (
        c_included_headers,
        cpp_included_headers,
        unincluded_c_headers,
        unincluded_cpp_headers,
        expected_c_headers,
        expected_cpp_headers,
    ) = _classify_project_headers(manifest, ccdb_entries=ccdb_entries, allowed_files=allowed_files)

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
                included_headers_override=c_included_headers,
                unincluded_headers_override=unincluded_c_headers,
            )
            all_findings.extend(cc_findings)
            analyzers["cppcheck"]["completed"] = True
            analyzers["cppcheck"]["files_analyzed"] = len(c_analyzed)
            analyzers["cppcheck"]["findings_count"] = len(cc_findings)
        except RuntimeError as exc:
            analyzers["cppcheck"]["completed"] = False
            analyzers["cppcheck"]["returncode"] = 1
            errors.append(str(exc))

    if analyzers["external_c"]["enabled"]:
        ext_ok, ext_rc, ext_out, t_name, t_ver, ext_findings, ext_analyzed = _run_external_checker(
            manifest,
            raw_cmd=manifest.misra.external_c_checker,
            sarif_cfg_path=manifest.misra.external_c_sarif,
            default_sarif_path=odir / "external_c.sarif.json",
            build_dir=bdir,
            ccdb_path=ccdb_path,
            allowed_files=allowed_files,
            tool_label="external-c2012",
            success_codes=manifest.misra.external_c_success_codes,
        )
        analyzers["external_c"]["completed"] = ext_ok
        analyzers["external_c"]["returncode"] = ext_rc
        analyzers["external_c"]["sarif_parsed"] = ext_ok
        analyzers["external_c"]["tool_name"] = t_name
        analyzers["external_c"]["tool_version"] = t_ver
        analyzers["external_c"]["findings_count"] = len(ext_findings)
        if ext_ok:
            all_findings.extend(ext_findings)
            c_analyzed.update(ext_analyzed)
            analyzers["external_c"]["files_analyzed"] = len(ext_analyzed)
        else:
            errors.append(f"External MISRA C:2012 checker failed: {ext_out}")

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
                cxx=cxx,
                analyzed_files_out=cpp_analyzed,
                included_headers_override=cpp_included_headers,
                unincluded_headers_override=unincluded_cpp_headers,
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
        ext_ok, ext_rc, ext_out, t_name, t_ver, ext_findings, ext_analyzed = _run_external_checker(
            manifest,
            raw_cmd=manifest.misra.external_cpp_checker,
            sarif_cfg_path=manifest.misra.external_cpp_sarif,
            default_sarif_path=odir / "external_cpp.sarif.json",
            build_dir=bdir,
            ccdb_path=ccdb_path,
            allowed_files=allowed_files,
            tool_label="external-cpp2023",
            success_codes=manifest.misra.external_cpp_success_codes,
        )
        analyzers["external_cpp"]["completed"] = ext_ok
        analyzers["external_cpp"]["returncode"] = ext_rc
        analyzers["external_cpp"]["sarif_parsed"] = ext_ok
        analyzers["external_cpp"]["tool_name"] = t_name
        analyzers["external_cpp"]["tool_version"] = t_ver
        analyzers["external_cpp"]["findings_count"] = len(ext_findings)
        if ext_ok:
            all_findings.extend(ext_findings)
            cpp_analyzed.update(ext_analyzed)
            analyzers["external_cpp"]["files_analyzed"] = len(ext_analyzed)
        else:
            errors.append(f"External MISRA C++:2023 checker failed: {ext_out}")

    if analyzers["structural"]["enabled"]:
        st_findings = run_structural_checks(manifest, project_files, cpp_headers=expected_cpp_headers)
        all_findings.extend(st_findings)
        analyzers["structural"]["completed"] = True
        analyzers["structural"]["files_analyzed"] = sum(
            1
            for p in project_files
            if p.suffix.lower() not in C_SOURCE_EXTS
            and (
                p.suffix.lower() not in HEADER_EXTS
                or p.relative_to(root_res).as_posix() in expected_cpp_headers
            )
        )
        analyzers["structural"]["findings_count"] = len(st_findings)

    all_findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule, f.tool))

    # A relaxed local gate must not erase missing inputs from the evidence.
    missing: set[str] = set()
    if manifest.misra.c_standard != "none":
        expected_c = {p for p in allowed_files if Path(p).suffix.lower() in C_SOURCE_EXTS} | expected_c_headers
        missing.update(expected_c - c_analyzed)
    if manifest.misra.cpp_standard != "none":
        expected_cpp = {p for p in allowed_files if Path(p).suffix.lower() in CPP_SOURCE_EXTS} | expected_cpp_headers
        missing.update(expected_cpp - cpp_analyzed)
    mapped_missing = sorted(missing)
    source_coverage_complete = not missing and allowed_files.issubset(c_analyzed | cpp_analyzed)
    for name, analyzed in (("external_c", c_analyzed), ("external_cpp", cpp_analyzed)):
        if analyzers[name]["enabled"] and not analyzed:
            source_coverage_complete = False
    if mapped_missing and manifest.misra.require_all_sources_analyzed:
        errors.append(f"Project source/header file(s) missing from MISRA analysis: {mapped_missing}")

    # Apply documented deviations and track hit counts for stale-deviation detection.
    dev_hits: dict[str, int] = {d.id: 0 for d in deviations}
    undeviated: list[Finding] = []
    for f in all_findings:
        matched_dev: Deviation | None = None
        for dev in deviations:
            if dev.matches(f.file, f.rule, f.line, f.message):
                if f.tool == "external-c2012" and is_mandatory_misra_rule(f.rule):
                    errors.append(f"Cannot deviate mandatory MISRA C rule {f.rule}")
                    break
                matched_dev = dev
                dev_hits[dev.id] += 1
                break
        if matched_dev is None:
            undeviated.append(f)

    stale_devs = [d for d in deviations if dev_hits[d.id] == 0 and not d.allow_unused]

    by_tool = Counter(f.tool for f in undeviated)
    ext_cnt = by_tool["external-c2012"] + by_tool["external-cpp2023"]
    ext_part = f", external={ext_cnt}" if ext_cnt else ""
    deviated_total = len(all_findings) - len(undeviated)
    print(
        f"[MISRA] {manifest.project.name}: {len(all_findings)} total finding(s) | "
        f"{deviated_total} covered by {len(deviations)} deviation(s) | "
        f"{len(undeviated)} undeviated "
        f"(cppcheck={by_tool['cppcheck']}, clang-tidy={by_tool['clang-tidy']}, structural={by_tool['structural']}{ext_part})"
    )

    if verbose and undeviated:
        print("\nUndeviated findings:")
        for f in undeviated:
            print(f"  {f.file}:{f.line}:{f.column} [{f.tool}/{f.rule}] {f.message}")

    exit_code = 1 if errors else 0
    if errors:
        for err in errors:
            print(f"\nERROR: {err}", file=sys.stderr)

    effective_mode = "strict" if strict_override else manifest.misra.mode
    if write_baseline and effective_mode != "ratchet":
        raise RuntimeError("--write-baseline requires MISRA ratchet mode")
    if write_baseline and not errors and not (manifest.misra.fail_on_stale_deviations and stale_devs):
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

    if effective_mode == "strict":
        if undeviated:
            proj_cnt = sum(1 for f in undeviated if f.file == "<project>")
            proj_note = (
                f" (including {proj_cnt} project-level finding(s) with no file location; "
                'deviate with files = ["<project>"] if formally approved)'
                if proj_cnt
                else ""
            )
            errors.append(f"MISRA strict mode failed with {len(undeviated)} undeviated finding(s){proj_note}")
            print(
                f"\nERROR: MISRA strict mode failed with {len(undeviated)} undeviated finding(s){proj_note}:",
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
        "source_coverage_complete": source_coverage_complete,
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
            manifest, all_findings=all_findings, undeviated=undeviated, analyzers=analyzers,
            source_coverage_complete=source_coverage_complete and exit_code == 0 and effective_mode == "strict",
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
    stamp(manifest, "misra", report)
    (odir / "misra.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "misra.md").write_text(_render_misra_md(report), encoding="utf-8")

    return evaluate("misra", report).exit_code
