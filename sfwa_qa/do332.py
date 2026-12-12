"""DO-332 Object-Oriented Technology (OOT) inventory (Clang AST) and DO-178C §6.4.4.3.d deactivated-code audit."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .clang_ast import base_class_key as _base_class_key
from .clang_ast import collect_oot_from_project
from .coverage import floor_percent
from .evidence import (
    coverage_counts,
    evaluate,
    file_digest,
    get_git_commit,
    git_head,
    input_inventory,
    is_git_dirty,
    matrix_gaps,
    read_report,
    stamp,
)
from .manifest import Manifest, ManifestError, resolve_project_files
from .misra import _check_header_include_guard, _collect_included_owned_headers, _strip_comments_preserve_lines

CPP_EXTS = frozenset({".hpp", ".hh", ".hxx", ".cpp", ".cc", ".cxx"})
COMPILED_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})
HEADER_EXTS = frozenset({".h", ".hpp", ".hh", ".hxx"})

STANDARD_CONDITIONAL_MACROS = frozenset(
    {
        "__cplusplus",
        "__STDC_VERSION__",
        "__GNUC__",
        "__clang__",
        "_MSC_VER",
        "__ARM_FP",
    }
)

IFDEF_RE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif|elifdef|elifndef)\b\s*(.+)$")
MACRO_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
ZERO_LITERAL_RE = re.compile(r"(?:0+|0[xXbB]0+)[uUlL]*")


@dataclass(frozen=True)
class DeactivatedEntry:
    id: str
    kind: str
    symbol: str
    files: tuple[str, ...]
    rationale: str
    verification: str
    allow_unused: bool = False

    def matches(self, rel_file: str, symbol: str) -> bool:
        # A general platform/feature pattern cannot dispose a disabled block.
        if symbol == "0" and self.symbol != "0":
            return False
        if not fnmatch.fnmatchcase(symbol, self.symbol):
            return False
        return any(fnmatch.fnmatchcase(rel_file, pat) for pat in self.files)


def load_deactivated_registry(path: Path) -> tuple[DeactivatedEntry, ...]:
    if not path.is_file():
        raise ManifestError(f"Deactivated-code registry not found: {path}")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"Failed to parse {path}: {exc}") from exc

    if data.get("schema_version") != 1:
        raise ManifestError(f"{path}: expected schema_version = 1")

    raw_entries = data.get("entry", [])
    if not isinstance(raw_entries, list):
        raise ManifestError(f"{path}: [[entry]] must be an array of tables")

    out: list[DeactivatedEntry] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise ManifestError(f"{path}: entry[{idx}] must be a table")
        if any(not isinstance(item.get(k), str) for k in ("id", "kind", "symbol", "rationale", "verification")):
            raise ManifestError(f"{path}: entry[{idx}] requires string id, kind, symbol, rationale and verification")
        eid = str(item.get("id", "")).strip()
        kind = str(item.get("kind", "")).strip()
        symbol = str(item.get("symbol", "")).strip()
        rationale = str(item.get("rationale", "")).strip()
        verification = str(item.get("verification", "")).strip()
        patterns = item.get("files", [])
        if not isinstance(patterns, list) or not all(isinstance(p, str) and p.strip() for p in patterns):
            raise ManifestError(f"{path}: entry[{idx}].files must be an array of nonempty paths")
        files = tuple(p.strip() for p in patterns)
        if type(item.get("allow_unused", False)) is not bool:
            raise ManifestError(f"{path}: entry[{idx}].allow_unused must be a boolean")
        if not eid or not kind or not symbol or not files or not rationale or not verification:
            raise ManifestError(
                f"{path}: entry[{idx}] requires non-empty id, kind, symbol, files, rationale, and verification"
            )
        if kind not in ("compile_option", "defensive_code", "platform_guard"):
            raise ManifestError(f"{path}: entry {eid} invalid kind {kind!r}")
        if eid in seen_ids:
            raise ManifestError(f"{path}: duplicate deactivated entry id {eid!r}")
        seen_ids.add(eid)
        out.append(
            DeactivatedEntry(
                id=eid,
                kind=kind,
                symbol=symbol,
                files=files,
                rationale=rationale,
                verification=verification,
                allow_unused=bool(item.get("allow_unused", False)),
            )
        )
    return tuple(out)


def _compute_inheritance_depths(inheritance: list[dict[str, Any]]) -> None:
    """Compute transitive inheritance depth for every recorded class in-place (T4)."""
    by_name: dict[str, dict[str, Any]] = {}
    for rec in inheritance:
        by_name[rec["class"]] = rec
        by_name.setdefault(rec["short_name"], rec)

    memo: dict[str, int] = {}

    def _depth(class_name: str, visiting: set[str]) -> int:
        if class_name in memo:
            return memo[class_name]
        rec = by_name.get(class_name)
        if rec is None or not rec["bases"]:
            return 0
        if class_name in visiting:
            return 1
        visiting.add(class_name)
        best = 0
        for base in rec["bases"]:
            bkey = _base_class_key(base)
            b_short = bkey.split("::")[-1]
            parent_d = _depth(bkey, visiting) if bkey in by_name else _depth(b_short, visiting)
            best = max(best, 1 + parent_d)
        visiting.remove(class_name)
        memo[class_name] = best
        return best

    for rec in inheritance:
        rec["inheritance_depth"] = _depth(rec["class"], set())


def _generate_clang_ccdb_for_ast(manifest: Manifest, ast_build_dir: Path, cmake: str) -> Path | None:
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    cxx_bin = shutil.which("clang++-20") or shutil.which("clang++")
    cc_bin = shutil.which("clang-20") or shutil.which("clang")
    if cmake_bin is None or cxx_bin is None:
        return None
    cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(ast_build_dir),
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        f"-DCMAKE_CXX_COMPILER={cxx_bin}",
    ]
    if manifest.project.has_c and cc_bin:
        cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    cmd.extend(manifest.build_cmake_args)
    cmd.extend(manifest.misra.cmake_args)
    cmd.extend(manifest.do332.cmake_args)
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return None
    ccdb = ast_build_dir / "compile_commands.json"
    return ccdb if ccdb.is_file() else None


def _scan_oot_sources_ast(
    manifest: Manifest,
    project_files: list[Path],
    *,
    build_dir: Path,
    cmake: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Inspect owned C++ files, including C++ declarations in plain .h headers."""
    cpp_files = [
        p for p in project_files
        if p.suffix.lower() in CPP_EXTS or (manifest.project.has_cpp and p.suffix.lower() == ".h")
    ]
    if not cpp_files:
        return [], [], []

    cxx_bin = shutil.which("clang++-20") or shutil.which("clang++")
    root_res = manifest.root.resolve()
    owned_abs: dict[str, str] = {}
    for p in cpp_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    ast_bdir = build_dir / "clang-ast"
    ccdb_path = _generate_clang_ccdb_for_ast(manifest, ast_bdir, cmake)
    std_flag = f"-std={manifest.project.cpp_std or 'c++17'}"

    # Keep all headers visible to C++ TU traversal. For standalone probes,
    # exclude .h files known only to a C compiler, which may use C-only syntax.
    if manifest.project.has_c and ccdb_path:
        entries = json.loads(ccdb_path.read_text(encoding="utf-8"))
        c_headers = _collect_included_owned_headers(
            [e for e in entries if Path(e["file"]).suffix.lower() == ".c"],
            root=root_res,
            allowed_files=set(owned_abs.values()),
        )
        cpp_files = [
            p for p in cpp_files if p.suffix.lower() != ".h"
            or (owned_abs[str(p)] not in c_headers and manifest.misra.unincluded_h_language != "c")
        ]

    inh_list, virt_list, haz_list = collect_oot_from_project(
        ccdb_path=ccdb_path,
        cpp_files=cpp_files,
        root=manifest.root,
        owned_abs=owned_abs,
        std_flag=std_flag,
        cxx_bin=cxx_bin,
    )
    _compute_inheritance_depths(inh_list)
    return inh_list, virt_list, haz_list


def _preprocessor_lines(text: str) -> list[tuple[int, str]]:
    """Splice continuations before removing comments. Preserve the first line of each directive."""
    starts: list[int] = []
    lines: list[str] = []
    pending = ""
    for number, line in enumerate(text.splitlines(), 1):
        if len(starts) == len(lines):
            starts.append(number)
        pending += line
        if pending.endswith("\\"):
            pending = pending[:-1]
            continue
        lines.append(pending)
        pending = ""
    if len(starts) > len(lines):
        lines.append(pending)
    stripped = _strip_comments_preserve_lines("\n".join(lines))
    return [(n, line.strip()) for n, line in zip(starts, stripped.split("\n")) if line.strip()]


def _scan_conditionals(manifest: Manifest, project_files: list[Path]) -> list[dict[str, Any]]:
    """Find non-guard conditional compilation directives in owned sources/headers."""
    root_res = manifest.root.resolve()
    found: list[dict[str, Any]] = []

    for path in project_files:
        rel = path.relative_to(root_res).as_posix()
        lines = _preprocessor_lines(path.read_text(encoding="utf-8", errors="replace"))
        if path.suffix.lower() in HEADER_EXTS and _check_header_include_guard(lines):
            # Exempt the opening directive only, not arbitrary later uses of its name.
            lines = lines[1:]
        for lineno, ln in lines:
            m = IFDEF_RE.match(ln)
            if not m:
                continue
            directive, expr = m.group(1), m.group(2)
            literal = expr
            while literal.startswith("(") and literal.endswith(")"):
                literal = literal[1:-1].strip()
            if ZERO_LITERAL_RE.fullmatch(literal):
                idents = ["0"]
            else:
                idents = MACRO_IDENT_RE.findall(expr)
            for ident in dict.fromkeys(idents):
                if ident in ("defined", "and", "or", "not") or ident in STANDARD_CONDITIONAL_MACROS:
                    continue
                found.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "directive": f"#{directive}",
                        "symbol": ident,
                        "expression": expr,
                    }
                )
    return found


def _inspect_compiled_objects(
    manifest: Manifest,
    *,
    build_dir: Path,
    cmake: str,
) -> dict[str, Any]:
    """Build library static archives and inspect vtables, RTTI, exceptions, and .init_array recursively (T4)."""
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake not found: {cmake!r}")

    use_emb = manifest.embedded.enabled and shutil.which(manifest.embedded.cxx_compiler or manifest.embedded.c_compiler)
    if use_emb:
        cc_bin = shutil.which(manifest.embedded.c_compiler)
        cxx_bin = shutil.which(manifest.embedded.cxx_compiler)
        nm_bin = shutil.which(manifest.embedded.nm_tool) or "arm-none-eabi-nm"
        readelf_bin = shutil.which("arm-none-eabi-readelf") or shutil.which("readelf")
        cfg_cmd = [
            cmake_bin,
            "-S",
            str(manifest.root),
            "-B",
            str(build_dir),
            "-DCMAKE_SYSTEM_NAME=Generic",
            "-DCMAKE_SYSTEM_PROCESSOR=arm",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
        ]
        if manifest.project.has_c and cc_bin:
            cfg_cmd.extend([f"-DCMAKE_C_COMPILER={cc_bin}", f"-DCMAKE_C_FLAGS={manifest.embedded.c_flags}"])
        if manifest.project.has_cpp and cxx_bin:
            cfg_cmd.extend([f"-DCMAKE_CXX_COMPILER={cxx_bin}", f"-DCMAKE_CXX_FLAGS={manifest.embedded.cxx_flags}"])
        cfg_cmd.extend(manifest.build_cmake_args)
        cfg_cmd.extend(manifest.embedded.cmake_args)
        cfg_cmd.extend(manifest.do332.cmake_args)
    else:
        cc_bin = shutil.which("clang-20") or shutil.which("clang") or shutil.which("gcc")
        cxx_bin = shutil.which("clang++-20") or shutil.which("clang++") or shutil.which("g++")
        nm_bin = shutil.which("llvm-nm-20") or shutil.which("nm") or "nm"
        readelf_bin = shutil.which("readelf")
        cfg_cmd = [cmake_bin, "-S", str(manifest.root), "-B", str(build_dir)]
        if manifest.project.has_c and cc_bin:
            cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
        if manifest.project.has_cpp and cxx_bin:
            cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
        cfg_cmd.extend(manifest.build_cmake_args)
        cfg_cmd.extend(manifest.misra.cmake_args)
        cfg_cmd.extend(manifest.do332.cmake_args)

    subprocess.run(cfg_cmd, check=True, capture_output=True, text=True)
    build_cmd = [cmake_bin, "--build", str(build_dir), "--parallel", str(os.cpu_count() or 2)]
    for t in manifest.embedded.build_targets:
        build_cmd.extend(["--target", t])
    subprocess.run(build_cmd, check=True, capture_output=True, text=True)

    # Discover archives recursively across subdirectories (excluding internal clang-ast and CMakeFiles dirs) (T4).
    archives: list[Path] = []
    seen_ar: set[Path] = set()
    for pat in manifest.embedded.artifacts:
        for p in sorted(build_dir.glob(pat)):
            rp = p.resolve()
            if rp.is_file() and rp.suffix == ".a" and rp not in seen_ar:
                seen_ar.add(rp)
                archives.append(rp)
    for p in sorted(build_dir.rglob("*.a")):
        rel_parts = p.relative_to(build_dir).parts
        if any(part in ("CMakeFiles", "clang-ast", "_deps") for part in rel_parts):
            continue
        rp = p.resolve()
        if rp.is_file() and rp not in seen_ar:
            seen_ar.add(rp)
            archives.append(rp)

    vtables: list[str] = []
    rtti_symbols: list[str] = []
    exc_symbols: list[str] = []
    init_array_sections: list[dict[str, Any]] = []

    for art in archives:
        art_rel = art.relative_to(build_dir.resolve()).as_posix()
        nm_res = subprocess.run([nm_bin, "-C", str(art)], capture_output=True, text=True)
        if nm_res.returncode:
            raise RuntimeError(f"DO-332 symbol inspection failed for {art_rel}: {nm_res.stderr.strip()}")
        if nm_res.stdout:
            for line in nm_res.stdout.splitlines():
                s = line.strip()
                if "vtable for " in s:
                    vtables.append(f"{art_rel}: {s.split('vtable for ', 1)[1]}")
                if "typeinfo for " in s or "typeinfo name for " in s:
                    rtti_symbols.append(f"{art_rel}: {s}")
                if any(
                    tok in s
                    for tok in (
                        "__cxa_throw",
                        "__cxa_begin_catch",
                        "__gxx_personality_v0",
                        "__gxx_personality_sj0",
                        "__dynamic_cast",
                    )
                ):
                    exc_symbols.append(f"{art_rel}: {s}")
        if not readelf_bin and manifest.do332.forbid_init_array:
            raise RuntimeError("readelf is required for DO-332 .init_array inspection")
        if readelf_bin:
            re_res = subprocess.run([readelf_bin, "-W", "-S", str(art)], capture_output=True, text=True)
            if re_res.returncode:
                raise RuntimeError(f"DO-332 section inspection failed for {art_rel}: {re_res.stderr.strip()}")
            if re_res.stdout:
                cur_file = art_rel
                for line in re_res.stdout.splitlines():
                    if line.startswith("File: "):
                        cur_file = line[6:].strip()
                        continue
                    if ".init_array" in line:
                        parts = line.split()
                        for idx, tok in enumerate(parts):
                            if tok.startswith(".init_array") and idx + 4 < len(parts):
                                try:
                                    sz = int(parts[idx + 4], 16)
                                except ValueError as exc:
                                    raise RuntimeError(f"Invalid {tok} size in {art_rel}") from exc
                                if sz > 0:
                                    init_array_sections.append({"file": cur_file, "section": tok, "size_bytes": sz})

    return {
        "archives_inspected": [a.relative_to(build_dir.resolve()).as_posix() for a in archives],
        "vtables": sorted(set(vtables)),
        "rtti_symbols": sorted(set(rtti_symbols)),
        "exception_symbols": sorted(set(exc_symbols)),
        "init_array_sections": init_array_sections,
    }


def _live_instantiations(manifest: Manifest, path: Path) -> tuple[str, str, dict[str, dict[str, int]]]:
    """Bind every coverage cell to this audit. A registry match is still a static observation."""
    checksum = file_digest(path)
    data = read_report(path)
    head = git_head(manifest.root)
    verdict = evaluate("coverage", data, manifest=manifest, head=head, strict=head is not None)
    if not verdict.passed:
        raise RuntimeError(", ".join(verdict.reasons))
    if head is None and (data.get("evidence") or {}).get("inputs") != input_inventory(manifest):
        raise RuntimeError("Unverified coverage input inventory")
    gaps = matrix_gaps(manifest, data)
    if gaps:
        raise RuntimeError(", ".join(gaps))
    if any(any((data.get(key) or {}).values()) for key in ("missing_sources", "uninstantiated_templates")):
        raise RuntimeError("Coverage reports missing sources or uninstantiated templates")
    covered, count = coverage_counts(data, "instantiations")
    by_config = {}
    for key, cell in sorted(data["configs"].items()):
        inst = cell["totals"]["instantiations"]
        by_config[key] = {field: inst[field] for field in ("covered", "missed", "count")}
    if file_digest(path) != checksum:
        raise RuntimeError("Coverage report changed during DO-332 inspection")
    summary = f"{covered}/{count} ({floor_percent(covered, count):.2f}%)" if count else "n/a"
    return checksum, summary, by_config


def _render_do332_markdown(report: dict[str, Any]) -> str:
    obj = report["object_inspection"]
    lines: list[str] = [
        f"# {report['project']} — DO-332 OOT Inventory & Deactivated Code Audit",
        "",
        "## Summary",
        "",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **Status:** **{'PASS' if not report['violations'] else 'FAIL'}** ({len(report['violations'])} violation(s))",
        f"- **Archives inspected:** {len(obj['archives_inspected'])} ({', '.join(f'`{a}`' for a in obj['archives_inspected']) or 'none'})",
        f"- **Virtual methods declared:** {len(report['virtual_methods'])} (vtables in archives: {len(obj['vtables'])})",
        f"- **Class inheritance records:** {len(report['inheritance'])} (max depth: {report['max_observed_inheritance_depth']})",
        f"- **RTTI symbols:** {len(obj['rtti_symbols'])} | **Exception symbols:** {len(obj['exception_symbols'])} | **Non-empty `.init_array` sections:** {len(obj['init_array_sections'])}",
        f"- **Live instantiation coverage** {report['template_instantiations']}",
        f"- **Deactivated / conditional directives audited:** {len(report['conditionals'])} (registry entries: {len(report['deactivated_registry'])})",
        "",
    ]
    if report["instantiations_by_config"]:
        lines.extend(["| Coverage cell | Covered | Total |", "| :--- | ---: | ---: |"])
        for cell, counts in report["instantiations_by_config"].items():
            lines.append(f"| {cell} | {counts['covered']} | {counts['count']} |")
    else:
        lines.append("No verified live coverage attached.")
    lines.extend(["", "## Virtual Dispatch Inventory (DO-332 §OO.6.7.1)", ""])
    if report["virtual_methods"]:
        lines.append("| Location | Pure Virtual | Signature |")
        lines.append("| :--- | :---: | :--- |")
        for vm in report["virtual_methods"]:
            sig = vm["signature"].replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{vm['file']}:{vm['line']}` | {'yes' if vm['pure_virtual'] else 'no'} | `{sig}` |")
    else:
        lines.append("*(none — no virtual dispatch in library)*")

    lines.extend(["", "## Deactivated Code & Compile-Time Configuration (DO-178C §6.4.4.3.d)", ""])
    lines.extend(["Registry matches identify conditional directives. Verifying the build states of each "
                  "conditional requires separate evidence.", ""])
    if report["deactivated_registry"]:
        lines.append("| ID | Kind | Symbol | Files | Matched | Rationale |")
        lines.append("| :--- | :--- | :--- | :--- | :---: | :--- |")
        for d in report["deactivated_registry"]:
            rat = d["rationale"].replace("|", "\\|")
            files = ", ".join(f"`{f}`" for f in d["files"])
            lines.append(f"| `{d['id']}` | `{d['kind']}` | `{d['symbol']}` | {files} | {d['matched_count']} | {rat} |")
    else:
        lines.append("*(no deactivated-code registry entries)*")

    if report["violations"]:
        lines.extend(["", "## Violations", ""])
        for v in report["violations"]:
            lines.append(f"- {v}")
    lines.append("")
    return "\n".join(lines)


def run_do332_check(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    out_dir: Path | None = None,
    coverage_dir: Path | None = None,
    cmake: str = "cmake",
) -> int:
    cfg = manifest.do332
    if not cfg.enabled:
        print(f"[DO-332] Disabled in {manifest.path}; skipping.")
        return 0

    bdir = (build_dir or (manifest.root / "build-do332")).resolve()
    odir = (out_dir or (bdir / "do332")).resolve()
    bdir.mkdir(parents=True, exist_ok=True)
    odir.mkdir(parents=True, exist_ok=True)

    project_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    if not project_files:
        raise RuntimeError("No owned project sources matched for DO-332 inspection")
    has_compiled_sources = any(p.suffix.lower() in COMPILED_EXTS for p in project_files)
    inheritance, virtuals, hazards = _scan_oot_sources_ast(manifest, project_files, build_dir=bdir, cmake=cmake)
    conditionals = _scan_conditionals(manifest, project_files)
    obj_info = _inspect_compiled_objects(manifest, build_dir=bdir, cmake=cmake)

    cmake_text = (
        (manifest.root / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
        if (manifest.root / "CMakeLists.txt").is_file()
        else ""
    )

    entries: tuple[DeactivatedEntry, ...] = ()
    if cfg.deactivated_code:
        reg_path = manifest.root / cfg.deactivated_code
        if reg_path.is_file():
            entries = load_deactivated_registry(reg_path)

    violations: list[str] = []

    if has_compiled_sources and not obj_info["archives_inspected"]:
        violations.append(
            f"No static library archives (*.a) found under '{bdir}' for object-level RTTI/exception/.init_array inspection"
        )

    if cfg.forbid_rtti and obj_info["rtti_symbols"]:
        violations.append(f"RTTI symbols found in library archives: {obj_info['rtti_symbols']}")
    if cfg.forbid_exceptions and obj_info["exception_symbols"]:
        violations.append(f"C++ exception/dynamic_cast symbols found in library archives: {obj_info['exception_symbols']}")
    if cfg.forbid_init_array and obj_info["init_array_sections"]:
        violations.append(f"Non-empty .init_array (dynamic static initializers) found: {obj_info['init_array_sections']}")
    if cfg.forbid_virtual_dispatch and (virtuals or obj_info["vtables"]):
        violations.append(
            f"Virtual dispatch forbidden: found {len(virtuals)} virtual method(s) "
            f"and {len(obj_info['vtables'])} vtable(s)"
        )

    for h in hazards:
        if h["kind"] == "dynamic_cast" and cfg.forbid_dynamic_cast:
            violations.append(f"Forbidden dynamic_cast at {h['file']}:{h['line']}")
        elif h["kind"] == "typeid" and cfg.forbid_rtti:
            violations.append(f"Forbidden typeid (RTTI) at {h['file']}:{h['line']}")
        elif h["kind"] in ("try_catch", "throw") and cfg.forbid_exceptions:
            violations.append(f"Forbidden C++ exception construct ({h['kind']}) at {h['file']}:{h['line']}")

    max_observed_depth = 0
    for inh in inheritance:
        depth = int(inh.get("inheritance_depth", 0))
        max_observed_depth = max(max_observed_depth, depth)
        if cfg.forbid_multiple_inheritance and inh["base_count"] > 1:
            violations.append(
                f"Multiple inheritance at {inh['file']}:{inh['line']} (`{inh['class']}` inherits from {inh['bases']})"
            )
        if inh["virtual_inheritance"]:
            violations.append(f"Virtual inheritance forbidden at {inh['file']}:{inh['line']} (`{inh['class']}`)")
        if cfg.max_inheritance_depth >= 0 and depth > cfg.max_inheritance_depth:
            violations.append(
                f"Inheritance depth {depth} exceeds do332.max_inheritance_depth={cfg.max_inheritance_depth} "
                f"at {inh['file']}:{inh['line']} (`{inh['class']}`)"
            )

    # Audit conditional compilation against deactivated_code.toml
    entry_hits: dict[str, int] = {e.id: 0 for e in entries}
    for cond in conditionals:
        matched = False
        for e in entries:
            if e.matches(cond["file"], cond["symbol"]):
                entry_hits[e.id] += 1
                matched = True
                break
        if not matched and cfg.fail_on_undocumented_ifdefs:
            violations.append(
                f"Undocumented conditional compilation '{cond['directive']} {cond['symbol']}' at {cond['file']}:{cond['line']} "
                "(register in deactivated_code.toml)"
            )

    # Also allow compile_option entries scoped to CMakeLists.txt / Makefile to match build files
    for e in entries:
        if e.kind == "compile_option" and e.symbol != "0" and entry_hits[e.id] == 0:
            for fpat in e.files:
                cand = manifest.root / fpat
                if cand.is_file() and e.symbol in cand.read_text(encoding="utf-8", errors="replace"):
                    entry_hits[e.id] += 1
                elif fpat == "CMakeLists.txt" and e.symbol in cmake_text:
                    entry_hits[e.id] += 1

    if cfg.fail_on_stale_deactivated:
        for e in entries:
            if entry_hits[e.id] == 0 and not e.allow_unused:
                violations.append(f"Stale deactivated-code registry entry {e.id} (`{e.symbol}` matched 0 locations)")

    # Pull template instantiation coverage ONLY from live --coverage-dir (never committed baseline).
    head_commit = get_git_commit(manifest.root)
    inst_summary = "n/a"
    coverage_digest = None
    inst_by_config: dict[str, dict[str, int]] = {}
    if coverage_dir is not None:
        cov_res_path = coverage_dir / "coverage_result.json"
        try:
            coverage_digest, inst_summary, inst_by_config = _live_instantiations(manifest, cov_res_path)
        except (RuntimeError, ValueError, OSError, TypeError, AttributeError) as exc:
            violations.append(f"Invalid live coverage {cov_res_path}: {exc}")

    report: dict[str, Any] = {
        "schema_version": 2,
        "project": manifest.project.name,
        "status": "PASS" if not violations else "FAIL",
        "git_commit": head_commit,
        "git_dirty": is_git_dirty(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "object_inspection": obj_info,
        "inheritance": inheritance,
        "max_observed_inheritance_depth": max_observed_depth,
        "virtual_methods": virtuals,
        "hazards": hazards,
        "template_instantiations": inst_summary,
        "coverage_result_sha256": coverage_digest,
        "instantiations_by_config": inst_by_config,
        "conditionals": conditionals,
        "deactivated_registry": [
            {
                "id": e.id,
                "kind": e.kind,
                "symbol": e.symbol,
                "files": list(e.files),
                "rationale": e.rationale,
                "verification": e.verification,
                "matched_count": entry_hits[e.id],
            }
            for e in entries
        ],
        "violations": violations,
    }

    stamp(manifest, "do332", report)
    (odir / "do332.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "do332.md").write_text(_render_do332_markdown(report), encoding="utf-8")

    print(
        f"[DO-332] {manifest.project.name}: archives={len(obj_info['archives_inspected'])} | "
        f"virtuals={len(virtuals)} | vtables={len(obj_info['vtables'])} | "
        f"max_inh_depth={max_observed_depth} | "
        f"rtti={len(obj_info['rtti_symbols'])} | exc={len(obj_info['exception_symbols'])} | "
        f"init_array={len(obj_info['init_array_sections'])} | "
        f"deactivated_entries={len(entries)} | violations={len(violations)}"
    )
    print(f"[DO-332] Wrote {odir / 'do332.json'} and {odir / 'do332.md'}")

    if violations:
        print("\nERROR: DO-332 / deactivated-code check failed:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
    else:
        print("[DO-332] PASS: OOT safety and deactivated-code registry checks satisfied.")
    return evaluate("do332", report).exit_code
