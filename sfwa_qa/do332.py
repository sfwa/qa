"""DO-332 Object-Oriented Technology (OOT) inventory and DO-178C §6.4.4.3.d deactivated-code audit."""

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

from .coverage import get_git_commit
from .manifest import Manifest, ManifestError, resolve_project_files

CPP_EXTS = frozenset({".hpp", ".hh", ".hxx", ".cpp", ".cc", ".cxx"})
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

CLASS_DECL_RE = re.compile(
    r"^\s*(?:class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:final\s*)?:\s*([^{;]+)\{"
)
VIRTUAL_METHOD_RE = re.compile(r"\bvirtual\b([^;{}]+)[;{]")
IFDEF_RE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif)\s+(.+)$")
MACRO_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
HAZARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dynamic_cast", re.compile(r"\bdynamic_cast\s*<")),
    ("typeid", re.compile(r"\btypeid\s*\(")),
    ("try_catch", re.compile(r"\b(?:try|catch)\b")),
    ("throw", re.compile(r"\bthrow\b")),
)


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
        eid = str(item.get("id", "")).strip()
        kind = str(item.get("kind", "")).strip()
        symbol = str(item.get("symbol", "")).strip()
        rationale = str(item.get("rationale", "")).strip()
        verification = str(item.get("verification", "")).strip()
        files = tuple(str(x).strip() for x in item.get("files", []) if str(x).strip())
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


def _strip_comments_and_strings(text: str) -> str:
    """Replace comments and string/char literals with spaces while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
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
    return "".join(out)


def _scan_oot_sources(manifest: Manifest, project_files: list[Path]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (inheritance_records, virtual_methods, hazard_hits)."""
    root_res = manifest.root.resolve()
    inheritance: list[dict[str, Any]] = []
    virtuals: list[dict[str, Any]] = []
    hazards: list[dict[str, Any]] = []

    for path in project_files:
        if path.suffix.lower() not in CPP_EXTS:
            continue
        rel = path.relative_to(root_res).as_posix()
        cleaned = _strip_comments_and_strings(path.read_text(encoding="utf-8", errors="replace"))
        for vm in VIRTUAL_METHOD_RE.finditer(cleaned):
            sig = re.sub(r"\s+", " ", vm.group(1)).strip()
            # Skip virtual base class inheritance (already captured by CLASS_DECL_RE; lacks '(')
            if "(" not in sig:
                continue
            lineno = cleaned.count("\n", 0, vm.start()) + 1
            virtuals.append(
                {
                    "file": rel,
                    "line": lineno,
                    "signature": sig,
                    "pure_virtual": "= 0" in sig,
                }
            )
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            cm = CLASS_DECL_RE.match(line)
            if cm:
                cname = cm.group(1)
                bases_raw = [b.strip() for b in cm.group(2).split(",") if b.strip()]
                is_virtual_base = any("virtual" in b.split() for b in bases_raw)
                inheritance.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "class": cname,
                        "bases": bases_raw,
                        "base_count": len(bases_raw),
                        "virtual_inheritance": is_virtual_base,
                    }
                )
            for hkind, hre in HAZARD_PATTERNS:
                if hre.search(line):
                    hazards.append({"file": rel, "line": lineno, "kind": hkind, "snippet": line.strip()[:100]})

    return inheritance, virtuals, hazards


def _scan_conditionals(manifest: Manifest, project_files: list[Path]) -> list[dict[str, Any]]:
    """Find non-guard conditional compilation directives in owned sources/headers."""
    root_res = manifest.root.resolve()
    found: list[dict[str, Any]] = []

    for path in project_files:
        rel = path.relative_to(root_res).as_posix()
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        include_guard_macro: str | None = None
        if path.suffix.lower() in HEADER_EXTS:
            for idx, ln in enumerate(raw_lines):
                m = re.match(r"^\s*#\s*ifndef\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", ln)
                if m:
                    macro = m.group(1)
                    # Confirm matching #define on one of the next few lines
                    for nxt in raw_lines[idx + 1 : idx + 4]:
                        if re.match(rf"^\s*#\s*define\s+{re.escape(macro)}\b", nxt):
                            include_guard_macro = macro
                            break
                    break

        for lineno, ln in enumerate(raw_lines, start=1):
            m = IFDEF_RE.match(ln)
            if not m:
                continue
            directive, expr = m.group(1), m.group(2)
            # Strip trailing // or /* comment
            expr = re.sub(r"//.*$|/\*.*?\*/", "", expr).strip()
            idents = [
                tok
                for tok in MACRO_IDENT_RE.findall(expr)
                if tok not in ("defined", "and", "or", "not") and not tok.isdigit()
            ]
            for ident in idents:
                if ident == include_guard_macro or ident in STANDARD_CONDITIONAL_MACROS:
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
    """Build library static archives and inspect vtables, RTTI, exceptions, and .init_array."""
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
    subprocess.run([cmake_bin, "--build", str(build_dir), "--parallel", str(os.cpu_count() or 2)], check=True, capture_output=True, text=True)

    archives = sorted(p.resolve() for p in build_dir.glob("*.a") if p.is_file())
    vtables: list[str] = []
    rtti_symbols: list[str] = []
    exc_symbols: list[str] = []
    init_array_sections: list[dict[str, Any]] = []

    for art in archives:
        nm_res = subprocess.run([nm_bin, "-C", str(art)], capture_output=True, text=True)
        if nm_res.returncode == 0:
            for line in nm_res.stdout.splitlines():
                s = line.strip()
                if "vtable for " in s:
                    vtables.append(f"{art.name}: {s.split('vtable for ', 1)[1]}")
                if "typeinfo for " in s or "typeinfo name for " in s:
                    rtti_symbols.append(f"{art.name}: {s}")
                if any(tok in s for tok in ("__cxa_throw", "__cxa_begin_catch", "__gxx_personality_v0", "__dynamic_cast")):
                    exc_symbols.append(f"{art.name}: {s}")
        if readelf_bin:
            re_res = subprocess.run([readelf_bin, "-W", "-S", str(art)], capture_output=True, text=True)
            if re_res.returncode == 0:
                cur_file = art.name
                for line in re_res.stdout.splitlines():
                    if line.startswith("File: "):
                        cur_file = line[6:].strip()
                        continue
                    if ".init_array" in line:
                        parts = line.split()
                        # Find hex size token (usually column after offset)
                        for idx, tok in enumerate(parts):
                            if tok.startswith(".init_array") and idx + 4 < len(parts):
                                try:
                                    sz = int(parts[idx + 4], 16)
                                except ValueError:
                                    sz = 0
                                if sz > 0:
                                    init_array_sections.append({"file": cur_file, "section": tok, "size_bytes": sz})

    return {
        "archives_inspected": [a.name for a in archives],
        "vtables": sorted(set(vtables)),
        "rtti_symbols": sorted(set(rtti_symbols)),
        "exception_symbols": sorted(set(exc_symbols)),
        "init_array_sections": init_array_sections,
    }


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
        f"- **Virtual methods declared:** {len(report['virtual_methods'])} (vtables in archives: {len(obj['vtables'])})",
        f"- **Class inheritance records:** {len(report['inheritance'])}",
        f"- **RTTI symbols:** {len(obj['rtti_symbols'])} | **Exception symbols:** {len(obj['exception_symbols'])} | **Non-empty `.init_array` sections:** {len(obj['init_array_sections'])}",
        f"- **Template instantiations (from baseline/coverage):** `{report['template_instantiations']}`",
        f"- **Deactivated / conditional directives audited:** {len(report['conditionals'])} (registry entries: {len(report['deactivated_registry'])})",
        "",
        "## Virtual Dispatch Inventory (DO-332 §OO.6.7.1)",
        "",
    ]
    if report["virtual_methods"]:
        lines.append("| Location | Pure Virtual | Signature |")
        lines.append("| :--- | :---: | :--- |")
        for vm in report["virtual_methods"]:
            sig = vm["signature"].replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{vm['file']}:{vm['line']}` | {'yes' if vm['pure_virtual'] else 'no'} | `{sig}` |")
    else:
        lines.append("*(none — no virtual dispatch in library)*")

    lines.extend(["", "## Deactivated Code & Compile-Time Configuration (DO-178C §6.4.4.3.d)", ""])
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
    inheritance, virtuals, hazards = _scan_oot_sources(manifest, project_files)
    conditionals = _scan_conditionals(manifest, project_files)
    obj_info = _inspect_compiled_objects(manifest, build_dir=bdir, cmake=cmake)

    # Also check CMakeLists.txt for compile_option deactivated entries if present
    cmake_text = (manifest.root / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace") if (manifest.root / "CMakeLists.txt").is_file() else ""

    entries: tuple[DeactivatedEntry, ...] = ()
    if cfg.deactivated_code:
        reg_path = manifest.root / cfg.deactivated_code
        if reg_path.is_file():
            entries = load_deactivated_registry(reg_path)

    violations: list[str] = []

    if cfg.forbid_rtti and obj_info["rtti_symbols"]:
        violations.append(f"RTTI symbols found in library archives: {obj_info['rtti_symbols']}")
    if cfg.forbid_exceptions and obj_info["exception_symbols"]:
        violations.append(f"C++ exception/dynamic_cast symbols found in library archives: {obj_info['exception_symbols']}")
    if cfg.forbid_init_array and obj_info["init_array_sections"]:
        violations.append(f"Non-empty .init_array (dynamic static initializers) found: {obj_info['init_array_sections']}")

    for h in hazards:
        if h["kind"] == "dynamic_cast" and cfg.forbid_dynamic_cast:
            violations.append(f"Forbidden dynamic_cast at {h['file']}:{h['line']}")
        elif h["kind"] == "typeid" and cfg.forbid_rtti:
            violations.append(f"Forbidden typeid (RTTI) at {h['file']}:{h['line']}")
        elif h["kind"] in ("try_catch", "throw") and cfg.forbid_exceptions:
            violations.append(f"Forbidden C++ exception keyword ({h['kind']}) at {h['file']}:{h['line']}")

    for inh in inheritance:
        if cfg.forbid_multiple_inheritance and inh["base_count"] > 1:
            violations.append(f"Multiple inheritance at {inh['file']}:{inh['line']} (`{inh['class']}`)")
        if inh["virtual_inheritance"]:
            violations.append(f"Virtual inheritance forbidden at {inh['file']}:{inh['line']} (`{inh['class']}`)")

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
        if e.kind == "compile_option" and entry_hits[e.id] == 0:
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

    # Pull template instantiation coverage from coverage_baseline.json if present
    inst_summary = "n/a"
    if manifest.coverage.baseline and (manifest.root / manifest.coverage.baseline).is_file():
        bdata = json.loads((manifest.root / manifest.coverage.baseline).read_text(encoding="utf-8"))
        p_cfg = bdata.get("configs", {}).get(bdata.get("primary_config", "default"), {})
        inst = p_cfg.get("totals", {}).get("instantiations")
        if isinstance(inst, dict) and inst.get("count", 0) > 0:
            inst_summary = f"{inst['covered']}/{inst['count']} ({inst['percent']}%)"

    report: dict[str, Any] = {
        "schema_version": 1,
        "project": manifest.project.name,
        "git_commit": get_git_commit(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "object_inspection": obj_info,
        "inheritance": inheritance,
        "virtual_methods": virtuals,
        "hazards": hazards,
        "template_instantiations": inst_summary,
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

    (odir / "do332.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "do332.md").write_text(_render_do332_markdown(report), encoding="utf-8")

    print(
        f"[DO-332] {manifest.project.name}: virtuals={len(virtuals)} | vtables={len(obj_info['vtables'])} | "
        f"rtti={len(obj_info['rtti_symbols'])} | exc={len(obj_info['exception_symbols'])} | "
        f"init_array={len(obj_info['init_array_sections'])} | "
        f"deactivated_entries={len(entries)} | violations={len(violations)}"
    )
    print(f"[DO-332] Wrote {odir / 'do332.json'} and {odir / 'do332.md'}")

    if violations:
        print("\nERROR: DO-332 / deactivated-code check failed:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("[DO-332] PASS: OOT safety and deactivated-code registry checks satisfied.")
    return 0
