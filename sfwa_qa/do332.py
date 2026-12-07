"""DO-332 Object-Oriented Technology (OOT) inventory (Clang AST) and DO-178C §6.4.4.3.d deactivated-code audit."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .coverage import commits_match, get_git_commit, load_coverage_metadata
from .manifest import Manifest, ManifestError, resolve_project_files

CPP_EXTS = frozenset({".hpp", ".hh", ".hxx", ".cpp", ".cc", ".cxx"})
CPP_TU_EXTS = frozenset({".cpp", ".cc", ".cxx"})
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

IFDEF_RE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif)\s+(.+)$")
MACRO_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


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


def _base_class_key(qual_type: str) -> str:
    """Normalize a base class qualType for hierarchy graph lookup."""
    s = qual_type.strip()
    for prefix in ("class ", "struct ", "const ", "volatile "):
        if s.startswith(prefix):
            s = s[len(prefix) :].strip()
    return s


def _walk_clang_oot_ast(
    ast: dict[str, Any],
    *,
    owned_abs: dict[str, str],
) -> tuple[
    dict[tuple[str, int, str], dict[str, Any]],
    dict[tuple[str, int, str], dict[str, Any]],
    dict[tuple[str, int, str], dict[str, Any]],
    set[str],
]:
    """Walk Clang `-Xclang -ast-dump=json` tree to extract exact inheritance, virtuals, and hazards (R9)."""
    state: dict[str, Any] = {"file": None, "line": 0}
    seen_files: set[str] = set()
    inheritance: dict[tuple[str, int, str], dict[str, Any]] = {}
    virtuals: dict[tuple[str, int, str], dict[str, Any]] = {}
    hazards: dict[tuple[str, int, str], dict[str, Any]] = {}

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

    def _walk(node: dict[str, Any], ns_stack: tuple[str, ...]) -> None:
        r = node.get("range") or {}
        _update_loc(r.get("begin"))
        _update_loc(node.get("loc"))
        cur_rel = _resolve_owned(state["file"])
        cur_line = int(state["line"] or 0)
        if cur_rel is not None:
            seen_files.add(cur_rel)

        kind = node.get("kind")
        if kind == "ClassTemplateSpecializationDecl":
            # Avoid duplicating primary ClassTemplateDecl inheritance records.
            _update_loc(r.get("end"))
            return

        new_ns = ns_stack
        if kind == "NamespaceDecl" and node.get("name"):
            new_ns = (*ns_stack, str(node["name"]))
        elif kind == "CXXRecordDecl" and node.get("name"):
            cname = str(node["name"])
            qual_name = "::".join((*ns_stack, cname))
            new_ns = (*ns_stack, cname)
            if cur_rel is not None and not node.get("isImplicit") and node.get("completeDefinition"):
                bases_raw = node.get("bases") or []
                if bases_raw:
                    bases_list: list[str] = []
                    is_virt = False
                    for b in bases_raw:
                        if not isinstance(b, dict):
                            continue
                        bt = (b.get("type") or {}).get("qualType") or ""
                        bases_list.append(_base_class_key(str(bt)))
                        if b.get("isVirtual"):
                            is_virt = True
                    key = (cur_rel, cur_line, qual_name)
                    inheritance[key] = {
                        "file": cur_rel,
                        "line": cur_line,
                        "class": qual_name,
                        "short_name": cname,
                        "bases": bases_list,
                        "base_count": len(bases_list),
                        "virtual_inheritance": is_virt,
                    }
        elif (
            cur_rel is not None
            and kind in ("CXXMethodDecl", "CXXDestructorDecl", "CXXConversionDecl")
            and not node.get("isImplicit")
            and (node.get("virtual") or node.get("pure"))
        ):
            mname = str(node.get("name") or "")
            mtype = str((node.get("type") or {}).get("qualType") or "")
            qual = "::".join((*ns_stack, mname)) if ns_stack else mname
            sig = f"{qual} : {mtype}" if mtype else qual
            vkey = (cur_rel, cur_line, sig)
            virtuals[vkey] = {
                "file": cur_rel,
                "line": cur_line,
                "signature": sig,
                "pure_virtual": bool(node.get("pure")),
            }
        elif cur_rel is not None:
            hkind: str | None = None
            if kind == "CXXDynamicCastExpr":
                hkind = "dynamic_cast"
            elif kind == "CXXTypeidExpr":
                hkind = "typeid"
            elif kind in ("CXXTryStmt", "CXXCatchStmt"):
                hkind = "try_catch"
            elif kind == "CXXThrowExpr":
                hkind = "throw"
            if hkind is not None:
                hkey = (cur_rel, cur_line, hkind)
                hazards[hkey] = {"file": cur_rel, "line": cur_line, "kind": hkind, "snippet": kind}

        for child in node.get("inner") or []:
            if isinstance(child, dict):
                _walk(child, new_ns)
        _update_loc(r.get("end"))

    _walk(ast, ())
    return inheritance, virtuals, hazards, seen_files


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


def _ccdb_entry_to_oot_ast_cmd(entry: dict[str, Any], cxx_bin: str) -> tuple[list[str], Path] | None:
    file_str = entry.get("file")
    dir_str = entry.get("directory")
    if not file_str or not dir_str:
        return None
    if Path(file_str).suffix.lower() not in CPP_TU_EXTS:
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
        if tok in ("-c", "-MD", "-MMD", "-MP", "-fno-exceptions", "-fno-rtti"):
            continue
        filtered.append(tok)
    filtered.extend(["-Xclang", "-ast-dump=json", "-fsyntax-only"])
    return filtered, Path(dir_str)


def _scan_oot_sources_ast(
    manifest: Manifest,
    project_files: list[Path],
    *,
    build_dir: Path,
    cmake: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan C++ project files with Clang `-Xclang -ast-dump=json` (R9, T4)."""
    cpp_files = [p for p in project_files if p.suffix.lower() in CPP_EXTS]
    if not cpp_files:
        return [], [], []

    cxx_bin = shutil.which("clang++-20") or shutil.which("clang++")
    if cxx_bin is None:
        raise RuntimeError("Clang C++ compiler (clang++-20 or clang++) is required for DO-332 AST inspection")

    root_res = manifest.root.resolve()
    owned_abs: dict[str, str] = {}
    for p in cpp_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    all_inh: dict[tuple[str, int, str], dict[str, Any]] = {}
    all_virt: dict[tuple[str, int, str], dict[str, Any]] = {}
    all_haz: dict[tuple[str, int, str], dict[str, Any]] = {}
    seen_owned: set[str] = set()

    def _run_ast_cmd(cmd: list[str], cwd: Path) -> None:
        res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
        if not res.stdout.strip():
            return
        try:
            ast = json.loads(res.stdout)
        except json.JSONDecodeError:
            return
        inh, virt, haz, seen = _walk_clang_oot_ast(ast, owned_abs=owned_abs)
        all_inh.update(inh)
        all_virt.update(virt)
        all_haz.update(haz)
        seen_owned.update(seen)

    # First configure a host Clang compile_commands.json to get exact project include paths & defines.
    ast_bdir = build_dir / "clang-ast"
    ccdb_path = _generate_clang_ccdb_for_ast(manifest, ast_bdir, cmake)
    include_flags: list[str] = []
    std_flag = f"-std={manifest.project.cpp_std or 'c++17'}"
    if ccdb_path is not None:
        entries = json.loads(ccdb_path.read_text(encoding="utf-8"))
        owned_tus: list[dict[str, Any]] = []
        other_tus: list[dict[str, Any]] = []
        for e in entries:
            f = e.get("file")
            if not isinstance(f, str) or Path(f).suffix.lower() not in CPP_TU_EXTS:
                continue
            parsed = _ccdb_entry_to_oot_ast_cmd(e, cxx_bin)
            if parsed is not None:
                # Harvest -I / -isystem / -D flags for standalone fallback on unincluded headers.
                toks = parsed[0]
                for i, tok in enumerate(toks):
                    if tok.startswith(("-I", "-D")) and tok not in include_flags:
                        include_flags.append(tok)
                    elif tok in ("-I", "-isystem", "-D") and i + 1 < len(toks):
                        pair = f"{tok}{toks[i + 1]}" if tok != "-isystem" else f"-I{toks[i + 1]}"
                        if pair not in include_flags:
                            include_flags.append(pair)
            fp = str(Path(f).resolve())
            if fp in owned_abs:
                owned_tus.append(e)
            else:
                other_tus.append(e)

        for e in owned_tus:
            parsed = _ccdb_entry_to_oot_ast_cmd(e, cxx_bin)
            if parsed is not None:
                _run_ast_cmd(*parsed)
        all_owned_rels = set(owned_abs.values())
        for e in other_tus:
            if all_owned_rels.issubset(seen_owned):
                break
            parsed = _ccdb_entry_to_oot_ast_cmd(e, cxx_bin)
            if parsed is not None:
                _run_ast_cmd(*parsed)

    # Any owned C++ header/source not yet seen in a TU is parsed directly as C++ with discovered -I flags.
    inc_dir = manifest.root / "include"
    if inc_dir.is_dir() and f"-I{inc_dir}" not in include_flags:
        include_flags.append(f"-I{inc_dir}")
    for p in cpp_files:
        rel = p.relative_to(root_res).as_posix()
        if rel in seen_owned:
            continue
        cmd = [cxx_bin, "-x", "c++", std_flag, *include_flags, "-Xclang", "-ast-dump=json", "-fsyntax-only", str(p)]
        _run_ast_cmd(cmd, manifest.root)

    inh_list = sorted(all_inh.values(), key=lambda x: (x["file"], x["line"], x["class"]))
    _compute_inheritance_depths(inh_list)
    virt_list = sorted(all_virt.values(), key=lambda x: (x["file"], x["line"], x["signature"]))
    haz_list = sorted(all_haz.values(), key=lambda x: (x["file"], x["line"], x["kind"]))
    return inh_list, virt_list, haz_list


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
        if nm_res.returncode == 0:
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
        if readelf_bin:
            re_res = subprocess.run([readelf_bin, "-W", "-S", str(art)], capture_output=True, text=True)
            if re_res.returncode == 0:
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
                                except ValueError:
                                    sz = 0
                                if sz > 0:
                                    init_array_sections.append({"file": cur_file, "section": tok, "size_bytes": sz})

    return {
        "archives_inspected": [a.relative_to(build_dir.resolve()).as_posix() for a in archives],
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
        f"- **Archives inspected:** {len(obj['archives_inspected'])} ({', '.join(f'`{a}`' for a in obj['archives_inspected']) or 'none'})",
        f"- **Virtual methods declared:** {len(report['virtual_methods'])} (vtables in archives: {len(obj['vtables'])})",
        f"- **Class inheritance records:** {len(report['inheritance'])} (max depth: {report['max_observed_inheritance_depth']})",
        f"- **RTTI symbols:** {len(obj['rtti_symbols'])} | **Exception symbols:** {len(obj['exception_symbols'])} | **Non-empty `.init_array` sections:** {len(obj['init_array_sections'])}",
        f"- **Template instantiations (from live coverage):** `{report['template_instantiations']}`",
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

    # Pull template instantiation coverage ONLY from live --coverage-dir (never committed baseline).
    head_commit = get_git_commit(manifest.root)
    inst_summary = "n/a"
    if coverage_dir is not None:
        cov_res_path = coverage_dir / "coverage_result.json"
        cov_json_path = coverage_dir / "coverage.json"
        if cov_res_path.is_file():
            cdata = json.loads(cov_res_path.read_text(encoding="utf-8"))
            if head_commit is not None and not commits_match(head_commit, cdata.get("git_commit")):
                violations.append(
                    f"Coverage result '{cov_res_path}' commit '{cdata.get('git_commit')}' != HEAD '{head_commit}'"
                )
            p_cfg = cdata.get("configs", {}).get(cdata.get("primary_config", "default"), {})
            inst = p_cfg.get("totals", {}).get("instantiations")
            if isinstance(inst, dict) and inst.get("count", 0) > 0:
                inst_summary = f"{inst['covered']}/{inst['count']} ({inst['percent']}%)"
        elif cov_json_path.is_file():
            meta = load_coverage_metadata(coverage_dir)
            if head_commit is not None and meta.get("git_commit") and not commits_match(head_commit, meta.get("git_commit")):
                violations.append(
                    f"Coverage dir '{coverage_dir}' commit '{meta.get('git_commit')}' != HEAD '{head_commit}'"
                )
            exp = json.loads(cov_json_path.read_text(encoding="utf-8"))
            inst = exp.get("data", [{}])[0].get("totals", {}).get("instantiations")
            if isinstance(inst, dict) and inst.get("count", 0) > 0:
                pct = round(100.0 * int(inst["covered"]) / int(inst["count"]), 2)
                inst_summary = f"{inst['covered']}/{inst['count']} ({pct}%)"

    report: dict[str, Any] = {
        "schema_version": 2,
        "project": manifest.project.name,
        "git_commit": head_commit,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "object_inspection": obj_info,
        "inheritance": inheritance,
        "max_observed_inheritance_depth": max_observed_depth,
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
        return 1
    print("[DO-332] PASS: OOT safety and deactivated-code registry checks satisfied.")
    return 0
