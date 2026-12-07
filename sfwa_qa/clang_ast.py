"""In-process libclang AST engine (with Clang JSON AST fallback) for C++ template & DO-332 OOT analysis.

Replaces whole-TU JSON AST dumps that OOM on Eigen-heavy translation units (N1), avoids
delta-encoded location drift (N20), captures exact (line, col) spans for multi-member lines (N14),
and inspects explicit class-template specializations for DO-332 OOT hazards (N13).
"""

from __future__ import annotations

import glob
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

CPP_TU_EXTS = frozenset({".cpp", ".cc", ".cxx"})

_LIBCLANG_INITIALIZED = False
_LIBCLANG_MODULE: Any | None = None
_RESOURCE_DIR_CACHE: dict[str, str | None] = {}


def _find_libclang_library() -> str | None:
    candidates = [
        "/usr/lib/llvm-20/lib/libclang-20.so.1",
        "/usr/lib/llvm-20/lib/libclang.so.1",
        "/usr/lib/x86_64-linux-gnu/libclang-20.so.1",
        "/usr/lib/aarch64-linux-gnu/libclang-20.so.1",
    ]
    for pat in (
        "/usr/lib/llvm-*/lib/libclang*.so.1",
        "/usr/lib/*/libclang-*.so.1",
        "/usr/lib/libclang*.so.1",
        "/opt/homebrew/opt/llvm/lib/libclang.dylib",
        "/usr/local/opt/llvm/lib/libclang.dylib",
    ):
        candidates.extend(sorted(glob.glob(pat), reverse=True))
    for cand in candidates:
        if os.path.isfile(cand):
            return cand
    return None


def load_libclang() -> Any | None:
    """Return configured `clang.cindex` module if available, else None."""
    global _LIBCLANG_INITIALIZED, _LIBCLANG_MODULE
    if _LIBCLANG_INITIALIZED:
        return _LIBCLANG_MODULE
    _LIBCLANG_INITIALIZED = True

    cindex = None
    try:
        import clang.cindex as cindex  # type: ignore[import-not-found]
    except Exception:
        for extra in (
            "/usr/lib/python3/dist-packages",
            "/usr/lib/llvm-20/lib/python3/dist-packages",
            "/usr/lib/llvm-19/lib/python3/dist-packages",
            "/usr/lib/llvm-18/lib/python3/dist-packages",
        ):
            if os.path.isdir(extra) and extra not in sys.path:
                sys.path.append(extra)
        try:
            import clang.cindex as cindex  # type: ignore[import-not-found]
        except Exception:
            cindex = None

    if cindex is None:
        return None

    lib_path = _find_libclang_library()
    if lib_path and not cindex.Config.loaded:
        try:
            cindex.Config.set_library_file(lib_path)
        except Exception:
            pass

    try:
        cindex.Index.create()
    except Exception:
        return None

    _LIBCLANG_MODULE = cindex
    return cindex


def _clang_resource_dir(cxx_bin: str | None) -> str | None:
    key = cxx_bin or ""
    if key in _RESOURCE_DIR_CACHE:
        return _RESOURCE_DIR_CACHE[key]
    cand = cxx_bin or shutil.which("clang++-20") or shutil.which("clang++")
    res_dir: str | None = None
    if cand:
        try:
            proc = subprocess.run([cand, "-print-resource-dir"], capture_output=True, text=True)
            if proc.returncode == 0 and proc.stdout.strip():
                p = Path(proc.stdout.strip())
                if p.is_dir():
                    res_dir = str(p)
        except OSError:
            pass
    _RESOURCE_DIR_CACHE[key] = res_dir
    return res_dir


def base_class_key(qual_type: str) -> str:
    """Normalize a base class qualType for hierarchy graph lookup."""
    s = qual_type.strip()
    for prefix in ("class ", "struct ", "const ", "volatile "):
        if s.startswith(prefix):
            s = s[len(prefix) :].strip()
    return s


def _resolve_arg_path(raw: str, work_dir: Path) -> str:
    p = Path(raw)
    if p.is_absolute():
        return str(p)
    return str((work_dir / p).resolve())


def ccdb_entry_to_parse_args(
    entry: dict[str, Any],
    *,
    strip_no_exceptions: bool = False,
    cxx_bin: str | None = None,
) -> tuple[Path, list[str], Path] | None:
    """Convert a compile_commands.json entry to (source_file, libclang_args, cwd)."""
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

    work_dir = Path(dir_str)
    src_path = Path(file_str)
    if not src_path.is_absolute():
        src_path = (work_dir / src_path).resolve()
    else:
        src_path = src_path.resolve()

    src_candidates = {str(src_path), str(Path(file_str))}
    args: list[str] = []
    idx = 1
    while idx < len(raw_args):
        tok = raw_args[idx]
        if tok in ("-o", "-MF", "-MT", "-MQ", "-MJ"):
            idx += 2
            continue
        if tok in (
            "-c",
            "-MD",
            "-MMD",
            "-MP",
            "-fprofile-instr-generate",
            "-fcoverage-mapping",
            "-fcoverage-mcdc",
            "--coverage",
            "-fprofile-arcs",
            "-ftest-coverage",
            "-fcondition-coverage",
        ):
            idx += 1
            continue
        if tok.startswith(("-fprofile-instr-generate=", "-fcoverage-", "-Werror")):
            idx += 1
            continue
        if strip_no_exceptions and tok in ("-fno-exceptions", "-fno-rtti"):
            idx += 1
            continue
        if tok in ("-I", "-isystem", "-iquote", "-include") and idx + 1 < len(raw_args):
            args.extend([tok, _resolve_arg_path(raw_args[idx + 1], work_dir)])
            idx += 2
            continue
        for prefix in ("-I", "-isystem", "-iquote"):
            if tok.startswith(prefix) and len(tok) > len(prefix):
                args.append(prefix + _resolve_arg_path(tok[len(prefix) :], work_dir))
                break
        else:
            # Skip the source file argument itself (passed separately to libclang.Index.parse)
            if tok in src_candidates or (not tok.startswith("-") and Path(tok).suffix.lower() in CPP_TU_EXTS):
                try:
                    cand_p = (work_dir / tok).resolve() if not Path(tok).is_absolute() else Path(tok).resolve()
                    if cand_p == src_path:
                        idx += 1
                        continue
                except OSError:
                    pass
            args.append(tok)
        idx += 1

    res_dir = _clang_resource_dir(cxx_bin)
    if res_dir and not any(a == "-resource-dir" or a.startswith("-resource-dir=") for a in args):
        args.append(f"-resource-dir={res_dir}")

    return src_path, args, work_dir


def _build_file_resolver(owned_abs: dict[str, str]):
    cache: dict[str, str | None] = {}

    def _resolve(raw_file: str | None) -> str | None:
        if not raw_file:
            return None
        if raw_file in cache:
            return cache[raw_file]
        rel = owned_abs.get(raw_file)
        if rel is None:
            try:
                rp = str(Path(raw_file).resolve())
                rel = owned_abs.get(rp)
            except OSError:
                rel = None
        cache[raw_file] = rel
        return rel

    return _resolve


def _cursor_is_consteval(cursor: Any, body: Any) -> bool:
    """Return True if a template function/method is declared `consteval`."""
    body_start = (body.extent.start.line, body.extent.start.column)
    try:
        for tok in cursor.get_tokens():
            tloc = (tok.location.line, tok.location.column)
            if tloc >= body_start:
                break
            if tok.spelling == "consteval":
                return True
    except Exception:
        return False
    return False


def _libclang_parse_tu(cindex: Any, src_path: Path, args: list[str], *, context_label: str) -> Any:
    idx = cindex.Index.create()
    try:
        tu = idx.parse(str(src_path), args=args)
    except Exception as exc:
        raise RuntimeError(f"libclang failed to parse {context_label} ({src_path}): {exc}") from exc
    if tu is None:
        raise RuntimeError(f"libclang returned no translation unit for {context_label} ({src_path})")
    fatals = [
        d.spelling
        for d in tu.diagnostics
        if d.severity >= cindex.Diagnostic.Error
    ]
    if fatals:
        sample = "; ".join(fatals[:3])
        raise RuntimeError(f"libclang parse error(s) in {context_label} ({src_path}): {sample}")
    return tu


def _extract_templates_libclang(
    cindex: Any,
    tu: Any,
    *,
    owned_abs: dict[str, str],
) -> tuple[list[dict[str, Any]], set[str]]:
    ck = cindex.CursorKind
    resolve_owned = _build_file_resolver(owned_abs)
    seen_files: set[str] = set()
    found: dict[tuple[str, str, int, int, int, int], dict[str, Any]] = {}

    tmpl_container_kinds = {
        ck.CLASS_TEMPLATE,
        ck.CLASS_TEMPLATE_PARTIAL_SPECIALIZATION,
    }
    func_kinds = {
        ck.FUNCTION_TEMPLATE,
        ck.FUNCTION_DECL,
        ck.CXX_METHOD,
        ck.CONSTRUCTOR,
        ck.DESTRUCTOR,
        ck.CONVERSION_FUNCTION,
    }
    tmpl_param_kinds = {
        ck.TEMPLATE_TYPE_PARAMETER,
        ck.TEMPLATE_NON_TYPE_PARAMETER,
        ck.TEMPLATE_TEMPLATE_PARAMETER,
    }

    def _walk(cursor: Any, in_template: bool, class_stack: tuple[str, ...]) -> None:
        loc = cursor.location
        raw_file = loc.file.name if loc.file else None
        cur_rel = resolve_owned(raw_file)
        if cur_rel is None:
            return
        seen_files.add(cur_rel)

        kind = cursor.kind
        now_tmpl = in_template or kind in tmpl_container_kinds or kind == ck.FUNCTION_TEMPLATE
        new_stack = class_stack
        if kind in (ck.CLASS_DECL, ck.STRUCT_DECL, ck.CLASS_TEMPLATE, ck.CLASS_TEMPLATE_PARTIAL_SPECIALIZATION):
            if cursor.spelling:
                new_stack = (*class_stack, cursor.spelling)

        is_out_of_line_tmpl = False
        if not now_tmpl and kind in (ck.CXX_METHOD, ck.CONSTRUCTOR, ck.DESTRUCTOR, ck.CONVERSION_FUNCTION):
            sp = cursor.semantic_parent
            if sp is not None and sp.kind in tmpl_container_kinds:
                is_out_of_line_tmpl = True
            else:
                for ch in cursor.get_children():
                    if ch.kind in tmpl_param_kinds:
                        is_out_of_line_tmpl = True
                        break

        if (now_tmpl or is_out_of_line_tmpl) and kind in func_kinds:
            is_defaulted = bool(getattr(cursor, "is_default_method", lambda: False)())
            is_pure = bool(getattr(cursor, "is_pure_virtual_method", lambda: False)())
            if not is_defaulted and not is_pure:
                body = None
                for ch in cursor.get_children():
                    if ch.kind in (ck.COMPOUND_STMT, ck.CXX_TRY_STMT):
                        body = ch
                        break
                if body is not None and not _cursor_is_consteval(cursor, body):
                    b_start = body.extent.start
                    b_end = body.extent.end
                    decl_line = int(loc.line or 0)
                    decl_col = int(loc.column or 0)
                    b_ls = int(b_start.line or decl_line)
                    b_cs = int(b_start.column or 0)
                    b_le = int(b_end.line or b_ls)
                    b_ce = int(b_end.column or 0)
                    # Build qualified name using class_stack or semantic_parent for out-of-line defs
                    eff_stack = class_stack
                    if not eff_stack and is_out_of_line_tmpl:
                        sp = cursor.semantic_parent
                        if sp is not None and sp.spelling:
                            eff_stack = (sp.spelling,)
                    qual = "::".join((*eff_stack, cursor.spelling or "<anonymous>"))
                    key = (cur_rel, qual, b_ls, b_cs, b_le, b_ce)
                    if key not in found:
                        found[key] = {
                            "file": cur_rel,
                            "name": qual,
                            "kind": kind.name,
                            "decl_line": decl_line,
                            "decl_col": decl_col,
                            "body_start": b_ls,
                            "body_start_col": b_cs,
                            "body_end": b_le,
                            "body_end_col": b_ce,
                        }

        for ch in cursor.get_children():
            _walk(ch, now_tmpl, new_stack)

    for top in tu.cursor.get_children():
        _walk(top, False, ())

    return (
        sorted(found.values(), key=lambda x: (x["file"], x["decl_line"], x["decl_col"], x["name"])),
        seen_files,
    )


def _extract_oot_libclang(
    cindex: Any,
    tu: Any,
    *,
    owned_abs: dict[str, str],
) -> tuple[
    dict[tuple[str, int, str], dict[str, Any]],
    dict[tuple[str, int, str], dict[str, Any]],
    dict[tuple[str, int, str], dict[str, Any]],
    set[str],
]:
    ck = cindex.CursorKind
    resolve_owned = _build_file_resolver(owned_abs)
    seen_files: set[str] = set()
    inheritance: dict[tuple[str, int, str], dict[str, Any]] = {}
    virtuals: dict[tuple[str, int, str], dict[str, Any]] = {}
    hazards: dict[tuple[str, int, str], dict[str, Any]] = {}

    record_kinds = {
        ck.CLASS_DECL,
        ck.STRUCT_DECL,
        ck.CLASS_TEMPLATE,
        ck.CLASS_TEMPLATE_PARTIAL_SPECIALIZATION,
    }
    virt_kinds = {ck.CXX_METHOD, ck.DESTRUCTOR, ck.CONVERSION_FUNCTION}

    def _walk(cursor: Any, ns_stack: tuple[str, ...]) -> None:
        loc = cursor.location
        raw_file = loc.file.name if loc.file else None
        cur_rel = resolve_owned(raw_file)
        if cur_rel is None:
            return
        seen_files.add(cur_rel)
        cur_line = int(loc.line or 0)
        kind = cursor.kind

        new_ns = ns_stack
        if kind == ck.NAMESPACE and cursor.spelling:
            new_ns = (*ns_stack, cursor.spelling)
        elif kind in record_kinds and cursor.spelling:
            cname = cursor.spelling
            # Preserve explicit specialization arguments (e.g. API<int>) to avoid colliding with primary template.
            tspell = base_class_key(cursor.type.spelling or "")
            if kind in (ck.CLASS_DECL, ck.STRUCT_DECL) and "<" in tspell:
                short_disp = tspell.split("::")[-1]
            else:
                short_disp = cname
            qual_name = "::".join((*ns_stack, short_disp))
            new_ns = (*ns_stack, short_disp)
            if cursor.is_definition():
                bases_list: list[str] = []
                is_virt = False
                for ch in cursor.get_children():
                    if ch.kind == ck.CXX_BASE_SPECIFIER:
                        btype = base_class_key(ch.type.spelling or ch.spelling or "")
                        if btype:
                            bases_list.append(btype)
                        if getattr(ch, "is_virtual_base", lambda: False)():
                            is_virt = True
                        else:
                            try:
                                if any(t.spelling == "virtual" for t in ch.get_tokens()):
                                    is_virt = True
                            except Exception:
                                pass
                if bases_list:
                    key = (cur_rel, cur_line, qual_name)
                    inheritance[key] = {
                        "file": cur_rel,
                        "line": cur_line,
                        "class": qual_name,
                        "short_name": short_disp,
                        "bases": bases_list,
                        "base_count": len(bases_list),
                        "virtual_inheritance": is_virt,
                    }
        elif kind in virt_kinds and (cursor.is_virtual_method() or cursor.is_pure_virtual_method()):
            mname = cursor.spelling or ""
            mtype = cursor.type.spelling or ""
            qual = "::".join((*ns_stack, mname)) if ns_stack else mname
            sig = f"{qual} : {mtype}" if mtype else qual
            vkey = (cur_rel, cur_line, sig)
            virtuals[vkey] = {
                "file": cur_rel,
                "line": cur_line,
                "signature": sig,
                "pure_virtual": bool(cursor.is_pure_virtual_method()),
            }
        else:
            hkind: str | None = None
            if kind == ck.CXX_DYNAMIC_CAST_EXPR:
                hkind = "dynamic_cast"
            elif kind == ck.CXX_TYPEID_EXPR:
                hkind = "typeid"
            elif kind in (ck.CXX_TRY_STMT, ck.CXX_CATCH_STMT):
                hkind = "try_catch"
            elif kind == ck.CXX_THROW_EXPR:
                hkind = "throw"
            if hkind is not None:
                hkey = (cur_rel, cur_line, hkind)
                hazards[hkey] = {"file": cur_rel, "line": cur_line, "kind": hkind, "snippet": kind.name}

        for ch in cursor.get_children():
            _walk(ch, new_ns)

    for top in tu.cursor.get_children():
        _walk(top, ())

    return inheritance, virtuals, hazards, seen_files


# ---------------------------------------------------------------------------
# Corrected Clang JSON AST fallback (used only when python3-clang / libclang
# is not installed; tracks delta-encoded locations in Clang's exact print
# order [N20], inspects explicit specializations [N13], captures col [N14]).
# ---------------------------------------------------------------------------


def _update_json_loc(loc_obj: Any, state: dict[str, Any]) -> tuple[str | None, int, int]:
    """Update Clang JSON delta-location state in Clang print order: spellingLoc then expansionLoc (N20)."""
    if not isinstance(loc_obj, dict):
        return state["file"], int(state["line"] or 0), int(state["col"] or 0)
    if "spellingLoc" in loc_obj or "expansionLoc" in loc_obj:
        # Clang's JSONNodeDumper prints spellingLoc first, then expansionLoc; track both in order
        # and attribute the cursor to expansionLoc (where the macro was invoked) if present.
        if isinstance(loc_obj.get("spellingLoc"), dict):
            _update_json_loc(loc_obj["spellingLoc"], state)
        if isinstance(loc_obj.get("expansionLoc"), dict):
            return _update_json_loc(loc_obj["expansionLoc"], state)
        return state["file"], int(state["line"] or 0), int(state["col"] or 0)
    if "file" in loc_obj and isinstance(loc_obj["file"], str):
        state["file"] = loc_obj["file"]
    if "line" in loc_obj and isinstance(loc_obj["line"], int):
        state["line"] = loc_obj["line"]
    if "col" in loc_obj and isinstance(loc_obj["col"], int):
        state["col"] = loc_obj["col"]
    return state["file"], int(state["line"] or 0), int(state["col"] or 0)


def _extract_templates_json_fallback(
    ast: dict[str, Any],
    *,
    owned_abs: dict[str, str],
) -> tuple[list[dict[str, Any]], set[str]]:
    state: dict[str, Any] = {"file": None, "line": 0, "col": 0}
    resolve_owned = _build_file_resolver(owned_abs)
    seen_files: set[str] = set()
    template_record_ids: set[str] = set()
    found: dict[tuple[str, str, int, int, int, int], dict[str, Any]] = {}

    def _walk(node: dict[str, Any], in_template: bool, class_stack: tuple[str, ...], parent_kind: str | None) -> None:
        # Clang prints `loc`, then `range.begin`, then `range.end`, then `inner` (N20).
        loc_file, loc_line, loc_col = _update_json_loc(node.get("loc"), state)
        r = node.get("range") or {}
        if "begin" in r:
            b_file, b_line, b_col = _update_json_loc(r.get("begin"), state)
            if not node.get("loc"):
                loc_file, loc_line, loc_col = b_file, b_line, b_col
        if "end" in r:
            _update_json_loc(r.get("end"), state)

        cur_rel = resolve_owned(loc_file)
        if cur_rel is not None:
            seen_files.add(cur_rel)

        kind = node.get("kind")
        # Implicit instantiations are direct children of ClassTemplateDecl; skip collecting them
        # as templates, while still walking children to preserve Clang's delta-location stream.
        is_implicit_spec = kind == "ClassTemplateSpecializationDecl" and parent_kind == "ClassTemplateDecl"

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
            not is_implicit_spec
            and cur_rel is not None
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
                b_beg = br.get("begin") or {}
                b_end_o = br.get("end") or {}
                b_ls = int(b_beg["line"]) if isinstance(b_beg.get("line"), int) else loc_line
                b_cs = int(b_beg["col"]) if isinstance(b_beg.get("col"), int) else 0
                b_le = int(b_end_o["line"]) if isinstance(b_end_o.get("line"), int) else b_ls
                b_ce = int(b_end_o["col"]) if isinstance(b_end_o.get("col"), int) else 0
                qual = "::".join((*class_stack, str(node.get("name") or "<anonymous>")))
                key = (cur_rel, qual, b_ls, b_cs, b_le, b_ce)
                if key not in found:
                    found[key] = {
                        "file": cur_rel,
                        "name": qual,
                        "kind": kind,
                        "decl_line": loc_line,
                        "decl_col": loc_col,
                        "body_start": b_ls,
                        "body_start_col": b_cs,
                        "body_end": b_le,
                        "body_end_col": b_ce,
                    }

        for child in node.get("inner") or []:
            if isinstance(child, dict):
                _walk(child, False if is_implicit_spec else now_tmpl, new_stack, kind)

    _walk(ast, False, (), None)
    return (
        sorted(found.values(), key=lambda x: (x["file"], x["decl_line"], x["decl_col"], x["name"])),
        seen_files,
    )


def _extract_oot_json_fallback(
    ast: dict[str, Any],
    *,
    owned_abs: dict[str, str],
) -> tuple[
    dict[tuple[str, int, str], dict[str, Any]],
    dict[tuple[str, int, str], dict[str, Any]],
    dict[tuple[str, int, str], dict[str, Any]],
    set[str],
]:
    state: dict[str, Any] = {"file": None, "line": 0, "col": 0}
    resolve_owned = _build_file_resolver(owned_abs)
    seen_files: set[str] = set()
    inheritance: dict[tuple[str, int, str], dict[str, Any]] = {}
    virtuals: dict[tuple[str, int, str], dict[str, Any]] = {}
    hazards: dict[tuple[str, int, str], dict[str, Any]] = {}

    def _walk(node: dict[str, Any], ns_stack: tuple[str, ...], parent_kind: str | None, suppressed: bool) -> None:
        loc_file, loc_line, _ = _update_json_loc(node.get("loc"), state)
        r = node.get("range") or {}
        if "begin" in r:
            b_file, b_line, _ = _update_json_loc(r.get("begin"), state)
            if not node.get("loc"):
                loc_file, loc_line = b_file, b_line
        if "end" in r:
            _update_json_loc(r.get("end"), state)

        cur_rel = resolve_owned(loc_file)
        if cur_rel is not None and not suppressed:
            seen_files.add(cur_rel)

        kind = node.get("kind")
        # Only implicit instantiations nested under ClassTemplateDecl are suppressed (N13);
        # source-written explicit specializations (template<> struct X<int>) sit at TU/namespace scope
        # and ARE inspected!
        child_suppressed = suppressed or (
            kind == "ClassTemplateSpecializationDecl" and parent_kind == "ClassTemplateDecl"
        )

        new_ns = ns_stack
        if not child_suppressed:
            if kind == "NamespaceDecl" and node.get("name"):
                new_ns = (*ns_stack, str(node["name"]))
            elif kind in ("CXXRecordDecl", "ClassTemplateSpecializationDecl") and node.get("name"):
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
                            bases_list.append(base_class_key(str(bt)))
                            if b.get("isVirtual"):
                                is_virt = True
                        key = (cur_rel, loc_line, qual_name)
                        inheritance[key] = {
                            "file": cur_rel,
                            "line": loc_line,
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
                vkey = (cur_rel, loc_line, sig)
                virtuals[vkey] = {
                    "file": cur_rel,
                    "line": loc_line,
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
                    hkey = (cur_rel, loc_line, hkind)
                    hazards[hkey] = {"file": cur_rel, "line": loc_line, "kind": hkind, "snippet": kind}

        for child in node.get("inner") or []:
            if isinstance(child, dict):
                _walk(child, new_ns, kind, child_suppressed)

    _walk(ast, (), None, False)
    return inheritance, virtuals, hazards, seen_files


def _run_clang_json_ast(cxx_bin: str, src_path: Path, args: list[str], cwd: Path, *, context_label: str) -> dict[str, Any]:
    cmd = [cxx_bin, *args, "-Xclang", "-ast-dump=json", "-fsyntax-only", str(src_path)]
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Clang JSON AST dump failed for {context_label} ({src_path}, exit {res.returncode}): "
            f"{res.stderr.strip()[:400]}"
        )
    if not res.stdout.strip():
        raise RuntimeError(f"Clang JSON AST dump produced empty output for {context_label} ({src_path})")
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Clang JSON AST dump produced invalid JSON for {context_label} ({src_path}): {exc}") from exc


def collect_templates_from_ccdb(
    *,
    ccdb_path: Path,
    owned_abs: dict[str, str],
    mapped_owned: set[str],
    cxx_bin: str | None = None,
) -> list[dict[str, Any]]:
    """Collect all C++ template function/method bodies in owned files, failing closed on errors (N1, N14)."""
    if not ccdb_path.is_file():
        raise RuntimeError(
            f"Template inventory check failed: compile_commands.json not found at '{ccdb_path}'. "
            "Configure CMake with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON or disable check_uninstantiated_templates."
        )
    try:
        entries = json.loads(ccdb_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Template inventory check failed: could not parse '{ccdb_path}': {exc}") from exc
    if not isinstance(entries, list) or not entries:
        raise RuntimeError(f"Template inventory check failed: '{ccdb_path}' contains no compile commands.")

    cindex = load_libclang()
    resolved_cxx = cxx_bin or shutil.which("clang++-20") or shutil.which("clang++")
    if cindex is None and not resolved_cxx:
        raise RuntimeError("Template inventory requires either python3-clang/libclang or clang++.")

    owned_tus: list[dict[str, Any]] = []
    other_tus: list[dict[str, Any]] = []
    for e in entries:
        f = e.get("file")
        if not isinstance(f, str) or Path(f).suffix.lower() not in CPP_TU_EXTS:
            continue
        fp = str(Path(f).resolve())
        if fp in owned_abs:
            owned_tus.append(e)
        else:
            other_tus.append(e)

    all_templates: dict[tuple[str, str, int, int, int, int], dict[str, Any]] = {}
    seen_owned: set[str] = set()
    inspected_count = 0

    def _inspect(entry: dict[str, Any]) -> None:
        nonlocal inspected_count
        parsed = ccdb_entry_to_parse_args(entry, strip_no_exceptions=False, cxx_bin=resolved_cxx)
        if parsed is None:
            return
        src_path, args, cwd = parsed
        inspected_count += 1
        if cindex is not None:
            tu = _libclang_parse_tu(cindex, src_path, args, context_label="template inventory")
            tmpls, seen = _extract_templates_libclang(cindex, tu, owned_abs=owned_abs)
        else:
            assert resolved_cxx is not None
            ast = _run_clang_json_ast(resolved_cxx, src_path, args, cwd, context_label="template inventory")
            tmpls, seen = _extract_templates_json_fallback(ast, owned_abs=owned_abs)
        seen_owned.update(seen)
        for t in tmpls:
            key = (t["file"], t["name"], t["body_start"], t["body_start_col"], t["body_end"], t["body_end_col"])
            all_templates.setdefault(key, t)

    for e in owned_tus:
        _inspect(e)
    for e in other_tus:
        if mapped_owned and mapped_owned.issubset(seen_owned):
            break
        _inspect(e)

    if inspected_count == 0 and any(Path(p).suffix.lower() in (".hpp", ".hh", ".hxx", ".cpp", ".cc", ".cxx") for p in owned_abs):
        raise RuntimeError(
            f"Template inventory check failed: no C++ translation units found in '{ccdb_path}'."
        )

    return sorted(all_templates.values(), key=lambda x: (x["file"], x["decl_line"], x["decl_col"], x["name"]))


def collect_oot_from_project(
    *,
    ccdb_path: Path | None,
    cpp_files: list[Path],
    root: Path,
    owned_abs: dict[str, str],
    std_flag: str,
    cxx_bin: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract DO-332 inheritance, virtual methods, and OOT hazards using libclang (with JSON fallback) (N1, N13, N20)."""
    cindex = load_libclang()
    resolved_cxx = cxx_bin or shutil.which("clang++-20") or shutil.which("clang++")
    if cindex is None and not resolved_cxx:
        raise RuntimeError("DO-332 AST inspection requires either python3-clang/libclang or clang++.")

    all_inh: dict[tuple[str, int, str], dict[str, Any]] = {}
    all_virt: dict[tuple[str, int, str], dict[str, Any]] = {}
    all_haz: dict[tuple[str, int, str], dict[str, Any]] = {}
    seen_owned: set[str] = set()
    include_flags: list[str] = []

    def _inspect_tu(src_path: Path, args: list[str], cwd: Path) -> None:
        if cindex is not None:
            tu = _libclang_parse_tu(cindex, src_path, args, context_label="DO-332 AST")
            inh, virt, haz, seen = _extract_oot_libclang(cindex, tu, owned_abs=owned_abs)
        else:
            assert resolved_cxx is not None
            ast = _run_clang_json_ast(resolved_cxx, src_path, args, cwd, context_label="DO-332 AST")
            inh, virt, haz, seen = _extract_oot_json_fallback(ast, owned_abs=owned_abs)
        all_inh.update(inh)
        all_virt.update(virt)
        all_haz.update(haz)
        seen_owned.update(seen)

    if ccdb_path is not None and ccdb_path.is_file():
        entries = json.loads(ccdb_path.read_text(encoding="utf-8"))
        owned_tus: list[dict[str, Any]] = []
        other_tus: list[dict[str, Any]] = []
        for e in entries:
            f = e.get("file")
            if not isinstance(f, str) or Path(f).suffix.lower() not in CPP_TU_EXTS:
                continue
            parsed = ccdb_entry_to_parse_args(e, strip_no_exceptions=True, cxx_bin=resolved_cxx)
            if parsed is not None:
                toks = parsed[1]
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
            parsed = ccdb_entry_to_parse_args(e, strip_no_exceptions=True, cxx_bin=resolved_cxx)
            if parsed is not None:
                _inspect_tu(*parsed)
        all_owned_rels = set(owned_abs.values())
        for e in other_tus:
            if all_owned_rels.issubset(seen_owned):
                break
            parsed = ccdb_entry_to_parse_args(e, strip_no_exceptions=True, cxx_bin=resolved_cxx)
            if parsed is not None:
                _inspect_tu(*parsed)

    # Parse any owned C++ header/source not yet seen in a TU directly with discovered -I flags.
    root_res = root.resolve()
    inc_dir = root_res / "include"
    if inc_dir.is_dir() and f"-I{inc_dir}" not in include_flags:
        include_flags.append(f"-I{inc_dir}")
    res_dir = _clang_resource_dir(resolved_cxx)
    for p in cpp_files:
        rel = p.relative_to(root_res).as_posix()
        if rel in seen_owned:
            continue
        direct_args = ["-x", "c++", std_flag, *include_flags]
        if res_dir:
            direct_args.append(f"-resource-dir={res_dir}")
        _inspect_tu(p.resolve(), direct_args, root_res)

    inh_list = sorted(all_inh.values(), key=lambda x: (x["file"], x["line"], x["class"]))
    virt_list = sorted(all_virt.values(), key=lambda x: (x["file"], x["line"], x["signature"]))
    haz_list = sorted(all_haz.values(), key=lambda x: (x["file"], x["line"], x["kind"]))
    return inh_list, virt_list, haz_list
