"""Cross-module Data Coupling & Control Coupling analyzer via LLVM IR + call-site region coverage (DO-178C §6.4.4.2.c)."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .compile_commands import compiler_options, dependency_paths
from .coverage import (
    _verify_export,
    extract_source_snippet,
    load_coverage_metadata,
    normalize_rel_path,
    parse_cmake_cache,
    resolve_llvm_tool,
)
from .evidence import (check_compilation_inputs, commits_match, digest, evaluate, get_git_commit, git_head,
                       is_git_dirty, read_report, stamp)
from .manifest import CoverageMatrixEntry, Manifest, resolve_project_files

COMPILED_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})

DEFINE_RE = re.compile(r'^define\b.*?@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\(')
DBG_ATTACH_RE = re.compile(r"!dbg\s+!(\d+)")
GLOBAL_DEF_RE = re.compile(r'^@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\s*=\s*(.+)$')
DIRECT_CALL_RE = re.compile(r'\b(?:tail\s+|musttail\s+|notail\s+)?(?:call|invoke)\b[^@\n]*@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\(')
INDIRECT_CALL_RE = re.compile(r'\b(?:tail\s+|musttail\s+|notail\s+)?(?:call|invoke)\b[^@\n]*\s(%[A-Za-z0-9_.$]+)\(')
GLOBAL_REF_RE = re.compile(r'@(?:"([^"]+)"|([A-Za-z0-9_.$]+))')

DIFILE_RE = re.compile(r'^!(\d+)\s*=\s*!DIFile\((.*)\)\s*$')
DISCOPE_FILE_RE = re.compile(r'^!(\d+)\s*=\s*(?:distinct\s+)?!(?:DISubprogram|DILexicalBlock|DILexicalBlockFile|DICompileUnit|DINamespace)\((.*)\)\s*$')
DILOC_RE = re.compile(r'^!(\d+)\s*=\s*!DILocation\((.*)\)\s*$')


def _demangle_batch(symbols: list[str], cxxfilt: str | None) -> dict[str, str]:
    if not symbols:
        return {}
    if not cxxfilt:
        return {s: s for s in symbols}
    res = subprocess.run([cxxfilt], input="\n".join(symbols) + "\n", capture_output=True, text=True)
    if res.returncode != 0:
        return {s: s for s in symbols}
    demangled = res.stdout.splitlines()
    if len(demangled) != len(symbols):
        return {s: s for s in symbols}
    return dict(zip(symbols, demangled))


def _cache_definitions(args: tuple[str, ...], *, definitions_only: bool = False) -> dict[str, str]:
    """Read final -DNAME[:TYPE]=value assignments, including split -D arguments."""
    values = {}
    tokens = iter(args)
    for arg in tokens:
        if arg.startswith("-D"):
            definition = arg[2:] or next(tokens, "")
            key, sep, value = definition.partition("=")
            name = key.partition(":")[0]
            if name and sep:
                values[name] = value
                continue
        if definitions_only:
            raise RuntimeError(f"Move coupling.cmake_args option {arg!r} to the coverage build. "
                               "Dynamic coupling only accepts matching -D assignments.")
    return values


def check_coupling_options(manifest: Manifest, config: CoverageMatrixEntry,
                           cache: dict[str, str] | None = None) -> None:
    """Never let a shared coupling option change a selected coverage configuration."""
    expected = cache if cache is not None else _cache_definitions(
        (*manifest.build_cmake_args, *manifest.coverage.cmake_args, *config.cmake_args)
    )
    overrides = _cache_definitions(manifest.coupling.cmake_args, definitions_only=cache is not None)
    for name, value in overrides.items():
        if (cache is not None or name in expected) and expected.get(name) != value:
            raise RuntimeError(f"coupling.cmake_args sets {name}={value!r}, but coverage config "
                               f"{config.name!r} has {expected.get(name)!r}. "
                               "Remove the override or set it in the coverage configuration.")


def _clang_compilers(manifest: Manifest, cc: str, cxx: str) -> tuple[str | None, str | None]:
    cc_bin = shutil.which(cc) or (shutil.which("clang") if cc == "clang-20" else None)
    cxx_bin = shutil.which(cxx) or (shutil.which("clang++") if cxx == "clang++-20" else None)
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError("Clang C compiler required for LLVM IR coupling analysis")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError("Clang C++ compiler required for LLVM IR coupling analysis")
    for needed, binary in ((manifest.project.has_c, cc_bin), (manifest.project.has_cpp, cxx_bin)):
        if needed and binary:
            version = subprocess.run([binary, "--version"], capture_output=True, text=True)
            if version.returncode or "clang version" not in version.stdout.lower():
                raise RuntimeError(f"Clang required for LLVM IR coupling analysis, got {binary}")
    return cc_bin, cxx_bin


def _coverage_commands(manifest: Manifest, config: CoverageMatrixEntry, cov_dir: Path,
                       metadata: dict[str, Any], cc: str, cxx: str) -> dict[int, dict[str, Any]]:
    """Use only the exact local compilation commands that produced the selected export."""
    build = cov_dir.resolve().parent
    ccdb = build / "compile_commands.json"
    if metadata["source_dir"] != str(manifest.root) or not ccdb.is_file():
        raise RuntimeError("Dynamic coupling requires the original coverage build and compile_commands.json")
    raw = ccdb.read_bytes()
    if hashlib.sha256(raw).hexdigest() != metadata["compile_commands_sha256"]:
        raise RuntimeError("Coverage compile_commands.json changed. Rebuild coverage before coupling.")
    try:
        check_compilation_inputs(metadata["build_inputs"], build)
        entries = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"Invalid local coverage build: {exc}") from exc
    cache = parse_cmake_cache(build / "CMakeCache.txt")
    if cache.get("CMAKE_CACHEFILE_DIR") != str(build) or cache.get("CMAKE_HOME_DIRECTORY") != str(manifest.root):
        raise RuntimeError("Dynamic coupling requires the original CMake coverage build directory")
    check_coupling_options(manifest, config, cache)
    indices = sorted(map(int, metadata["built_commands"]))
    if not isinstance(entries, list) or indices[-1] >= len(entries):
        raise RuntimeError("Invalid built command indices for coverage")
    # Only accept compiler executables selected locally by the caller.
    compilers = {Path(p).resolve() for p in _clang_compilers(manifest, cc, cxx) if p}
    commands = {}
    for index in indices:
        entry = entries[index]
        tokens = entry.get("arguments") or shlex.split(entry["command"])
        if not tokens or not Path(tokens[0]).is_absolute() or Path(tokens[0]).resolve() not in compilers:
            raise RuntimeError(f"Use the same --cc/--cxx as coverage for {entry['file']}")
        commands[index] = entry
    return commands


def _generate_ccdb(manifest: Manifest, build_dir: Path, cmake: str, cc: str, cxx: str,
                   config: CoverageMatrixEntry) -> Path:
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake not found: {cmake!r}")
    cc_bin, cxx_bin = _clang_compilers(manifest, cc, cxx)
    cmd = [cmake_bin, "-S", str(manifest.root), "-B", str(build_dir), "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
    if cc_bin:
        cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if cxx_bin:
        cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
    if manifest.coverage.runner != "cmake_target":
        cmd.append("-DCMAKE_BUILD_TYPE=Debug")
    if manifest.coverage.defines:
        definitions = shlex.join(["-D" + d for d in manifest.coverage.defines])
        cmd.extend([f"-DCMAKE_C_FLAGS={definitions}", f"-DCMAKE_CXX_FLAGS={definitions}"])
    cmd.extend(manifest.build_cmake_args)
    cmd.extend(manifest.coverage.cmake_args)
    cmd.extend(config.cmake_args)
    cmd.extend(manifest.coupling.cmake_args)

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"CMake configure for coupling failed:\n{res.stdout}\n{res.stderr}")
    ccdb = build_dir / "compile_commands.json"
    if not ccdb.is_file():
        raise RuntimeError(f"compile_commands.json not created at {ccdb}")
    return ccdb


def _emit_ir_for_entry(entry: dict[str, Any], out_ll: Path, dependencies: str | None = None) -> None:
    if "arguments" in entry and isinstance(entry["arguments"], list):
        tokens = [str(x) for x in entry["arguments"]]
    else:
        tokens = shlex.split(str(entry.get("command", "")))
    if not tokens:
        raise RuntimeError("Empty compile_commands entry")

    # Keep profiling and optimization macros (__LLVM_INSTR_PROFILE_GENERATE,
    # __OPTIMIZE__) while preventing LLVM from folding away calls.
    filtered = compiler_options(tokens)
    depfile = out_ll.with_suffix(".d")
    if dependencies:
        filtered.extend(["-MD", "-MF", str(depfile)])
    filtered.extend(["-S", "-emit-llvm", "-Xclang", "-disable-llvm-passes", "-g", "-o", str(out_ll)])
    res = subprocess.run(filtered, cwd=entry.get("directory"), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"LLVM IR emit failed for {entry.get('file')}:\n{res.stderr.strip()}")
    if not out_ll.is_file():
        raise RuntimeError(f"No LLVM IR emitted for {entry.get('file')}")
    if dependencies:
        try:
            paths = dependency_paths(depfile.read_text(encoding="utf-8"), Path(entry["directory"]))
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"Cannot verify coupling inputs for {entry['file']}: {exc}") from exc
        if digest(sorted(map(str, paths))) != dependencies:
            raise RuntimeError(f"Coupling dependencies differ from coverage for {entry['file']}")


def _parse_debug_metadata(
    lines: list[str], root: Path
) -> tuple[dict[str, str], dict[str, tuple[str | None, int, int]]]:
    """Parse !DIFile, !DISubprogram/!DILexicalBlock, and !DILocation metadata from LLVM IR.

    Returns:
      - scope_to_rel_file: metadata_id -> repo-relative posix file path
      - loc_to_site: metadata_id -> (repo-relative file path or None, line, col)
    """
    di_files: dict[str, str] = {}
    scope_file_id: dict[str, str] = {}
    scope_parent: dict[str, str] = {}
    raw_locs: dict[str, tuple[int, int, str | None]] = {}

    fn_re = re.compile(r'filename:\s*"([^"]*)"')
    dir_re = re.compile(r'directory:\s*"([^"]*)"')
    file_ref_re = re.compile(r'\bfile:\s*!(\d+)')
    scope_ref_re = re.compile(r'\bscope:\s*!(\d+)')
    line_re = re.compile(r'\bline:\s*(\d+)')
    col_re = re.compile(r'\bcolumn:\s*(\d+)')

    root_res = root.resolve()

    for line in lines:
        if not line.startswith("!"):
            continue
        mf = DIFILE_RE.match(line)
        if mf:
            mid, body = mf.group(1), mf.group(2)
            fn_m = fn_re.search(body)
            dir_m = dir_re.search(body)
            if fn_m:
                raw_fn = fn_m.group(1)
                raw_dir = dir_m.group(1) if dir_m else ""
                p = Path(raw_fn)
                if not p.is_absolute() and raw_dir:
                    p = Path(raw_dir) / p
                di_files[mid] = normalize_rel_path(str(p), root_res, (root_res,))
            continue
        ms = DISCOPE_FILE_RE.match(line)
        if ms:
            mid, body = ms.group(1), ms.group(2)
            fm = file_ref_re.search(body)
            if fm:
                scope_file_id[mid] = fm.group(1)
            sm = scope_ref_re.search(body)
            if sm:
                scope_parent[mid] = sm.group(1)
            continue
        ml = DILOC_RE.match(line)
        if ml:
            mid, body = ml.group(1), ml.group(2)
            lm = line_re.search(body)
            cm = col_re.search(body)
            sm = scope_ref_re.search(body)
            raw_locs[mid] = (
                int(lm.group(1)) if lm else 0,
                int(cm.group(1)) if cm else 0,
                sm.group(1) if sm else None,
            )

    def _resolve_scope_file(sid: str | None) -> str | None:
        seen: set[str] = set()
        cur = sid
        while cur is not None and cur not in seen:
            seen.add(cur)
            if cur in scope_file_id and scope_file_id[cur] in di_files:
                return di_files[scope_file_id[cur]]
            cur = scope_parent.get(cur)
        return None

    scope_to_rel: dict[str, str] = {}
    for sid in set(scope_file_id) | set(scope_parent):
        resolved = _resolve_scope_file(sid)
        if resolved is not None:
            scope_to_rel[sid] = resolved

    loc_to_site: dict[str, tuple[str | None, int, int]] = {}
    for lid, (ln, col, sid) in raw_locs.items():
        loc_to_site[lid] = (_resolve_scope_file(sid), ln, col)

    return scope_to_rel, loc_to_site


def _parse_ir_file(
    ll_path: Path, rel_tu: str, root: Path
) -> tuple[
    dict[str, tuple[str, bool]],
    list[dict[str, Any]],
    list[tuple[str, str, str, str | None, int, int]],
    list[tuple[str, str, str | None, int, int]],
    list[tuple[str, str, str, str, str]],
]:
    """Parse one .ll file with debug metadata.

    Returns:
      - defined_funcs: sym -> (defining_file, is_weak)
      - mutable_globals: list of {key, symbol, file, linkage, is_external_decl}
      - direct_calls: list of (caller_file, caller_sym, callee_sym, site_file, site_line, site_col)
      - indirect_calls: list of (caller_file, caller_sym, site_file, site_line, site_col)
      - global_accesses: list of (fn_file, fn_sym, global_key, raw_global_sym, access_kind)
    """
    defined_funcs: dict[str, tuple[str, bool]] = {}
    mutable_globals: list[dict[str, Any]] = []
    direct_calls: list[tuple[str, str, str, str | None, int, int]] = []
    indirect_calls: list[tuple[str, str, str | None, int, int]] = []
    global_accesses: list[tuple[str, str, str, str, str]] = []

    text = ll_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    # GCC accepts -emit-llvm as an unrelated option and emits assembly
    # successfully. CMake toolchain files can override the requested compiler.
    if not (re.search(r'^source_filename = "', text, re.M) and re.search(r'^target triple = "', text, re.M)):
        raise RuntimeError(f"Expected Clang textual LLVM IR for {rel_tu}, got invalid module {ll_path}")
    scope_to_rel, loc_to_site = _parse_debug_metadata(lines, root)

    # Pass 1: collect mutable global variables; qualify internal-linkage globals by TU (N19).
    mutable_sym_to_key: dict[str, str] = {}
    for line in lines:
        gm = GLOBAL_DEF_RE.match(line)
        if not gm:
            continue
        sym = gm.group(1) or gm.group(2)
        rhs = gm.group(3)
        if sym.startswith(("llvm.", ".str", "__const.", "_ZTV", "_ZTI", "_ZTS", "_ZTT")):
            continue
        head_tokens = rhs.split(",", 1)[0]
        if " constant " in f" {head_tokens} ":
            continue
        if " global " not in f" {head_tokens} ":
            continue
        is_ext_decl = head_tokens.strip().startswith("external ")
        is_internal = "internal " in f" {head_tokens} " or "private " in f" {head_tokens} "
        gkey = f"{rel_tu}::{sym}" if is_internal else sym
        mutable_sym_to_key[sym] = gkey
        mutable_globals.append(
            {
                "key": gkey,
                "symbol": sym,
                "file": rel_tu,
                "linkage": "external_decl" if is_ext_decl else ("internal" if is_internal else "external_def"),
                "is_external_decl": is_ext_decl,
            }
        )

    # Pass 2: parse function bodies for call sites (with !dbg locations) and global reads/writes
    cur_fn: str | None = None
    cur_fn_file: str = rel_tu
    for line in lines:
        dm = DEFINE_RE.match(line)
        if dm:
            cur_fn = dm.group(1) or dm.group(2)
            is_weak = ("linkonce_odr" in line) or ("available_externally" in line) or ("weak_odr" in line)
            dbg_m = DBG_ATTACH_RE.search(line)
            fn_file = scope_to_rel.get(dbg_m.group(1), rel_tu) if dbg_m else rel_tu
            cur_fn_file = fn_file
            defined_funcs[cur_fn] = (fn_file, is_weak)
            continue
        if cur_fn is None:
            continue
        if line == "}":
            cur_fn = None
            continue

        stripped = line.strip()
        dbg_m = DBG_ATTACH_RE.search(stripped)
        if dbg_m and dbg_m.group(1) in loc_to_site:
            s_file, s_line, s_col = loc_to_site[dbg_m.group(1)]
        else:
            s_file, s_line, s_col = cur_fn_file, 0, 0

        cm = DIRECT_CALL_RE.search(stripped)
        if cm:
            callee = cm.group(1) or cm.group(2)
            if not callee.startswith("llvm."):
                direct_calls.append((cur_fn_file, cur_fn, callee, s_file or cur_fn_file, s_line, s_col))
        elif INDIRECT_CALL_RE.search(stripped):
            indirect_calls.append((cur_fn_file, cur_fn, s_file or cur_fn_file, s_line, s_col))

        if mutable_sym_to_key and ("@" in stripped):
            is_store = stripped.startswith("store ")
            is_load = "= load " in stripped
            if is_store or is_load:
                for rm in GLOBAL_REF_RE.finditer(stripped):
                    gsym = rm.group(1) or rm.group(2)
                    if gsym in mutable_sym_to_key:
                        global_accesses.append(
                            (cur_fn_file, cur_fn, mutable_sym_to_key[gsym], gsym, "write" if is_store else "read")
                        )

    return defined_funcs, mutable_globals, direct_calls, indirect_calls, global_accesses


def _load_coverage_region_index(
    coverage_dir: Path, root: Path
) -> tuple[
    dict[str, list[tuple[int, int, int, int, int]]],
    dict[str, list[dict[str, Any]]],
    str | None,
]:
    """Load llvm-cov code regions and macro expansion regions per file for call-site lookup (R2, N15)."""
    cov_json = coverage_dir / "coverage.json"
    if not cov_json.is_file():
        raise RuntimeError(f"Expected coverage.json not found in --coverage-dir: {cov_json}")

    meta = load_coverage_metadata(coverage_dir)
    cov_commit = meta.get("git_commit") if isinstance(meta.get("git_commit"), str) else None
    source_roots: list[Path] = [root.resolve()]
    if isinstance(meta.get("source_dir"), str) and meta["source_dir"]:
        source_roots.append(Path(meta["source_dir"]))

    data = json.loads(cov_json.read_text(encoding="utf-8"))
    d0 = data.get("data", [{}])[0]
    # Group code regions (kind == 0) by (rel_file, ls, cs, le, ce) summing counts across instantiations.
    span_counts: dict[str, dict[tuple[int, int, int, int], int]] = {}
    for fn in d0.get("functions", []):
        fnames = fn.get("filenames") or []
        for reg in fn.get("regions") or []:
            if not isinstance(reg, list) or len(reg) < 8:
                continue
            kind = int(reg[7])
            if kind != 0:  # CodeRegion only
                continue
            fid = int(reg[5])
            if not (0 <= fid < len(fnames)):
                continue
            rel = normalize_rel_path(fnames[fid], root.resolve(), tuple(source_roots))
            span = (int(reg[0]), int(reg[1]), int(reg[2]), int(reg[3]))
            cnt = int(reg[4])
            fmap = span_counts.setdefault(rel, {})
            fmap[span] = fmap.get(span, 0) + cnt

    region_index: dict[str, list[tuple[int, int, int, int, int]]] = {}
    for rel, fmap in span_counts.items():
        region_index[rel] = [(ls, cs, le, ce, cnt) for (ls, cs, le, ce), cnt in fmap.items()]

    # Load macro expansion regions from `files[].expansions` so calls inside conditional macros
    # are resolved inside the expanded macro body instead of inheriting the outer region count (N15).
    expansion_index: dict[str, list[dict[str, Any]]] = {}
    for fe in d0.get("files", []):
        fe_rel = normalize_rel_path(fe.get("filename", ""), root.resolve(), tuple(source_roots))
        for exp in fe.get("expansions") or []:
            if not isinstance(exp, dict):
                continue
            sr = exp.get("source_region")
            fnames = exp.get("filenames") or []
            if not isinstance(sr, list) or len(sr) < 8 or not fnames:
                continue
            s_fid = int(sr[5])
            exp_fid = int(sr[6])
            src_rel = (
                normalize_rel_path(fnames[s_fid], root.resolve(), tuple(source_roots))
                if 0 <= s_fid < len(fnames)
                else fe_rel
            )
            target_code: list[tuple[str, int, int, int, int, int]] = []
            for treg in exp.get("target_regions") or []:
                if not isinstance(treg, list) or len(treg) < 8:
                    continue
                if int(treg[7]) != 0:
                    continue
                tfid = int(treg[5])
                if tfid == s_fid or not (0 <= tfid < len(fnames)):
                    continue
                t_rel = normalize_rel_path(fnames[tfid], root.resolve(), tuple(source_roots))
                target_code.append((t_rel, int(treg[0]), int(treg[1]), int(treg[2]), int(treg[3]), int(treg[4])))
            expansion_index.setdefault(src_rel, []).append(
                {
                    "span": (int(sr[0]), int(sr[1]), int(sr[2]), int(sr[3])),
                    "exp_file": normalize_rel_path(fnames[exp_fid], root.resolve(), tuple(source_roots))
                    if 0 <= exp_fid < len(fnames)
                    else None,
                    "target_code": target_code,
                }
            )

    return region_index, expansion_index, cov_commit


def _callee_short_name(demangled: str | None) -> str | None:
    if not demangled:
        return None
    head = demangled.split("(", 1)[0].strip()
    if "::" in head:
        head = head.rsplit("::", 1)[-1].strip()
    return head or None


def _lookup_call_site_count(
    region_index: dict[str, list[tuple[int, int, int, int, int]]],
    expansion_index: dict[str, list[dict[str, Any]]],
    site_file: str | None,
    line: int,
    col: int,
    *,
    callee_name: str | None = None,
    root: Path | None = None,
    src_cache: dict[str, list[str]] | None = None,
) -> int | None:
    """Return execution count of the call site, resolving macro expansions before enclosing regions (R2, N15)."""
    if not site_file or line <= 0:
        return None
    pos = (line, col if col > 0 else 1)

    # First check if the call site sits inside a macro expansion (N15).
    matching_exps: list[tuple[tuple[int, int], dict[str, Any]]] = []
    for exp in expansion_index.get(site_file) or []:
        ls, cs, le, ce = exp["span"]
        if (ls, cs) <= pos < (le, ce):
            matching_exps.append(((le - ls, ce - cs), exp))
    if matching_exps:
        matching_exps.sort(key=lambda item: item[0])
        exp = matching_exps[0][1]
        tregs = exp["target_code"]
        if not tregs:
            return None
        short_callee = _callee_short_name(callee_name)
        if short_callee and root is not None:
            cache = src_cache if src_cache is not None else {}
            call_re = re.compile(rf"\b{re.escape(short_callee)}\s*\(")
            matched_tregs: list[tuple[tuple[int, int], int]] = []
            for t_rel, tls, tcs, tle, tce, tcnt in tregs:
                snippet = extract_source_snippet(root, t_rel, tls, tcs, tle, tce, cache)
                if call_re.search(snippet):
                    matched_tregs.append(((tle - tls, tce - tcs), tcnt))
            if matched_tregs:
                matched_tregs.sort(key=lambda item: item[0])
                # Innermost region containing `callee(...)` gives its exact execution count!
                return matched_tregs[0][1]
        # If every expanded code region executed (> 0), the call ran; otherwise fail closed (None = UNKNOWN).
        min_cnt = min(r[5] for r in tregs)
        return min_cnt if min_cnt > 0 else None

    regions = region_index.get(site_file)
    if not regions:
        return None
    containing: list[tuple[tuple[int, int], int]] = []
    for ls, cs, le, ce, cnt in regions:
        if (ls, cs) <= pos < (le, ce):
            span_size = (le - ls, ce - cs)
            containing.append((span_size, cnt))
    if not containing:
        return None
    containing.sort(key=lambda item: item[0])
    return containing[0][1]


def _render_coupling_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        f"# {report['project']} — Data & Control Coupling Analysis (DO-178C §6.4.4.2.c)",
        "",
        "## Summary",
        "",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **Analyzed modules:** {s['module_count']}",
        f"- **Cross-module control-coupling edges:** {s['control_edge_count']}"
        + (
            f" ({s['covered_control_edges']}/{s['control_edge_count']} dynamically covered at call sites)"
            if s["dynamic_coverage_attached"]
            else " (NO dynamic coverage attached — pass `--coverage-dir`)"
        ),
        f"- **Indirect / virtual call sites:** {s['indirect_call_site_count']}",
        f"- **Mutable global variables:** {s['mutable_global_count']}",
        f"- **Cross-module global data-coupling pairs:** {s['data_coupling_pair_count']}",
        f"- **Status:** **{'PASS' if not report['violations'] else 'FAIL'}**",
        "",
        "## Cross-Module Control Coupling Matrix (Call-Site Verified)",
        "",
    ]
    if report["control_couplings"]:
        lines.append("| Caller Module | Caller Function | Callee Module | Callee Function | Call Sites (Cov/Tot) | Dynamic Status |")
        lines.append("| :--- | :--- | :--- | :--- | :---: | :---: |")
        for e in report["control_couplings"]:
            cfn = e["caller_demangled"].replace("|", "\\|").replace("`", "'")
            tfn = e["callee_demangled"].replace("|", "\\|").replace("`", "'")
            if len(cfn) > 64:
                cfn = cfn[:61] + "..."
            if len(tfn) > 64:
                tfn = tfn[:61] + "..."
            lines.append(
                f"| `{e['caller_module']}` | `{cfn}` | `{e['callee_module']}` | `{tfn}` | "
                f"{e['covered_call_sites']}/{e['total_call_sites']} | **{e['dynamic_status']}** |"
            )
    else:
        lines.append("*(no cross-module direct calls)*")

    lines.extend(["", "## Indirect / Virtual Call Sites", ""])
    if report["indirect_calls"]:
        lines.append("| Module | Function | Location | Exec Count | Dynamic Status |")
        lines.append("| :--- | :--- | :--- | ---: | :---: |")
        for ic in report["indirect_calls"]:
            fn = ic["function_demangled"].replace("|", "\\|").replace("`", "'")
            if len(fn) > 64:
                fn = fn[:61] + "..."
            loc = f"`{ic['site_file']}:{ic['site_line']}:{ic['site_col']}`" if ic["site_line"] else "—"
            cnt_s = str(ic["exec_count"]) if ic["exec_count"] is not None else "—"
            lines.append(f"| `{ic['module']}` | `{fn}` | {loc} | {cnt_s} | **{ic['dynamic_status']}** |")
    else:
        lines.append("*(none)*")

    lines.extend(["", "## Mutable Global Data Coupling", ""])
    if report["mutable_globals"]:
        lines.append("| Symbol | Module | Linkage |")
        lines.append("| :--- | :--- | :--- |")
        for g in report["mutable_globals"]:
            lines.append(f"| `{g['demangled']}` | `{g['file']}` | `{g['linkage']}` |")
    else:
        lines.append("None — zero mutable global variables across library modules (100% caller-owned state).")

    if report["data_couplings"]:
        lines.extend(["", "### Global Read/Write Data-Coupling Matrix (T2)", ""])
        lines.append("| Global Symbol | Writers | Readers | Cross-Module Writer→Reader Pairs |")
        lines.append("| :--- | :--- | :--- | ---: |")
        for dc in report["data_couplings"]:
            ws = ", ".join(f"`{w['module']}:{w['demangled']}`" for w in dc["writers"]) or "—"
            rs = ", ".join(f"`{r['module']}:{r['demangled']}`" for r in dc["readers"]) or "—"
            lines.append(f"| `{dc['demangled']}` | {ws} | {rs} | {len(dc['cross_module_pairs'])} |")

    if report["violations"]:
        lines.extend(["", "## Violations", ""])
        for v in report["violations"]:
            lines.append(f"- {v}")
    lines.append("")
    return "\n".join(lines)


def run_coupling_analysis(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    out_dir: Path | None = None,
    coverage_dir: Path | None = None,
    config: str | None = None,
    cmake: str = "cmake",
    cc: str = "clang-20",
    cxx: str = "clang++-20",
) -> int:
    cfg = manifest.coupling
    if not cfg.enabled:
        print(f"[COUPLING] Disabled in {manifest.path}; skipping.")
        return 0

    bdir = (build_dir or (manifest.root / "build-coupling")).resolve()
    odir = (out_dir or (bdir / "coupling")).resolve()
    ir_dir = bdir / "ir"
    if ir_dir.exists():
        shutil.rmtree(ir_dir)
    ir_dir.mkdir(parents=True, exist_ok=True)
    odir.mkdir(parents=True, exist_ok=True)
    # A rejected build must not leave a previous successful report for upload.
    for name in ("coupling.json", "coupling.md"):
        (odir / name).unlink(missing_ok=True)

    export_sha256 = None
    if coverage_dir is not None:
        metadata = _verify_export(manifest, coverage_dir)
        if metadata.get("toolchain") != "clang":
            raise RuntimeError("Call-site coupling requires Clang coverage")
        report = read_report(coverage_dir / "coverage_result.json")
        head = git_head(manifest.root)
        verdict = evaluate("coverage", report, manifest=manifest, head=head, strict=head is not None)
        if not verdict.passed:
            raise RuntimeError("Invalid coupling coverage: " + ", ".join(verdict.reasons))
        if config is None:
            config = metadata.get("config")
        if (not isinstance(report.get("configs"), dict) or config not in report["configs"]
                or metadata.get("config") != config):
            raise RuntimeError(f"Coupling config {config!r} does not match the attached coverage export")
        export_sha256 = metadata["evidence"]["sha256"]
        if not isinstance(report.get("export_sha256"), dict) or report["export_sha256"].get(config) != export_sha256:
            raise RuntimeError("Coverage result does not match the attached LLVM export")

    configs = {entry.name: entry for entry in manifest.coverage.configs}
    if config is None and len(configs) == 1:
        config = next(iter(configs))
    if config not in configs:
        raise RuntimeError(f"Select a coupling --config from {list(configs)}")
    if coverage_dir is not None:
        ccdb_entries = _coverage_commands(manifest, configs[config], coverage_dir, metadata, cc, cxx)
    else:
        # Static analysis has no live coverage build. Isolate each CMake cache.
        check_coupling_options(manifest, configs[config])
        ccdb_path = _generate_ccdb(manifest, bdir / f"cmake-{config}", cmake, cc, cxx, configs[config])
        ccdb_entries = dict(enumerate(json.loads(ccdb_path.read_text(encoding="utf-8"))))

    root_res = manifest.root.resolve()
    project_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    owned_all_files = {p.relative_to(root_res).as_posix() for p in project_files}
    owned_compiled_files = {
        p.relative_to(root_res).as_posix() for p in project_files if p.suffix.lower() in COMPILED_EXTS
    }

    # Select TUs to emit IR for: owned compiled TUs, or fallback to repo TUs for header-only libraries (T2).
    owned_tu_entries: list[tuple[int, str, Path, dict[str, Any]]] = []
    fallback_tu_entries: list[tuple[int, str, Path, dict[str, Any]]] = []
    for idx, entry in ccdb_entries.items():
        raw_file = str(entry.get("file", ""))
        p = Path(raw_file)
        p = p.resolve() if p.is_absolute() else (Path(entry.get("directory", manifest.root)) / p).resolve()
        if p.suffix.lower() not in COMPILED_EXTS or not p.is_file():
            continue
        try:
            rel = p.relative_to(root_res).as_posix()
        except ValueError:
            continue
        # Retain every compile command. Targets can reuse a path with
        # different definitions, includes and thus different call graphs.
        if rel in owned_compiled_files:
            owned_tu_entries.append((idx, rel, p, entry))
        else:
            fallback_tu_entries.append((idx, rel, p, entry))

    target_tu_entries = owned_tu_entries if owned_tu_entries else fallback_tu_entries
    missing_tus = owned_compiled_files - {rel for _, rel, _, _ in owned_tu_entries}
    if missing_tus:
        raise RuntimeError(f"Missing coupling compile commands for {sorted(missing_tus)}")
    if not target_tu_entries or not owned_all_files:
        raise RuntimeError("No project translation units available for LLVM coupling analysis")

    func_owners: dict[str, str] = {}
    func_is_strong: dict[str, bool] = {}
    all_mutable_globals: list[dict[str, Any]] = []
    all_direct_calls: list[tuple[str, str, str, str | None, int, int]] = []
    all_indirect_calls: list[tuple[str, str, str | None, int, int]] = []
    all_global_accesses: list[tuple[str, str, str, str, str]] = []
    analyzed_modules: set[str] = set()

    for idx, rel, p, entry in target_tu_entries:
        out_ll = ir_dir / f"tu_{idx}_{p.stem}.ll"
        dependencies = metadata["built_commands"][str(idx)] if coverage_dir is not None else None
        _emit_ir_for_entry(entry, out_ll, dependencies)
        defs, mglobs, dcalls, icalls, gacc = _parse_ir_file(out_ll, rel, manifest.root)
        for sym, (fn_file, is_weak) in defs.items():
            if fn_file not in owned_all_files:
                continue
            analyzed_modules.add(fn_file)
            if sym not in func_owners or (not is_weak and not func_is_strong.get(sym, False)):
                func_owners[sym] = fn_file
                func_is_strong[sym] = not is_weak
        if rel in owned_all_files:
            analyzed_modules.add(rel)
            all_mutable_globals.extend(mglobs)
        # Filter calls and global accesses strictly to functions owned by project sources/headers.
        for c_file, c_sym, t_sym, s_file, s_line, s_col in dcalls:
            if c_file in owned_all_files:
                all_direct_calls.append((c_file, c_sym, t_sym, s_file, s_line, s_col))
        for c_file, c_sym, s_file, s_line, s_col in icalls:
            if c_file in owned_all_files:
                all_indirect_calls.append((c_file, c_sym, s_file, s_line, s_col))
        for fn_file, fn_sym, gkey, gsym, kind in gacc:
            if fn_file in owned_all_files:
                all_global_accesses.append((fn_file, fn_sym, gkey, gsym, kind))

    if not func_owners and not all_mutable_globals:
        raise RuntimeError("LLVM IR contains no owned functions or mutable globals for coupling analysis")

    # Group cross-module direct call sites by edge (caller_mod, caller_sym, callee_mod, callee_sym)
    edge_sites: dict[tuple[str, str, str, str], set[tuple[str | None, int, int]]] = {}
    for caller_mod, caller_sym, callee_sym, s_file, s_line, s_col in all_direct_calls:
        callee_mod = func_owners.get(callee_sym)
        if callee_mod is None or callee_mod == caller_mod:
            continue
        edge_sites.setdefault((caller_mod, caller_sym, callee_mod, callee_sym), set()).add((s_file, s_line, s_col))

    # Batch-demangle all referenced symbols
    syms_to_demangle: set[str] = set()
    for _, c_sym, _, t_sym in edge_sites:
        syms_to_demangle.add(c_sym)
        syms_to_demangle.add(t_sym)
    for _, fn_sym, _, _, _ in all_indirect_calls:
        syms_to_demangle.add(fn_sym)
    for g in all_mutable_globals:
        syms_to_demangle.add(g["symbol"])
    for _, fn_sym, _, gsym, _ in all_global_accesses:
        syms_to_demangle.add(fn_sym)
        syms_to_demangle.add(gsym)

    probe_cc = shutil.which(cxx) or shutil.which(cc) or shutil.which("clang-20") or shutil.which("clang")
    cxxfilt = resolve_llvm_tool("llvm-cxxfilt", probe_cc) or shutil.which("c++filt")
    dem = _demangle_batch(sorted(syms_to_demangle), cxxfilt)

    violations: list[str] = []
    head_commit = get_git_commit(manifest.root)
    region_index: dict[str, list[tuple[int, int, int, int, int]]] | None = None
    expansion_index: dict[str, list[dict[str, Any]]] = {}
    if coverage_dir is not None:
        region_index, expansion_index, cov_commit = _load_coverage_region_index(coverage_dir, manifest.root)
        if head_commit is not None and cov_commit is not None and not commits_match(head_commit, cov_commit):
            violations.append(
                f"Coverage directory '{coverage_dir}' commit '{cov_commit}' does not match HEAD '{head_commit}'"
            )
    elif cfg.require_all_controls_covered:
        violations.append(
            "Dynamic coverage directory (--coverage-dir) was not provided, but "
            "coupling.require_all_controls_covered = true requires call-site dynamic verification"
        )

    src_cache: dict[str, list[str]] = {}
    control_edges: list[dict[str, Any]] = []
    covered_edges = 0
    for (c_mod, c_sym, t_mod, t_sym), sites in sorted(edge_sites.items()):
        site_records: list[dict[str, Any]] = []
        cov_site_count = 0
        unknown_site_count = 0
        for s_file, s_line, s_col in sorted(sites, key=lambda x: (x[0] or "", x[1], x[2])):
            if region_index is None:
                scnt = None
                unknown_site_count += 1
            else:
                scnt = _lookup_call_site_count(
                    region_index,
                    expansion_index,
                    s_file,
                    s_line,
                    s_col,
                    callee_name=dem[t_sym],
                    root=manifest.root,
                    src_cache=src_cache,
                )
                if scnt is None:
                    unknown_site_count += 1
                elif scnt > 0:
                    cov_site_count += 1
            site_records.append(
                {
                    "file": s_file,
                    "line": s_line,
                    "column": s_col,
                    "exec_count": scnt,
                }
            )

        if region_index is None:
            dyn = "UNKNOWN"
        elif unknown_site_count > 0:
            dyn = "UNKNOWN"
            if cfg.require_all_controls_covered:
                violations.append(
                    f"Cannot verify dynamic call-site coverage for {c_mod}:{dem[c_sym]} -> {t_mod}:{dem[t_sym]} "
                    f"({unknown_site_count} call site(s) lacked region mapping)"
                )
        elif cov_site_count == len(site_records) and len(site_records) > 0:
            dyn = "COVERED"
            covered_edges += 1
        else:
            dyn = "UNCOVERED"
            if cfg.require_all_controls_covered:
                zero_locs = [f"{s['file']}:{s['line']}" for s in site_records if (s["exec_count"] or 0) == 0]
                violations.append(
                    f"Uncovered cross-module control coupling: {c_mod}:{dem[c_sym]} -> {t_mod}:{dem[t_sym]} "
                    f"(0 executions at call site(s): {zero_locs})"
                )

        control_edges.append(
            {
                "caller_module": c_mod,
                "caller_symbol": c_sym,
                "caller_demangled": dem[c_sym],
                "callee_module": t_mod,
                "callee_symbol": t_sym,
                "callee_demangled": dem[t_sym],
                "total_call_sites": len(site_records),
                "covered_call_sites": cov_site_count,
                "call_sites": site_records,
                "dynamic_status": dyn,
            }
        )

    indirect_rows: list[dict[str, Any]] = []
    seen_ic: set[tuple[str, str, str | None, int, int]] = set()
    for mod, fn_sym, s_file, s_line, s_col in sorted(
        all_indirect_calls, key=lambda x: (x[0], x[1], x[2] or "", x[3], x[4])
    ):
        key = (mod, fn_sym, s_file, s_line, s_col)
        if key in seen_ic:
            continue
        seen_ic.add(key)
        if region_index is None:
            dyn = "UNKNOWN"
            cnt = None
        else:
            cnt = _lookup_call_site_count(
                region_index,
                expansion_index,
                s_file,
                s_line,
                s_col,
                root=manifest.root,
                src_cache=src_cache,
            )
            if cnt is None:
                dyn = "UNKNOWN"
                if cfg.require_all_controls_covered:
                    violations.append(
                        f"Cannot verify indirect/virtual call site {mod}:{dem[fn_sym]} at {s_file}:{s_line}"
                    )
            elif cnt > 0:
                dyn = "COVERED"
            else:
                dyn = "UNCOVERED"
                if cfg.require_all_controls_covered:
                    violations.append(
                        f"Uncovered indirect/virtual call site in {mod}:{dem[fn_sym]} at {s_file}:{s_line}"
                    )
        indirect_rows.append(
            {
                "module": mod,
                "function_symbol": fn_sym,
                "function_demangled": dem[fn_sym],
                "site_file": s_file,
                "site_line": s_line,
                "site_col": s_col,
                "exec_count": cnt,
                "dynamic_status": dyn,
            }
        )

    mutable_rows: list[dict[str, Any]] = []
    seen_mg: set[tuple[str, str]] = set()
    global_def_module: dict[str, str] = {}
    raw_sym_by_key: dict[str, str] = {}
    for g in sorted(all_mutable_globals, key=lambda x: (x["file"], x["symbol"])):
        gkey = g.get("key", g["symbol"])
        raw_sym_by_key[gkey] = g["symbol"]
        if not g["is_external_decl"]:
            global_def_module.setdefault(gkey, g["file"])
        k = (g["file"], gkey)
        if k in seen_mg:
            continue
        seen_mg.add(k)
        row = {**g, "demangled": dem[g["symbol"]]}
        mutable_rows.append(row)
        if cfg.forbid_mutable_globals:
            violations.append(f"Mutable global variable forbidden: {g['file']} `{dem[g['symbol']]}` ({g['linkage']})")

    # Build global read/write data-coupling matrix keyed by linkage-qualified global key (T2, N19).
    readers_by_key: dict[str, set[tuple[str, str]]] = {}
    writers_by_key: dict[str, set[tuple[str, str]]] = {}
    for fn_file, fn_sym, gkey, gsym, kind in all_global_accesses:
        raw_sym_by_key.setdefault(gkey, gsym)
        if kind == "write":
            writers_by_key.setdefault(gkey, set()).add((fn_file, fn_sym))
        else:
            readers_by_key.setdefault(gkey, set()).add((fn_file, fn_sym))

    data_couplings: list[dict[str, Any]] = []
    total_dc_pairs = 0
    for gkey in sorted(set(readers_by_key) | set(writers_by_key)):
        raw_sym = raw_sym_by_key.get(gkey, gkey)
        writers = sorted(writers_by_key.get(gkey, set()))
        readers = sorted(readers_by_key.get(gkey, set()))
        cross_pairs = [
            {
                "writer_module": wm,
                "writer_symbol": ws,
                "writer_demangled": dem.get(ws, ws),
                "reader_module": rm,
                "reader_symbol": rs,
                "reader_demangled": dem.get(rs, rs),
            }
            for wm, ws in writers
            for rm, rs in readers
            if wm != rm
        ]
        total_dc_pairs += len(cross_pairs)
        data_couplings.append(
            {
                "key": gkey,
                "symbol": raw_sym,
                "demangled": dem.get(raw_sym, raw_sym),
                "defining_module": global_def_module.get(gkey),
                "writers": [{"module": m, "symbol": s, "demangled": dem.get(s, s)} for m, s in writers],
                "readers": [{"module": m, "symbol": s, "demangled": dem.get(s, s)} for m, s in readers],
                "cross_module_pairs": cross_pairs,
            }
        )

    report: dict[str, Any] = {
        "schema_version": 2,
        "status": "PASS" if not violations else "FAIL",
        "project": manifest.project.name,
        "config": config,
        "coverage_export_sha256": export_sha256,
        "git_commit": head_commit,
        "git_dirty": is_git_dirty(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modules": sorted(analyzed_modules),
        "summary": {
            "module_count": len(analyzed_modules),
            "translation_unit_count": len(target_tu_entries),
            "control_edge_count": len(control_edges),
            "covered_control_edges": covered_edges,
            "dynamic_coverage_attached": region_index is not None,
            "indirect_call_site_count": len(indirect_rows),
            "mutable_global_count": len(mutable_rows),
            "data_coupling_global_count": len(data_couplings),
            "data_coupling_pair_count": total_dc_pairs,
            "violation_count": len(violations),
        },
        "control_couplings": control_edges,
        "indirect_calls": indirect_rows,
        "mutable_globals": mutable_rows,
        "data_couplings": data_couplings,
        "violations": violations,
    }

    stamp(manifest, "coupling", report)
    (odir / "coupling.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "coupling.md").write_text(_render_coupling_markdown(report), encoding="utf-8")

    cov_note = (
        f" ({covered_edges}/{len(control_edges)} dynamically covered at call sites)"
        if region_index is not None
        else " (NO dynamic coverage attached)"
    )
    print(
        f"[COUPLING] {manifest.project.name}: {len(analyzed_modules)} modules | "
        f"{len(control_edges)} cross-module control edges{cov_note} | "
        f"{len(indirect_rows)} indirect/virtual call sites | "
        f"{len(mutable_rows)} mutable globals | "
        f"{total_dc_pairs} cross-module global data pairs"
    )
    print(f"[COUPLING] Wrote {odir / 'coupling.json'} and {odir / 'coupling.md'}")

    if violations:
        print("\nERROR: Data/Control Coupling check failed:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
    else:
        print("[COUPLING] PASS: Data and control coupling checks satisfied.")
    return evaluate("coupling", report).exit_code
