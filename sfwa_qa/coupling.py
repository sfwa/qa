"""Cross-module Data Coupling & Control Coupling analyzer via LLVM IR (DO-178C §6.4.4.2.c)."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .coverage import get_git_commit, resolve_llvm_tool
from .manifest import Manifest, resolve_project_files

COMPILED_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})

DEFINE_RE = re.compile(r'^define\b.*?@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\(')
GLOBAL_DEF_RE = re.compile(r'^@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\s*=\s*(.+)$')
DIRECT_CALL_RE = re.compile(r'\b(?:tail\s+|musttail\s+|notail\s+)?(?:call|invoke)\b[^@\n]*@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\(')
INDIRECT_CALL_RE = re.compile(r'\b(?:tail\s+|musttail\s+|notail\s+)?(?:call|invoke)\b[^@\n]*\s(%[A-Za-z0-9_.$]+)\(')
GLOBAL_REF_RE = re.compile(r'@(?:"([^"]+)"|([A-Za-z0-9_.$]+))')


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


def _generate_ccdb(manifest: Manifest, build_dir: Path, cmake: str, cc: str, cxx: str) -> Path:
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake not found: {cmake!r}")
    cc_bin = shutil.which(cc) or shutil.which("clang-20") or shutil.which("clang")
    cxx_bin = shutil.which(cxx) or shutil.which("clang++-20") or shutil.which("clang++")
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError("Clang C compiler required for LLVM IR coupling analysis")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError("Clang C++ compiler required for LLVM IR coupling analysis")

    cmd = [cmake_bin, "-S", str(manifest.root), "-B", str(build_dir), "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
    if manifest.project.has_c and cc_bin:
        cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if manifest.project.has_cpp and cxx_bin:
        cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
    cmd.extend(manifest.build_cmake_args)
    cmd.extend(manifest.misra.cmake_args)
    cmd.extend(manifest.coupling.cmake_args)

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"CMake configure for coupling failed:\n{res.stdout}\n{res.stderr}")
    ccdb = build_dir / "compile_commands.json"
    if not ccdb.is_file():
        raise RuntimeError(f"compile_commands.json not created at {ccdb}")
    return ccdb


def _emit_ir_for_entry(entry: dict[str, Any], out_ll: Path) -> None:
    if "arguments" in entry and isinstance(entry["arguments"], list):
        tokens = [str(x) for x in entry["arguments"]]
    else:
        tokens = shlex.split(str(entry.get("command", "")))
    if not tokens:
        raise RuntimeError("Empty compile_commands entry")

    filtered: list[str] = [tokens[0]]
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-o", "-MF", "-MT", "-MQ"):
            i += 2
            continue
        if tok in ("-c", "-MD", "-MMD", "-MP"):
            i += 1
            continue
        if tok.startswith(("-O", "-fprofile-", "-fcoverage-")):
            i += 1
            continue
        filtered.append(tok)
        i += 1

    filtered.extend(["-S", "-emit-llvm", "-O0", "-o", str(out_ll)])
    res = subprocess.run(filtered, cwd=entry.get("directory"), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"LLVM IR emit failed for {entry.get('file')}:\n{res.stderr.strip()}")


def _parse_ir_file(
    ll_path: Path, rel_tu: str
) -> tuple[dict[str, tuple[str, bool]], list[dict[str, Any]], list[tuple[str, str, str]], list[tuple[str, str, int]], list[tuple[str, str, str, str]]]:
    """Parse one .ll file.

    Returns:
      - defined_funcs: sym -> (rel_tu, is_linkonce_odr)
      - mutable_globals: list of {symbol, file, linkage, is_external_decl}
      - direct_calls: list of (caller_tu, caller_sym, callee_sym)
      - indirect_calls: list of (caller_tu, caller_sym, count)
      - global_accesses: list of (tu, fn_sym, global_sym, access_kind)
    """
    defined_funcs: dict[str, tuple[str, bool]] = {}
    mutable_globals: list[dict[str, Any]] = []
    direct_calls: list[tuple[str, str, str]] = []
    indirect_calls: list[tuple[str, str, int]] = []
    global_accesses: list[tuple[str, str, str, str]] = []

    text = ll_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    # Pass 1: collect mutable global variables
    mutable_sym_set: set[str] = set()
    for line in lines:
        gm = GLOBAL_DEF_RE.match(line)
        if not gm:
            continue
        sym = gm.group(1) or gm.group(2)
        rhs = gm.group(3)
        if sym.startswith(("llvm.", ".str", "__const.", "_ZTV", "_ZTI", "_ZTS", "_ZTT")):
            continue
        # Skip immutable constants
        head_tokens = rhs.split(",", 1)[0]
        if " constant " in f" {head_tokens} ":
            continue
        if " global " not in f" {head_tokens} ":
            continue
        is_ext_decl = head_tokens.strip().startswith("external ")
        is_internal = "internal " in head_tokens or "private " in head_tokens
        mutable_sym_set.add(sym)
        mutable_globals.append(
            {
                "symbol": sym,
                "file": rel_tu,
                "linkage": "external_decl" if is_ext_decl else ("internal" if is_internal else "external_def"),
                "is_external_decl": is_ext_decl,
            }
        )

    # Pass 2: parse function bodies for calls and global reads/writes
    cur_fn: str | None = None
    cur_indirect = 0
    for line in lines:
        dm = DEFINE_RE.match(line)
        if dm:
            cur_fn = dm.group(1) or dm.group(2)
            cur_indirect = 0
            is_weak = ("linkonce_odr" in line) or ("available_externally" in line) or ("weak_odr" in line)
            defined_funcs[cur_fn] = (rel_tu, is_weak)
            continue
        if cur_fn is None:
            continue
        if line == "}":
            if cur_indirect > 0:
                indirect_calls.append((rel_tu, cur_fn, cur_indirect))
            cur_fn = None
            cur_indirect = 0
            continue

        stripped = line.strip()
        cm = DIRECT_CALL_RE.search(stripped)
        if cm:
            callee = cm.group(1) or cm.group(2)
            if not callee.startswith("llvm."):
                direct_calls.append((rel_tu, cur_fn, callee))
        elif INDIRECT_CALL_RE.search(stripped):
            cur_indirect += 1

        if mutable_sym_set and ("@" in stripped):
            is_store = stripped.startswith("store ")
            is_load = "= load " in stripped
            if is_store or is_load:
                for rm in GLOBAL_REF_RE.finditer(stripped):
                    gsym = rm.group(1) or rm.group(2)
                    if gsym in mutable_sym_set:
                        global_accesses.append((rel_tu, cur_fn, gsym, "write" if is_store else "read"))

    return defined_funcs, mutable_globals, direct_calls, indirect_calls, global_accesses


def _load_coverage_exec_counts(coverage_dir: Path | None) -> dict[str, int] | None:
    if coverage_dir is None:
        return None
    cov_json = coverage_dir / "coverage.json"
    if not cov_json.is_file():
        return None
    data = json.loads(cov_json.read_text(encoding="utf-8"))
    counts: dict[str, int] = {}
    for fn in data.get("data", [{}])[0].get("functions", []):
        name = fn.get("name")
        cnt = int(fn.get("count", 0))
        if isinstance(name, str):
            counts[name] = max(counts.get(name, 0), cnt)
    return counts


def _lookup_exec_count(exec_counts: dict[str, int], tu: str, sym: str) -> int:
    """Look up execution count for both external (`sym`) and LLVM-prefixed internal (`file.cpp:sym`) symbols."""
    for key in (f"{Path(tu).name}:{sym}", f"{tu}:{sym}", sym):
        if key in exec_counts:
            return exec_counts[key]
    return 0


def _render_coupling_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        f"# {report['project']} — Data & Control Coupling Analysis (DO-178C §6.4.4.2.c)",
        "",
        "## Summary",
        "",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **Analyzed modules (TUs):** {s['module_count']}",
        f"- **Cross-module control-coupling edges:** {s['control_edge_count']}"
        + (
            f" ({s['covered_control_edges']}/{s['control_edge_count']} dynamically covered)"
            if s["dynamic_coverage_attached"]
            else " (static only; pass `--coverage-dir` for dynamic coverage cross-check)"
        ),
        f"- **Indirect / virtual call sites:** {s['indirect_call_site_count']}",
        f"- **Mutable global variables:** {s['mutable_global_count']}",
        f"- **Status:** **{'PASS' if not report['violations'] else 'FAIL'}**",
        "",
        "## Cross-Module Control Coupling Matrix",
        "",
    ]
    if report["control_couplings"]:
        lines.append("| Caller Module | Caller Function | Callee Module | Callee Function | Dynamic Status |")
        lines.append("| :--- | :--- | :--- | :--- | :---: |")
        for e in report["control_couplings"]:
            cfn = e["caller_demangled"].replace("|", "\\|").replace("`", "'")
            tfn = e["callee_demangled"].replace("|", "\\|").replace("`", "'")
            if len(cfn) > 64:
                cfn = cfn[:61] + "..."
            if len(tfn) > 64:
                tfn = tfn[:61] + "..."
            lines.append(
                f"| `{e['caller_module']}` | `{cfn}` | `{e['callee_module']}` | `{tfn}` | **{e['dynamic_status']}** |"
            )
    else:
        lines.append("*(no cross-module direct calls)*")

    lines.extend(["", "## Indirect / Virtual Call Sites", ""])
    if report["indirect_calls"]:
        lines.append("| Module | Function | Indirect Call Sites | Dynamic Status |")
        lines.append("| :--- | :--- | ---: | :---: |")
        for ic in report["indirect_calls"]:
            fn = ic["function_demangled"].replace("|", "\\|").replace("`", "'")
            if len(fn) > 72:
                fn = fn[:69] + "..."
            lines.append(f"| `{ic['module']}` | `{fn}` | {ic['call_sites']} | **{ic['dynamic_status']}** |")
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

    ccdb_path = _generate_ccdb(manifest, bdir, cmake, cc, cxx)
    ccdb_entries: list[dict[str, Any]] = json.loads(ccdb_path.read_text(encoding="utf-8"))

    root_res = manifest.root.resolve()
    allowed_files = {
        p.relative_to(root_res).as_posix()
        for p in resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
        if p.suffix.lower() in COMPILED_EXTS
    }

    strong_defs: dict[str, str] = {}
    all_mutable_globals: list[dict[str, Any]] = []
    all_direct_calls: list[tuple[str, str, str]] = []
    all_indirect_calls: list[tuple[str, str, int]] = []
    all_global_accesses: list[tuple[str, str, str, str]] = []
    analyzed_modules: list[str] = []

    seen_tus: set[str] = set()
    for idx, entry in enumerate(ccdb_entries):
        raw_file = str(entry.get("file", ""))
        p = Path(raw_file)
        p = p.resolve() if p.is_absolute() else (Path(entry.get("directory", manifest.root)) / p).resolve()
        try:
            rel = p.relative_to(root_res).as_posix()
        except ValueError:
            continue
        if rel not in allowed_files or rel in seen_tus:
            continue
        seen_tus.add(rel)
        analyzed_modules.append(rel)

        out_ll = ir_dir / f"tu_{idx}_{p.stem}.ll"
        _emit_ir_for_entry(entry, out_ll)
        defs, mglobs, dcalls, icalls, gacc = _parse_ir_file(out_ll, rel)
        for sym, (tu, is_weak) in defs.items():
            if not is_weak and sym not in strong_defs:
                strong_defs[sym] = tu
        all_mutable_globals.extend(mglobs)
        all_direct_calls.extend(dcalls)
        all_indirect_calls.extend(icalls)
        all_global_accesses.extend(gacc)

    # Deduplicate cross-module direct call edges (caller_tu != callee_tu, callee is a project module)
    edge_set: set[tuple[str, str, str, str]] = set()
    for caller_tu, caller_sym, callee_sym in all_direct_calls:
        callee_tu = strong_defs.get(callee_sym)
        if callee_tu is None or callee_tu == caller_tu:
            continue
        edge_set.add((caller_tu, caller_sym, callee_tu, callee_sym))

    # Batch-demangle all referenced symbols
    syms_to_demangle: set[str] = set()
    for c_tu, c_sym, t_tu, t_sym in edge_set:
        syms_to_demangle.add(c_sym)
        syms_to_demangle.add(t_sym)
    for _, fn_sym, _ in all_indirect_calls:
        syms_to_demangle.add(fn_sym)
    for g in all_mutable_globals:
        syms_to_demangle.add(g["symbol"])

    probe_cc = shutil.which(cxx) or shutil.which(cc) or shutil.which("clang-20") or shutil.which("clang")
    cxxfilt = resolve_llvm_tool("llvm-cxxfilt", probe_cc) or shutil.which("c++filt")
    dem = _demangle_batch(sorted(syms_to_demangle), cxxfilt)

    exec_counts = _load_coverage_exec_counts(coverage_dir)
    violations: list[str] = []

    control_edges: list[dict[str, Any]] = []
    covered_edges = 0
    for c_tu, c_sym, t_tu, t_sym in sorted(edge_set):
        if exec_counts is None:
            dyn = "STATIC_ONLY"
            c_cnt = None
            t_cnt = None
        else:
            c_cnt = _lookup_exec_count(exec_counts, c_tu, c_sym)
            t_cnt = _lookup_exec_count(exec_counts, t_tu, t_sym)
            if c_cnt > 0 and t_cnt > 0:
                dyn = "COVERED"
                covered_edges += 1
            else:
                dyn = "UNCOVERED"
                if cfg.require_all_controls_covered:
                    violations.append(
                        f"Uncovered cross-module control coupling: {c_tu}:{dem[c_sym]} (cnt={c_cnt}) -> "
                        f"{t_tu}:{dem[t_sym]} (cnt={t_cnt})"
                    )
        control_edges.append(
            {
                "caller_module": c_tu,
                "caller_symbol": c_sym,
                "caller_demangled": dem[c_sym],
                "callee_module": t_tu,
                "callee_symbol": t_sym,
                "callee_demangled": dem[t_sym],
                "caller_exec_count": c_cnt,
                "callee_exec_count": t_cnt,
                "dynamic_status": dyn,
            }
        )

    indirect_rows: list[dict[str, Any]] = []
    for tu, fn_sym, site_cnt in sorted(all_indirect_calls):
        if exec_counts is None:
            dyn = "STATIC_ONLY"
            cnt = None
        else:
            cnt = _lookup_exec_count(exec_counts, tu, fn_sym)
            dyn = "COVERED" if cnt > 0 else "UNCOVERED"
            if cnt == 0 and cfg.require_all_controls_covered:
                violations.append(f"Uncovered indirect/virtual call site in {tu}:{dem[fn_sym]}")
        indirect_rows.append(
            {
                "module": tu,
                "function_symbol": fn_sym,
                "function_demangled": dem[fn_sym],
                "call_sites": site_cnt,
                "exec_count": cnt,
                "dynamic_status": dyn,
            }
        )

    mutable_rows: list[dict[str, Any]] = []
    seen_mg: set[tuple[str, str]] = set()
    for g in sorted(all_mutable_globals, key=lambda x: (x["file"], x["symbol"])):
        k = (g["file"], g["symbol"])
        if k in seen_mg:
            continue
        seen_mg.add(k)
        row = {**g, "demangled": dem[g["symbol"]]}
        mutable_rows.append(row)
        if cfg.forbid_mutable_globals:
            violations.append(f"Mutable global variable forbidden: {g['file']} `{dem[g['symbol']]}` ({g['linkage']})")

    report: dict[str, Any] = {
        "schema_version": 1,
        "project": manifest.project.name,
        "git_commit": get_git_commit(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modules": sorted(analyzed_modules),
        "summary": {
            "module_count": len(analyzed_modules),
            "control_edge_count": len(control_edges),
            "covered_control_edges": covered_edges,
            "dynamic_coverage_attached": exec_counts is not None,
            "indirect_call_site_count": sum(r["call_sites"] for r in indirect_rows),
            "mutable_global_count": len(mutable_rows),
            "violation_count": len(violations),
        },
        "control_couplings": control_edges,
        "indirect_calls": indirect_rows,
        "mutable_globals": mutable_rows,
        "violations": violations,
    }

    (odir / "coupling.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "coupling.md").write_text(_render_coupling_markdown(report), encoding="utf-8")

    cov_note = (
        f" ({covered_edges}/{len(control_edges)} dynamically covered)"
        if exec_counts is not None
        else " (static)"
    )
    print(
        f"[COUPLING] {manifest.project.name}: {len(analyzed_modules)} modules | "
        f"{len(control_edges)} cross-module control edges{cov_note} | "
        f"{report['summary']['indirect_call_site_count']} indirect/virtual call sites | "
        f"{len(mutable_rows)} mutable globals"
    )
    print(f"[COUPLING] Wrote {odir / 'coupling.json'} and {odir / 'coupling.md'}")

    if violations:
        print("\nERROR: Data/Control Coupling check failed:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("[COUPLING] PASS: Data and control coupling checks satisfied.")
    return 0
