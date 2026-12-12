"""Static stack usage (-fstack-usage), call-graph worst-case stack depth (-fcallgraph-info=su), and ELF section footprint analyzer (DO-178C §6.3.4)."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .coverage import get_git_commit, is_git_dirty, probe_tool_version
from .evidence import evaluate, file_digest, stamp
from .manifest import Manifest, resolve_project_files
from .symbols import resolve_artifacts

SU_LINE_RE = re.compile(r"^(.+?):(\d+):(\d+):(.+)$")
CI_NODE_RE = re.compile(r'^node:\s*\{\s*title:\s*"([^"]+)"\s+label:\s*"([^"]*)"')
CI_EDGE_RE = re.compile(
    r'^edge:\s*\{\s*sourcename:\s*"([^"]+)"\s+targetname:\s*"([^"]+)"(?:\s+label:\s*"([^"]*)")?'
)
CI_BYTES_RE = re.compile(r"(\d+)\s+bytes\s+\(([^)]+)\)")
READELF_SEC_RE = re.compile(
    r"^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+(\S*)"
)


@dataclass(frozen=True)
class StackEntry:
    file: str
    line: int
    column: int
    function: str
    bytes: int
    qualifier: str

    @property
    def is_dynamic(self) -> bool:
        return "dynamic" in self.qualifier.lower()


def parse_su_files(build_dir: Path, root: Path, allowed_files: set[str] | None = None) -> list[StackEntry]:
    """Parse GCC/arm-none-eabi `-fstack-usage` `.su` files under `build_dir`."""
    entries: list[StackEntry] = []
    seen: set[tuple[str, int, int, str, int, str]] = set()
    root_res = root.resolve()

    for su_path in sorted(build_dir.rglob("*.su")):
        for raw_line in su_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = raw_line.split("\t")
            if len(parts) < 3:
                continue
            loc_func, bytes_s, qual = parts[0], parts[1].strip(), parts[2].strip()
            m = SU_LINE_RE.match(loc_func)
            if not m:
                continue
            raw_file, ln_s, col_s, func = m.groups()
            p = Path(raw_file)
            if not p.is_absolute():
                p = (su_path.parent / p).resolve()
            else:
                p = p.resolve()
            try:
                rel = p.relative_to(root_res).as_posix()
            except ValueError:
                continue
            if allowed_files is not None and rel not in allowed_files:
                continue
            try:
                frame_bytes = int(bytes_s)
                ln = int(ln_s)
                col = int(col_s)
            except ValueError:
                continue
            key = (rel, ln, col, func.strip(), frame_bytes, qual)
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                StackEntry(
                    file=rel,
                    line=ln,
                    column=col,
                    function=func.strip(),
                    bytes=frame_bytes,
                    qualifier=qual,
                )
            )
    entries.sort(key=lambda e: (-e.bytes, e.file, e.line, e.function))
    return entries


def _match_node_key(name: str, lookup_map: dict[str, Any]) -> Any | None:
    if name in lookup_map:
        return lookup_map[name]
    short = name.split("(", 1)[0].strip()
    if short in lookup_map:
        return lookup_map[short]
    return None


def parse_callgraph_files(
    build_dir: Path,
    root: Path,
    allowed_files: set[str] | None = None,
    *,
    external_stack_bounds: dict[str, int] | None = None,
    indirect_call_targets: dict[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    """Parse GCC `-fcallgraph-info=su` `.ci` files to compute worst-case call-path stack depth and recursion (T3, N9)."""
    root_res = root.resolve()
    ext_bounds = dict(external_stack_bounds or {})
    ind_targets = dict(indirect_call_targets or {})
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, list[tuple[str, str]]] = {}
    parse_errors: list[str] = []

    for ci_path in sorted(build_dir.rglob("*.ci")):
        for raw_line in ci_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            nm = CI_NODE_RE.match(line)
            if nm:
                title, label_raw = nm.group(1), nm.group(2)
                if title == "__indirect_call" or "shape : ellipse" in line or "shape: ellipse" in line:
                    continue
                label_lines = label_raw.split("\\n")
                disp_name = label_lines[0].strip() if label_lines else title
                rel_file: str | None = None
                line_no = 0
                column = 0
                frame_bytes = 0
                qualifier = "unknown"
                has_bytes = False
                if len(label_lines) >= 2:
                    loc_m = re.match(r"^(.+?):(\d+):(\d+)$", label_lines[1].strip())
                    if loc_m:
                        p = Path(loc_m.group(1))
                        p = p.resolve() if p.is_absolute() else (ci_path.parent / p).resolve()
                        try:
                            rel_file = p.relative_to(root_res).as_posix()
                        except ValueError:
                            rel_file = None
                        line_no = int(loc_m.group(2))
                        column = int(loc_m.group(3))
                for seg in label_lines[1:]:
                    bm = CI_BYTES_RE.search(seg)
                    if bm:
                        frame_bytes = int(bm.group(1))
                        qualifier = bm.group(2).strip()
                        has_bytes = True
                        break
                if not has_bytes:
                    # External declarations were handled above, before parsing the label.
                    parse_errors.append(f"{ci_path.name}: missing stack frame for {title}")
                    continue
                is_owned = rel_file is not None and (allowed_files is None or rel_file in allowed_files)
                prev = nodes.get(title)
                # Definitions from different units may share a title, e.g. inline C++.
                # Preserve the largest frame and every uncertainty across all copies.
                dynamic = "dynamic" in qualifier.lower()
                unbounded = qualifier.lower() not in ("static", "dynamic,bounded")
                if prev is None or frame_bytes > prev["bytes"]:
                    nodes[title] = {
                        "title": title,
                        "name": disp_name,
                        "file": rel_file,
                        "line": line_no,
                        "column": column,
                        "bytes": frame_bytes,
                        "qualifier": qualifier,
                        "is_owned": is_owned,
                        "dynamic": dynamic,
                        "unbounded": unbounded,
                    }
                if prev:
                    nodes[title]["is_owned"] = is_owned or prev["is_owned"]
                    nodes[title]["dynamic"] = dynamic or prev["dynamic"]
                    nodes[title]["unbounded"] = unbounded or prev["unbounded"]
                continue

            em = CI_EDGE_RE.match(line)
            if em:
                src, dst, elabel = em.group(1), em.group(2), em.group(3) or ""
                edges.setdefault(src, []).append((dst, elabel))
            elif line.startswith(("node:", "edge:")):
                parse_errors.append(f"{ci_path.name}: unrecognized call graph entry {line[:120]}")

    # Build name -> node title index so manifest `indirect_call_targets` can name C/C++ functions cleanly.
    name_to_titles: dict[str, list[str]] = {}
    for title, info in nodes.items():
        name_to_titles.setdefault(title, []).append(title)
        name_to_titles.setdefault(info["name"], []).append(title)
        short = info["name"].split("(", 1)[0].strip()
        if short:
            name_to_titles.setdefault(short, []).append(title)

    # Traverse the full call subgraph transitively reachable from owned project functions
    # (including non-owned vendor/HAL functions compiled into the build) so unbounded indirect
    # or external calls reached through vendor code are never silently ignored (N9, N26).
    owned_titles = sorted(t for t, n in nodes.items() if n["is_owned"])
    indirect_calls: list[dict[str, Any]] = []
    unresolved_indirect: list[dict[str, Any]] = []
    external_calls: list[dict[str, Any]] = []
    unresolved_external: list[dict[str, Any]] = []
    resolved_edges: dict[str, list[tuple[str, str]]] = {src: list(elist) for src, elist in edges.items()}

    seen_ind: set[tuple[str, str]] = set()
    seen_ext: set[tuple[str, str]] = set()
    reachable: set[str] = set(owned_titles)
    worklist: list[str] = list(owned_titles)
    idx_w = 0
    while idx_w < len(worklist):
        src = worklist[idx_w]
        idx_w += 1
        src_node = nodes.get(src)
        caller_disp = src_node["name"] if src_node else src
        for dst, elabel in edges.get(src, []):
            if dst == "__indirect_call":
                k = (src, elabel)
                if k in seen_ind:
                    continue
                seen_ind.add(k)
                declared = _match_node_key(src, ind_targets) or _match_node_key(caller_disp, ind_targets)
                if declared:
                    resolved_target_names: list[str] = []
                    missing_targets: list[str] = []
                    for tgt in declared:
                        matched_titles = name_to_titles.get(tgt) or name_to_titles.get(tgt.split("(", 1)[0].strip())
                        if matched_titles:
                            for mt in dict.fromkeys(matched_titles):
                                resolved_edges.setdefault(src, []).append((mt, f"indirect:{elabel}"))
                                resolved_target_names.append(nodes[mt]["name"])
                                if mt not in reachable:
                                    reachable.add(mt)
                                    worklist.append(mt)
                        elif _match_node_key(tgt, ext_bounds) is not None:
                            resolved_edges.setdefault(src, []).append((tgt, f"indirect_ext:{elabel}"))
                            resolved_target_names.append(tgt)
                        else:
                            missing_targets.append(tgt)
                    is_res = bool(resolved_target_names) and not missing_targets
                    rec = {
                        "caller": caller_disp,
                        "file": src_node["file"] if src_node else None,
                        "location": elabel,
                        "resolved": is_res,
                        "targets": resolved_target_names,
                        "missing_targets": missing_targets,
                    }
                    indirect_calls.append(rec)
                    if not is_res:
                        unresolved_indirect.append(rec)
                else:
                    rec = {
                        "caller": caller_disp,
                        "file": src_node["file"] if src_node else None,
                        "location": elabel,
                        "resolved": False,
                        "targets": [],
                    }
                    indirect_calls.append(rec)
                    unresolved_indirect.append(rec)
            elif dst in nodes:
                if dst not in reachable:
                    reachable.add(dst)
                    worklist.append(dst)
            else:
                k = (src, dst)
                if k in seen_ext:
                    continue
                seen_ext.add(k)
                bound_val = _match_node_key(dst, ext_bounds)
                rec = {
                    "caller": caller_disp,
                    "callee": dst,
                    "location": elabel,
                    "resolved": bound_val is not None,
                    "bound_bytes": bound_val,
                }
                external_calls.append(rec)
                if bound_val is None:
                    unresolved_external.append(rec)

    # Visit each reachable node once, in postorder. The activation stack
    # detects back edges without using Python recursion. Excluding back edges
    # gives a diagnostic lower bound for cycles, never a verified upper bound.
    children = {
        u: tuple(dict.fromkeys(v for v, _ in resolved_edges.get(u, ()) if v != "__indirect_call"))
        for u in reachable
    }
    cycles: list[list[str]] = []
    depths: dict[str, int] = {}
    successor: dict[str, str] = {}
    for root_title in owned_titles:
        if root_title in depths:
            continue
        active = {root_title: 0}
        frames = [(root_title, iter(children[root_title]))]
        while frames:
            u, pending = frames[-1]
            v = next(pending, None)
            if v is not None:
                if v in active:
                    cycle = [nodes[t]["name"] for t, _ in frames[active[v]:]]
                    cycles.append([*cycle, nodes[v]["name"]])
                elif v in nodes and v not in depths:
                    active[v] = len(frames)
                    frames.append((v, iter(children[v])))
                continue
            frames.pop()
            del active[u]
            best = 0
            for child in children[u]:
                depth = depths.get(child) if child in nodes else _match_node_key(child, ext_bounds)
                if depth is not None and depth > best:
                    best = depth
                    successor[u] = child
            depths[u] = nodes[u]["bytes"] + best

    worst = max(owned_titles, key=depths.get, default=None)
    worst_depth = depths[worst] if worst else 0
    worst_chain_display: list[str] = []
    while worst:
        if worst in nodes:
            worst_chain_display.append(f"{nodes[worst]['name']} ({nodes[worst]['bytes']} B)")
        else:
            worst_chain_display.append(f"{worst} ({_match_node_key(worst, ext_bounds)} B, external bound)")
        worst = successor.get(worst)

    dynamic = [nodes[t] for t in sorted(reachable) if nodes[t]["dynamic"]]
    unbounded = [nodes[t] for t in sorted(reachable) if nodes[t]["unbounded"]]
    is_lower_bound = bool(parse_errors or not owned_titles or cycles or unbounded or unresolved_indirect or unresolved_external)
    return {
        "node_count": len(owned_titles),
        "reachable_node_count": len(reachable),
        "vendor_frames": [nodes[t] for t in sorted(reachable) if not nodes[t]["is_owned"]],
        "dynamic_frames": dynamic,
        "unbounded_frames": unbounded,
        "parse_errors": parse_errors,
        "owned_locations": sorted({(nodes[t]["file"], nodes[t]["line"]) for t in owned_titles if nodes[t]["file"]}),
        "max_call_path_stack_bytes": worst_depth,
        "worst_call_path": worst_chain_display,
        "is_lower_bound": is_lower_bound,
        "recursion_cycles": cycles,
        "indirect_calls": indirect_calls,
        "unresolved_indirect_calls": unresolved_indirect,
        "external_calls": external_calls,
        "unresolved_external_calls": unresolved_external,
    }


def _resolve_readelf(readelf_tool: str) -> str | None:
    for cand in (readelf_tool, "arm-none-eabi-readelf", "llvm-readelf-20", "llvm-readelf", "readelf"):
        if not cand:
            continue
        found = shutil.which(cand) or (cand if Path(cand).is_file() else None)
        if found:
            return found
    return None


def parse_elf_sections(
    artifacts: list[Path],
    *,
    readelf_tool: str = "arm-none-eabi-readelf",
    size_tool: str = "arm-none-eabi-size",
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Inspect ELF allocatable (SHF_ALLOC) sections via `readelf -W -S`, capturing `.noinit` and custom sections."""
    if not artifacts:
        raise RuntimeError("No artifacts matched for size analysis")

    readelf_bin = _resolve_readelf(readelf_tool)
    if readelf_bin is None:
        return parse_sysv_size(artifacts, size_tool=size_tool)

    per_artifact: list[dict[str, Any]] = []
    totals = {
        "text": 0,
        "rodata": 0,
        "data": 0,
        "bss": 0,
        "noinit": 0,
        "other_flash": 0,
        "other_ram": 0,
        "flash": 0,
        "ram": 0,
    }

    for art in artifacts:
        res = subprocess.run([readelf_bin, "-W", "-S", str(art)], capture_output=True, text=True)
        if res.returncode != 0 or res.stderr.strip():
            raise RuntimeError(f"{readelf_bin} -W -S {art} failed:\n{res.stderr.strip()}")
        sec = {
            "text": 0,
            "rodata": 0,
            "data": 0,
            "bss": 0,
            "noinit": 0,
            "other_flash": 0,
            "other_ram": 0,
            "flash": 0,
            "ram": 0,
        }
        for raw_line in res.stdout.splitlines():
            m = READELF_SEC_RE.match(raw_line)
            if not m:
                continue
            sname, stype, size_hex, flags = m.groups()
            if "A" not in flags:
                continue  # Non-allocatable section (.debug_*, .comment, .symtab, etc.)
            try:
                ssize = int(size_hex, 16)
            except ValueError:
                continue
            if ssize == 0:
                continue
            if stype == "NOBITS":
                sec["ram"] += ssize
                if sname == ".bss" or sname.startswith(".bss."):
                    sec["bss"] += ssize
                elif sname == ".noinit" or sname.startswith(".noinit."):
                    sec["noinit"] += ssize
                else:
                    sec["other_ram"] += ssize
            elif "W" in flags:
                # Writable initialized data resides in both Flash (LMA) and RAM (VMA).
                sec["flash"] += ssize
                sec["ram"] += ssize
                if sname == ".data" or sname.startswith(".data."):
                    sec["data"] += ssize
                else:
                    sec["other_ram"] += ssize
            elif "X" in flags:
                sec["text"] += ssize
                sec["flash"] += ssize
            else:
                sec["flash"] += ssize
                if sname == ".rodata" or sname.startswith(".rodata."):
                    sec["rodata"] += ssize
                else:
                    sec["other_flash"] += ssize

        art_kind = "archive" if art.suffix == ".a" else ("object" if art.suffix in (".o", ".obj") else "elf")
        per_artifact.append(
            {
                "artifact": art.name,
                "artifact_kind": art_kind,
                "intermediate_lto": ".gnu.lto_" in res.stdout,
                **sec,
            }
        )
        for k in totals:
            totals[k] += sec[k]

    return per_artifact, totals


def parse_sysv_size(artifacts: list[Path], *, size_tool: str = "arm-none-eabi-size") -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Fallback: run `size --format=sysv` over artifacts and aggregate .text/.rodata/.data/.bss/.noinit."""
    size_bin = shutil.which(size_tool) or (size_tool if Path(size_tool).is_file() else None)
    if size_bin is None:
        raise RuntimeError(f"Size inspection tool not found: {size_tool!r}")
    if not artifacts:
        raise RuntimeError("No artifacts matched for size analysis")

    per_artifact: list[dict[str, Any]] = []
    totals = {
        "text": 0,
        "rodata": 0,
        "data": 0,
        "bss": 0,
        "noinit": 0,
        "other_flash": 0,
        "other_ram": 0,
        "flash": 0,
        "ram": 0,
    }

    for art in artifacts:
        res = subprocess.run([size_bin, "--format=sysv", str(art)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"{size_bin} --format=sysv {art} failed:\n{res.stderr.strip()}")
        sec = {"text": 0, "rodata": 0, "data": 0, "bss": 0, "noinit": 0, "other_flash": 0, "other_ram": 0}
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("section", "Total")) or line.endswith(":"):
                continue
            cols = line.split()
            if len(cols) < 2:
                continue
            sname = cols[0]
            try:
                ssize = int(cols[1])
            except ValueError:
                continue
            if sname == ".text" or sname.startswith(".text."):
                sec["text"] += ssize
            elif sname == ".rodata" or sname.startswith(".rodata."):
                sec["rodata"] += ssize
            elif sname == ".data" or sname.startswith(".data."):
                sec["data"] += ssize
            elif sname == ".bss" or sname.startswith(".bss."):
                sec["bss"] += ssize
            elif sname == ".noinit" or sname.startswith(".noinit."):
                sec["noinit"] += ssize
        flash = sec["text"] + sec["rodata"] + sec["data"] + sec["other_flash"]
        ram = sec["data"] + sec["bss"] + sec["noinit"] + sec["other_ram"]
        art_kind = "archive" if art.suffix == ".a" else ("object" if art.suffix == ".o" else "elf")
        per_artifact.append({"artifact": art.name, "artifact_kind": art_kind, **sec, "flash": flash, "ram": ram})
        for k in ("text", "rodata", "data", "bss", "noinit", "other_flash", "other_ram"):
            totals[k] += sec[k]
        totals["flash"] += flash
        totals["ram"] += ram

    return per_artifact, totals


def render_resources_markdown(report: dict[str, Any]) -> str:
    totals = report["sections_total"]
    stack = report["stack_summary"]
    cg = report.get("callgraph_summary") or {}
    kinds = sorted({a.get("artifact_kind", "archive") for a in report["artifacts"]})
    lines: list[str] = [
        f"# {report['project']} — Static Resource, Call-Graph & Stack Usage Report",
        "",
        "## Build Metadata",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **Compiler:** `{report['compiler']}`",
        f"- **Flags:** `{report['flags']}`",
        f"- **Measurement scope:** `{', '.join(kinds) or 'none'}`"
        + (
            " (archive/object sums include unlinked sections; verify whole-image totals on linked flight ELF)"
            if "archive" in kinds or "object" in kinds
            else " (linked ELF image)"
        ),
        "",
        "## Memory Footprint (Allocatable ELF Sections, Bytes)",
        "",
        "| Artifact | `.text` | `.rodata` | `.data` | `.bss` | `.noinit` | Other Flash | Other RAM | Flash | RAM |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for art in report["artifacts"]:
        lines.append(
            f"| `{art['artifact']}` | {art['text']} | {art['rodata']} | {art['data']} | "
            f"{art['bss']} | {art.get('noinit', 0)} | {art.get('other_flash', 0)} | {art.get('other_ram', 0)} | "
            f"{art['flash']} | {art['ram']} |"
        )
    lines.append(
        f"| **TOTAL** | **{totals['text']}** | **{totals['rodata']}** | **{totals['data']}** | "
        f"**{totals['bss']}** | **{totals.get('noinit', 0)}** | **{totals.get('other_flash', 0)}** | "
        f"**{totals.get('other_ram', 0)}** | **{totals['flash']}** | **{totals['ram']}** |"
    )
    lines.extend(
        [
            "",
            "## Static Stack Usage & Call-Graph Depth (`-fstack-usage -fcallgraph-info=su`)",
            "",
            f"- **Functions analyzed:** {stack['function_count']}",
            f"- **Dynamic/unbounded stack functions:** {stack['dynamic_count']}",
            f"- **Maximum single-function stack frame:** {stack['max_function_stack_bytes']} bytes"
            + (f" (`{stack['max_function']}`)" if stack.get("max_function") else ""),
            f"- **Worst-case static call-path stack depth:** {cg.get('max_call_path_stack_bytes', 0)} bytes"
            + (" **(LOWER BOUND — no verified upper bound)**" if cg.get("is_lower_bound") else "")
            + (
                f" (`{' -> '.join(cg['worst_call_path'])}`)"
                if cg.get("worst_call_path")
                else ""
            ),
            f"- **Recursion cycles detected:** {len(cg.get('recursion_cycles') or [])}",
            f"- **Indirect call sites in call graph:** {len(cg.get('indirect_calls') or [])} "
            f"({len(cg.get('unresolved_indirect_calls') or [])} unresolved)",
            f"- **External calls in call graph:** {len(cg.get('external_calls') or [])} "
            f"({len(cg.get('unresolved_external_calls') or [])} without stack bound)",
            "",
            "### Largest Stack Frames (Top 25)",
            "",
            "| Bytes | Qualifier | Location | Function |",
            "| ---: | :--- | :--- | :--- |",
        ]
    )
    for fn in report["stack_functions"][:25]:
        fname = fn["function"].replace("|", "\\|").replace("`", "'")
        if len(fname) > 90:
            fname = fname[:87] + "..."
        lines.append(f"| {fn['bytes']} | `{fn['qualifier']}` | `{fn['file']}:{fn['line']}` | `{fname}` |")
    lines.append("")
    if report.get("measurement_issues"):
        lines.extend(["## Missing or unsupported evidence", ""])
        lines.extend(f"- {v}" for v in report["measurement_issues"])
        lines.append("")
    if report["budget_violations"]:
        lines.append("## Budget Violations")
        lines.append("")
        for v in report["budget_violations"]:
            lines.append(f"- {v}")
        lines.append("")
    return "\n".join(lines)


def _check_stack_evidence(
    build_dir: Path,
    root: Path,
    allowed: set[str],
    entries: list[StackEntry],
    graph: dict[str, Any],
    direct_objects: set[Path],
    artifacts: list[Path],
) -> list[str]:
    """Verify both sidecars for each compiled project unit, including partial LTO builds."""
    issues = list(graph["parse_errors"])
    if not entries:
        issues.append("No project stack frames measured (.su). Check source globs and compiler instrumentation.")
    if not graph["node_count"]:
        issues.append("No project call graph nodes measured (.ci). Check source globs and compiler instrumentation.")
    locations = set(graph["owned_locations"])
    for file, line in sorted({(e.file, e.line) for e in entries} ^ locations):
        issues.append(f"{file}:{line}: stack and call graph records disagree")
    def check_object(obj: Path, name: str) -> None:
        for suffix in (".su", ".ci"):
            if not obj.with_suffix(suffix).is_file():
                issues.append(f"Missing {suffix} for {name}. Inspect the linked image for LTO builds.")

    for obj in sorted(direct_objects):
        check_object(obj, obj.name)
    # Header-only projects can use only explicit compile_checks, in which
    # case there are no CMake compilation units and CMake exports no database.
    database = build_dir / "compile_commands.json"
    if not database.is_file() and set(artifacts) <= direct_objects:
        return issues
    if not database.is_file():
        issues.append("Missing compile_commands.json, cannot verify stack instrumentation by translation unit")
        return issues
    for command in json.loads(database.read_text(encoding="utf-8")):
        directory = Path(command["directory"])
        source = (directory / command["file"]).resolve()
        if not source.is_relative_to(root) or source.relative_to(root).as_posix() not in allowed:
            continue
        output = command.get("output")
        if not output:
            args = command.get("arguments") or shlex.split(command["command"])
            if "-o" not in args:
                issues.append(f"Cannot identify object for {source.name}")
                continue
            output = args[args.index("-o") + 1]
        obj = directory / output
        if obj.is_file():  # Exclude targets that were not built.
            check_object(obj, source.name)
    return issues


def run_resources_check(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    out_dir: Path | None = None,
    cmake: str = "cmake",
    top_n: int = 10,
) -> int:
    emb = manifest.embedded
    res_cfg = manifest.resources
    if not res_cfg.enabled:
        print(f"[RESOURCES] [resources] is disabled in {manifest.path}, skipping.")
        return 0
    if not emb.enabled:
        raise RuntimeError("resources.enabled requires embedded.enabled")

    bdir = (build_dir or (manifest.root / f"build-resources-{emb.name}")).resolve()
    odir = (out_dir or (bdir / "resources")).resolve()
    odir.mkdir(parents=True, exist_ok=True)

    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake executable not found: {cmake!r}")
    cc_bin = shutil.which(emb.c_compiler) or (emb.c_compiler if Path(emb.c_compiler).is_file() else None)
    cxx_bin = shutil.which(emb.cxx_compiler) or (emb.cxx_compiler if Path(emb.cxx_compiler).is_file() else None)
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError(f"Embedded C compiler not found: {emb.c_compiler!r}")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError(f"Embedded C++ compiler not found: {emb.cxx_compiler!r}")

    c_flags = (emb.c_flags + " -fstack-usage -fcallgraph-info=su").strip()
    cxx_flags = (emb.cxx_flags + " -fstack-usage -fcallgraph-info=su").strip()

    # Clean stale .su and .ci files so deleted/renamed TUs cannot linger across rebuilds.
    if bdir.exists():
        for ext in ("*.su", "*.ci"):
            for old_f in bdir.rglob(ext):
                old_f.unlink()

    cfg_cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(bdir),
        "-DCMAKE_SYSTEM_NAME=Generic",
        "-DCMAKE_SYSTEM_PROCESSOR=arm",
        "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
    ]
    if manifest.project.has_c and cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
        cfg_cmd.append(f"-DCMAKE_C_FLAGS={c_flags}")
    if manifest.project.has_cpp and cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
        cfg_cmd.append(f"-DCMAKE_CXX_FLAGS={cxx_flags}")
    cfg_cmd.extend(manifest.build_cmake_args)
    cfg_cmd.extend(emb.cmake_args)
    cfg_cmd.append("-DCMAKE_EXPORT_COMPILE_COMMANDS=ON")

    print(f"[RESOURCES] Configuring {emb.name} (-fstack-usage -fcallgraph-info=su) in {bdir}")
    subprocess.run(cfg_cmd, check=True)

    build_cmd = [cmake_bin, "--build", str(bdir), "--clean-first", "--parallel", str(os.cpu_count() or 2)]
    for t in emb.build_targets:
        build_cmd.extend(["--target", t])
    subprocess.run(build_cmd, check=True)

    direct_objects: set[Path] = set()
    for cc in emb.compile_checks:
        src_path = manifest.root / cc.source
        if not src_path.is_file():
            raise RuntimeError(f"Embedded compile_check source not found: {src_path}")
        out_obj = bdir / f"{src_path.stem}.o"
        if out_obj in direct_objects:
            raise RuntimeError(f"Duplicate compile_check object name {out_obj.name}")
        direct_objects.add(out_obj)
        compiler = cxx_bin if cc.lang == "cxx" else cc_bin
        assert compiler is not None
        base_flags = shlex.split(cxx_flags if cc.lang == "cxx" else c_flags)
        subprocess.run(
            [compiler, f"-std={cc.std}", *base_flags, *cc.extra_flags, "-c", str(src_path), "-o", str(out_obj)],
            cwd=str(manifest.root),
            check=True,
        )

    matched_artifacts = resolve_artifacts(bdir, emb.artifacts)
    if not emb.artifacts:
        for p in sorted(bdir.rglob("*.a")):
            rel_parts = p.relative_to(bdir).parts
            if any(part in ("CMakeFiles", "_deps") for part in rel_parts):
                continue
            rp = p.resolve()
            if rp.is_file() and rp.is_relative_to(bdir) and rp not in matched_artifacts:
                matched_artifacts.append(rp)

    per_artifact, totals = parse_elf_sections(
        matched_artifacts, readelf_tool=res_cfg.readelf_tool, size_tool=res_cfg.size_tool
    )

    project_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    allowed_files = {p.relative_to(manifest.root.resolve()).as_posix() for p in project_files}
    stack_entries = parse_su_files(bdir, manifest.root, allowed_files=allowed_files)
    callgraph = parse_callgraph_files(
        bdir,
        manifest.root,
        allowed_files=allowed_files,
        external_stack_bounds=dict(res_cfg.external_stack_bounds),
        indirect_call_targets=dict(res_cfg.indirect_call_targets),
    )
    issues = _check_stack_evidence(
        bdir, manifest.root, allowed_files, stack_entries, callgraph, direct_objects, matched_artifacts
    )
    # Include transitively reached non-project code in frame budgets and listings.
    for node in callgraph.pop("vendor_frames"):
        stack_entries.append(StackEntry(
            file=node["file"] or "<external>", line=node["line"], column=node["column"],
            function=node["name"], bytes=node["bytes"], qualifier=node["qualifier"],
        ))
    stack_entries.sort(key=lambda e: (-e.bytes, e.file, e.line, e.function))
    for art, path in zip(per_artifact, matched_artifacts):
        art["artifact"] = path.relative_to(bdir).as_posix()
        art["sha256"] = file_digest(path)
        if "intermediate_lto" not in art:
            issues.append("readelf is needed to verify all allocated sections. The size fallback is diagnostic only.")
        elif art["intermediate_lto"]:
            issues.append(f"{art['artifact']}: intermediate LTO artifact. Supply the final linked image and stack records.")
        if not (art["ram"] or art["flash"]):
            issues.append(f"{art['artifact']}: no allocated sections measured")
    if issues:
        callgraph["is_lower_bound"] = True
    dynamic_entries = callgraph["dynamic_frames"]
    max_entry = stack_entries[0] if stack_entries else None

    violations: list[str] = []
    if res_cfg.forbid_dynamic_stack:
        for e in dynamic_entries:
            violations.append(
                f"Dynamic stack usage forbidden: {e['file']}:{e['line']} `{e['name']}` ({e['bytes']} B)"
            )

    if res_cfg.forbid_recursion:
        for cyc in callgraph["recursion_cycles"]:
            violations.append(f"Recursion cycle detected in call graph: {' -> '.join(cyc)}")

    if res_cfg.max_function_stack_bytes is not None and max_entry is not None:
        if max_entry.bytes > res_cfg.max_function_stack_bytes:
            violations.append(
                f"Max function stack {max_entry.bytes} B ({max_entry.file}:{max_entry.line} `{max_entry.function}`) "
                f"> budget {res_cfg.max_function_stack_bytes} B"
            )

    if res_cfg.max_function_stack_bytes is not None and callgraph["unbounded_frames"]:
        violations.append("Cannot verify the function stack budget with unbounded stack frames")
    if res_cfg.max_call_path_stack_bytes is not None and callgraph["is_lower_bound"] and not issues:
        violations.append("Cannot verify the call-path stack budget with only a lower bound")
    if res_cfg.forbid_unbounded_calls:
        if callgraph["unresolved_indirect_calls"] or callgraph["unresolved_external_calls"]:
            for ic in callgraph["unresolved_indirect_calls"]:
                missing = ic.get("missing_targets") or []
                if missing:
                    violations.append(
                        f"Unresolved indirect call target(s) {missing} declared for `{ic['caller']}` "
                        f"({ic.get('location') or 'call site'}): worst-case call-path stack is only a lower bound "
                        f"(fix [resources.indirect_call_targets])"
                    )
                else:
                    violations.append(
                        f"Unbounded indirect call in `{ic['caller']}` ({ic.get('location') or 'call site'}): "
                        f"worst-case call-path stack ({callgraph['max_call_path_stack_bytes']} B) is only a lower bound; "
                        f"declare targets in [resources.indirect_call_targets]"
                    )
            for ec in callgraph["unresolved_external_calls"]:
                violations.append(
                    f"Unbounded external call `{ec['caller']}` -> `{ec['callee']}` "
                    f"({ec.get('location') or 'call site'}): worst-case call-path stack "
                    f"({callgraph['max_call_path_stack_bytes']} B) is only a lower bound; "
                    f"declare a bound in [resources.external_stack_bounds]"
                )
    if res_cfg.max_call_path_stack_bytes is not None:
        if callgraph["max_call_path_stack_bytes"] > res_cfg.max_call_path_stack_bytes:
            bound_note = " (lower bound)" if callgraph["is_lower_bound"] else ""
            violations.append(
                f"Worst-case call-path stack depth {callgraph['max_call_path_stack_bytes']} B{bound_note} "
                f"({' -> '.join(callgraph['worst_call_path'])}) > budget {res_cfg.max_call_path_stack_bytes} B"
            )

    for label, actual, limit in (
        (".text", totals["text"], res_cfg.max_text_bytes),
        (".rodata", totals["rodata"], res_cfg.max_rodata_bytes),
        (".data", totals["data"], res_cfg.max_data_bytes),
        (".bss", totals["bss"], res_cfg.max_bss_bytes),
        ("Flash", totals["flash"], res_cfg.max_flash_bytes),
        ("RAM (.data+.bss+.noinit+other_ram)", totals["ram"], res_cfg.max_ram_bytes),
    ):
        if limit is not None and actual > limit:
            violations.append(f"{label} {actual} B > budget {limit} B")

    compiler_ver = probe_tool_version(cxx_bin if manifest.project.has_cpp else cc_bin) or "unknown"
    report: dict[str, Any] = {
        "schema_version": 2,
        "status": "FAIL" if violations else "INCOMPLETE" if issues else "PASS",
        "measurement_issues": issues,
        "measurement_verified": not issues and not callgraph["is_lower_bound"],
        "project": manifest.project.name,
        "target": emb.name,
        "git_commit": get_git_commit(manifest.root),
        "git_dirty": is_git_dirty(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "compiler": compiler_ver,
        "flags": cxx_flags if manifest.project.has_cpp else c_flags,
        "artifacts": per_artifact,
        "sections_total": totals,
        "stack_summary": {
            "function_count": len(stack_entries),
            "dynamic_count": len(dynamic_entries),
            "max_function_stack_bytes": max_entry.bytes if max_entry else 0,
            "max_function": f"{max_entry.file}:{max_entry.line} {max_entry.function}" if max_entry else None,
            "max_call_path_stack_bytes": callgraph["max_call_path_stack_bytes"],
            "worst_call_path": callgraph["worst_call_path"],
            "is_lower_bound": callgraph["is_lower_bound"],
            "recursion_count": len(callgraph["recursion_cycles"]),
        },
        "callgraph_summary": callgraph,
        "stack_functions": [
            {
                "file": e.file,
                "line": e.line,
                "column": e.column,
                "function": e.function,
                "bytes": e.bytes,
                "qualifier": e.qualifier,
            }
            for e in stack_entries
        ],
        "budget_violations": violations,
    }

    stamp(manifest, "resources", report)
    (odir / "resources.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "resources.md").write_text(render_resources_markdown(report), encoding="utf-8")

    lb_note = " (LOWER BOUND)" if callgraph["is_lower_bound"] else ""
    print(
        f"[RESOURCES] {emb.name} | Flash={totals['flash']} B (.text={totals['text']}, .rodata={totals['rodata']}, .data={totals['data']}) | "
        f"RAM={totals['ram']} B (.data={totals['data']}, .bss={totals['bss']}, .noinit={totals['noinit']}, other={totals['other_ram']}) | "
        f"Max frame={report['stack_summary']['max_function_stack_bytes']} B | "
        f"Call-path depth={callgraph['max_call_path_stack_bytes']} B{lb_note} | "
        f"Recursion={len(callgraph['recursion_cycles'])} ({len(stack_entries)} funcs, {len(dynamic_entries)} dynamic)"
    )
    if stack_entries and top_n > 0:
        print(f"[RESOURCES] Top {min(top_n, len(stack_entries))} stack frames:")
        for e in stack_entries[:top_n]:
            print(f"  {e.bytes:5d} B [{e.qualifier:15s}] {e.file}:{e.line} {e.function}")
    print(f"[RESOURCES] Wrote {odir / 'resources.json'} and {odir / 'resources.md'}")

    verdict = evaluate("resources", report)
    if not verdict.passed:
        print("\nERROR: Resource / stack budget check failed:", file=sys.stderr)
        for v in issues + violations or verdict.reasons:
            print(f"  - {v}", file=sys.stderr)
    else:
        print(f"[RESOURCES] PASS: Configured checks satisfied.{lb_note}")
    return verdict.exit_code
