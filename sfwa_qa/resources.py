"""Static stack usage (-fstack-usage) and target memory footprint analyzer (DO-178C §6.3.4)."""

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

from .coverage import get_git_commit, probe_tool_version
from .manifest import Manifest, resolve_project_files

SU_LINE_RE = re.compile(r"^(.+?):(\d+):(\d+):(.+)$")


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


def parse_sysv_size(artifacts: list[Path], *, size_tool: str = "arm-none-eabi-size") -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Run `size --format=sysv` over artifacts and aggregate .text/.rodata/.data/.bss."""
    size_bin = shutil.which(size_tool) or (size_tool if Path(size_tool).is_file() else None)
    if size_bin is None:
        raise RuntimeError(f"Size inspection tool not found: {size_tool!r}")
    if not artifacts:
        raise RuntimeError("No artifacts matched for size analysis")

    per_artifact: list[dict[str, Any]] = []
    totals = {"text": 0, "rodata": 0, "data": 0, "bss": 0, "flash": 0, "ram": 0}

    for art in artifacts:
        res = subprocess.run([size_bin, "--format=sysv", str(art)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"{size_bin} --format=sysv {art} failed:\n{res.stderr.strip()}")
        sec = {"text": 0, "rodata": 0, "data": 0, "bss": 0}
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
        flash = sec["text"] + sec["rodata"] + sec["data"]
        ram = sec["data"] + sec["bss"]
        per_artifact.append(
            {
                "artifact": art.name,
                "text": sec["text"],
                "rodata": sec["rodata"],
                "data": sec["data"],
                "bss": sec["bss"],
                "flash": flash,
                "ram": ram,
            }
        )
        for k in ("text", "rodata", "data", "bss"):
            totals[k] += sec[k]
        totals["flash"] += flash
        totals["ram"] += ram

    return per_artifact, totals


def render_resources_markdown(report: dict[str, Any]) -> str:
    totals = report["sections_total"]
    stack = report["stack_summary"]
    lines: list[str] = [
        f"# {report['project']} — Static Resource & Stack Usage Report",
        "",
        "## Build Metadata",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **Compiler:** `{report['compiler']}`",
        f"- **Flags:** `{report['flags']}`",
        "",
        "## Memory Footprint (Bytes)",
        "",
        "| Artifact | `.text` | `.rodata` | `.data` | `.bss` | Flash (`.text+.rodata+.data`) | RAM (`.data+.bss`) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for art in report["artifacts"]:
        lines.append(
            f"| `{art['artifact']}` | {art['text']} | {art['rodata']} | {art['data']} | "
            f"{art['bss']} | {art['flash']} | {art['ram']} |"
        )
    lines.append(
        f"| **TOTAL** | **{totals['text']}** | **{totals['rodata']}** | **{totals['data']}** | "
        f"**{totals['bss']}** | **{totals['flash']}** | **{totals['ram']}** |"
    )
    lines.extend(
        [
            "",
            "## Static Stack Usage (`-fstack-usage`)",
            "",
            f"- **Functions analyzed:** {stack['function_count']}",
            f"- **Dynamic/unbounded stack functions:** {stack['dynamic_count']}",
            f"- **Maximum single-function stack frame:** {stack['max_function_stack_bytes']} bytes"
            + (f" (`{stack['max_function']}`)" if stack.get("max_function") else ""),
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
    if report["budget_violations"]:
        lines.append("## Budget Violations")
        lines.append("")
        for v in report["budget_violations"]:
            lines.append(f"- {v}")
        lines.append("")
    return "\n".join(lines)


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
    if not emb.enabled:
        print(f"[RESOURCES] [embedded] is disabled in {manifest.path}; skipping.")
        return 0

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

    c_flags = (emb.c_flags + " -fstack-usage").strip()
    cxx_flags = (emb.cxx_flags + " -fstack-usage").strip()

    # Clean stale .su files so deleted/renamed TUs cannot linger across rebuilds.
    if bdir.exists():
        for old_su in bdir.rglob("*.su"):
            old_su.unlink()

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

    print(f"[RESOURCES] Configuring {emb.name} (-fstack-usage) in {bdir}")
    subprocess.run(cfg_cmd, check=True)

    build_cmd = [cmake_bin, "--build", str(bdir), "--clean-first", "--parallel", str(os.cpu_count() or 2)]
    for t in emb.build_targets:
        build_cmd.extend(["--target", t])
    subprocess.run(build_cmd, check=True)

    for cc in emb.compile_checks:
        src_path = manifest.root / cc.source
        if not src_path.is_file():
            raise RuntimeError(f"Embedded compile_check source not found: {src_path}")
        out_obj = bdir / f"{src_path.stem}.o"
        compiler = cxx_bin if cc.lang == "cxx" else cc_bin
        assert compiler is not None
        base_flags = shlex.split(cxx_flags if cc.lang == "cxx" else c_flags)
        subprocess.run(
            [compiler, f"-std={cc.std}", *base_flags, *cc.extra_flags, "-c", str(src_path), "-o", str(out_obj)],
            cwd=str(manifest.root),
            check=True,
        )

    matched_artifacts: list[Path] = []
    seen_art: set[Path] = set()
    for pat in emb.artifacts:
        for p in sorted(bdir.glob(pat)):
            rp = p.resolve()
            if rp.is_file() and rp not in seen_art:
                seen_art.add(rp)
                matched_artifacts.append(rp)
    if not matched_artifacts:
        for p in sorted(bdir.glob("*.a")):
            rp = p.resolve()
            if rp.is_file() and rp not in seen_art:
                seen_art.add(rp)
                matched_artifacts.append(rp)

    per_artifact, totals = parse_sysv_size(matched_artifacts, size_tool=res_cfg.size_tool)

    project_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    allowed_files = {p.relative_to(manifest.root.resolve()).as_posix() for p in project_files}
    stack_entries = parse_su_files(bdir, manifest.root, allowed_files=allowed_files)
    dynamic_entries = [e for e in stack_entries if e.is_dynamic]
    max_entry = stack_entries[0] if stack_entries else None

    violations: list[str] = []
    if res_cfg.forbid_dynamic_stack and dynamic_entries:
        for e in dynamic_entries:
            violations.append(
                f"Dynamic stack usage forbidden: {e.file}:{e.line} `{e.function}` ({e.bytes} B, {e.qualifier})"
            )

    if res_cfg.max_function_stack_bytes is not None and max_entry is not None:
        if max_entry.bytes > res_cfg.max_function_stack_bytes:
            violations.append(
                f"Max function stack {max_entry.bytes} B ({max_entry.file}:{max_entry.line} `{max_entry.function}`) "
                f"> budget {res_cfg.max_function_stack_bytes} B"
            )

    for label, actual, limit in (
        (".text", totals["text"], res_cfg.max_text_bytes),
        (".rodata", totals["rodata"], res_cfg.max_rodata_bytes),
        (".data", totals["data"], res_cfg.max_data_bytes),
        (".bss", totals["bss"], res_cfg.max_bss_bytes),
        ("Flash (.text+.rodata+.data)", totals["flash"], res_cfg.max_flash_bytes),
        ("RAM (.data+.bss)", totals["ram"], res_cfg.max_ram_bytes),
    ):
        if limit is not None and actual > limit:
            violations.append(f"{label} {actual} B > budget {limit} B")

    compiler_ver = probe_tool_version(cxx_bin or cc_bin) or "unknown"
    report: dict[str, Any] = {
        "schema_version": 1,
        "project": manifest.project.name,
        "target": emb.name,
        "git_commit": get_git_commit(manifest.root),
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
        },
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

    (odir / "resources.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "resources.md").write_text(render_resources_markdown(report), encoding="utf-8")

    print(
        f"[RESOURCES] {emb.name} | Flash={totals['flash']} B (.text={totals['text']}, .rodata={totals['rodata']}, .data={totals['data']}) | "
        f"RAM={totals['ram']} B (.data={totals['data']}, .bss={totals['bss']}) | "
        f"Max stack={report['stack_summary']['max_function_stack_bytes']} B ({len(stack_entries)} funcs, {len(dynamic_entries)} dynamic)"
    )
    if stack_entries and top_n > 0:
        print(f"[RESOURCES] Top {min(top_n, len(stack_entries))} stack frames:")
        for e in stack_entries[:top_n]:
            print(f"  {e.bytes:5d} B [{e.qualifier:15s}] {e.file}:{e.line} {e.function}")
    print(f"[RESOURCES] Wrote {odir / 'resources.json'} and {odir / 'resources.md'}")

    if violations:
        print("\nERROR: Resource / stack budget check failed:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("[RESOURCES] PASS: All stack and memory footprint checks satisfied.")
    return 0
