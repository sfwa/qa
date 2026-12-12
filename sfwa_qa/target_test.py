"""Bare-metal target / QEMU execution harness (DO-178C §6.4.3) producing target_svr.json/md."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import TARGET_DIR
from .coverage import get_git_commit, probe_tool_version
from .evidence import evaluate, stamp
from .manifest import Manifest, resolve_project_files
from .test_report import is_git_dirty, sha256_file

QEMU_MARKER_RE = re.compile(r"^\[SFWA-QEMU\] EXIT=(-?\d+) STACK_HWM=(\d+)$", re.MULTILINE)
CUSTOM_MARKER = "[SFWA-TARGET]"


def _render_target_svr_markdown(report: dict[str, Any]) -> str:
    if report["mode"] == "qemu_cortex_m":
        scope = "Bare-metal Cortex-M tests under QEMU emulation"
    elif report.get("stack_hwm_bytes") is not None:
        scope = "Custom runner with a structured target measurement"
    else:
        scope = "Custom runner command only. No target measurement was verified"
    lines: list[str] = [
        f"# {report['project']} — Target Execution Verification Report (Target SVR)",
        "",
        f"> {scope}. For DO-178C DAL A/B/C certification credit,",
        "> perform final target verification on the flight processor",
        "> per DO-178C §6.4.3.",
        "",
        "## Target Environment & Results",
        "",
        f"- **Overall result:** **{report['status']}**",
        f"- **Mode:** `{report['mode']}`",
        f"- **Target machine / CPU:** `{report['machine'] or 'unknown'}` / `{report['cpu'] or 'unknown'}`",
        f"- **Emulator / runner:** `{report['emulator_version']}`",
        f"- **Compiler:** `{report['compiler'] or 'unknown'}`",
        f"- **Git commit:** `{report.get('git_commit') or 'unknown'}` (dirty: `{report.get('git_dirty')}`)",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
    ]
    if report["mode"] == "custom_command":
        lines.append(f"- **Runner exit code:** `{report['runner_exit_code']}`")
    if report.get("stack_hwm_bytes") is not None:
        lines.append(f"- **Target exit code:** `{report['target_exit_code']}`")
    for key, title in (("trap_div_zero", "DIV_0_TRP"), ("trap_unaligned", "UNALIGN_TRP")):
        if isinstance(report.get(key), bool):
            lines.append(f"- **{title} enabled:** `{report[key]}`")
    if report.get("stack_hwm_bytes") is not None:
        lines.append(f"- **Runtime stack high-water mark:** `{report['stack_hwm_bytes']}` bytes")
    if report.get("max_stack_hwm_bytes") is not None:
        lines.append(f"- **Stack budget:** `{report['max_stack_hwm_bytes']}` bytes")
    if report.get("elf_sha256"):
        lines.append(f"- **ELF binary:** `{report['elf_name']}` (SHA-256: `{report['elf_sha256']}`)")
    if report.get("test_sources"):
        lines.extend(["", "## Executed Test Sources", ""])
        for ts in report["test_sources"]:
            lines.append(f"- `{ts}`")
    lines.extend(["", "## Target Console Output", "", "```text", report["console_output"].rstrip(), "```", ""])
    if report["violations"]:
        lines.extend(["## Violations", ""])
        for v in report["violations"]:
            lines.append(f"- {v}")
        lines.append("")
    return "\n".join(lines)


def _run_qemu_cortex_m(
    manifest: Manifest,
    *,
    build_dir: Path,
    cmake: str,
) -> dict[str, Any]:
    tt = manifest.target_test
    emb = manifest.embedded

    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    cc_bin = shutil.which(emb.c_compiler) or (emb.c_compiler if Path(emb.c_compiler).is_file() else None)
    cxx_bin = shutil.which(emb.cxx_compiler) or (emb.cxx_compiler if Path(emb.cxx_compiler).is_file() else None)
    qemu_bin = shutil.which(tt.qemu_bin) or (tt.qemu_bin if Path(tt.qemu_bin).is_file() else None)

    if cmake_bin is None:
        raise RuntimeError(f"CMake not found: {cmake!r}")
    if cc_bin is None:
        raise RuntimeError(f"Embedded C compiler not found: {emb.c_compiler!r}")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError(f"Embedded C++ compiler not found: {emb.cxx_compiler!r}")
    if qemu_bin is None:
        raise RuntimeError(f"QEMU binary not found: {tt.qemu_bin!r} (install qemu-system-arm)")

    # 1. Cross-compile library static archives for Cortex-M.
    lib_dir = build_dir / "libs"
    cfg_cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(lib_dir),
        "-DCMAKE_SYSTEM_NAME=Generic",
        "-DCMAKE_SYSTEM_PROCESSOR=arm",
        "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
    ]
    c_flags_list = shlex.split(tt.c_flags)
    cxx_flags_list = shlex.split(tt.cxx_flags)
    if tt.trap_unaligned:
        if "-mno-unaligned-access" not in c_flags_list:
            c_flags_list.append("-mno-unaligned-access")
        if "-mno-unaligned-access" not in cxx_flags_list:
            cxx_flags_list.append("-mno-unaligned-access")

    if manifest.project.has_c and cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
        if c_flags_list:
            cfg_cmd.append(f"-DCMAKE_C_FLAGS={' '.join(c_flags_list)}")
    if manifest.project.has_cpp and cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
        if cxx_flags_list:
            cfg_cmd.append(f"-DCMAKE_CXX_FLAGS={' '.join(cxx_flags_list)}")
    cfg_cmd.extend(manifest.build_cmake_args)
    cfg_cmd.extend(emb.cmake_args)
    cfg_cmd.extend(tt.cmake_args)

    print(f"[TARGET-TEST] Configuring {tt.cpu} library build in {lib_dir}")
    subprocess.run(cfg_cmd, check=True)
    build_cmd = [cmake_bin, "--build", str(lib_dir), "--parallel", str(os.cpu_count() or 2)]
    for t in tt.library_targets:
        build_cmd.extend(["--target", t])
    subprocess.run(build_cmd, check=True)

    # Discover built static libraries recursively across subdirectories (T4).
    archives = sorted(
        p.resolve()
        for p in lib_dir.rglob("*.a")
        if p.is_file() and not any(part in ("CMakeFiles", "_deps") for part in p.relative_to(lib_dir).parts)
    )
    if not archives and tt.library_targets:
        raise RuntimeError(f"No static archives found in {lib_dir}")

    # 2. Resolve test source files to compile into the bare-metal ELF.
    test_paths = resolve_project_files(manifest.root, tt.test_sources)
    if not test_paths:
        raise RuntimeError(f"No test sources matched target_test.test_sources={list(tt.test_sources)}")
    root_res = manifest.root.resolve()
    test_rels = [p.relative_to(root_res).as_posix() for p in test_paths]

    obj_dir = build_dir / "qemu_objs"
    obj_dir.mkdir(parents=True, exist_ok=True)

    inc_flags = [f"-I{(manifest.root / d).resolve()}" for d in tt.include_dirs]

    # 3. Compile sfwa/qa bare-metal Cortex-M startup.
    startup_src = TARGET_DIR / "qemu" / "startup_cortex_m.c"
    linker_script = TARGET_DIR / "qemu" / f"{tt.machine}.ld"
    if not linker_script.is_file():
        raise RuntimeError(f"No linker script available for QEMU machine {tt.machine!r}")

    startup_obj = obj_dir / "startup_cortex_m.o"
    startup_defs: list[str] = []
    if tt.trap_unaligned:
        startup_defs.append("-DSFWA_QA_QEMU_TRAP_UNALIGNED")
    if tt.trap_div_zero:
        startup_defs.append("-DSFWA_QA_QEMU_TRAP_DIV_ZERO")
    if tt.use_rdimon:
        startup_defs.append("-DSFWA_QA_QEMU_RDIMON")
    subprocess.run(
        [
            cc_bin,
            "-std=c99",
            *c_flags_list,
            "-Wall",
            "-Wextra",
            *startup_defs,
            "-c",
            str(startup_src),
            "-o",
            str(startup_obj),
        ],
        check=True,
    )

    # 4. Compile test sources (auto-wrapping multiple main() suites into one unified bare-metal runner).
    test_objs: list[Path] = []
    multi = len(test_paths) > 1
    decls: list[str] = []
    calls: list[str] = []
    has_cpp_test = any(p.suffix.lower() in (".cpp", ".cc", ".cxx") for p in test_paths) or manifest.project.has_cpp
    if has_cpp_test and cxx_bin is None:
        raise RuntimeError(f"Embedded C++ compiler needed by target tests: {emb.cxx_compiler!r}")

    for idx, tpath in enumerate(test_paths):
        is_cpp = tpath.suffix.lower() in (".cpp", ".cc", ".cxx")
        compiler = cxx_bin if is_cpp else cc_bin
        assert compiler is not None
        std_flag = f"-std={manifest.project.cpp_std or 'c++17'}" if is_cpp else f"-std={manifest.project.c_std or 'c99'}"
        extra_lang = ["-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"] if is_cpp else []
        base_flags = cxx_flags_list if is_cpp else c_flags_list
        obj = obj_dir / f"test_{idx}_{tpath.stem}.o"
        cmd = [compiler, std_flag, *base_flags, *extra_lang, *inc_flags]
        if multi:
            fn_name = f"sfwa_target_test_main_{idx}"
            cmd.append(f"-Dmain={fn_name}")
            if is_cpp:
                decls.append(f"int {fn_name}();")
            else:
                decls.append(f'extern "C" int {fn_name}(void);' if has_cpp_test else f"int {fn_name}(void);")
            calls.append(f"    rc |= {fn_name}();")
        cmd.extend(["-c", str(tpath), "-o", str(obj)])
        subprocess.run(cmd, cwd=str(manifest.root), check=True)
        test_objs.append(obj)

    if multi:
        runner_ext = ".cpp" if has_cpp_test else ".c"
        runner_src = obj_dir / f"qemu_runner_main{runner_ext}"
        runner_src.write_text(
            "// Auto-generated by sfwa-qa target-test\n"
            + "\n".join(decls)
            + "\n\nint main(void) {\n    int rc = 0;\n"
            + "\n".join(calls)
            + "\n    return rc;\n}\n",
            encoding="utf-8",
        )
        runner_obj = obj_dir / "qemu_runner_main.o"
        compiler = cxx_bin if has_cpp_test else cc_bin
        assert compiler is not None
        base_flags = cxx_flags_list if has_cpp_test else c_flags_list
        extra_lang = ["-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"] if has_cpp_test else []
        subprocess.run(
            [compiler, *base_flags, *extra_lang, "-c", str(runner_src), "-o", str(runner_obj)],
            check=True,
        )
        test_objs.append(runner_obj)

    # 5. Link bare-metal Cortex-M ELF.
    elf_path = build_dir / f"{manifest.project.name.replace('/', '_')}_{tt.cpu}_tests.elf"
    linker = cxx_bin if has_cpp_test else cc_bin
    assert linker is not None
    link_flags = cxx_flags_list if has_cpp_test else c_flags_list
    link_cmd = [
        linker,
        *link_flags,
        "-nostartfiles",
        *(["--specs=rdimon.specs"] if tt.use_rdimon else ["--specs=nosys.specs"]),
        f"-T{linker_script}",
        "-Wl,--gc-sections",
        str(startup_obj),
        *[str(o) for o in test_objs],
        "-Wl,--start-group",
        *[str(a) for a in archives],
        "-Wl,--end-group",
        "-o",
        str(elf_path),
    ]
    print(f"[TARGET-TEST] Linking bare-metal ELF: {elf_path.name} ({len(test_paths)} test suite(s))")
    subprocess.run(link_cmd, check=True)

    # 6. Execute on QEMU Cortex-M.
    qemu_cmd = [
        qemu_bin,
        "-machine",
        tt.machine,
        "-cpu",
        tt.cpu,
        "-nographic",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-semihosting-config",
        "enable=on,target=native",
        "-kernel",
        str(elf_path),
    ]
    print(
        f"[TARGET-TEST] Running on QEMU ({tt.machine} / {tt.cpu}, "
        f"DIV_0_TRP={tt.trap_div_zero}, UNALIGN_TRP={tt.trap_unaligned})..."
    )
    res = subprocess.run(qemu_cmd, capture_output=True, text=True, timeout=tt.timeout_seconds)
    combined = (res.stdout + ("\n" + res.stderr if res.stderr else "")).strip()

    violations: list[str] = []
    if "[SFWA-QEMU] FAULT" in combined:
        violations.append(
            "Cortex-M CPU Fault_Handler triggered during target execution "
            "(possible divide-by-zero, unaligned access, or memory fault)"
        )
    if "[SFWA-QEMU] UNEXPECTED_IRQ" in combined:
        violations.append("Unexpected Cortex-M interrupt triggered during target execution")
    if "[SFWA-QEMU] STACK_OVERFLOW" in combined:
        violations.append("Cortex-M stack overflow detected (bottom stack canary overwritten)")

    markers = QEMU_MARKER_RE.findall(combined)
    if len(markers) != 1:
        target_exit = res.returncode if res.returncode != 0 else -1
        hwm = None
        violations.append("Missing or duplicate [SFWA-QEMU] EXIT/STACK_HWM completion marker in target output")
    else:
        target_exit, hwm = map(int, markers[0])
        if target_exit != 0:
            violations.append(f"Target test runner exited with non-zero status {target_exit}")
        if tt.max_stack_hwm_bytes is not None and hwm > tt.max_stack_hwm_bytes:
            violations.append(f"Runtime stack high-water mark {hwm} B > budget {tt.max_stack_hwm_bytes} B")

    if res.returncode != 0 and target_exit == 0:
        violations.append(f"QEMU exited with code {res.returncode}")

    return {
        "schema_version": 2,
        "project": manifest.project.name,
        "mode": tt.mode,
        "machine": tt.machine,
        "cpu": tt.cpu,
        "emulator_version": probe_tool_version(qemu_bin) or "unknown",
        "compiler": probe_tool_version(linker) or "unknown",
        "c_flags": " ".join(c_flags_list),
        "cxx_flags": " ".join(cxx_flags_list),
        "trap_unaligned": tt.trap_unaligned,
        "trap_div_zero": tt.trap_div_zero,
        "git_commit": get_git_commit(manifest.root),
        "git_dirty": is_git_dirty(manifest.root),
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "elf_name": elf_path.name,
        "elf_sha256": sha256_file(elf_path),
        "test_sources": test_rels,
        "measurement_verified": hwm is not None and not violations,
        "target_exit_code": target_exit,
        "stack_hwm_bytes": hwm,
        "max_stack_hwm_bytes": tt.max_stack_hwm_bytes,
        "status": "PASS" if not violations else "FAIL",
        "violations": violations,
        "console_output": combined,
    }


def _custom_result(stdout: str) -> dict[str, Any]:
    """Parse exactly one result line, leaving ordinary console logs untouched."""
    results = [line[len(CUSTOM_MARKER):] for line in stdout.splitlines() if line.startswith(CUSTOM_MARKER)]
    if not results:
        return {}
    if len(results) != 1:
        raise ValueError(f"Expected a single {CUSTOM_MARKER} result")
    record = json.loads(results[0])
    if not isinstance(record, dict) or type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        raise ValueError("Expected a custom target result with schema_version 1")
    for key in ("machine", "cpu"):
        if not isinstance(record.get(key), str) or not record[key].strip():
            raise ValueError(f"Missing custom target {key}")
    for key in ("target_exit_code", "stack_hwm_bytes"):
        if type(record.get(key)) is not int:
            raise ValueError(f"Expected an integer custom target {key}")
    if record["stack_hwm_bytes"] < 0:
        raise ValueError("Expected a non-negative stack_hwm_bytes")
    for key in ("trap_unaligned", "trap_div_zero"):
        if key in record and not isinstance(record[key], bool):
            raise ValueError(f"Expected a boolean custom target {key}")
    return record


def _run_custom_target_command(manifest: Manifest) -> dict[str, Any]:
    tt = manifest.target_test
    print(f"[TARGET-TEST] Running custom target command: {tt.command[0]}")
    res = subprocess.run(
        list(tt.command),
        cwd=str(manifest.root),
        capture_output=True,
        text=True,
        timeout=tt.timeout_seconds,
    )
    combined = (res.stdout + ("\n" + res.stderr if res.stderr else "")).strip()
    violations = [] if res.returncode == 0 else [f"Custom target test command exited with code {res.returncode}"]
    try:
        result = _custom_result(res.stdout)
    except ValueError as exc:
        result = {}
        violations.append(f"Invalid {CUSTOM_MARKER} result: {exc}")
    if result.get("target_exit_code"):
        violations.append(f"Target test runner exited with non-zero status {result['target_exit_code']}")
    hwm = result.get("stack_hwm_bytes")
    if tt.max_stack_hwm_bytes is not None:
        if hwm is None:
            violations.append(f"Stack budget requires a {CUSTOM_MARKER} result with stack_hwm_bytes")
        elif hwm > tt.max_stack_hwm_bytes:
            violations.append(f"Runtime stack high-water mark {hwm} B > budget {tt.max_stack_hwm_bytes} B")
    return {
        "schema_version": 2,
        "project": manifest.project.name,
        "mode": tt.mode,
        "machine": result.get("machine"),
        "cpu": result.get("cpu"),
        "emulator_version": Path(tt.command[0]).name,
        "compiler": None,
        "c_flags": None,
        "cxx_flags": None,
        "trap_unaligned": result.get("trap_unaligned"),
        "trap_div_zero": result.get("trap_div_zero"),
        "git_commit": get_git_commit(manifest.root),
        "git_dirty": is_git_dirty(manifest.root),
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "elf_name": None,
        "elf_sha256": None,
        "test_sources": [],
        "runner_exit_code": res.returncode,
        "target_exit_code": result.get("target_exit_code", res.returncode),
        "measurement_verified": bool(result) and not violations,
        "stack_hwm_bytes": hwm,
        "max_stack_hwm_bytes": tt.max_stack_hwm_bytes,
        "status": "PASS" if not violations else "FAIL",
        "violations": violations,
        "console_output": combined,
    }


def run_target_test(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    out_dir: Path | None = None,
    cmake: str = "cmake",
) -> int:
    tt = manifest.target_test
    if not tt.enabled:
        print(f"[TARGET-TEST] Disabled in {manifest.path}; skipping.")
        return 0

    bdir = (build_dir or (manifest.root / f"build-target-{tt.cpu}")).resolve()
    odir = (out_dir or (bdir / "target_svr")).resolve()
    bdir.mkdir(parents=True, exist_ok=True)
    odir.mkdir(parents=True, exist_ok=True)

    try:
        if tt.mode == "qemu_cortex_m":
            report = _run_qemu_cortex_m(manifest, build_dir=bdir, cmake=cmake)
        else:
            report = _run_custom_target_command(manifest)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Target runner timed out after {tt.timeout_seconds} seconds") from exc

    stamp(manifest, "target_test", report)
    (odir / "target_svr.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (odir / "target_svr.md").write_text(_render_target_svr_markdown(report), encoding="utf-8")

    hwm_str = f", stack_hwm={report['stack_hwm_bytes']} B" if report.get("stack_hwm_bytes") is not None else ""
    runner = f"{report['machine']}/{report['cpu']}" if report["machine"] else "custom command"
    print(
        f"[TARGET-TEST] {manifest.project.name} ({runner}): "
        f"{report['status']} (exit={report['target_exit_code']}{hwm_str})"
    )
    print(f"[TARGET-TEST] Wrote {odir / 'target_svr.json'} and {odir / 'target_svr.md'}")

    if report["violations"]:
        print("\nERROR: Target execution verification failed:", file=sys.stderr)
        for v in report["violations"]:
            print(f"  - {v}", file=sys.stderr)
        print("\nTarget console output:\n" + report["console_output"], file=sys.stderr)
    return evaluate("target_test", report).exit_code
