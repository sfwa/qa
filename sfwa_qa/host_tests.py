"""Host compiler build & CTest matrix runner driven by `.sfwa-qa.toml`."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .manifest import HostTestEntry, Manifest


def _resolve_compiler_pair(
    compiler: str,
    *,
    clang_cc: str,
    clang_cxx: str,
    gcc_cc: str,
    gcc_cxx: str,
) -> tuple[str, str]:
    if compiler == "gcc":
        return gcc_cc, gcc_cxx
    if compiler == "clang":
        return clang_cc, clang_cxx
    raise RuntimeError(f"Unsupported host compiler: {compiler!r}")


def run_host_tests(
    manifest: Manifest,
    *,
    only_names: list[str] | None = None,
    build_root: Path | None = None,
    cmake: str = "cmake",
    ctest: str = "ctest",
    gcc_cc: str = "gcc",
    gcc_cxx: str = "g++",
    clang_cc: str = "clang-20",
    clang_cxx: str = "clang++-20",
) -> int:
    entries: tuple[HostTestEntry, ...] = manifest.host_tests
    if not entries:
        print(f"[HOST-TESTS] No [[host_tests.matrix]] entries in {manifest.path}; skipping.")
        return 0

    if only_names:
        wanted = set(only_names)
        entries = tuple(e for e in entries if e.name in wanted)
        if not entries:
            raise RuntimeError(f"No host_tests.matrix entry matched {sorted(wanted)}")

    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    ctest_bin = shutil.which(ctest) or (ctest if Path(ctest).is_file() else None)
    if cmake_bin is None or ctest_bin is None:
        raise RuntimeError(f"cmake ({cmake!r}) or ctest ({ctest!r}) not found on PATH")

    # Graceful fallback from clang-20 to clang if clang-20 isn't installed locally
    if not shutil.which(clang_cc) and shutil.which("clang"):
        clang_cc = "clang"
    if not shutil.which(clang_cxx) and shutil.which("clang++"):
        clang_cxx = "clang++"

    broot = (build_root or manifest.root).resolve()
    jobs = str(os.cpu_count() or 2)

    for entry in entries:
        cc, cxx = _resolve_compiler_pair(
            entry.compiler,
            clang_cc=clang_cc,
            clang_cxx=clang_cxx,
            gcc_cc=gcc_cc,
            gcc_cxx=gcc_cxx,
        )
        bdir = broot / f"build-host-{entry.name}"
        cfg_cmd = [
            cmake_bin,
            "-S",
            str(manifest.root),
            "-B",
            str(bdir),
            f"-DCMAKE_BUILD_TYPE={entry.build_type}",
        ]
        if manifest.project.has_c:
            cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc}")
        if manifest.project.has_cpp:
            cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx}")
        cfg_cmd.extend(manifest.build_cmake_args)
        cfg_cmd.extend(entry.cmake_args)
        print(f"\n[HOST-TESTS] === {entry.name} ({cc}/{cxx}, {entry.build_type}) ===")
        subprocess.run(cfg_cmd, check=True)

        build_cmd = [cmake_bin, "--build", str(bdir), "--parallel", jobs]
        for target in entry.build_targets:
            build_cmd.extend(["--target", target])
        subprocess.run(build_cmd, check=True)

        test_cmd = [ctest_bin, "--test-dir", str(bdir), "--output-on-failure", "--no-tests=error"]
        if entry.ctest_regex:
            test_cmd.extend(["-R", entry.ctest_regex])
        subprocess.run(test_cmd, check=True)

    print(f"\n[HOST-TESTS] PASS: {len(entries)} configuration(s) built and passed.")
    return 0
