"""Unified command-line interface for `sfwa-qa`."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .coverage import run_coverage
from .host_tests import run_host_tests
from .manifest import ManifestError, load_deviations, load_manifest
from .misra import run_misra_check
from .symbols import check_artifacts_symbols, run_embedded_check
from .sync import sync_repo_configs


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sfwa-qa",
        description="SFWA centralized coverage (MC/DC), MISRA-C/C++, host-test, and embedded symbol verification.",
    )
    ap.add_argument("--version", action="version", version=f"sfwa-qa {__version__}")
    ap.add_argument(
        "--manifest",
        type=Path,
        default=Path(".sfwa-qa.toml"),
        help="Path to repository .sfwa-qa.toml manifest (default: .sfwa-qa.toml)",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    # validate
    sub.add_parser("validate", help="Validate .sfwa-qa.toml and misra_deviations.toml schemas")

    # sync / check-sync
    sub.add_parser("sync", help="Generate repo-local IDE configs (e.g. .clang-tidy) from central policy")
    sub.add_parser("check-sync", help="Fail if synced repo-local configs have drifted from central policy")

    # coverage
    p_cov = sub.add_parser("coverage", help="Run Clang coverage + MC/DC and enforce baselines/thresholds")
    p_cov.add_argument("--config", action="append", default=None, help="Run specific coverage config(s) from manifest")
    p_cov.add_argument("--build-dir", type=Path, default=None, help="Override coverage build directory")
    p_cov.add_argument("--from-dir", type=Path, default=None, help="Analyze existing coverage output directory offline")
    p_cov.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_cov.add_argument("--ctest", default=os.environ.get("CTEST", "ctest"))
    p_cov.add_argument("--cc", default=os.environ.get("CC", "clang-20"))
    p_cov.add_argument("--cxx", default=os.environ.get("CXX", "clang++-20"))
    p_cov.add_argument("--no-mcdc", action="store_true", help="Disable -fcoverage-mcdc")
    p_cov.add_argument("--no-html", action="store_true", help="Skip HTML report generation")
    p_cov.add_argument("--cmake-arg", action="append", default=[], help="Extra CMake configure arg (repeatable)")
    p_cov.add_argument(
        "--write-baseline",
        nargs="?",
        const="__FROM_MANIFEST__",
        default=None,
        help="Write JSON baseline (defaults to manifest coverage.baseline if path omitted)",
    )
    p_cov.add_argument(
        "--write-baseline-md",
        nargs="?",
        const="__FROM_MANIFEST__",
        default=None,
        help="Write Markdown baseline (defaults to manifest coverage.baseline_md if path omitted)",
    )
    p_cov.add_argument("--check-baseline", type=Path, default=None, help="Override baseline JSON path")
    p_cov.add_argument("--no-check-baseline", action="store_true", help="Skip baseline comparison")
    p_cov.add_argument("--min-line", type=float, default=None)
    p_cov.add_argument("--min-branch", type=float, default=None)
    p_cov.add_argument("--min-mcdc", type=float, default=None)

    # misra
    p_misra = sub.add_parser("misra", help="Run MISRA-C (cppcheck), MISRA-C++ (clang-tidy), and structural checks")
    p_misra.add_argument("--build-dir", type=Path, default=None)
    p_misra.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_misra.add_argument("--cc", default=os.environ.get("CC", "clang-20"))
    p_misra.add_argument("--cxx", default=os.environ.get("CXX", "clang++-20"))
    p_misra.add_argument("--clang-tidy", default=os.environ.get("CLANG_TIDY", "clang-tidy-20"))
    p_misra.add_argument("--cppcheck", default=os.environ.get("CPPCHECK", "cppcheck"))
    p_misra.add_argument("--rule-texts", type=Path, default=None, help="Optional official MISRA C rule-texts file")
    p_misra.add_argument("--strict", action="store_true", help="Override mode=ratchet and fail on any undeviated finding")
    p_misra.add_argument("--write-baseline", action="store_true", help="Write/refresh ratchet baseline JSON")
    p_misra.add_argument("-v", "--verbose", action="store_true", help="Print every undeviated finding")

    # host-tests
    p_host = sub.add_parser("host-tests", help="Run host compiler build & CTest matrix from manifest")
    p_host.add_argument("--name", action="append", default=None, help="Run specific matrix entry name(s)")
    p_host.add_argument("--build-root", type=Path, default=None)
    p_host.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_host.add_argument("--ctest", default=os.environ.get("CTEST", "ctest"))
    p_host.add_argument("--gcc-cc", default="gcc")
    p_host.add_argument("--gcc-cxx", default="g++")
    p_host.add_argument("--clang-cc", default="clang-20")
    p_host.add_argument("--clang-cxx", default="clang++-20")

    # embedded
    p_emb = sub.add_parser("embedded", help="Run bare-metal cross-compile and forbidden-symbol verification")
    p_emb.add_argument("--build-dir", type=Path, default=None)
    p_emb.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))

    # symbols (standalone)
    p_sym = sub.add_parser("symbols", help="Inspect .a/.o/.elf artifacts directly for forbidden undefined symbols")
    p_sym.add_argument("--nm", default="arm-none-eabi-nm", help="nm executable (default: arm-none-eabi-nm)")
    p_sym.add_argument("--profile", action="append", default=[], help="Forbidden symbol profile name (repeatable)")
    p_sym.add_argument("--forbid", action="append", default=[], help="Extra forbidden symbol name (repeatable)")
    p_sym.add_argument("--no-undefined", action="store_true", help="Forbid any undefined symbol")
    p_sym.add_argument("--allow", action="append", default=[], help="Allowed undefined symbol with --no-undefined")
    p_sym.add_argument("artifacts", nargs="+", type=Path, help="Artifact files (.a, .o, .elf)")

    return ap


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "symbols":
            violations = check_artifacts_symbols(
                [p.resolve() for p in args.artifacts],
                nm_tool=args.nm,
                profiles=tuple(args.profile),
                extra_symbols=tuple(args.forbid),
                forbid_all_undefined=args.no_undefined,
                allow_undefined=tuple(args.allow),
            )
            if violations:
                print("ERROR: Forbidden undefined symbols detected:", file=sys.stderr)
                for v in violations:
                    print(
                        f"  - [{v['profile']}] {v['symbol']} in {Path(v['artifact']).name} ({v['member']})",
                        file=sys.stderr,
                    )
                return 1
            print(f"[SYMBOLS] PASS: 0 forbidden symbols across {len(args.artifacts)} artifact(s).")
            return 0

        manifest = load_manifest(args.manifest)

        if args.command == "validate":
            dev_count = 0
            if manifest.misra.deviations:
                dev_path = manifest.root / manifest.misra.deviations
                if dev_path.is_file():
                    dev_count = len(load_deviations(dev_path))
            print(
                f"[VALIDATE] OK: {manifest.path} ({manifest.project.name}, "
                f"languages={list(manifest.project.languages)}, deviations={dev_count})"
            )
            return 0

        if args.command == "sync":
            return sync_repo_configs(manifest, check_only=False)

        if args.command == "check-sync":
            return sync_repo_configs(manifest, check_only=True)

        if args.command == "coverage":
            wb: Path | None = None
            if args.write_baseline == "__FROM_MANIFEST__":
                if not manifest.coverage.baseline:
                    raise ManifestError("--write-baseline used without path and coverage.baseline is unset")
                wb = manifest.root / manifest.coverage.baseline
            elif args.write_baseline is not None:
                wb = Path(args.write_baseline)

            wb_md: Path | None = None
            if args.write_baseline_md == "__FROM_MANIFEST__":
                if not manifest.coverage.baseline_md:
                    raise ManifestError("--write-baseline-md used without path and coverage.baseline_md is unset")
                wb_md = manifest.root / manifest.coverage.baseline_md
            elif args.write_baseline_md is not None:
                wb_md = Path(args.write_baseline_md)

            return run_coverage(
                manifest,
                config_names=args.config,
                build_dir=args.build_dir,
                from_dir=args.from_dir,
                cmake=args.cmake,
                ctest=args.ctest,
                cc=args.cc,
                cxx=args.cxx,
                no_mcdc=args.no_mcdc,
                no_html=args.no_html,
                extra_cmake_args=args.cmake_arg,
                write_baseline=wb,
                write_baseline_md=wb_md,
                check_baseline=args.check_baseline,
                no_check_baseline=args.no_check_baseline,
                min_line=args.min_line,
                min_branch=args.min_branch,
                min_mcdc=args.min_mcdc,
            )

        if args.command == "misra":
            return run_misra_check(
                manifest,
                build_dir=args.build_dir,
                cmake=args.cmake,
                cc=args.cc,
                cxx=args.cxx,
                clang_tidy=args.clang_tidy,
                cppcheck=args.cppcheck,
                rule_texts=args.rule_texts,
                strict_override=args.strict,
                write_baseline=args.write_baseline,
                verbose=args.verbose,
            )

        if args.command == "host-tests":
            return run_host_tests(
                manifest,
                only_names=args.name,
                build_root=args.build_root,
                cmake=args.cmake,
                ctest=args.ctest,
                gcc_cc=args.gcc_cc,
                gcc_cxx=args.gcc_cxx,
                clang_cc=args.clang_cc,
                clang_cxx=args.clang_cxx,
            )

        if args.command == "embedded":
            return run_embedded_check(
                manifest,
                build_dir=args.build_dir,
                cmake=args.cmake,
            )

    except (ManifestError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0
