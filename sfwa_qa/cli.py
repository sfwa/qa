"""Unified command-line interface for `sfwa-qa`."""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .badges import DEFAULT_BADGE_SERVICE_URL, run_publish_badges
from .coupling import check_coupling_options, run_coupling_analysis
from .coverage import run_coverage
from .do332 import load_deactivated_registry, run_do332_check
from .host_tests import run_host_tests
from .init_repo import run_init
from .manifest import ManifestError, load_deviations, load_manifest, validate_safety_manual
from .misra import run_misra_check
from .release_pack import run_release_pack
from .resources import run_resources_check
from .scorecard import run_scorecard
from .symbols import check_artifacts_symbols, run_embedded_check
from .sync import sync_repo_configs
from .target_test import run_target_test
from .test_report import run_test_report
from .trace import load_requirements, run_trace_check


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sfwa-qa",
        description="SFWA centralized coverage (MC/DC), MISRA-C/C++, host-test, embedded, and pre-qualification verification.",
    )
    ap.add_argument("--version", action="version", version=f"sfwa-qa {__version__}")
    ap.add_argument(
        "--manifest",
        type=Path,
        default=Path(".sfwa-qa.toml"),
        help="Path to repository .sfwa-qa.toml manifest (default: .sfwa-qa.toml)",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser(
        "init",
        help="Scaffold .sfwa-qa.toml, docs/misra_deviations.toml, safety_manual.md, .clang-tidy, and CI workflow",
    )
    p_init.add_argument("--dir", type=Path, default=Path("."), help="Target repository directory (default: current directory)")
    p_init.add_argument("--name", default=None, help="Repository name (e.g. sfwa/my-lib; auto-inferred from git origin if omitted)")
    p_init.add_argument("--lang", action="append", default=None, help="Language standard (c99, c11, c++17, c++20; repeatable)")
    p_init.add_argument("--runner", default="ctest", choices=["ctest", "executable_target", "cmake_target"], help="Coverage runner mode (default: ctest)")
    p_init.add_argument("--target", default=None, help="CMake target name (required for executable_target / cmake_target)")
    p_init.add_argument("--misra-mode", default="ratchet", choices=["ratchet", "strict"], help="Initial MISRA policy mode (default: ratchet)")
    p_init.add_argument("--embedded", action="store_true", help="Enable bare-metal Cortex-M7 symbol & resource checks")
    p_init.add_argument("--prequal", action="store_true", help="Scaffold Phase 2-3 pre-qualification configs (trace, coupling, do332, scorecard)")
    p_init.add_argument("--dal", default="A", choices=["A", "B", "C", "D"], help="Default DO-178C DAL for scorecard (default: A)")
    p_init.add_argument("--ci-ref", default=f"v{__version__}", help=f"sfwa/qa git ref pinned in generated .github/workflows/ci.yml (default: v{__version__})")
    p_init.add_argument("--badges", action="store_true", help=f"Add live status badge publishing ({DEFAULT_BADGE_SERVICE_URL}) to generated CI workflow")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing scaffold files")

    # validate
    sub.add_parser("validate", help="Validate .sfwa-qa.toml, misra_deviations.toml, and safety manual schemas")

    # sync / check-sync
    sub.add_parser("sync", help="Generate repo-local IDE configs (e.g. .clang-tidy) from central policy")
    sub.add_parser("check-sync", help="Fail if synced repo-local configs have drifted from central policy")

    p_verify = sub.add_parser("verify-package", help="Verify a downloaded package directory or tar.gz archive")
    p_verify.add_argument("path", type=Path)
    p_merge = sub.add_parser("merge-matrix", help="Validate every expected platform and configuration before packaging")
    p_merge.add_argument("--inputs", required=True, type=Path)
    p_merge.add_argument("--out-dir", required=True, type=Path)
    for flag in ("--coverage-runners", "--coverage-configs", "--host-runners"):
        p_merge.add_argument(flag, required=True, help="Expected workflow matrix as JSON")
    # coverage
    p_cov = sub.add_parser("coverage", help="Run Clang or GCC 14 coverage + MC/DC and enforce baselines/thresholds")
    p_cov.add_argument("--config", action="append", default=None, help="Run specific coverage config(s) from manifest")
    p_cov.add_argument("--build-dir", type=Path, default=None, help="Override coverage build directory")
    p_cov.add_argument("--from-dir", type=Path, default=None, help="Analyze existing coverage output directory offline")
    p_cov.add_argument("--toolchain", choices=["clang", "gcc"], default=None, help="Coverage toolchain: clang (llvm-cov) or gcc (GCC 14 -fcondition-coverage)")
    p_cov.add_argument("-j", "--jobs", type=int, default=None, help="Parallel build job cap (overrides coverage.parallel_jobs)")
    p_cov.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_cov.add_argument("--ctest", default=os.environ.get("CTEST", "ctest"))
    p_cov.add_argument("--cc", default=os.environ.get("CC", "clang-20"))
    p_cov.add_argument("--cxx", default=os.environ.get("CXX", "clang++-20"))
    p_cov.add_argument("--no-mcdc", action="store_true", help="Disable MC/DC instrumentation (-fcoverage-mcdc / -fcondition-coverage)")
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
    p_cov.add_argument("--min-region", type=float, default=None)
    p_cov.add_argument("--min-line", type=float, default=None)
    p_cov.add_argument("--min-branch", type=float, default=None)
    p_cov.add_argument("--min-mcdc", type=float, default=None)

    # misra
    p_misra = sub.add_parser("misra", help="Run MISRA-C (whole-program cppcheck), clang-tidy safety, and structural checks")
    p_misra.add_argument("--build-dir", type=Path, default=None)
    p_misra.add_argument("--out-dir", type=Path, default=None, help="Output directory for misra.json and misra.md")
    p_misra.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_misra.add_argument("--cc", default=os.environ.get("CC", "clang-20"))
    p_misra.add_argument("--cxx", default=os.environ.get("CXX", "clang++-20"))
    p_misra.add_argument("--clang-tidy", default=os.environ.get("CLANG_TIDY", "clang-tidy-20"))
    p_misra.add_argument("--cppcheck", default=os.environ.get("CPPCHECK", "cppcheck"))
    p_misra.add_argument("--rule-texts", type=Path, default=None, help="Optional official MISRA C rule-texts file")
    p_misra.add_argument("--strict", action="store_true", help="Override mode=ratchet and fail on any undeviated finding")
    p_misra.add_argument("--write-baseline", action="store_true", help="Write/refresh ratchet baseline JSON")
    p_misra.add_argument(
        "--fail-on-loose-baseline",
        action="store_true",
        help="Fail in ratchet mode if findings decreased below baseline without updating baseline",
    )
    p_misra.add_argument("-v", "--verbose", action="store_true", help="Print every undeviated finding")

    # host-tests
    p_host = sub.add_parser("host-tests", help="Run host compiler build & CTest matrix from manifest")
    p_host.add_argument("--name", action="append", default=None, help="Run specific matrix entry name(s)")
    p_host.add_argument("--out-dir", type=Path, help="Collect per-entry test reports and a combined SVR")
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
    p_emb.add_argument("--out-dir", type=Path, default=None, help="Output directory for embedded.json")
    p_emb.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))

    # resources (Phase 1 pre-qualification: -fstack-usage, -fcallgraph-info=su & ELF section budgets)
    p_res = sub.add_parser(
        "resources",
        help="Measure target -fstack-usage, call-graph worst-case stack depth, and allocatable ELF footprint (including .noinit)",
    )
    p_res.add_argument("--build-dir", type=Path, default=None)
    p_res.add_argument("--out-dir", type=Path, default=None)
    p_res.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_res.add_argument("--top", type=int, default=10, help="Print top N stack frames (default: 10)")

    # test-report (Phase 1 pre-qualification: structured SVR from CTest/JUnit XML)
    p_svr = sub.add_parser(
        "test-report",
        help="Generate structured Software Verification Results (svr.json + svr.md) via CTest/JUnit XML",
    )
    p_svr.add_argument("--build-dir", type=Path, default=None)
    p_svr.add_argument("--out-dir", type=Path, default=None)
    p_svr.add_argument("--from-junit", type=Path, default=None, help="Ingest existing JUnit XML instead of running CTest")
    p_svr.add_argument(
        "--provenance",
        type=Path,
        default=None,
        help="Provenance sidecar JSON for --from-junit (defaults to <junit>.provenance.json)",
    )
    p_svr.add_argument(
        "--reuse-justification",
        default=None,
        help="Formal justification when reusing JUnit XML from a different revision with a verified provenance sidecar",
    )
    p_svr.add_argument(
        "--allow-skipped-reason",
        default=None,
        help="Disposition rationale allowing skipped/disabled test cases without failing SVR",
    )
    p_svr.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_svr.add_argument("--ctest", default=os.environ.get("CTEST", "ctest"))
    p_svr.add_argument("--cc", default=os.environ.get("CC", "clang-20"))
    p_svr.add_argument("--cxx", default=os.environ.get("CXX", "clang++-20"))
    p_svr.add_argument("--build-type", default="Debug")
    p_svr.add_argument("--cmake-arg", action="append", default=[])
    p_svr.add_argument("--ctest-regex", default=None)

    # release-pack (Phase 1 pre-qualification: QDP with SCI, VDD, OPR snapshot, SHA256SUMS)
    p_qdp = sub.add_parser(
        "release-pack",
        help="Assemble a Pre-Qualification Data Package (SCI, VDD, OPR snapshot, evidence, SHA256SUMS)",
    )
    p_qdp.add_argument("--out-dir", type=Path, default=None, help="Output QDP directory")
    p_qdp.add_argument("--release-version", default=None, help="Release version label (default: git describe)")
    p_qdp.add_argument("--prev-tag", default=None, help="Previous git tag for VDD changelog range")
    p_qdp.add_argument("--tarball", type=Path, default=None, help="Optional reproducible .tar.gz output path")
    p_qdp.add_argument("--opr-file", type=Path, default=None, help="Pre-exported Open Problem Reports JSON file")
    p_qdp.add_argument("--fetch-gh-issues", action="store_true", help="Query open GitHub issues via `gh` for OPR snapshot")
    p_qdp.add_argument("--svr-dir", type=Path, default=None, help="Include svr.json/svr.md from directory")
    p_qdp.add_argument("--embedded-dir", type=Path, help="Include embedded symbol evidence")
    p_qdp.add_argument("--resources-dir", type=Path, default=None, help="Include resources.json/resources.md from directory")
    p_qdp.add_argument("--coverage-dir", type=Path, default=None, help="Include live coverage_result.json/summary from directory")
    p_qdp.add_argument("--misra-dir", type=Path, default=None, help="Include live misra.json/misra.md from directory")
    p_qdp.add_argument("--trace-dir", type=Path, default=None, help="Include rtm.json/rtm.md from directory")
    p_qdp.add_argument("--target-svr-dir", type=Path, default=None, help="Include target_svr.json/target_svr.md from directory")
    p_qdp.add_argument("--coupling-dir", type=Path, default=None, help="Include coupling.json/coupling.md from directory")
    p_qdp.add_argument("--do332-dir", type=Path, default=None, help="Include do332.json/do332.md from directory")
    p_qdp.add_argument("--scorecard-dir", type=Path, default=None, help="Include scorecard_dal_*.{json,md} from directory")
    p_qdp.add_argument("--require-clean-git", action="store_true", help="Fail if working tree has uncommitted changes")
    p_qdp.add_argument(
        "--require-git-commit",
        action="store_true",
        help="Fail if repository HEAD commit or any bundled evidence git_commit is missing",
    )

    # trace (Phase 2: Requirements-as-Code & Bidirectional RTM)
    p_tr = sub.add_parser(
        "trace",
        help="Verify bidirectional requirements traceability (spec/reqs/*.toml <-> @implements <-> @verifies) and generate RTM",
    )
    p_tr.add_argument("--out-dir", type=Path, default=None, help="Output directory for rtm.json and rtm.md")
    p_tr.add_argument(
        "--svr-dir",
        type=Path,
        default=None,
        help="Optional SVR directory (svr.json) to verify @verifies links against passing test executions (T1)",
    )

    # target-test (Phase 2: Bare-metal Cortex-M QEMU or custom target verification)
    p_tt = sub.add_parser(
        "target-test",
        help="Execute unit tests on bare-metal Cortex-M QEMU (with DIV_0_TRP & exact stack HWM) or custom target runner",
    )
    p_tt.add_argument("--build-dir", type=Path, default=None)
    p_tt.add_argument("--out-dir", type=Path, default=None)
    p_tt.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))

    # coupling (Phase 3: DO-178C §6.4.4.2.c Data & Control Coupling via LLVM IR)
    p_cp = sub.add_parser(
        "coupling",
        help="Analyze cross-module Data & Control Coupling via LLVM IR and call-site region coverage",
    )
    p_cp.add_argument("--config", help="Coverage configuration for this coupling analysis")
    p_cp.add_argument("--build-dir", type=Path, default=None)
    p_cp.add_argument("--out-dir", type=Path, default=None)
    p_cp.add_argument(
        "--coverage-dir",
        type=Path,
        default=None,
        help="Live Clang coverage directory beside the original compile_commands.json and CMake cache",
    )
    p_cp.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))
    p_cp.add_argument("--cc", default=os.environ.get("CC", "clang-20"))
    p_cp.add_argument("--cxx", default=os.environ.get("CXX", "clang++-20"))

    # do332 (Phase 3: DO-332 C++ OOT Inventory & DO-178C §6.4.4.3.d Deactivated-Code Registry)
    p_d3 = sub.add_parser(
        "do332",
        help="Inspect C++ OOT usage via Clang AST & archives and audit deactivated_code.toml",
    )
    p_d3.add_argument("--build-dir", type=Path, default=None)
    p_d3.add_argument("--out-dir", type=Path, default=None)
    p_d3.add_argument("--coverage-dir", type=Path, default=None, help="Optional live coverage dir for instantiation stats")
    p_d3.add_argument("--cmake", default=os.environ.get("CMAKE", "cmake"))

    # scorecard (Phase 3: DO-178C Annex A Pre-Qualification Scorecard)
    p_sc = sub.add_parser(
        "scorecard",
        help="Generate DO-178C Annex A (all 71 objectives, Tables A-1..A-10) pre-qualification compliance scorecard",
    )
    p_sc.add_argument("--dal", choices=["A", "B", "C", "D"], default=None, help="Target DAL (default from manifest)")
    p_sc.add_argument("--out-dir", type=Path, default=None)
    p_sc.add_argument("--coverage-dir", type=Path, default=None, help="Live coverage output dir containing coverage_result.json")
    p_sc.add_argument("--misra-dir", type=Path, default=None, help="Live MISRA output dir containing misra.json")
    p_sc.add_argument("--trace-dir", type=Path, default=None)
    p_sc.add_argument("--svr-dir", type=Path, default=None)
    p_sc.add_argument("--target-svr-dir", type=Path, default=None)
    p_sc.add_argument("--embedded-dir", type=Path, help="Include embedded symbol evidence")
    p_sc.add_argument("--resources-dir", type=Path, default=None)
    p_sc.add_argument("--coupling-dir", type=Path, default=None)
    p_sc.add_argument("--do332-dir", type=Path, default=None)
    p_sc.add_argument("--qdp-dir", type=Path, default=None)
    p_sc.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit non-zero if any pre-qualifiable DO-178C objective is MISSING",
    )
    p_sc.add_argument(
        "--require-git-commit",
        action="store_true",
        help="Fail if repository HEAD commit or any evidence artifact git_commit is unknown",
    )

    # publish-badges (hosted OIDC-authenticated status badges)
    p_bdg = sub.add_parser(
        "publish-badges",
        help=f"Assemble provenance-verified QA metrics and publish live status badges to {DEFAULT_BADGE_SERVICE_URL}",
    )
    p_bdg.add_argument(
        "--service-url",
        default=DEFAULT_BADGE_SERVICE_URL,
        help=f"Badge service base URL (default: {DEFAULT_BADGE_SERVICE_URL})",
    )
    p_bdg.add_argument("--out", type=Path, default=None, help="Optional path to write the JSON payload")
    p_bdg.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and assemble the badge payload without OIDC exchange or HTTP upload",
    )
    p_bdg.add_argument(
        "--coverage-dir",
        action="append",
        default=None,
        type=Path,
        help="Coverage evidence directory or coverage_result.json (repeatable for multi-config runs)",
    )
    p_bdg.add_argument("--misra-dir", type=Path, default=None, help="Static-analysis evidence directory (misra.json)")
    p_bdg.add_argument("--embedded-dir", type=Path, default=None, help="Embedded symbol evidence directory (embedded.json)")
    p_bdg.add_argument("--resources-dir", type=Path, default=None, help="Resource/stack evidence directory (resources.json)")
    p_bdg.add_argument("--target-svr-dir", type=Path, default=None, help="Target execution evidence directory (target_svr.json)")
    p_bdg.add_argument("--trace-dir", type=Path, default=None, help="Requirements traceability directory (rtm.json)")
    p_bdg.add_argument("--coupling-dir", type=Path, default=None, help="Coupling analysis directory (coupling.json)")
    p_bdg.add_argument("--do332-dir", type=Path, default=None, help="DO-332 audit directory (do332.json)")
    p_bdg.add_argument("--scorecard-dir", type=Path, default=None, help="DO-178C scorecard directory (scorecard_dal_*.json)")
    p_bdg.add_argument(
        "--gate-status",
        action="append",
        default=[],
        help="Explicit gate status override (<gate>=<pass|fail|warn|skip>; repeatable, fail always wins)",
    )
    p_bdg.add_argument(
        "--overall-status",
        choices=["pass", "fail", "partial"],
        default=None,
        help="Optional overall status override (cannot override any failing gate)",
    )
    p_bdg.add_argument("--repository", default=None, help="GitHub owner/repo (defaults to GITHUB_REPOSITORY)")
    p_bdg.add_argument(
        "--is-default-branch",
        choices=["true", "false"],
        default=None,
        help="Override default-branch detection (auto-detected from GitHub Actions event when omitted)",
    )
    p_bdg.add_argument(
        "--require-git-commit",
        action="store_true",
        help="Fail if HEAD commit or any evidence artifact git_commit is missing or mismatched",
    )
    p_bdg.add_argument(
        "--skip-unsupported-ref",
        action="store_true",
        help="Exit 0 without publishing when GITHUB_REF is not a branch or tag push (e.g. pull_request)",
    )

    # symbols (standalone)
    p_sym = sub.add_parser("symbols", help="Inspect .a/.o/.elf for forbidden imports and definitions")
    p_sym.add_argument("--nm", default="arm-none-eabi-nm", help="nm executable (default: arm-none-eabi-nm)")
    p_sym.add_argument("--profile", action="append", default=[], help="Forbidden symbol profile name (repeatable)")
    p_sym.add_argument("--forbid", action="append", default=[], help="Extra forbidden symbol name or glob (repeatable)")
    p_sym.add_argument("--no-undefined", action="store_true", help="Forbid any undefined symbol")
    p_sym.add_argument("--allow", action="append", default=[], help="Allowed undefined symbol with --no-undefined")
    p_sym.add_argument("artifacts", nargs="+", type=Path, help="Artifact files (.a, .o, .elf)")

    return ap


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "verify-package":
            from .release_pack import verify_package
            return verify_package(args.path)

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
                print("ERROR: Forbidden symbols detected:", file=sys.stderr)
                for v in violations:
                    print(
                        f"  - [{v['profile']}] {v['symbol']} in {Path(v['artifact']).name} ({v['member']})",
                        file=sys.stderr,
                    )
                return 1
            print(f"[SYMBOLS] PASS: 0 forbidden symbols across {len(args.artifacts)} artifact(s).")
            return 0

        if args.command == "init":
            return run_init(
                args.dir,
                manifest_path=args.manifest,
                name=args.name,
                languages=args.lang,
                runner=args.runner,
                target=args.target,
                misra_mode=args.misra_mode,
                embedded=args.embedded,
                prequal=args.prequal,
                dal=args.dal,
                ci_ref=args.ci_ref,
                badges=args.badges,
                force=args.force,
            )

        manifest = load_manifest(args.manifest)

        if args.command == "merge-matrix":
            from .matrix import merge_matrix
            return merge_matrix(manifest, args.inputs, args.out_dir, args.coverage_runners,
                                args.coverage_configs, args.host_runners)

        if args.command == "validate":
            if manifest.coupling.enabled and manifest.coverage.enabled:
                for config in manifest.coverage.configs:
                    check_coupling_options(manifest, config)
            dev_count = 0
            if manifest.misra.deviations:
                dev_path = manifest.root / manifest.misra.deviations
                if dev_path.is_file():
                    dev_count = len(load_deviations(dev_path))
            extras: list[str] = []
            if manifest.prequal.safety_manual:
                validate_safety_manual(manifest.root / manifest.prequal.safety_manual)
                extras.append(f"safety_manual={manifest.prequal.safety_manual}")
            if manifest.do332.deactivated_code:
                deact_path = manifest.root / manifest.do332.deactivated_code
                if deact_path.is_file():
                    deact_count = len(load_deactivated_registry(deact_path))
                    extras.append(f"deactivated={deact_count}")
            if manifest.trace.enabled:
                req_count = len(load_requirements(manifest))
                extras.append(f"reqs={req_count}")
            extra_str = (", " + ", ".join(extras)) if extras else ""
            print(
                f"[VALIDATE] OK: {manifest.path} ({manifest.project.name}, "
                f"languages={list(manifest.project.languages)}, deviations={dev_count}{extra_str})"
            )
            return 0

        if args.command == "sync":
            return sync_repo_configs(manifest, check_only=False)

        if args.command == "check-sync":
            return sync_repo_configs(manifest, check_only=True)

        if args.command == "coverage":
            for value in (args.min_region, args.min_line, args.min_branch, args.min_mcdc):
                if value is not None and (not math.isfinite(value) or not 0 <= value <= 100):
                    raise ManifestError("Coverage thresholds must be finite numbers between 0 and 100")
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
                toolchain=args.toolchain,
                parallel_jobs=args.jobs,
                no_mcdc=args.no_mcdc,
                no_html=args.no_html,
                extra_cmake_args=args.cmake_arg,
                write_baseline=wb,
                write_baseline_md=wb_md,
                check_baseline=args.check_baseline,
                no_check_baseline=args.no_check_baseline,
                min_region=args.min_region,
                min_line=args.min_line,
                min_branch=args.min_branch,
                min_mcdc=args.min_mcdc,
            )

        if args.command == "misra":
            return run_misra_check(
                manifest,
                build_dir=args.build_dir,
                out_dir=args.out_dir,
                cmake=args.cmake,
                cc=args.cc,
                cxx=args.cxx,
                clang_tidy=args.clang_tidy,
                cppcheck=args.cppcheck,
                rule_texts=args.rule_texts,
                strict_override=args.strict,
                write_baseline=args.write_baseline,
                fail_on_loose_baseline=args.fail_on_loose_baseline,
                verbose=args.verbose,
            )

        if args.command == "host-tests":
            if not manifest.host_tests_enabled:
                print("[HOST-TESTS] SKIPPED (disabled by manifest)")
                return 0
            return run_host_tests(
                manifest,
                out_dir=args.out_dir,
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
                out_dir=args.out_dir,
                cmake=args.cmake,
            )

        if args.command == "resources":
            return run_resources_check(
                manifest,
                build_dir=args.build_dir,
                out_dir=args.out_dir,
                cmake=args.cmake,
                top_n=args.top,
            )

        if args.command == "test-report":
            return run_test_report(
                manifest,
                build_dir=args.build_dir,
                out_dir=args.out_dir,
                from_junit=args.from_junit,
                provenance=args.provenance,
                reuse_justification=args.reuse_justification,
                allow_skipped_reason=args.allow_skipped_reason,
                cmake=args.cmake,
                ctest=args.ctest,
                cc=args.cc,
                cxx=args.cxx,
                build_type=args.build_type,
                extra_cmake_args=args.cmake_arg,
                ctest_regex=args.ctest_regex,
            )

        if args.command == "release-pack":
            return run_release_pack(
                manifest,
                out_dir=args.out_dir,
                version=args.release_version,
                prev_tag=args.prev_tag,
                tarball=args.tarball,
                opr_file=args.opr_file,
                fetch_gh_issues=args.fetch_gh_issues,
                svr_dir=args.svr_dir,
                embedded_dir=args.embedded_dir,
                resources_dir=args.resources_dir,
                coverage_dir=args.coverage_dir,
                misra_dir=args.misra_dir,
                trace_dir=args.trace_dir,
                target_svr_dir=args.target_svr_dir,
                coupling_dir=args.coupling_dir,
                do332_dir=args.do332_dir,
                scorecard_dir=args.scorecard_dir,
                require_clean_git=args.require_clean_git,
                require_git_commit=args.require_git_commit,
            )

        if args.command == "trace":
            return run_trace_check(
                manifest,
                out_dir=args.out_dir,
                svr_dir=args.svr_dir,
            )

        if args.command == "target-test":
            return run_target_test(
                manifest,
                build_dir=args.build_dir,
                out_dir=args.out_dir,
                cmake=args.cmake,
            )

        if args.command == "coupling":
            return run_coupling_analysis(
                manifest,
                config=args.config,
                build_dir=args.build_dir,
                out_dir=args.out_dir,
                coverage_dir=args.coverage_dir,
                cmake=args.cmake,
                cc=args.cc,
                cxx=args.cxx,
            )

        if args.command == "do332":
            return run_do332_check(
                manifest,
                build_dir=args.build_dir,
                out_dir=args.out_dir,
                coverage_dir=args.coverage_dir,
                cmake=args.cmake,
            )

        if args.command == "scorecard":
            return run_scorecard(
                manifest,
                dal=args.dal,
                out_dir=args.out_dir,
                coverage_dir=args.coverage_dir,
                misra_dir=args.misra_dir,
                trace_dir=args.trace_dir,
                svr_dir=args.svr_dir,
                target_svr_dir=args.target_svr_dir,
                embedded_dir=args.embedded_dir,
                resources_dir=args.resources_dir,
                coupling_dir=args.coupling_dir,
                do332_dir=args.do332_dir,
                qdp_dir=args.qdp_dir,
                fail_on_missing=args.fail_on_missing,
                require_git_commit=args.require_git_commit,
            )

        if args.command == "publish-badges":
            is_default = None
            if args.is_default_branch == "true":
                is_default = True
            elif args.is_default_branch == "false":
                is_default = False
            return run_publish_badges(
                manifest,
                service_url=args.service_url,
                out_path=args.out,
                dry_run=args.dry_run,
                coverage_dirs=args.coverage_dir,
                misra_dir=args.misra_dir,
                embedded_dir=args.embedded_dir,
                resources_dir=args.resources_dir,
                target_svr_dir=args.target_svr_dir,
                trace_dir=args.trace_dir,
                coupling_dir=args.coupling_dir,
                do332_dir=args.do332_dir,
                scorecard_dir=args.scorecard_dir,
                gate_status=args.gate_status,
                overall_status=args.overall_status,
                repository=args.repository,
                is_default_branch=is_default,
                require_git_commit=args.require_git_commit,
                skip_unsupported_ref=args.skip_unsupported_ref,
            )

    except (ManifestError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0
