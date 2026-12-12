"""DO-178C Annex A Pre-Qualification Compliance Scorecard generator (all 71 objectives, RTEMS 6.1 §4 model)."""

from __future__ import annotations

import json
import sys
import tomllib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import CONFIGS_DIR
from .evidence import (
    State,
    VerificationPlan,
    coupling_matches,
    coverage_counts,
    evaluate,
    file_digest,
    git_head,
    is_git_dirty,
    matrix_gaps,
    read_report,
    stamp,
)
from .package_verify import verify_directory
from .manifest import Manifest, ManifestError
from .trace import _build_passed_svr_index, requirement_svr_verified


def _rtm_level_svr_verified(rtm: dict[str, Any], svr: dict[str, Any], level: str) -> tuple[int, int]:
    """Return (verified_count, required_count) for requirements of `level` ('HLR' or 'LLR') against `svr`."""
    svr_index = _build_passed_svr_index(svr)
    required = 0
    verified = 0
    for req in rtm.get("requirements") or []:
        if req.get("level") != level:
            continue
        if "test" not in (req.get("verification") or []):
            continue
        required += 1
        if requirement_svr_verified(req, svr_index):
            verified += 1
    return verified, required


def _misra_analyzers_completed(misra_res: dict[str, Any]) -> bool:
    analyzers = misra_res.get("analyzers")
    if not isinstance(analyzers, dict):
        return False
    enabled_any = False
    for info in analyzers.values():
        if isinstance(info, dict) and info.get("enabled"):
            enabled_any = True
            if not info.get("completed"):
                return False
    return enabled_any


def _evaluate_objective(
    obj: dict[str, Any],
    *,
    dal: str,
    manifest: Manifest,
    head_commit: str | None,
    cov_res: dict[str, Any] | None,
    misra_res: dict[str, Any] | None,
    rtm: dict[str, Any] | None,
    svr: dict[str, Any] | None,
    target_svr: dict[str, Any] | None,
    embedded: dict[str, Any] | None,
    resources: dict[str, Any] | None,
    coupling: dict[str, Any] | None,
    do332: dict[str, Any] | None,
    sci: dict[str, Any] | None,
    opr: dict[str, Any] | None,
) -> tuple[str, str]:
    """Return (status, evidence_detail) evaluated strictly from live run evidence."""
    if dal not in obj["dals"]:
        return "N/A", f"Not required at DAL {dal}"

    key = obj["evidence_key"]
    ownership = obj["ownership"]

    if ownership == "integrator" or key in ("integrator_only", "object_code_verification"):
        if key == "object_code_verification":
            return (
                "INTEGRATOR_OWNED",
                "Level A source-to-object-code verification is owned by the certification applicant (DO-178C §6.4.4.2.b)",
            )
        if key == "safety_manual" and manifest.prequal.safety_manual and (manifest.root / manifest.prequal.safety_manual).is_file():
            return "INTEGRATOR_OWNED", f"Upstream input provided: `{manifest.prequal.safety_manual}`"
        return "INTEGRATOR_OWNED", "Must be completed by aircraft/system certification applicant"

    if key == "sci_and_toolchain":
        if sci is not None:
            return "PARTIAL", "QDP `SCI.json` + pinned toolchain versions recorded; applicant completes DO-330 assessment"
        return "MISSING", "Run `sfwa-qa release-pack` and pass `--qdp-dir` to attach `SCI.json` toolchain inventory"

    if key == "coding_standards":
        if not manifest.misra.enabled:
            return "MISSING", "Enable `[misra]` in `.sfwa-qa.toml`"
        if misra_res is None:
            return "MISSING", "Run `sfwa-qa misra` and pass `--misra-dir` to attach live `misra.json`"
        if misra_res.get("status") != "PASS" or not _misra_analyzers_completed(misra_res):
            return "MISSING", "Live `misra.json` failed or analyzer did not complete"
        return (
            "PARTIAL",
            f"Live `misra.json` PASS (`c={misra_res.get('c_standard')}`, `cpp={misra_res.get('cpp_standard')}`); "
            "requirements & design standards owned by applicant",
        )

    if key == "source_baseline":
        if sci is not None and len(sci.get("items", {}).get("sources") or []) > 0:
            return "PREQUALIFIED", f"Git-controlled sources + SHA-256 `SCI.json` ({len(sci['items']['sources'])} files)"
        return "MISSING", "Run `sfwa-qa release-pack` and pass `--qdp-dir` to index sources in `SCI.json`"

    if key == "architecture_and_safety_manual":
        if manifest.prequal.safety_manual and (manifest.root / manifest.prequal.safety_manual).is_file():
            return "PARTIAL", f"Component boundary documented in `{manifest.prequal.safety_manual}`; system architecture owned by integrator"
        return "MISSING", "Add AC 20-148 `safety_manual.md` under `[prequal]`"

    if key == "embedded_build":
        if not manifest.embedded.enabled:
            return "MISSING", "Enable `[embedded]` in `.sfwa-qa.toml`"
        if embedded and embedded.get("status") == "PASS":
            return "PARTIAL", f"Upstream `{manifest.embedded.name}` build and configured symbol checks passed. Final link belongs to the integrator"
        if not manifest.embedded.forbidden_profiles and not manifest.embedded.extra_forbidden_symbols and resources:
            return "PARTIAL", "Embedded build measured by `resources.json`. Final link belongs to the integrator"
        return "MISSING", "Run `sfwa-qa embedded` and supply `--embedded-dir` for the configured symbol checks"

    if key in ("requirements_hlr", "requirements_hlr_verifiable"):
        if rtm is not None and rtm["summary"]["violation_count"] == 0 and rtm["summary"]["hlr_count"] > 0:
            return (
                "PARTIAL",
                f"{rtm['summary']['hlr_count']} component HLR items verified in `rtm.json` (0 violations); "
                "system allocation & independent review owned by integrator",
            )
        return "MISSING", "Run `sfwa-qa trace` with HLR specs under `spec/reqs/*.toml` and pass `--trace-dir`"

    if key in ("requirements_llr", "requirements_llr_verifiable"):
        if rtm is not None and rtm["summary"]["violation_count"] == 0 and rtm["summary"]["llr_count"] > 0:
            return (
                "PARTIAL",
                f"{rtm['summary']['llr_count']} component LLR items verified in `rtm.json` (0 violations); "
                "independent review owned by integrator",
            )
        return "MISSING", "Run `sfwa-qa trace` with LLR specs under `spec/reqs/*.toml` and pass `--trace-dir`"

    if key == "traceability_llr_hlr":
        if rtm is not None and rtm["summary"]["violation_count"] == 0 and rtm["summary"]["llr_count"] > 0:
            return (
                "PARTIAL",
                f"`rtm.json`: all {rtm['summary']['llr_count']} LLR(s) trace to HLR parents (0 violations); "
                "independent review owned by integrator",
            )
        return "MISSING", "Run `sfwa-qa trace` and ensure every LLR traces to an HLR parent (DO-178C A-4.6)"

    if key == "traceability_source":
        if rtm is not None and rtm["summary"]["violation_count"] == 0:
            s = rtm["summary"]
            tracked = int(s.get("tracked_source_files", s.get("compiled_source_files", 0)))
            traced = int(s.get("traced_source_files", 0))
            llrs = {r["id"] for r in rtm.get("requirements", []) if r.get("level") == "LLR"}
            backward = rtm.get("backward_sources", {})
            linked = sum(bool(llrs.intersection(backward.get(path, []))) for path in rtm.get("tracked_sources", []))
            if tracked > 0 and traced == tracked and linked == tracked:
                return "PREQUALIFIED", f"`rtm.json`: {traced}/{tracked} source/header file(s) traced, 0 violations"
            return "MISSING", f"`rtm.json` reports {linked}/{tracked} sources linked to LLRs (zero denominator or incomplete)"
        return "MISSING", "Run `sfwa-qa trace` and resolve source traceability gaps"

    if key == "misra":
        if not manifest.misra.enabled:
            return "MISSING", "Enable `[misra]` in `.sfwa-qa.toml`"
        if misra_res is None:
            return "MISSING", "Run `sfwa-qa misra` and pass `--misra-dir` to attach live `misra.json`"
        if (
            misra_res.get("status") != "PASS"
            or not _misra_analyzers_completed(misra_res)
            or misra_res.get("mapped_sources_missing")
        ):
            return (
                "MISSING",
                f"Live `misra.json` FAILED (undeviated={misra_res.get('undeviated_count')}, "
                f"missing_sources={len(misra_res.get('mapped_sources_missing') or [])})",
            )
        if misra_res.get("source_coverage_complete") is not True:
            return "PARTIAL", "Analysis did not demonstrate complete source coverage. Check standards marked not checked and analyzer inventories"
        if misra_res.get("mode") != "strict":
            return (
                "PARTIAL",
                f"Live `misra.json` PASS in `ratchet` mode (undeviated={misra_res.get('undeviated_count')}); "
                "burn down to `strict` for full compliance",
            )
        analyzers_map = misra_res.get("analyzers") or {}
        ext_c = analyzers_map.get("external_c") or {}
        ext_cpp = analyzers_map.get("external_cpp") or {}

        # Policy (N7, N31): Open-source cppcheck (~131 rules, 0 directives) and clang-tidy-safety are
        # both capped at PARTIAL for DO-178C A-5.4. Setting a listed language's standard to `none`
        # also caps A-5.4 at PARTIAL ("not checked"). PREQUALIFIED requires verified external
        # SARIF/JSON checkers for EVERY listed language with recorded tool name and version.
        partial_reasons: list[str] = []
        verified_tools: list[str] = []
        if manifest.project.has_c:
            if manifest.misra.c_standard == "none" or misra_res.get("c_standard") == "none":
                partial_reasons.append("C is listed in project.languages but misra.c_standard = 'none' (not checked)")
            elif (
                misra_res.get("c_standard") == "external-c2012"
                and ext_c.get("sarif_parsed")
                and ext_c.get("tool_name")
                and ext_c.get("tool_version")
            ):
                verified_tools.append(f"C: {ext_c['tool_name']} {ext_c['tool_version']}")
            else:
                partial_reasons.append(
                    f"C uses `{misra_res.get('c_standard')}` (open-source cppcheck checks ~131 rules, 0 directives — "
                    "not full MISRA C:2012)"
                )
        if manifest.project.has_cpp:
            if manifest.misra.cpp_standard == "none" or misra_res.get("cpp_standard") == "none":
                partial_reasons.append("C++ is listed in project.languages but misra.cpp_standard = 'none' (not checked)")
            elif (
                misra_res.get("cpp_standard") == "external-cpp2023"
                and ext_cpp.get("sarif_parsed")
                and ext_cpp.get("tool_name")
                and ext_cpp.get("tool_version")
            ):
                verified_tools.append(f"C++: {ext_cpp['tool_name']} {ext_cpp['tool_version']}")
            else:
                partial_reasons.append(
                    f"C++ uses `{misra_res.get('cpp_standard')}` (not a certified MISRA C++:2023 checker — "
                    "see `configs/misra-cpp2023-coverage-matrix.md`)"
                )

        if partial_reasons or not verified_tools:
            reason_txt = "; ".join(partial_reasons) if partial_reasons else "no verified external MISRA checker recorded"
            return (
                "PARTIAL",
                f"Live `misra.json` PASS (`strict`, 0 undeviated); {reason_txt}",
            )
        return (
            "PREQUALIFIED",
            f"Live `misra.json` PASS (`strict`, 0 undeviated, {misra_res.get('deviated_count', 0)} audited deviation(s), "
            f"external SARIF/JSON verified: {', '.join(verified_tools)})",
        )

    if key == "resources_and_do332":
        parts: list[str] = []
        has_res = resources is not None and resources.get("measurement_verified") is True and not resources.get("budget_violations")
        has_d3 = do332 is not None and not do332.get("violations")
        if has_res:
            ss = resources["stack_summary"]
            cg = resources.get("callgraph_summary") or {}
            lb_note = ", LOWER BOUND — unresolved calls remain" if cg.get("is_lower_bound") else ""
            parts.append(
                f"`resources.json` (max frame {ss['max_function_stack_bytes']} B, "
                f"call-path {ss.get('max_call_path_stack_bytes', ss['max_function_stack_bytes'])} B{lb_note}, "
                f"{ss['dynamic_count']} dynamic, {ss.get('recursion_count', 0)} recursion)"
            )
        if has_d3:
            parts.append(
                f"`do332.json` ({len(do332['virtual_methods'])} virtuals, 0 RTTI/exc/init_array)"
            )
        need_d3 = manifest.do332.enabled
        if has_res and (has_d3 or not need_d3):
            return "PARTIAL", "; ".join(parts) + "; final WCET/numerical review by integrator"
        return "MISSING", "Run `sfwa-qa resources`" + (" and `sfwa-qa do332`" if need_d3 else "")

    if key in ("svr_and_target_test", "svr_and_target_test_llr", "target_test"):
        has_svr = (
            svr is not None
            and svr.get("summary", {}).get("overall_status") == "PASS"
            and int(svr.get("summary", {}).get("passed", 0)) > 0
        )
        has_tgt = (target_svr is not None and target_svr.get("status") == "PASS"
                   and target_svr.get("measurement_verified") is True)
        if has_tgt:
            runner = "QEMU" if target_svr["mode"] == "qemu_cortex_m" else "Custom runner"
            target_info = f"{runner} `{target_svr['cpu']}` PASS (stack HWM={target_svr['stack_hwm_bytes']} B)"
            if key == "target_test":
                return "PARTIAL", f"{target_info}. Flight hardware verification belongs to the integrator"
            if has_svr:
                return ("PARTIAL", f"Host SVR PASS ({svr['summary']['passed']}/{svr['summary']['total']}) + "
                        f"{target_info}. Flight hardware verification belongs to the integrator")
        if key == "target_test":
            return "MISSING", "Attach verified target measurements with `--target-svr-dir`"
        if has_svr:
            return (
                "PARTIAL",
                f"Host SVR PASS ({svr['summary']['passed']}/{svr['summary']['total']}); add `sfwa-qa target-test` + flight HW run",
            )
        return "MISSING", "Run `sfwa-qa test-report` and `sfwa-qa target-test`"

    if key in ("robustness_tests_hlr", "robustness_tests_llr"):
        target_level = "HLR" if key == "robustness_tests_hlr" else "LLR"
        if rtm and svr and svr["summary"]["overall_status"] == "PASS" and not rtm["summary"]["violation_count"]:
            index = _build_passed_svr_index(svr)
            relevant = [r for r in rtm["requirements"] if r["level"] == target_level and "test" in r["verification"]]
            passed = sum(requirement_svr_verified(dict(r, required_test_types=["robustness"]), index)
                         for r in relevant)
            if passed and passed == len(relevant):
                return "PARTIAL", f"{passed} {target_level} requirements linked to passed robustness tests"
        return "MISSING", f"Tag {target_level} robustness tests with `@verifies REQ-... [robustness]` and run `sfwa-qa trace`"

    if key == "svr_results":
        if (
            svr is not None
            and svr.get("summary", {}).get("overall_status") == "PASS"
            and int(svr.get("summary", {}).get("passed", 0)) > 0
        ):
            s = svr["summary"]
            return (
                "PARTIAL",
                f"Host `svr.json` PASS ({s['passed']}/{s['total']} passed, {s['skipped']} skipped, "
                f"provenance=`{svr.get('provenance_mode', 'executed')}`); independent review by integrator",
            )
        return "MISSING", "Run `sfwa-qa test-report` and pass `--svr-dir`"

    if key in ("req_test_coverage_hlr", "req_test_coverage_llr"):
        target_level = "HLR" if key == "req_test_coverage_hlr" else "LLR"
        if (
            rtm is not None
            and rtm["summary"]["violation_count"] == 0
            and svr is not None
            and svr.get("summary", {}).get("overall_status") == "PASS"
        ):
            verified, required = _rtm_level_svr_verified(rtm, svr, target_level)
            if required > 0 and verified == required:
                return (
                    "PARTIAL",
                    f"{verified}/{required} {target_level}(s) traced to passing test cases in `svr.json` + `rtm.json`; "
                    "target HW execution & independent review by integrator",
                )
            if required > 0:
                return (
                    "MISSING",
                    f"Only {verified}/{required} {target_level}(s) matched passing test executions in `svr.json`",
                )
        return "MISSING", f"Run `sfwa-qa test-report` and `sfwa-qa trace --svr-dir ...` to link {target_level}s to passing tests"

    if key in ("coverage_mcdc", "coverage_branch", "coverage_region"):
        if cov_res is None:
            return "MISSING", "Run `sfwa-qa coverage` and pass `--coverage-dir` to attach live `coverage_result.json`"
        miss_src = {k: v for k, v in (cov_res.get("missing_sources") or {}).items() if v}
        uninst_t = {k: v for k, v in (cov_res.get("uninstantiated_templates") or {}).items() if v}
        if cov_res.get("status") != "PASS":
            reasons: list[str] = []
            if cov_res.get("threshold_failures"):
                reasons.append(f"threshold_failures={cov_res['threshold_failures']}")
            if miss_src:
                reasons.append(f"unmapped_sources={miss_src}")
            if uninst_t:
                short_ut = {
                    k: [
                        f"{u.get('file')}:{u.get('decl_line')} ({u.get('name')})" if isinstance(u, dict) else str(u)
                        for u in v
                    ]
                    for k, v in uninst_t.items()
                }
                reasons.append(f"uninstantiated_templates={short_ut}")
            if cov_res.get("baseline_ok") is False:
                reasons.append("baseline_regression=true")
            return "MISSING", f"Live `coverage_result.json` FAILED ({'; '.join(reasons) or 'status=FAIL'})"
        if miss_src or uninst_t:
            reasons_ok: list[str] = []
            if miss_src:
                reasons_ok.append(f"unmapped_sources={miss_src}")
            if uninst_t:
                reasons_ok.append(f"uninstantiated_templates={uninst_t}")
            return "MISSING", f"Live `coverage_result.json` reported incomplete coverage ({'; '.join(reasons_ok)})"
        if manifest.do332.enabled and (do332 is None or bool(do332.get("violations"))):
            return "MISSING", "Deactivated code audit (`sfwa-qa do332`) must pass for DO-178C §6.4.4.3.d coverage resolution"
        cov_tc = cov_res.get("toolchain", "clang")
        tc_disp = "GCC 14" if cov_tc == "gcc" else "Clang"
        metric = {"coverage_mcdc": "mcdc", "coverage_branch": "branches", "coverage_region": "regions"}[key]
        if metric == "regions" and cov_tc == "gcc":
            metric = "lines"
        gaps = matrix_gaps(manifest, cov_res)
        if gaps:
            return "MISSING", ", ".join(gaps)
        covered, cnt = coverage_counts(cov_res, metric)
        missed = cnt - covered
        if metric == "mcdc" and not cov_res.get("mcdc_enabled", True):
            return "MISSING", "MC/DC instrumentation was disabled in live `coverage_result.json`"
        if cnt == 0:
            if metric == "mcdc":
                return (
                    "PARTIAL",
                    f"Host {tc_disp} MC/DC: n/a (0 multi-condition decisions); target execution + DO-330 review by integrator",
                )
            return "MISSING", f"Live `coverage_result.json` has 0 instrumented {metric}"
        if missed == 0:
            deact_note = (
                f", deactivated-code clean ({len(do332['deactivated_registry'])} entries)"
                if do332 is not None and not do332.get("violations")
                else ""
            )
            return (
                "PARTIAL",
                f"Live host {tc_disp} {metric} = 100.00% ({covered}/{cnt}, 0 missed{deact_note}); "
                "target execution + DO-330 TQL-5 or manual review by integrator",
            )
        raw_pct = min(99.9999, 100.0 * covered / cnt)
        return "MISSING", f"Live host {tc_disp} {metric} = {covered}/{cnt} ({raw_pct:.4f}%, missed={missed})"

    if key == "coupling":
        if coupling is not None and not coupling.get("violations"):
            if matrix_gaps(manifest, coupling):
                return "MISSING", "Coupling evidence must cover all configurations"
            s = coupling["summary"]
            if s.get("dynamic_coverage_attached") and s["covered_control_edges"] == s["control_edge_count"]:
                return (
                    "PARTIAL",
                    f"`coupling.json`: {s['covered_control_edges']}/{s['control_edge_count']} cross-module calls covered at call sites, "
                    f"{s['mutable_global_count']} mutable globals, {s.get('data_coupling_pair_count', 0)} global data pairs; "
                    "system integration coupling by integrator",
                )
            return "MISSING", "`coupling.json` lacks dynamic call-site coverage (`--coverage-dir`)"
        return "MISSING", "Run `sfwa-qa coupling --coverage-dir ...` and pass `--coupling-dir`"

    if key == "sci_items":
        if sci and sci["items"].get("tests") and sci["items"].get("build_and_qa") and (
            not manifest.trace.enabled or sci["items"].get("specifications")
        ):
            return "PREQUALIFIED", f"QDP `SCI.json` ({len(sci['items']['sources'])} sources + specs/tests/build SHA-256 indexed)"
        return "MISSING", "Run `sfwa-qa release-pack` and pass `--qdp-dir` to attach `SCI.json`"

    if key == "release_pack":
        if sci is not None:
            return "PREQUALIFIED", f"QDP `SCI.json` ({len(sci['items']['sources'])} sources hashed) + `VDD.md` + `SHA256SUMS.txt`"
        return "MISSING", "Run `sfwa-qa release-pack` and pass `--qdp-dir` to attach baseline `SCI.json` & `SHA256SUMS.txt`"

    if key == "release_pack_archive":
        if sci is not None:
            return "PARTIAL", "Reproducible QDP `SCI.json` + `SHA256SUMS.txt` assembled; long-term archival owned by integrator"
        return "MISSING", "Run `sfwa-qa release-pack` and pass `--qdp-dir` to assemble verifiable QDP archive"

    if key == "opr_snapshot":
        if opr and opr.get("source") != "offline-not-queried" and isinstance(opr.get("open_count"), int):
            return (
                "PARTIAL",
                f"QDP `OPR.json` snapshot captured ({opr.get('open_count', 0)} open problem report(s)); "
                "formal CCB/airworthiness disposition owned by integrator",
            )
        return "MISSING", "Supply an OPR export via `release-pack --opr-file` or query GitHub issues"

    return "MISSING", "No evidence mapped"


def _render_scorecard_markdown(sc: dict[str, Any]) -> str:
    c = sc["counts"]
    lines: list[str] = [
        f"# {sc['project']} — DO-178C Pre-Qualification Scorecard (DAL {sc['dal']})",
        "",
        "> **Pre-Qualification Notice (RTEMS 6.1 §4 / DO-178C §12.1 / DO-330):**",
        "> This scorecard covers all **71** DO-178C / ED-12C Annex A objectives (Tables A-1..A-10)",
        "> and maps live run-time verification evidence to each objective.",
        "> `PARTIAL` on technical objectives reflects the inherent boundary of pre-qualification:",
        "> host/QEMU tooling (`clang`/`llvm-cov`, `cppcheck`, `clang-tidy`, `sfwa-qa`) is not",
        "> DO-330 qualified, and final verification credit requires target-hardware execution,",
        "> qualified tooling (or independent output review), and applicant-owned plans/SQA/SOI.",
        "> Cross-check applicability and independence flags against your licensed RTCA DO-178C text.",
        "",
        "## Summary",
        "",
        f"- **Target DAL:** `DAL {sc['dal']}`",
        f"- **Git commit:** `{sc.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{sc['generated_utc']}`",
        f"- **Applicable objectives (of 71 total):** {sc['applicable_count']} "
        f"({sc['independence_count']} with independence) — "
        f"**PREQUALIFIED**: {c.get('PREQUALIFIED', 0)}, "
        f"**PARTIAL**: {c.get('PARTIAL', 0)}, "
        f"**INTEGRATOR_OWNED**: {c.get('INTEGRATOR_OWNED', 0)}, "
        f"**MISSING**: {c.get('MISSING', 0)}, "
        f"N/A: {c.get('N/A', 0)}",
        "",
    ]
    if sc.get("provenance_violations"):
        lines.append("## Provenance Violations (FAIL)")
        lines.append("")
        for pv in sc["provenance_violations"]:
            lines.append(f"- {pv}")
        lines.append("")

    lines.extend(
        [
            "## DO-178C Annex A Objective Matrix (All 71 Objectives)",
            "",
            "| ID | Area | Indep. | Status | Evidence / Remaining Action |",
            "| :--- | :--- | :---: | :---: | :--- |",
        ]
    )
    for row in sc["objectives"]:
        indep = "Yes" if row["independence_required"] else "No"
        ev = row["evidence"].replace("|", "\\|")
        lines.append(f"| `{row['id']}` | {row['area']} | {indep} | **{row['status']}** | {ev} |")
    lines.append("")
    return "\n".join(lines)


def run_scorecard(
    manifest: Manifest,
    *,
    dal: str | None = None,
    out_dir: Path | None = None,
    coverage_dir: Path | None = None,
    misra_dir: Path | None = None,
    trace_dir: Path | None = None,
    svr_dir: Path | None = None,
    target_svr_dir: Path | None = None,
    embedded_dir: Path | None = None,
    resources_dir: Path | None = None,
    coupling_dir: Path | None = None,
    do332_dir: Path | None = None,
    qdp_dir: Path | None = None,
    fail_on_missing: bool = False,
    require_git_commit: bool = False,
) -> int:
    plan = VerificationPlan.from_manifest(manifest)
    if "scorecard" not in plan.enabled:
        print("[SCORECARD] SKIPPED (disabled by manifest)")
        return 0
    eff_dal = (dal or manifest.scorecard.default_dal).upper()
    if eff_dal not in ("A", "B", "C", "D"):
        raise ManifestError(f"Invalid DAL {eff_dal!r} (expected A, B, C, or D)")

    catalog_path = CONFIGS_DIR / "do178c-objectives.toml"
    catalog = tomllib.loads(catalog_path.read_text(encoding="utf-8"))
    objectives = catalog.get("objective", [])

    head_commit = git_head(manifest.root)
    provenance_violations: list[str] = []
    if require_git_commit and is_git_dirty(manifest.root) is not False:
        provenance_violations.append("Strict scorecard requires a clean working tree")
    if require_git_commit and not head_commit:
        provenance_violations.append("No Git revision available for strict scorecard")
    if qdp_dir is not None:
        verify_directory(qdp_dir, manifest, strict=require_git_commit)
    gate_states = {}
    bindings = {}

    def load(kind: str, directory: Path | None, name: str) -> dict | None:
        if directory is None:
            return None
        path = directory / name
        doc = read_report(path)
        verdict = evaluate(kind, doc, manifest=manifest, head=head_commit, strict=require_git_commit)
        gate_states[kind] = verdict.state
        bindings[kind] = file_digest(path)
        if verdict.passed:
            if not doc.get("evidence"):
                gate_states[kind] = State.INCOMPLETE
                provenance_violations.append(f"{kind}: missing evidence record. Re-run this gate with v0.4")
                return None
            return doc
        if verdict.diagnostic_only:
            return None
        if verdict.state == State.FAIL and kind == "coverage":
            return dict(doc, status="FAIL")  # Keep diagnostics for failed coverage objectives.
        if verdict.state != State.FAIL:
            provenance_violations.extend(verdict.reasons)
        return None

    cov_res = load("coverage", coverage_dir, "coverage_result.json")
    misra_res = load("misra", misra_dir, "misra.json")
    rtm = load("trace", trace_dir, "rtm.json")
    svr = load("svr", svr_dir, "svr.json")
    target_svr = load("target_test", target_svr_dir, "target_svr.json")
    embedded = load("embedded", embedded_dir, "embedded.json")
    resources = load("resources", resources_dir, "resources.json")
    coupling = load("coupling", coupling_dir, "coupling.json")
    do332 = load("do332", do332_dir, "do332.json")
    sci = load("sci", qdp_dir, "SCI.json")
    opr = load("opr", qdp_dir, "OPR.json")
    if cov_res and cov_res.get("status") == "PASS":
        if do332 and do332.get("coverage_result_sha256") != bindings["coverage"]:
            provenance_violations.append("DO-332/coverage digest mismatch. Re-run do332 with --coverage-dir")
            do332 = None
        if coupling and coupling["summary"].get("dynamic_coverage_attached") and not coupling_matches(coupling, cov_res):
            provenance_violations.append("Coupling/coverage digest mismatch. Check the selected exports")
            coupling = None
    if rtm and svr and rtm.get("svr_sha256") != bindings["svr"]:
        provenance_violations.append("RTM/SVR digest mismatch. Re-run trace against the supplied SVR")
        rtm = None
    if require_git_commit and svr:
        gaps = matrix_gaps(manifest, svr, host=True)
        if gaps:
            provenance_violations.extend(gaps)
            svr = None

    for kind in sorted(plan.enabled - {"scorecard"}):
        gate_states.setdefault(kind, State.INCOMPLETE)
    rows: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    indep_count = 0
    for obj in objectives:
        status, detail = _evaluate_objective(
            obj,
            dal=eff_dal,
            manifest=manifest,
            head_commit=head_commit,
            cov_res=cov_res,
            misra_res=misra_res,
            rtm=rtm,
            svr=svr,
            target_svr=target_svr,
            embedded=embedded,
            resources=resources,
            coupling=coupling,
            do332=do332,
            sci=sci,
            opr=opr,
        )
        counts[status] += 1
        indep_req = eff_dal in obj.get("independent_dals", [])
        if status != "N/A" and indep_req:
            indep_count += 1
        rows.append(
            {
                "id": obj["id"],
                "table": obj["table"],
                "area": obj["area"],
                "title": obj["title"],
                "independence_required": indep_req,
                "ownership": obj["ownership"],
                "status": status,
                "evidence": detail,
                "note": obj.get("note", ""),
            }
        )

    applicable = sum(v for k, v in counts.items() if k != "N/A")
    sc: dict[str, Any] = {
        "schema_version": 2,
        "project": manifest.project.name,
        "standard": "DO-178C",
        "catalog_total_objectives": len(objectives),
        "dal": eff_dal,
        "git_commit": head_commit,
        "git_dirty": is_git_dirty(manifest.root),
        "status": ("FAIL" if provenance_violations or State.FAIL in gate_states.values()
                   else "INCOMPLETE" if counts["MISSING"] else "PASS"),
        "gate_states": gate_states,
        "report_sha256": bindings,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "applicable_count": applicable,
        "independence_count": indep_count,
        "counts": dict(counts),
        "provenance_violations": provenance_violations,
        "objectives": rows,
    }

    odir = (out_dir or (manifest.root / "build-scorecard")).resolve()
    odir.mkdir(parents=True, exist_ok=True)
    stamp(manifest, "scorecard", sc)
    stem = f"scorecard_dal_{eff_dal}"
    (odir / f"{stem}.json").write_text(json.dumps(sc, indent=2) + "\n", encoding="utf-8")
    (odir / f"{stem}.md").write_text(_render_scorecard_markdown(sc), encoding="utf-8")

    print(
        f"[SCORECARD] {manifest.project.name} (DO-178C DAL {eff_dal}, {applicable}/71 applicable, "
        f"{indep_count} independent): "
        f"PREQUALIFIED={counts['PREQUALIFIED']}, PARTIAL={counts['PARTIAL']}, "
        f"INTEGRATOR_OWNED={counts['INTEGRATOR_OWNED']}, MISSING={counts['MISSING']}, N/A={counts['N/A']}"
    )
    print(f"[SCORECARD] Wrote {odir / (stem + '.json')} and {odir / (stem + '.md')}")

    if provenance_violations:
        print("\nERROR: Evidence provenance mismatch detected:", file=sys.stderr)
        for pv in provenance_violations:
            print(f"  - {pv}", file=sys.stderr)
        return 1

    if fail_on_missing and (counts["MISSING"] > 0 or sc["status"] == "FAIL"):
        print(f"ERROR: {counts['MISSING']} pre-qualifiable DO-178C DAL {eff_dal} objective(s) are MISSING.", file=sys.stderr)
        return 1
    return 0
