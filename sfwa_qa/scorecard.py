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
from .coverage import commits_match, get_git_commit
from .manifest import Manifest, ManifestError
from .trace import TraceLink, _build_passed_svr_index, _link_matches_passed_svr


def _load_json_if_exists(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _verify_provenance(
    head_commit: str | None,
    artifacts: dict[str, dict[str, Any] | None],
    *,
    require_git_commit: bool = False,
) -> list[str]:
    """Verify every loaded evidence artifact matches current HEAD, is not dirty, and agrees on revision (N17)."""
    violations: list[str] = []
    observed_commits: dict[str, str] = {}
    missing_commits: list[str] = []

    if require_git_commit and head_commit is None:
        violations.append(
            "Repository git HEAD commit could not be determined (--require-git-commit / CI provenance check)."
        )

    for label, doc in artifacts.items():
        if doc is None:
            continue
        if label == "svr.json" and doc.get("provenance_mode") == "imported_reused_with_justification":
            continue
        if doc.get("git_dirty") is True:
            violations.append(
                f"Dirty working-tree evidence rejected: {label} was generated with git_dirty=true "
                "(commit tracked changes and re-run verification)."
            )
        ev_commit = doc.get("git_commit")
        if head_commit is not None:
            if not commits_match(head_commit, ev_commit):
                violations.append(
                    f"Evidence provenance mismatch: {label} recorded git_commit={ev_commit!r}, expected HEAD={head_commit!r}"
                )
        elif require_git_commit and not (isinstance(ev_commit, str) and ev_commit.strip()):
            violations.append(
                f"Evidence provenance missing: {label} recorded no git_commit (required by --require-git-commit)."
            )
        if isinstance(ev_commit, str) and ev_commit.strip():
            observed_commits[label] = ev_commit.strip()
        elif "git_commit" in doc:
            missing_commits.append(label)

    if head_commit is None and observed_commits:
        if missing_commits:
            violations.append(
                f"Cross-artifact provenance gap: {missing_commits} lacked git_commit while "
                f"{sorted(observed_commits)} recorded revisions."
            )
        if len(observed_commits) >= 2:
            items = list(observed_commits.items())
            ref_label, ref_commit = items[0]
            for other_label, other_commit in items[1:]:
                if not commits_match(ref_commit, other_commit):
                    violations.append(
                        f"Cross-artifact revision mismatch: {ref_label} ({ref_commit}) vs {other_label} ({other_commit})"
                    )
    return violations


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
        if req.get("svr_verified") is True:
            verified += 1
            continue
        if req.get("svr_verified") is False:
            continue
        # Evaluate RTM test links directly against passed SVR test cases.
        vlinks = req.get("verifies") or []
        matched = False
        for v in vlinks:
            lk = TraceLink(
                file=str(v.get("file", "")),
                line=int(v.get("line", 0)),
                req_id=str(req.get("id", "")),
                kind="verifies",
                test_types=tuple(v.get("test_types") or ()),
                test_case=v.get("test_case"),
            )
            if _link_matches_passed_svr(lk, svr_index):
                matched = True
                break
        if matched:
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
        has_res = resources is not None and not resources.get("budget_violations")
        has_tgt = target_svr is not None and target_svr.get("status") == "PASS"
        if has_res or has_tgt:
            ev = " + ".join(p for p, ok in (("`resources.json`", has_res), ("`target_svr.json`", has_tgt)) if ok)
            return "PARTIAL", f"Upstream `{manifest.embedded.name}` cross-compile verified ({ev}); final flight link owned by integrator"
        return "MISSING", "Run `sfwa-qa resources` and/or `sfwa-qa target-test` to attach live embedded build evidence"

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
            if tracked > 0 and traced == tracked:
                return "PREQUALIFIED", f"`rtm.json`: {traced}/{tracked} source/header file(s) traced, 0 violations"
            return "MISSING", f"`rtm.json` reports {traced}/{tracked} traced sources (zero denominator or incomplete)"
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
        has_res = resources is not None and not resources.get("budget_violations")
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
        has_tgt = target_svr is not None and target_svr.get("status") == "PASS"
        if key == "target_test":
            if has_tgt:
                hwm_part = (
                    f", stack HWM={target_svr['stack_hwm_bytes']} B"
                    if target_svr.get("stack_hwm_bytes") is not None
                    else ""
                )
                return (
                    "PARTIAL",
                    f"QEMU `{target_svr['cpu']}` PASS (`DIV_0_TRP={target_svr.get('trap_div_zero', True)}`, "
                    f"`UNALIGN_TRP={target_svr['trap_unaligned']}`{hwm_part}); flight HW run owned by integrator",
                )
            return "MISSING", "Run `sfwa-qa target-test` and pass `--target-svr-dir`"
        if has_tgt and has_svr:
            hwm_part = (
                f", stack HWM={target_svr['stack_hwm_bytes']} B"
                if target_svr.get("stack_hwm_bytes") is not None
                else ""
            )
            return (
                "PARTIAL",
                f"Host SVR PASS ({svr['summary']['passed']}/{svr['summary']['total']}) + "
                f"QEMU `{target_svr['cpu']}` PASS ({hwm_part.lstrip(', ') or 'ok'}); flight HW run by integrator",
            )
        if has_svr:
            return (
                "PARTIAL",
                f"Host SVR PASS ({svr['summary']['passed']}/{svr['summary']['total']}); add `sfwa-qa target-test` + flight HW run",
            )
        return "MISSING", "Run `sfwa-qa test-report` and `sfwa-qa target-test`"

    if key in ("robustness_tests_hlr", "robustness_tests_llr"):
        target_level = "HLR" if key == "robustness_tests_hlr" else "LLR"
        svr_ok = svr is None or (
            svr.get("summary", {}).get("overall_status") == "PASS"
            and int(svr.get("summary", {}).get("passed", 0)) > 0
        )
        if rtm is not None and rtm["summary"]["violation_count"] == 0 and svr_ok:
            rob = sum(
                1
                for r in rtm["requirements"]
                if r.get("level") == target_level
                and any("robustness" in v["test_types"] for v in r["verifies"])
            )
            if rob > 0:
                return (
                    "PARTIAL",
                    f"{rob} {target_level}(s) linked to `[robustness]` tests in `rtm.json`; target HW execution by integrator",
                )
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
        pcfg = cov_res.get("configs", {}).get(cov_res.get("primary_config", "default"), {})
        m = pcfg.get("totals", {}).get(metric, {})
        cnt = int(m.get("count", 0))
        missed = int(m.get("missed", 0))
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
                f"Live host {tc_disp} {metric} = 100.00% ({m['covered']}/{cnt}, 0 missed{deact_note}); "
                "target execution + DO-330 TQL-5 or manual review by integrator",
            )
        raw_pct = min(99.9999, 100.0 * int(m.get("covered", 0)) / cnt)
        return "MISSING", f"Live host {tc_disp} {metric} = {m.get('covered', 0)}/{cnt} ({raw_pct:.4f}%, missed={missed})"

    if key == "coupling":
        if coupling is not None and not coupling.get("violations"):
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
        if sci is not None:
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
        if opr is not None:
            return (
                "PARTIAL",
                f"QDP `OPR.json` snapshot captured ({opr.get('open_count', 0)} open problem report(s)); "
                "formal CCB/airworthiness disposition owned by integrator",
            )
        return "MISSING", "Run `sfwa-qa release-pack` and pass `--qdp-dir` to attach `OPR.json`"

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
    resources_dir: Path | None = None,
    coupling_dir: Path | None = None,
    do332_dir: Path | None = None,
    qdp_dir: Path | None = None,
    fail_on_missing: bool = False,
    require_git_commit: bool = False,
) -> int:
    eff_dal = (dal or manifest.scorecard.default_dal).upper()
    if eff_dal not in ("A", "B", "C", "D"):
        raise ManifestError(f"Invalid DAL {eff_dal!r} (expected A, B, C, or D)")

    catalog_path = CONFIGS_DIR / "do178c-objectives.toml"
    catalog = tomllib.loads(catalog_path.read_text(encoding="utf-8"))
    objectives = catalog.get("objective", [])

    head_commit = get_git_commit(manifest.root)
    cov_res = _load_json_if_exists((coverage_dir / "coverage_result.json") if coverage_dir else None)
    misra_res = _load_json_if_exists((misra_dir / "misra.json") if misra_dir else None)
    rtm = _load_json_if_exists((trace_dir / "rtm.json") if trace_dir else None)
    svr = _load_json_if_exists((svr_dir / "svr.json") if svr_dir else None)
    target_svr = _load_json_if_exists((target_svr_dir / "target_svr.json") if target_svr_dir else None)
    resources = _load_json_if_exists((resources_dir / "resources.json") if resources_dir else None)
    coupling = _load_json_if_exists((coupling_dir / "coupling.json") if coupling_dir else None)
    do332 = _load_json_if_exists((do332_dir / "do332.json") if do332_dir else None)
    sci = _load_json_if_exists((qdp_dir / "SCI.json") if qdp_dir else None)
    opr = _load_json_if_exists((qdp_dir / "OPR.json") if qdp_dir else None)

    provenance_violations = _verify_provenance(
        head_commit,
        {
            "coverage_result.json": cov_res,
            "misra.json": misra_res,
            "rtm.json": rtm,
            "svr.json": svr,
            "target_svr.json": target_svr,
            "resources.json": resources,
            "coupling.json": coupling,
            "do332.json": do332,
            "SCI.json": sci,
            "OPR.json": opr if (opr is not None and "git_commit" in opr) else None,
        },
        require_git_commit=require_git_commit,
    )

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
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "applicable_count": applicable,
        "independence_count": indep_count,
        "counts": dict(counts),
        "provenance_violations": provenance_violations,
        "objectives": rows,
    }

    odir = (out_dir or (manifest.root / "build-scorecard")).resolve()
    odir.mkdir(parents=True, exist_ok=True)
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

    if fail_on_missing and counts["MISSING"] > 0:
        print(f"ERROR: {counts['MISSING']} pre-qualifiable DO-178C DAL {eff_dal} objective(s) are MISSING.", file=sys.stderr)
        return 1
    return 0
