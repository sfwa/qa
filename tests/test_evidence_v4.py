"""Consumers must agree on identity, measurements and the expected matrix."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sfwa_qa.badges import build_badge_payload
from sfwa_qa.coverage import run_coverage
from sfwa_qa.evidence import (State, VerificationPlan, coverage_counts, evaluate, git_head,
                              matrix_gaps, read_report, stamp)
from sfwa_qa.manifest import ManifestError, load_manifest
from sfwa_qa.matrix import merge_matrix
from sfwa_qa.scorecard import run_scorecard


MANIFEST = """schema_version = 1
[project]
name = "test/library"
languages = ["c11"]
sources = ["src/*.c"]
[misra]
enabled = false
[coverage]
min_mcdc = 50
[[coverage.configs]]
name = "default"
[[coverage.configs]]
name = "alt"
[host_tests]
enabled = false
"""


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / ".sfwa-qa.toml"
        self.path.write_text(MANIFEST)
        (self.root / "src").mkdir()
        self.source = self.root / "src/library.c"
        self.source.write_text("int answer(void) { return 42; }\n")
        for args in (["init", "-q"], ["add", "."], ["-c", "user.name=Tester",
                     "-c", "user.email=test@example.org", "commit", "-qm", "source"]):
            subprocess.run(["git", *args], check=True, cwd=self.root)
        self.head = git_head(self.root)
        self.manifest = load_manifest(self.path)
        self.inputs = self.root / "inputs"
        self.merged = self.root / "merged"

    def cell(self, platform, name, covered=2):
        path = self.inputs / f"matrix-coverage-{platform}--{name}" / "coverage_result.json"
        path.parent.mkdir(exist_ok=True, parents=True)
        totals = {metric: {"count": 2, "covered": covered, "missed": 2-covered}
                  for metric in ("lines", "regions", "branches", "mcdc")}
        doc = {
            "schema_version": 2, "status": "PASS", "git_commit": self.head, "git_dirty": False,
            "project": "test/library", "configs": {name: {"totals": totals}}, "primary_config": name,
            "toolchain": "clang", "mode": "strict", "thresholds": {"mcdc": 50}, "mcdc_enabled": True,
            "counting_rules_version": 3, "counting_rules": "per-instantiation-v3",
            "export_sha256": {name: "0"*64},
        }
        with patch.dict(os.environ, SFWA_QA_PLATFORM=platform):
            stamp(self.manifest, "coverage", doc)
        path.write_text(json.dumps(doc))
        return path

    def merge(self, platforms='["arm","host"]', configs='["default","alt"]'):
        return merge_matrix(self.manifest, self.inputs, self.merged, platforms, configs, "[]")

    def verify(self, doc):
        return evaluate("coverage", doc, manifest=self.manifest, head=self.head, strict=True)

    def test_plan_matches_enabled_sections_and_rejects_bad_manifest_values(self):
        plan = VerificationPlan.from_manifest(self.manifest)
        self.assertEqual(plan.enabled, {"coverage", "scorecard"})
        self.assertEqual(plan.coverage_configs, ("default", "alt"))
        self.assertEqual(plan.host_entries, ())
        for original, replacement in (
            ("[misra]", "[msira]"), ("enabled = false", 'enabled = "false"'),
            ("min_mcdc = 50", "min_mcdc = nan"), ("min_mcdc = 50", "min_mcdc = true"),
            ("min_mcdc = 50", "min_mc_dc = 50"), ('name = "alt"', 'name = "default"'),
            ('name = "alt"', 'name = "x--y"'), ("schema_version = 1", "schema_version = true"),
        ):
            self.path.write_text(MANIFEST.replace(original, replacement))
            with self.subTest(value=replacement), self.assertRaises(ManifestError):
                load_manifest(self.path)

    def test_unknown_absent_or_inconsistent_measurements_never_pass(self):
        self.assertEqual(self.verify(None).state, State.INCOMPLETE)
        self.assertEqual(self.verify([]).state, State.ERROR)
        doc = read_report(self.cell("host", "default"))
        self.assertTrue(self.verify(doc).passed)
        for status in ("FAIL", "INCOMPLETE", "ERROR", "SKIPPED", "NOT_APPLICABLE", None, [], "OTHER"):
            updated = stamp(self.manifest, "coverage", dict(doc, status=status))
            with self.subTest(status=status):
                self.assertFalse(self.verify(updated).passed)
        for covered in (-1, 1, 3, True, "2"):
            doc["configs"]["default"]["totals"]["mcdc"]["covered"] = covered
            self.assertFalse(self.verify(stamp(self.manifest, "coverage", doc)).passed)

    def test_dirty_missing_revision_short_head_and_modified_inputs(self):
        doc = read_report(self.cell("host", "default"))
        for change in ({"git_dirty": True}, {"git_dirty": None}, {"git_commit": None}, {"project": "other"}):
            with self.subTest(change=change):
                self.assertFalse(self.verify(stamp(self.manifest, "coverage", dict(doc, **change))).passed)
        self.assertFalse(evaluate("coverage", doc, head=self.head[:7], strict=True).passed)
        self.path.write_text(MANIFEST + "\n")
        self.assertIn("manifest mismatch", str(self.verify(doc).reasons))
        self.path.write_text(MANIFEST)
        self.source.write_text("int answer(void) { return 43; }\n")
        self.assertIn("inventory mismatch", str(self.verify(doc).reasons))

    def prequal_inputs(self):
        self.path.write_text(MANIFEST + (
            '[prequal]\nspec_files = ["spec/**", "src/data/*.h"]\ntest_files = ["vectors/**"]\n'
        ))
        self.manifest = load_manifest(self.path)
        header = self.root / "src/data/model.h"
        vectors = self.root / "vectors/cases/nominal.bin"
        for path in (header, vectors):
            path.parent.mkdir(parents=True)
            path.write_bytes(b"original")
        return header, vectors

    def test_prequal_globs_bind_contents_additions_and_removals(self):
        files = self.prequal_inputs()
        doc = read_report(self.cell("host", "default"))
        self.assertEqual(set(doc["evidence"]["inputs"]), {
            "src/library.c", "src/data/model.h", "vectors/cases/nominal.bin",
        })
        for path in files:
            with self.subTest(path=path):
                path.write_bytes(b"modified")
                self.assertIn("inventory mismatch", str(self.verify(doc).reasons))
                path.unlink()
                self.assertIn("inventory mismatch", str(self.verify(doc).reasons))
                path.write_bytes(b"original")
                added = path.with_name("additional" + path.suffix)
                added.write_bytes(b"new")
                self.assertIn("inventory mismatch", str(self.verify(doc).reasons))
                added.unlink()
                self.assertTrue(self.verify(doc).passed)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("gcc-14", "gcov-14", "cmake", "ctest")),
                         "needs GCC 14 and CMake")
    def test_gitless_replay_rejects_changed_prequal_inputs(self):
        # Neither input is compiled. The declaration alone must bind the export.
        files = self.prequal_inputs()
        self.source.write_text("int main(void) { return 0; }\n")
        (self.root / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.18)\nproject(example LANGUAGES C)\n"
            "enable_testing()\nadd_executable(example src/library.c)\nadd_test(NAME run COMMAND example)\n"
        )
        subprocess.run(["git", "add", "."], check=True, cwd=self.root)
        subprocess.run(["git", "-c", "user.name=Tester", "-c", "user.email=test@example.org",
                        "commit", "-qm", "prequal inputs"], check=True, cwd=self.root)
        build = self.root / "build"
        export = build / "coverage"
        self.assertEqual(run_coverage(self.manifest, toolchain="gcc", config_names=["default"],
                                      build_dir=build, no_html=True), 0)
        with patch.dict(os.environ, PATH=""):
            self.assertEqual(run_coverage(self.manifest, from_dir=export), 0)
            for path in files:
                with self.subTest(path=path):
                    path.write_bytes(b"modified")
                    with self.assertRaisesRegex(RuntimeError, "input inventory"):
                        run_coverage(self.manifest, from_dir=export)
                    path.write_bytes(b"original")
            self.assertEqual(run_coverage(self.manifest, from_dir=export), 0)

    def test_matrix_uses_all_platforms_and_configurations(self):
        for name in ("alt", "default"):
            self.cell("arm", name)
            self.cell("host", name, covered=1 if name == "default" else 2)
        self.assertEqual(self.merge(), 0)
        cov = self.merged / "coverage"
        doc = read_report(cov / "coverage_result.json")
        self.assertEqual(matrix_gaps(self.manifest, doc), [])
        self.assertEqual(coverage_counts(doc, "mcdc"), (7, 8))
        self.assertTrue(all((cov / row["path"]).is_file() for row in doc["matrix"]))
        payload = build_badge_payload(self.manifest, coverage_dirs=[cov, self.inputs], require_git_commit=True)
        self.assertEqual(payload["gates"]["coverage"]["configs_total"], 4)
        self.assertEqual(payload["gates"]["coverage"]["mcdc_percent"], 87.5)
        # Project limits may pass with misses. The Level A objective still requires 100%.
        out = self.root / "score"
        self.assertEqual(run_scorecard(self.manifest, coverage_dir=cov, out_dir=out, require_git_commit=True), 0)
        score = read_report(out / "scorecard_dal_A.json")
        row = next(o for o in score["objectives"] if o["id"] == "A-7.5")
        self.assertEqual(row["status"], "MISSING")
        self.assertIn("7/8", row["evidence"])

    def test_matrix_rejects_an_export_with_stale_compilation_inputs(self):
        path = self.cell("host", "default")
        self.cell("host", "alt")
        export = {
            "status": "PASS", "git_commit": self.head, "git_dirty": False,
            "project": self.manifest.project.name, "config": "default",
            "compile_commands_sha256": "a" * 64, "built_commands": {"0": "b" * 64},
            "compilation_inputs": {"missing.h": "c" * 64}, "build_inputs": {},
            "files_sha256": {"coverage.json": "d" * 64},
        }
        with patch.dict(os.environ, SFWA_QA_PLATFORM="host"):
            stamp(self.manifest, "coverage-export", export)
            path.with_name("metadata.json").write_text(json.dumps(export))
            report = read_report(path)
            report["export_sha256"]["default"] = export["evidence"]["sha256"]
            path.write_text(json.dumps(stamp(self.manifest, "coverage", report)))
        with self.assertRaisesRegex(RuntimeError, "missing or changed compilation input 'missing.h'"):
            self.merge(platforms='["host"]')
        self.assertFalse((self.merged / "coverage").exists())

    def test_matrix_rejects_missing_relabelled_duplicate_and_unplanned_cells(self):
        self.cell("host", "default")
        with self.assertRaisesRegex(RuntimeError, "missing"):
            self.merge()
        with self.assertRaises(ManifestError):
            self.merge(configs='["default"]')
        with self.assertRaises(ManifestError):
            self.merge(platforms='["host","host"]')
        self.cell("host", "alt")
        wrong = self.cell("host", "other")
        with self.assertRaisesRegex(RuntimeError, "unexpected"):
            self.merge(platforms='["host"]')
        wrong.parent.rename(self.inputs / "matrix-coverage-arm--default")
        self.cell("arm", "alt")
        with self.assertRaisesRegex(RuntimeError, "Platform mismatch"):
            self.merge()
        self.assertFalse((self.merged / "coverage").exists())

    def test_tampered_report_is_rejected_consistently(self):
        path = self.cell("host", "default")
        self.cell("host", "alt")
        doc = read_report(path)
        doc["mcdc_enabled"] = False
        path.write_text(json.dumps(doc))
        self.assertIn("checksum", str(self.verify(doc).reasons))
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            self.merge(platforms='["host"]')
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            build_badge_payload(self.manifest, coverage_dirs=[path.parent], require_git_commit=True)
        self.assertEqual(run_scorecard(self.manifest, coverage_dir=path.parent, require_git_commit=True), 1)

    def test_status_only_overrides_cannot_create_green_badges(self):
        with self.assertRaises(ManifestError):
            build_badge_payload(self.manifest, gate_status_overrides={"coverage": "pass"})
        with self.assertRaises(RuntimeError):
            build_badge_payload(self.manifest, coverage_dirs=[self.root])
        result = build_badge_payload(self.manifest, gate_status_overrides={"coverage": "skip"})
        self.assertEqual(result["overall_status"], "partial")

    def test_same_platform_conflicting_reports_rejected_in_both_orders(self):
        first = self.cell("host", "default")
        self.inputs = self.root / "repeat"
        other = self.cell("host", "default", covered=1)
        for paths in ([first, other], [other, first]):
            with self.assertRaisesRegex(RuntimeError, "Conflicting"):
                build_badge_payload(self.manifest, coverage_dirs=paths, require_git_commit=True)

    def test_strict_badge_rejects_incomplete_config_set(self):
        self.cell("host", "default")
        with self.assertRaisesRegex(RuntimeError, "every planned configuration"):
            build_badge_payload(self.manifest, coverage_dirs=[self.inputs], require_git_commit=True)

    def test_strict_evidence_rejects_missing_measurements_and_inconsistent_summaries(self):
        for kind, fields in (
            ("target_test", {"mode": "qemu_cortex_m", "target_exit_code": 0}),
            ("trace", {"requirements": [{"id": "A"}], "summary": {"total_requirements": 1}}),
            ("do332", {"object_inspection": {}}),
            ("resources", {"sections_total": {"ram": 1}, "stack_summary": {"function_count": 1}}),
            ("svr", {"summary": {"overall_status": "PASS", "passed": 1, "failed": 0, "errors": 0,
                                 "skipped": 1, "total": 1}, "test_cases": [{"name": "one", "status": "passed"}]}),
        ):
            with self.subTest(kind=kind):
                doc = dict(schema_version=2, project=self.manifest.project.name, status="PASS",
                           git_commit=self.head, git_dirty=False, **fields)
                stamp(self.manifest, kind, doc)
                verdict = evaluate(kind, doc, manifest=self.manifest, head=self.head, strict=True)
                self.assertEqual(verdict.state, State.INCOMPLETE)
                self.assertFalse(verdict.diagnostic_only)
