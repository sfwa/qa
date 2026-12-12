"""Regression tests for imported JUnit, matrix evidence, and required test types."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sfwa_qa.cli import main
from sfwa_qa.evidence import evaluate, file_digest, git_head, read_report
from sfwa_qa.host_tests import merge_svrs, run_host_tests
from sfwa_qa.manifest import load_manifest
from sfwa_qa.test_report import run_test_report
from sfwa_qa.trace import _build_passed_svr_index, requirement_svr_verified, run_trace_check


class TraceV4Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest_path = self.root / ".sfwa-qa.toml"
        self.manifest_path.write_text(
            'schema_version = 1\n[project]\nname = "test/host"\nlanguages = ["c11"]\n'
            'sources = ["lib.c"]\n[trace]\nenabled = true\nspecs = ["requirements.toml"]\n'
            'test_files = ["test.c"]\nrequire_robustness_tests = true\n'
        )
        (self.root / "lib.c").write_text("// @implements R1\nint f(void) { return 1; }\n")
        (self.root / "requirements.toml").write_text(
            'schema_version = 1\n[[requirement]]\nid = "R1"\ntitle = "Bound"\nlevel = "HLR"\n'
            'text = "Must stay bounded"\ntest_types = ["normal", "robustness"]\n'
        )
        (self.root / "test.c").write_text(
            "// @verifies R1 [normal] (nominal)\n// @verifies R1 [robustness] (bounds)\n"
            "int main(void) {\n#ifdef SIMULATE_SKIP\nreturn 77;\n#else\nreturn 0;\n#endif\n}\n"
        )
        (self.root / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.18)\nproject(host LANGUAGES C)\nenable_testing()\n"
            "add_executable(test_host test.c lib.c)\n"
            "if(SIMULATE_SKIP)\n target_compile_definitions(test_host PRIVATE SIMULATE_SKIP)\nendif()\n"
            "add_test(NAME nominal COMMAND test_host)\nadd_test(NAME bounds COMMAND test_host)\n"
            "set_tests_properties(nominal bounds PROPERTIES SKIP_RETURN_CODE 77)\n"
        )
        self.manifest = load_manifest(self.manifest_path)

    def _commit(self):
        for args in (["init", "-q"], ["add", "-A"],
                     ["-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "baseline"]):
            subprocess.run(["git", *args], cwd=self.root, check=True)

    def _matrix(self, *, skip=False):
        with self.manifest_path.open("a") as stream:
            stream.write(
                '[[host_tests.matrix]]\nname = "debug"\ncompiler = "gcc"\nbuild_type = "Debug"\n'
                'ctest_regex = "^nominal$"\nbuild_targets = ["test_host"]\n'
                '[[host_tests.matrix]]\nname = "release"\ncompiler = "gcc"\nbuild_type = "Release"\n'
                'ctest_regex = "^bounds$"\n'
            )
            if skip:
                stream.write('cmake_args = ["-DSIMULATE_SKIP=ON"]\n')
        self.manifest = load_manifest(self.manifest_path)
        self._commit()

    def test_import_rejects_non_objects_incomplete_and_dirty_provenance(self):
        self._commit()
        junit = self.root / "test.xml"
        junit.write_text('<testsuite><testcase name="nominal"/></testsuite>')
        sidecar = junit.with_suffix(".provenance.json")
        dest = self.root / "out"
        base = dict(schema_version=1, project="test/host", git_commit=git_head(self.root), git_dirty=False,
                    junit_sha256=file_digest(junit), timestamp_utc="2024-01-01T00:00:00Z",
                    compiler="gcc", host_platform="example", build_type="Debug", cmake_args=[], test_binaries=[])
        for invalid in (None, [], "not an object", {}, {**base, "project": "elsewhere"},
                        {**base, "git_dirty": True}, {**base, "junit_sha256": "0" * 64},
                        {**base, "test_binaries": [None]}, {**base, "git_commit": "no"}, {**base, "test_rc": 8}):
            with self.subTest(invalid=invalid):
                sidecar.write_text(json.dumps(invalid))
                self.assertEqual(run_test_report(self.manifest, from_junit=junit, out_dir=dest,
                                                reuse_justification="Historical run"), 1)
                result = read_report(dest / "svr.json")
                self.assertEqual(result["provenance_mode"], "imported_unverified")
                self.assertIsNone(result["git_commit"])
                self.assertIsNone(result["evidence"]["revision"])
                self.assertTrue(result["provenance_errors"])
        sidecar.write_text(json.dumps(base))
        self.assertEqual(run_test_report(self.manifest, from_junit=junit, out_dir=dest), 0)
        result = read_report(dest / "svr.json")
        self.assertEqual(result["provenance_mode"], "imported_verified")
        self.assertEqual(result["host_platform"], "example")
        self.assertEqual(result["timestamp_utc"], base["timestamp_utc"])

    def test_required_types_need_passing_links_and_correct_svr(self):
        svr_path = self.root / "svr.json"
        dest = self.root / "trace"
        self.assertEqual(run_trace_check(self.manifest, out_dir=dest), 0)
        unlinked = read_report(dest / "rtm.json")
        self.assertEqual(unlinked["requirements"][0]["passed_test_types"], [])
        self.assertEqual(unlinked["tracked_sources"], ["lib.c"])
        cases = [{"name": "nominal", "status": "passed"}]
        doc = {"summary": {"overall_status": "PASS", "passed": 1}, "test_cases": cases}
        svr_path.write_text(json.dumps(doc))
        self.assertEqual(run_trace_check(self.manifest, svr_dir=svr_path, out_dir=dest), 1)
        rtm = read_report(dest / "rtm.json")
        self.assertFalse(rtm["requirements"][0]["svr_verified"])
        self.assertEqual(rtm["requirements"][0]["passed_test_types"], ["normal"])
        self.assertIn("robustness", str(rtm["violations"]))
        cases.append({"name": "bounds", "status": "passed"})
        doc["summary"]["passed"] = 2
        svr_path.write_text(json.dumps(doc))
        self.assertEqual(run_trace_check(self.manifest, svr_dir=svr_path, out_dir=dest), 0)
        rtm = read_report(dest / "rtm.json")
        self.assertTrue(evaluate("trace", rtm, manifest=self.manifest).passed)
        self.assertEqual(rtm["svr_sha256"], file_digest(svr_path))
        row = rtm["requirements"][0]
        self.assertTrue(row["svr_verified"])
        self.assertEqual(row["passed_test_types"], ["normal", "robustness"])
        cases[1]["status"] = "skipped"
        self.assertFalse(requirement_svr_verified(row, _build_passed_svr_index(doc)))
        row["required_test_types"] = ["normal"]
        self.assertTrue(requirement_svr_verified(row, _build_passed_svr_index(doc)))

    def test_tracked_sources_preserve_untraced_paths_and_exclude_uncompiled_links(self):
        # A supplemental specification can be explicitly linked without being a tracked source.
        with (self.root / "requirements.toml").open("a") as f:
            f.write('implements = ["supplement.md"]\n')
        (self.root / "supplement.md").write_text("Design notes")
        (self.root / "untraced.c").write_text("int untraced(void) { return 0; }")
        self.manifest_path.write_text(self.manifest_path.read_text().replace('["lib.c"]', '["untraced.c", "lib.c"]'))
        self.assertEqual(run_trace_check(load_manifest(self.manifest_path)), 1)
        rtm = read_report(self.root / "build-trace/rtm.json")
        self.assertEqual(rtm["tracked_sources"], ["lib.c", "untraced.c"])
        self.assertIn("supplement.md", rtm["backward_sources"])
        self.assertEqual(rtm["backward_sources"]["untraced.c"], [])

    @unittest.skipUnless(shutil.which("cmake") and shutil.which("gcc"), "host tools unavailable")
    def test_runner_failure_cannot_reuse_previous_host_results(self):
        self._matrix()
        dest = self.root / "results"
        args = ["--manifest", str(self.manifest_path), "host-tests", "--out-dir", str(dest)]
        self.assertEqual(main(args), 0)
        self.assertEqual(run_trace_check(self.manifest, svr_dir=dest), 0)
        self.assertEqual(main([*args, "--ctest", "missing-runner-for-regression-test"]), 1)
        self.assertFalse((dest / "svr.json").exists())
        self.assertEqual(list((dest / "entries").rglob("svr.json")), [])
        self.assertEqual(list((dest / "entries").rglob("junit.xml")), [])
        self.assertEqual(run_trace_check(self.manifest, svr_dir=dest), 1)
        rtm = read_report(self.root / "build-trace/rtm.json")
        self.assertEqual(rtm["requirements"][0]["passed_test_types"], [])
        self.assertIsNone(rtm["svr_sha256"])

    @unittest.skipUnless(shutil.which("cmake") and shutil.which("gcc"), "host tools unavailable")
    def test_all_skipped_entry_fails_the_matrix(self):
        self._matrix(skip=True)
        dest = self.root / "results"
        self.assertEqual(main(["--manifest", str(self.manifest_path), "host-tests", "--out-dir", str(dest)]), 1)
        report = read_report(dest / "svr.json")
        self.assertEqual(report["summary"]["overall_status"], "FAIL")
        self.assertEqual(report["summary"]["skipped"], 1)
        self.assertEqual(report["matrix"][0]["summary"]["overall_status"], "PASS")
        self.assertEqual(report["matrix"][1]["summary"]["overall_status"], "FAIL")
        self.assertEqual(run_trace_check(self.manifest, svr_dir=dest), 1)
        rtm = read_report(self.root / "build-trace/rtm.json")
        self.assertEqual(rtm["requirements"][0]["passed_test_types"], [])

    @unittest.skipUnless(shutil.which("cmake") and shutil.which("gcc"), "host tools unavailable")
    def test_platform_merge_validates_complete_matrix_and_copies_results(self):
        self._matrix()
        paths = [self.root / "alpha", self.root / "beta"]
        for dest in paths:
            with patch.dict(os.environ, SFWA_QA_PLATFORM=dest.name):
                self.assertEqual(run_host_tests(self.manifest, out_dir=dest), 0)
        out = self.root / "all"
        self.assertEqual(merge_svrs(self.manifest, paths, out), 0)
        report = read_report(out / "svr.json")
        self.assertTrue(evaluate("svr", report, manifest=self.manifest, head=git_head(self.root), strict=True).passed)
        self.assertEqual(report["summary"]["passed"], 4)
        self.assertEqual([c["name"] for c in report["test_cases"]], ["nominal", "bounds"] * 2)
        self.assertEqual({r["platform"] for r in report["matrix"]}, {"alpha", "beta"})
        for row in report["matrix"]:
            path = out / row["path"]
            self.assertEqual(file_digest(path), row["sha256"])
            child = read_report(path)
            self.assertNotIn("g++", child["compiler"])
            self.assertEqual(file_digest(path.parent / "junit.xml"), child["junit_sha256"])
            self.assertEqual(file_digest(path.parent / "junit.provenance.json"), child["provenance_sha256"])
        self.assertEqual(run_trace_check(self.manifest, svr_dir=out), 0)
        with self.assertRaisesRegex(RuntimeError, "Duplicate"):
            merge_svrs(self.manifest, [paths[0], paths[0]], self.root / "duplicate")
        (paths[1] / "entries/0001/junit.xml").write_text("<testsuite/>")
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            merge_svrs(self.manifest, paths, self.root / "changed")
        with self.assertRaisesRegex(RuntimeError, "Unknown"):
            run_host_tests(self.manifest, only_names=["debug", "unknown"])

    @unittest.skipUnless(shutil.which("cmake") and shutil.which("gcc"), "host tools unavailable")
    def test_default_host_run_and_import_roundtrip(self):
        self._commit()
        dest = self.root / "default"
        self.assertEqual(run_host_tests(self.manifest, out_dir=dest), 0)
        self.assertEqual(merge_svrs(self.manifest, [dest], self.root / "merged"), 0)
        imported = self.root / "import"
        self.assertEqual(run_test_report(self.manifest, from_junit=dest / "junit.xml", out_dir=imported), 0)
        doc = read_report(imported / "svr.json")
        self.assertEqual(file_digest(imported / "junit.xml"), file_digest(dest / "junit.xml"))
        self.assertEqual(file_digest(imported / "junit.provenance.json"), file_digest(dest / "junit.provenance.json"))
        self.assertTrue(evaluate("svr", doc, manifest=self.manifest, head=git_head(self.root), strict=True).passed)
