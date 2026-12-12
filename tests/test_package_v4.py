"""Release packaging must preserve prior outputs and the evidence they describe."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sfwa_qa.evidence import file_digest, git_head, read_report, stamp
from sfwa_qa.manifest import load_manifest
from sfwa_qa.package_verify import verify_directory
from sfwa_qa.release_pack import _build_opr_snapshot, run_release_pack, verify_package
from sfwa_qa.scorecard import run_scorecard


class PackageTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        fixture = Path(__file__).parent / "fixtures" / "ci_sample"
        shutil.copytree(fixture, self.project)
        for args in (["init", "-q"], ["add", "."],
                     ["-c", "user.name=Tester", "-c", "user.email=test@example.org", "commit", "-qm", "fixture"]):
            subprocess.run(["git", *args], cwd=self.project, check=True)
        self.manifest = load_manifest(self.project / ".sfwa-qa.toml")
        self.head = git_head(self.project)
        self.out = self.root / "qdp"
        self.tarball = self.root / "qdp.tar.gz"
        self.enterContext(patch("sfwa_qa.release_pack.probe_tool_version", return_value="fixture"))

    def pack(self, **kwargs) -> None:
        self.assertEqual(run_release_pack(self.manifest, out_dir=self.out, require_clean_git=True,
                                          require_git_commit=True, **kwargs), 0)

    def report(self, path: Path, kind: str, **fields) -> dict:
        doc = {"schema_version": 1 if kind == "embedded" else 2,
               "project": self.manifest.project.name, "git_commit": self.head,
               "git_dirty": False, "status": "PASS", **fields}
        stamp(self.manifest, kind, doc)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return doc

    def test_strict_inputs_and_inventory(self) -> None:
        (self.project / "unrelated.log").write_text("normal build output")
        self.pack()
        sci = read_report(self.out / "SCI.json")
        self.assertEqual(sci["git_commit"], self.head)
        self.assertIn("tests/test_calc.c", [i["path"] for i in sci["items"]["tests"]])
        self.assertIn("spec/reqs/core.toml", [i["path"] for i in sci["items"]["specifications"]])
        (self.project / "src" / "local.c").write_text("int missing(void) { return 1; }")
        with self.assertRaisesRegex(RuntimeError, "Untracked"):
            self.pack()
        self.assertEqual(verify_package(self.out), 0)

    def test_supplied_evidence_must_exist_and_be_valid(self) -> None:
        coverage = self.root / "coverage"
        with self.assertRaises(RuntimeError):
            self.pack(coverage_dir=coverage)
        coverage.mkdir()
        with self.assertRaises(RuntimeError):
            self.pack(coverage_dir=coverage)
        for invalid in ("{", "[]", '{"status":"PASS"}', '{"status":"FAIL"}'):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                (coverage / "coverage_result.json").write_text(invalid)
                self.pack(coverage_dir=coverage)
        self.assertFalse(self.out.exists())

    def test_embedded_checksum_and_preservation(self) -> None:
        path = self.root / "symbols" / "embedded.json"
        doc = self.report(path, "embedded", artifacts_checked=["sample.a"], profiles=["zero-heap"])
        self.pack(embedded_dir=path.parent, tarball=self.tarball)
        previous = file_digest(self.tarball)
        doc["profiles"] = []
        path.write_text(json.dumps(doc))
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            self.pack(embedded_dir=path.parent, tarball=self.tarball)
        self.assertEqual(file_digest(self.tarball), previous)
        self.assertEqual(verify_package(self.out), 0)
        self.assertIn("zero-heap", read_report(self.out / "evidence/embedded/embedded.json")["profiles"])

    def test_archive_failure_preserves_previous_outputs(self) -> None:
        self.pack(tarball=self.tarball)
        previous = file_digest(self.tarball), file_digest(self.out / "SCI.json")
        with patch.object(Path, "replace", side_effect=OSError("archive publish failed")):
            with self.assertRaisesRegex(OSError, "archive publish failed"):
                self.pack(tarball=self.tarball, version="different")
        self.assertEqual((file_digest(self.tarball), file_digest(self.out / "SCI.json")), previous)
        self.assertEqual(verify_package(self.out), 0)

    def test_reproducible_archives_and_truncation(self) -> None:
        second = self.root / "different.tar.gz"
        with patch.dict(os.environ, SOURCE_DATE_EPOCH="1700000000"):
            self.pack(tarball=self.tarball)
            self.pack(tarball=second)
        self.assertEqual(read_report(self.out / "SCI.json")["generated_utc"], "2023-11-14T22:13:20Z")
        self.assertEqual(file_digest(self.tarball), file_digest(second))
        self.assertEqual(verify_package(self.tarball), 0)
        second.write_bytes(second.read_bytes()[:-6])
        with self.assertRaises(RuntimeError):
            verify_package(second)

    def test_closed_file_set_and_preservation_of_extra_files(self) -> None:
        self.pack()
        extra = self.out / "my-notes.txt"
        extra.write_text("keep")
        with self.assertRaisesRegex(RuntimeError, "unexpected"):
            self.pack()
        self.assertEqual(extra.read_text(), "keep")
        extra.unlink()
        (self.out / "VDD.md").write_text("changed")
        with self.assertRaisesRegex(RuntimeError, "changed"):
            verify_package(self.out)
        (self.out / "VDD.md").unlink()
        with self.assertRaisesRegex(RuntimeError, "missing"):
            verify_package(self.out)

    def test_issue_snapshot_offline_and_filtered(self) -> None:
        self.pack()
        offline = read_report(self.out / "OPR.json")
        self.assertIsNone(offline["open_count"])
        self.assertEqual(offline["status"], "INCOMPLETE")
        self.assertIn("Unknown", (self.out / "OPR.md").read_text())
        issues = self.root / "issues.json"
        issues.write_text(json.dumps([
            {"id": 1, "state": "CLOSED", "labels": ["bug"]},
            {"id": 2, "state": "open", "labels": [{"name": "bug"}]},
            {"id": 3, "state": "OPEN", "pull_request": {}},
        ]))
        self.pack(opr_file=issues)
        opr = read_report(self.out / "OPR.json")
        self.assertEqual(opr["open_count"], 1)
        self.assertEqual(opr["safety_relevant_count"], 1)
        self.assertEqual(opr["issues"][0]["id"], 2)
        issues.write_text("{}")
        with self.assertRaises(RuntimeError):
            self.pack(opr_file=issues)

    def test_issue_snapshot_reads_all_pages(self) -> None:
        pages = [[{"id": i, "state": "open"} for i in range(200)], [{"id": 201, "labels": ["critical"]}]]
        with patch("shutil.which", return_value="gh"), patch("subprocess.run") as call:
            call.return_value = subprocess.CompletedProcess([], 0, stdout=json.dumps(pages))
            result = _build_opr_snapshot(self.manifest, opr_file=None, fetch_gh_issues=True, generated_utc="2026")
        self.assertIn("--paginate", call.call_args.args[0])
        self.assertEqual(result["open_count"], 201)
        self.assertEqual(result["safety_relevant_count"], 1)

    def test_svr_trace_and_matrix_digests(self) -> None:
        svr = self.root / "host"
        leaf = svr / "entries/0000"
        leaf.mkdir(parents=True)
        xml = leaf / "junit.xml"
        xml.write_text("<testsuite><testcase name='calc'/></testsuite>")
        sidecar = leaf / "junit.provenance.json"
        sidecar.write_text(json.dumps({"junit_sha256": file_digest(xml)}))
        summary = {"overall_status": "PASS", "total": 1, "passed": 1, "skipped": 0, "errors": 0, "failed": 0}
        cases = [{"status": "passed", "name": "calc"}]
        matrix = []
        for i, name in enumerate(("gcc-debug", "clang-release")):
            member = svr / f"entries/{i:04d}"
            member.mkdir(exist_ok=True)
            if i:
                shutil.copyfile(xml, member / xml.name)
                shutil.copyfile(sidecar, member / sidecar.name)
            doc = self.report(member / "svr.json", "svr", matrix_name=name, test_cases=cases, summary=summary,
                              junit_sha256=file_digest(xml), provenance_sha256=file_digest(sidecar))
            matrix.append({"name": name, "platform": doc["evidence"]["platform"], "summary": summary,
                           "path": f"entries/{i:04d}/svr.json", "sha256": file_digest(member / "svr.json")})
        self.report(svr / "svr.json", "svr", matrix=matrix, summary=dict(summary, passed=2, total=2), test_cases=cases*2)
        trace = self.root / "trace"
        def link(sha: str) -> None:
            self.report(trace / "rtm.json", "trace", requirements=[{"id": "REQ-1", "level": "HLR", "verification": ["test"], "status": "OK"}],
                        summary={"total_requirements": 1, "hlr_count": 1, "llr_count": 0, "violation_count": 0},
                        svr_sha256=sha)
        link("0" * 64)
        with self.assertRaisesRegex(RuntimeError, "RTM/SVR"):
            self.pack(svr_dir=svr, trace_dir=trace)
        link(file_digest(svr / "svr.json"))
        self.pack(svr_dir=svr, trace_dir=trace)
        self.assertEqual(verify_package(self.out), 0)
        self.assertTrue((self.out / "evidence/svr/entries/0000/junit.xml").is_file())
        xml.write_text("different")
        with self.assertRaisesRegex(RuntimeError, "JUnit"):
            self.pack(svr_dir=svr)
        (leaf / "svr.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "matrix"):
            self.pack(svr_dir=svr)

    def test_strict_verification_does_not_trust_exploratory_pack(self) -> None:
        directory = self.root / "symbols"
        directory.mkdir()
        unbound = {"status": "PASS", "git_commit": self.head, "artifacts_checked": ["sample.a"]}
        (directory / "embedded.json").write_text(json.dumps(unbound))
        self.assertEqual(run_release_pack(self.manifest, out_dir=self.out, embedded_dir=directory), 0)
        self.assertEqual(verify_package(self.out), 0)
        with self.assertRaisesRegex(RuntimeError, "evidence record"):
            verify_directory(self.out, self.manifest, strict=True)

    def test_scorecard_binds_sci_and_issue_snapshot(self) -> None:
        issues = self.root / "issues.json"
        issues.write_text("[]")
        self.pack(opr_file=issues)
        sc = self.root / "scorecard"
        self.assertEqual(run_scorecard(self.manifest, qdp_dir=self.out, out_dir=sc, require_git_commit=True), 0)
        self.pack(opr_file=issues, scorecard_dir=sc)
        with self.assertRaisesRegex(RuntimeError, "changed sci"):
            self.pack(opr_file=issues, scorecard_dir=sc, version="different")
        issues.write_text('[{"id": 42, "state": "open"}]')
        with self.assertRaisesRegex(RuntimeError, "changed opr"):
            self.pack(opr_file=issues, scorecard_dir=sc)
        self.assertEqual(verify_package(self.out), 0)

    def test_exploratory_scorecard_binds_exact_reports(self) -> None:
        embedded = self.root / "embedded"
        path = embedded / "embedded.json"
        self.report(path, "embedded", artifacts_checked=["sample.a"], profiles=["zero-heap"])
        sc = self.root / "sc"
        self.assertEqual(run_scorecard(self.manifest, embedded_dir=embedded, out_dir=sc,
                                       require_git_commit=True), 0)
        self.assertEqual(read_report(sc / "scorecard_dal_A.json")["status"], "INCOMPLETE")
        self.pack(embedded_dir=embedded, scorecard_dir=sc)
        self.assertEqual(verify_package(self.out), 0)
        self.report(path, "embedded", artifacts_checked=["different.a"], profiles=["zero-heap"])
        with self.assertRaisesRegex(RuntimeError, "changed embedded"):
            self.pack(embedded_dir=embedded, scorecard_dir=sc)

    def test_coverage_export_and_coupling_binding(self) -> None:
        cov = self.root / "cov"
        cov.mkdir()
        raw = cov / "coverage.json"
        raw.write_text('{"data":[]}')
        meta = self.report(cov / "metadata.json", "coverage-export", config="default",
                           compile_commands_sha256="a" * 64, built_commands={"0": "b" * 64},
                           compilation_inputs={}, build_inputs={},
                           files_sha256={"coverage.json": file_digest(raw)})
        export = meta["evidence"]["sha256"]
        counts = {"count": 1, "covered": 1, "missed": 0}
        totals = {k: counts for k in ("regions", "lines", "branches", "mcdc")}
        self.report(cov / "coverage_result.json", "coverage", toolchain="clang", counting_rules_version=3,
                    export_sha256={"default": export}, configs={"default": {"totals": totals}})
        self.pack(coverage_dir=cov)
        self.assertEqual(verify_package(self.out), 0)
        cp = self.root / "coupling"
        self.report(cp / "coupling.json", "coupling", config="default", coverage_export_sha256="wrong",
                    summary={"control_edge_count": 1, "mutable_global_count": 0})
        with self.assertRaisesRegex(RuntimeError, "Coupling/coverage"):
            self.pack(coverage_dir=cov, coupling_dir=cp)
        raw.unlink()
        with self.assertRaisesRegex(RuntimeError, "Coverage file digest"):
            self.pack(coverage_dir=cov)
        raw.write_text("changed")
        with self.assertRaisesRegex(RuntimeError, "Coverage file digest"):
            self.pack(coverage_dir=cov)
