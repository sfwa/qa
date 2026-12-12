"""Unit and integration tests for Marketplace metadata and status badge publishing."""

from __future__ import annotations

import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

QA_ROOT = Path(__file__).resolve().parent.parent
if str(QA_ROOT) not in sys.path:
    sys.path.insert(0, str(QA_ROOT))

from sfwa_qa.badges import (
    DEFAULT_BADGE_SERVICE_URL,
    build_badge_payload,
    render_badge_markdown,
)
from sfwa_qa.cli import main as cli_main
from sfwa_qa.manifest import load_manifest
from sfwa_qa.evidence import stamp


ALLOWED_MARKETPLACE_COLORS = {
    "white",
    "yellow",
    "blue",
    "green",
    "orange",
    "red",
    "purple",
    "gray-dark",
}


def _git_init_and_commit(root: Path, msg: str = "initial") -> tuple[str, str]:
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.email", "test@sfwa.local"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.name", "SFWA Test"], cwd=str(root), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(root), check=True)
    subprocess.run(["git", "commit", "-qm", msg], cwd=str(root), check=True)
    full_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(root), text=True).strip()
    short_sha = subprocess.check_output(
        ["git", "rev-parse", "--short", "HEAD"], cwd=str(root), text=True
    ).strip()
    return full_sha, short_sha


def _write_minimal_manifest(root: Path) -> Path:
    mpath = root / ".sfwa-qa.toml"
    mpath.write_text(
        'schema_version = 1\n'
        '[project]\n'
        'name = "sfwa/demo"\n'
        'languages = ["c++17"]\n'
        'sources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
        '[embedded]\nenabled = true\n'
        '[resources]\n'
        'enabled = true\n'
        'forbid_dynamic_stack = true\n'
        'forbid_recursion = true\n'
        'max_call_path_stack_bytes = 2048\n'
        '[trace]\n'
        'enabled = true\n'
        'specs = ["spec/reqs/*.toml"]\n'
        'test_files = ["tests/**/*.cpp"]\n'
        'require_robustness_tests = true\n'
        '[do332]\n'
        'enabled = true\n'
        'forbid_rtti = true\n'
        '[scorecard]\n'
        'default_dal = "A"\n',
        encoding="utf-8",
    )
    return mpath


def _write_json(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(next(parent / ".sfwa-qa.toml" for parent in path.parents
                                  if (parent / ".sfwa-qa.toml").is_file()))
    kind = {"coverage_result": "coverage", "target_svr": "target_test", "rtm": "trace",
            "scorecard_dal_A": "scorecard"}.get(path.stem, path.stem)
    data.update(project=manifest.project.name)
    if kind == "scorecard":
        catalog = tomllib.loads((QA_ROOT / "configs/do178c-objectives.toml").read_text())
        statuses = [state for state, count in data["counts"].items() for _ in range(count)]
        data.update(status="PASS", git_dirty=False,
                    objectives=[{"id": obj["id"], "status": state}
                                for obj, state in zip(catalog["objective"], statuses, strict=True)])
    elif kind == "coverage":
        data.update(toolchain="clang", counting_rules_version=3, export_sha256=dict.fromkeys(data["configs"], "a"*64))
    elif kind == "trace":
        data["svr_sha256"] = "b"*64
        data["summary"].update(hlr_count=len(data["requirements"]), llr_count=0, violation_count=0)
        for req in data["requirements"]:
            req.update(level="HLR", required_test_types=["normal", "robustness"], verification=["test"],
                       passed_test_types=["normal", "robustness"], svr_verified=True)
    elif kind == "resources":
        data["stack_summary"].update(function_count=1, max_function_stack_bytes=32)
    elif kind == "embedded":
        data["artifacts_checked"] = ["libdemo.a"]
    elif kind == "target_test":
        data.update(target_exit_code=0, measurement_verified=True)
    elif kind == "do332":
        data.update(virtual_methods=[], deactivated_registry=[])
    elif kind == "misra":
        data.update(source_coverage_complete=True, analyzers={"cppcheck": {"enabled": True, "completed": True}})
    stamp(manifest, kind, data)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _make_coverage_doc(
    commit: str,
    *,
    config_name: str = "default",
    mcdc_cov: int = 120,
    mcdc_tot: int = 120,
    status: str = "PASS",
    dirty: bool = False,
) -> dict:
    return {
        "schema_version": 2,
        "status": status,
        "git_commit": commit,
        "git_dirty": dirty,
        "mcdc_enabled": True,
        "baseline_ok": status == "PASS",
        "threshold_failures": [] if status == "PASS" else [f"[{config_name}] mcdc below 100%"],
        "configs": {
            config_name: {
                "totals": {
                    "regions": {"count": 500, "covered": 500, "missed": 0, "percent": 100.0},
                    "lines": {"count": 400, "covered": 400, "missed": 0, "percent": 100.0},
                    "branches": {"count": 200, "covered": 200, "missed": 0, "percent": 100.0},
                    "mcdc": {
                        "count": mcdc_tot,
                        "covered": mcdc_cov,
                        "missed": mcdc_tot - mcdc_cov,
                        "percent": 100.0 if mcdc_cov == mcdc_tot else 99.9,
                    },
                }
            }
        },
    }


class MarketplaceActionMetadataTests(unittest.TestCase):
    def test_action_yml_satisfies_github_marketplace_requirements(self) -> None:
        text = (QA_ROOT / "action.yml").read_text(encoding="utf-8")
        m_name = re.search(r"^name:\s*(.+)$", text, re.M)
        m_author = re.search(r"^author:\s*(.+)$", text, re.M)
        m_desc = re.search(r'^description:\s*"?([^"\n]+)"?$', text, re.M)
        m_icon = re.search(r"^  icon:\s*['\"]?([a-z0-9-]+)['\"]?$", text, re.M)
        m_color = re.search(r"^  color:\s*['\"]?([a-z0-9-]+)['\"]?$", text, re.M)

        self.assertIsNotNone(m_name, "action.yml missing name")
        self.assertIsNotNone(m_author, "action.yml missing author")
        self.assertIsNotNone(m_desc, "action.yml missing description")
        self.assertIsNotNone(m_icon, "action.yml missing branding.icon")
        self.assertIsNotNone(m_color, "action.yml missing branding.color")

        desc = m_desc.group(1).strip()
        self.assertGreater(len(desc), 10)
        self.assertLessEqual(
            len(desc),
            125,
            f"GitHub Marketplace requires action.yml description <= 125 chars (got {len(desc)})",
        )
        self.assertNotIn("MISRA", desc.upper(), "Marketplace description should avoid MISRA trademark")
        self.assertEqual(m_icon.group(1), "shield")
        self.assertIn(m_color.group(1), ALLOWED_MARKETPLACE_COLORS)
        self.assertEqual(m_color.group(1), "orange")
        self.assertIn("publish-badges", text)

    def test_workflows_isolate_oidc_permissions_and_upload_badge_artifacts(self) -> None:
        wf_dir = QA_ROOT / ".github" / "workflows"
        emb = (wf_dir / "embedded-qa.yml").read_text(encoding="utf-8")
        pub = (wf_dir / "publish-badges.yml").read_text(encoding="utf-8")

        # embedded-qa.yml must stay least-privilege (no id-token: write) so existing callers don't break
        self.assertNotIn("id-token: write", emb)
        self.assertIn("matrix-coverage-${{ matrix.platform.label }}--${{ matrix.config }}", emb)
        self.assertIn("prequal-embedded", emb)

        # publish-badges.yml owns OIDC publishing with pinned actions and strict provenance flags
        self.assertIn("id-token: write", pub)
        self.assertIn("contents: read", pub)
        self.assertIn("persist-credentials: false", pub)
        self.assertIn("--require-git-commit", pub)
        self.assertIn("--skip-unsupported-ref", pub)
        self.assertIn("build-qdp/evidence/trace/rtm.json", pub)
        self.assertIn("build-qdp/evidence/scorecard/scorecard_dal_*.json", pub)
        self.assertIn(DEFAULT_BADGE_SERVICE_URL, pub)
        # Ensure checkout and download-artifact use 40-char pinned SHAs
        for line in pub.splitlines():
            if "uses: actions/" in line:
                self.assertRegex(line, r"@[0-9a-f]{40}\b", f"Unpinned GitHub Action: {line}")
            if "description:" in line:
                self.assertNotIn("${{", line, f"Actions expression not allowed in description: {line}")


class BadgePayloadAssemblyTests(unittest.TestCase):
    def test_builds_full_schema_v1_payload_across_all_gates_and_multi_config_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mpath = _write_minimal_manifest(root)
            with mpath.open("a", encoding="utf-8") as stream:
                stream.write('[[coverage.configs]]\nname = "default"\n[[coverage.configs]]\nname = "no-exceptions"\n')
            full_sha, short_sha = _git_init_and_commit(root)
            manifest = load_manifest(mpath)

            ev = root / "evidence"
            # Multi-config coverage (plus duplicate config 'default' to verify deduplication)
            _write_json(
                ev / "cov" / "badge-coverage-default" / "coverage_result.json",
                _make_coverage_doc(short_sha, config_name="default", mcdc_cov=100, mcdc_tot=100),
            )
            _write_json(
                ev / "cov" / "badge-coverage-no-exceptions" / "coverage_result.json",
                _make_coverage_doc(short_sha, config_name="no-exceptions", mcdc_cov=80, mcdc_tot=80),
            )
            _write_json(
                ev / "cov-dup" / "coverage_result.json",
                _make_coverage_doc(short_sha, config_name="default", mcdc_cov=100, mcdc_tot=100),
            )
            _write_json(
                ev / "misra" / "misra.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "mode": "strict",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "undeviated_count": 0,
                    "deviated_count": 2,
                    "stale_deviations": [],
                    "deviations_applied": [
                        {"id": "DEV-1", "hits": 1},
                        {"id": "DEV-2", "hits": 3},
                    ],
                },
            )
            _write_json(
                ev / "embedded" / "embedded.json",
                {
                    "schema_version": 1,
                    "status": "PASS",
                    "target": "cortex-m7",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "zero_heap": True,
                    "no_libm": True,
                    "no_exceptions": True,
                    "no_double_softfloat": True,
                    "violations": [],
                },
            )
            _write_json(
                ev / "resources" / "resources.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "sections_total": {"ram": 0, "flash": 6420},
                    "stack_summary": {
                        "max_call_path_stack_bytes": 384,
                        "recursion_count": 0,
                        "dynamic_count": 0,
                    },
                },
            )
            _write_json(
                ev / "target_svr" / "target_svr.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "mode": "qemu_cortex_m",
                    "machine": "mps2-an500",
                    "cpu": "cortex-m7",
                    "stack_hwm_bytes": 352,
                    "trap_div_zero": True,
                    "trap_unaligned": False,
                    "git_commit": short_sha,
                    "git_dirty": False,
                },
            )
            _write_json(
                ev / "trace" / "rtm.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "summary": {"total_requirements": 2},
                    "requirements": [
                        {"id": "REQ-1", "status": "OK"},
                        {"id": "REQ-2", "status": "OK"},
                    ],
                    "violations": [],
                },
            )
            _write_json(
                ev / "coupling" / "coupling.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "summary": {
                        "dynamic_coverage_attached": True,
                        "control_edge_count": 12,
                        "covered_control_edges": 12,
                        "mutable_global_count": 0,
                    },
                },
            )
            _write_json(
                ev / "do332" / "do332.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "object_inspection": {"rtti_symbols": []},
                    "violations": [],
                },
            )
            _write_json(
                ev / "scorecard" / "scorecard_dal_A.json",
                {
                    "schema_version": 2,
                    "dal": "A",
                    "git_commit": short_sha,
                    "applicable_count": 71,
                    "counts": {"PREQUALIFIED": 46, "PARTIAL": 2, "INTEGRATOR_OWNED": 23, "MISSING": 0},
                    "provenance_violations": [],
                },
            )

            payload = build_badge_payload(
                manifest,
                coverage_dirs=[ev / "cov", ev / "cov-dup"],
                misra_dir=ev / "misra",
                embedded_dir=ev / "embedded",
                resources_dir=ev / "resources",
                target_svr_dir=ev / "target_svr",
                trace_dir=ev / "trace",
                coupling_dir=ev / "coupling",
                do332_dir=ev / "do332",
                scorecard_dir=ev / "scorecard",
                repository="sfwa/demo",
                is_default_branch=True,
                require_git_commit=True,
            )

            self.assertEqual(payload["schema_version"], 1)
            self.assertEqual(payload["repository"], "sfwa/demo")
            self.assertEqual(payload["git_commit"], full_sha)
            self.assertTrue(payload["is_default_branch"])
            self.assertEqual(payload["overall_status"], "pass")

            gates = payload["gates"]
            self.assertEqual(gates["coverage"]["configs_total"], 2)
            self.assertEqual(gates["coverage"]["configs_passed"], 2)
            self.assertEqual(gates["coverage"]["mcdc_covered"], 180)
            self.assertEqual(gates["coverage"]["mcdc_total"], 180)
            self.assertEqual(gates["coverage"]["mcdc_percent"], 100.0)

            self.assertEqual(gates["static_analysis"]["status"], "pass")
            self.assertEqual(gates["static_analysis"]["deviations"], 2)
            self.assertNotIn("MISRA", json.dumps(gates["static_analysis"]).upper())

            self.assertEqual(gates["embedded"]["target"], "Cortex-M7")
            self.assertTrue(gates["embedded"]["zero_heap"])
            self.assertTrue(gates["embedded"]["no_libm"])
            self.assertTrue(gates["embedded"]["no_rtti"])

            self.assertEqual(gates["resources"]["static_ram_bytes"], 0)
            self.assertEqual(gates["resources"]["max_call_path_stack_bytes"], 384)
            self.assertEqual(gates["resources"]["stack_budget_bytes"], 2048)
            self.assertTrue(gates["resources"]["recursion_forbidden"])
            self.assertTrue(gates["resources"]["dynamic_stack_forbidden"])

            self.assertEqual(gates["target_test"]["target"], "Cortex-M7")
            self.assertEqual(gates["target_test"]["runner"], "qemu")
            self.assertEqual(gates["target_test"]["stack_hwm_bytes"], 352)

            self.assertEqual(gates["trace"]["traced_percent"], 100.0)
            self.assertEqual(gates["trace"]["requirements_covered"], 2)
            self.assertEqual(gates["trace"]["requirements_total"], 2)
            self.assertTrue(gates["trace"]["robustness_tests"])

            self.assertEqual(gates["coupling"]["control_covered_percent"], 100.0)
            self.assertEqual(gates["coupling"]["mutable_globals"], 0)
            self.assertEqual(gates["do332"]["undocumented_ifdefs"], 0)
            self.assertEqual(gates["do332"]["stale_deactivated"], 0)

            # Open-source PARTIAL scorecard with 0 MISSING must stay pass (not degrade overall to partial)
            self.assertEqual(gates["scorecard"]["status"], "pass")
            self.assertEqual(gates["scorecard"]["dal"], "A")
            self.assertEqual(gates["scorecard"]["objectives_satisfied"], 46)
            self.assertEqual(gates["scorecard"]["objectives_partial"], 2)
            self.assertEqual(gates["scorecard"]["objectives_integrator_owned"], 23)
            self.assertEqual(gates["scorecard"]["objectives_total"], 71)

    def test_never_rounds_near_full_mcdc_to_100_and_fail_always_wins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mpath = _write_minimal_manifest(root)
            _, short_sha = _git_init_and_commit(root)
            manifest = load_manifest(mpath)

            ev = root / "ev"
            _write_json(
                ev / "c1" / "coverage_result.json",
                _make_coverage_doc(short_sha, config_name="default", mcdc_cov=10000, mcdc_tot=10000, status="PASS"),
            )
            _write_json(
                ev / "c2" / "coverage_result.json",
                _make_coverage_doc(short_sha, config_name="no-fpu", mcdc_cov=9999, mcdc_tot=10000, status="FAIL"),
            )

            payload = build_badge_payload(
                manifest,
                coverage_dirs=[ev / "c1", ev / "c2"],
                overall_status="pass",  # must be overridden to fail!
                require_git_commit=True,
            )
            cov = payload["gates"]["coverage"]
            self.assertEqual(cov["status"], "fail")
            self.assertEqual(cov["configs_passed"], 1)
            self.assertEqual(cov["configs_total"], 2)
            self.assertEqual(cov["mcdc_covered"], 19999)
            self.assertEqual(cov["mcdc_total"], 20000)
            self.assertLess(cov["mcdc_percent"], 100.0)
            self.assertEqual(payload["overall_status"], "fail")

    def test_rejects_dirty_and_commit_mismatched_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mpath = _write_minimal_manifest(root)
            _, short_sha = _git_init_and_commit(root)
            manifest = load_manifest(mpath)

            dirty_dir = root / "dirty"
            _write_json(dirty_dir / "coverage_result.json", _make_coverage_doc(short_sha, dirty=True))
            with self.assertRaises(RuntimeError) as ctx:
                build_badge_payload(manifest, coverage_dirs=[dirty_dir], require_git_commit=True)
            self.assertIn("git_dirty=true", str(ctx.exception))

            stale_dir = root / "stale"
            _write_json(stale_dir / "coverage_result.json", _make_coverage_doc("deadbeef"))
            with self.assertRaises(RuntimeError) as ctx2:
                build_badge_payload(manifest, coverage_dirs=[stale_dir], require_git_commit=True)
            self.assertIn("provenance mismatch", str(ctx2.exception).lower())

            # Same-basename coverage dirs (e.g. build-coverage-a/coverage and build-coverage-b/coverage)
            # must preserve unique provenance keys so a stale first input is never silently masked.
            cov_a = root / "build-coverage-a" / "coverage"
            cov_b = root / "build-coverage-b" / "coverage"
            _write_json(cov_a / "coverage_result.json", _make_coverage_doc("deadbeef", config_name="default"))
            _write_json(cov_b / "coverage_result.json", _make_coverage_doc(short_sha, config_name="no-fpu"))
            with self.assertRaises(RuntimeError) as ctx3:
                build_badge_payload(manifest, coverage_dirs=[cov_a, cov_b], require_git_commit=True)
            self.assertIn("provenance mismatch", str(ctx3.exception).lower())

    def test_omits_lower_bound_stack_and_reads_qdp_category_subdirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mpath = _write_minimal_manifest(root)
            _, short_sha = _git_init_and_commit(root)
            manifest = load_manifest(mpath)

            qdp = root / "build-qdp"
            _write_json(
                qdp / "evidence" / "resources" / "resources.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "sections_total": {"ram": 0, "flash": 1024},
                    "stack_summary": {
                        "max_call_path_stack_bytes": 64,
                        "is_lower_bound": True,
                        "recursion_count": 0,
                        "dynamic_count": 0,
                    },
                },
            )
            _write_json(
                qdp / "evidence" / "trace" / "rtm.json",
                {
                    "schema_version": 2,
                    "status": "PASS",
                    "git_commit": short_sha,
                    "git_dirty": False,
                    "summary": {"total_requirements": 1},
                    "requirements": [{"id": "REQ-1", "status": "OK"}],
                    "violations": [],
                },
            )
            _write_json(
                qdp / "evidence" / "scorecard" / "scorecard_dal_A.json",
                {
                    "schema_version": 2,
                    "dal": "A",
                    "git_commit": short_sha,
                    "applicable_count": 71,
                    "counts": {"PREQUALIFIED": 46, "PARTIAL": 2, "INTEGRATOR_OWNED": 23, "MISSING": 0},
                    "provenance_violations": [],
                },
            )

            payload = build_badge_payload(
                manifest,
                resources_dir=qdp,
                trace_dir=qdp,
                scorecard_dir=qdp,
                require_git_commit=True,
            )
            self.assertEqual(payload["overall_status"], "partial")
            self.assertNotIn("max_call_path_stack_bytes", payload["gates"]["resources"])
            self.assertEqual(payload["gates"]["resources"]["static_ram_bytes"], 0)
            self.assertEqual(payload["gates"]["trace"]["traced_percent"], 100.0)
            self.assertEqual(payload["gates"]["scorecard"]["dal"], "A")

    def test_init_badges_scaffolds_publish_workflow_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rc = cli_main(
                [
                    "init",
                    "--dir",
                    str(root),
                    "--name",
                    "sfwa/demo-badges",
                    "--lang",
                    "c++17",
                    "--embedded",
                    "--badges",
                ]
            )
            self.assertEqual(rc, 0)
            ci_yml = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
            self.assertIn("publish-badges.yml@", ci_yml)
            self.assertIn("id-token: write", ci_yml)
            self.assertIn("qa_result: ${{ needs.qa.result }}", ci_yml)
            self.assertIn('tags: ["v*"]', ci_yml)

            md = render_badge_markdown("sfwa/demo-badges")
            for slug in ("qa.svg", "mcdc.svg", "trace.svg", "ram.svg", "stack.svg"):
                self.assertIn(f"/v1/sfwa/demo-badges/{slug}", md)
            self.assertIn("https://github.com/sfwa/qa", md)


class BadgeOidcHttpTests(unittest.TestCase):
    def test_publish_badges_cli_oidc_exchange_and_http_post(self) -> None:
        captured: dict[str, object] = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                captured["oidc_path"] = parsed.path
                captured["oidc_audience"] = qs.get("audience", [None])[0]
                captured["oidc_auth"] = self.headers.get("Authorization")
                body = json.dumps({"value": "signed.oidc.jwt"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                captured["post_path"] = self.path
                captured["post_auth"] = self.headers.get("Authorization")
                captured["post_body"] = json.loads(raw.decode("utf-8"))
                resp = json.dumps(
                    {
                        "ok": True,
                        "report_url": "https://sfwa-qa.e76.ch/sfwa/demo",
                        "verification_tier": "action-step",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mpath = _write_minimal_manifest(root)
                full_sha, short_sha = _git_init_and_commit(root)

                cov_dir = root / "cov"
                _write_json(cov_dir / "coverage_result.json", _make_coverage_doc(short_sha))
                out_json = root / "out" / "payload.json"

                base_url = f"http://127.0.0.1:{port}"
                env_patch = {
                    "ACTIONS_ID_TOKEN_REQUEST_URL": f"{base_url}/oidc?api-version=2.0",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-bearer-secret",
                    "GITHUB_REPOSITORY": "sfwa/demo",
                    "GITHUB_REF": "refs/heads/main",
                }
                with mock.patch.dict(os.environ, env_patch, clear=False):
                    rc = cli_main(
                        [
                            "--manifest",
                            str(mpath),
                            "publish-badges",
                            "--service-url",
                            base_url,
                            "--out",
                            str(out_json),
                            "--require-git-commit",
                            "--coverage-dir",
                            str(cov_dir),
                        ]
                    )

                self.assertEqual(rc, 0)
                self.assertTrue(out_json.is_file())
                self.assertEqual(captured["oidc_path"], "/oidc")
                self.assertEqual(captured["oidc_audience"], base_url)
                self.assertEqual(captured["oidc_auth"], "Bearer req-bearer-secret")
                self.assertEqual(captured["post_path"], "/api/v1/reports")
                self.assertEqual(captured["post_auth"], "Bearer signed.oidc.jwt")
                posted = captured["post_body"]
                assert isinstance(posted, dict)
                self.assertEqual(posted["schema_version"], 1)
                self.assertEqual(posted["repository"], "sfwa/demo")
                self.assertEqual(posted["git_commit"], full_sha)
                self.assertTrue(posted["is_default_branch"])
                self.assertEqual(posted["overall_status"], "pass")
                self.assertEqual(posted["gates"]["coverage"]["mcdc_percent"], 100.0)

                # --skip-unsupported-ref skips PR refs cleanly without HTTP calls
                captured.clear()
                pr_env = {
                    "GITHUB_REF": "refs/pull/99/merge",
                    "GITHUB_REPOSITORY": "sfwa/demo",
                }
                with mock.patch.dict(os.environ, pr_env, clear=False):
                    rc_skip = cli_main(
                        [
                            "--manifest",
                            str(mpath),
                            "publish-badges",
                            "--service-url",
                            base_url,
                            "--skip-unsupported-ref",
                            "--coverage-dir",
                            str(cov_dir),
                        ]
                    )
                self.assertEqual(rc_skip, 0)
                self.assertEqual(captured, {})

                # --dry-run never touches OIDC or HTTP
                rc_dry = cli_main(
                    [
                        "--manifest",
                        str(mpath),
                        "publish-badges",
                        "--dry-run",
                        "--coverage-dir",
                        str(cov_dir),
                    ]
                )
                self.assertEqual(rc_dry, 0)
                self.assertEqual(captured, {})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class EmbeddedJsonEmissionTests(unittest.TestCase):
    def test_embedded_writes_structured_json_for_pass_and_fail(self) -> None:
        from sfwa_qa import symbols

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mpath = root / ".sfwa-qa.toml"
            mpath.write_text(
                'schema_version = 1\n'
                '[project]\n'
                'name = "sfwa/demo"\n'
                'languages = ["c11"]\n'
                'sources = ["src/**/*.c"]\n'
                '[embedded]\n'
                'enabled = true\n'
                'name = "cortex-m7"\n'
                'c_compiler = "arm-none-eabi-gcc"\n'
                'nm_tool = "arm-none-eabi-nm"\n'
                'artifacts = ["libdemo.a"]\n'
                'forbidden_profiles = ["zero-heap", "no-libm"]\n',
                encoding="utf-8",
            )
            _, short_sha = _git_init_and_commit(root)
            manifest = load_manifest(mpath)

            bdir = root / "build-emb"
            bdir.mkdir()
            (bdir / "libdemo.a").write_bytes(b"!<arch>\n")
            out_dir = root / "out-emb"

            real_run = subprocess.run

            def _fake_run(cmd, *args, **kwargs):
                if cmd and str(cmd[0]).endswith("git"):
                    return real_run(cmd, *args, **kwargs)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with (
                mock.patch.object(symbols.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}"),
                mock.patch.object(symbols.subprocess, "run", side_effect=_fake_run),
                mock.patch.object(symbols, "check_artifacts_symbols", return_value=[]),
            ):
                rc = symbols.run_embedded_check(manifest, build_dir=bdir, out_dir=out_dir)

            self.assertEqual(rc, 0)
            data = json.loads((out_dir / "embedded.json").read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "PASS")
            self.assertEqual(data["target"], "cortex-m7")
            self.assertEqual(data["git_commit"], short_sha)
            self.assertFalse(data["git_dirty"])
            self.assertIs(data["zero_heap"], True)
            self.assertIs(data["no_libm"], True)
            self.assertIsNone(data["no_exceptions"])
            self.assertIsNone(data["no_double_softfloat"])

            # Failing zero-heap symbol check writes FAIL embedded.json with zero_heap=False, no_libm=True
            violation = [
                {
                    "artifact": str(bdir / "libdemo.a"),
                    "member": "demo.o",
                    "symbol": "malloc",
                    "pattern": "malloc",
                    "profile": "zero-heap",
                }
            ]
            with (
                mock.patch.object(symbols.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}"),
                mock.patch.object(symbols.subprocess, "run", side_effect=_fake_run),
                mock.patch.object(symbols, "check_artifacts_symbols", return_value=violation),
            ):
                rc_fail = symbols.run_embedded_check(manifest, build_dir=bdir, out_dir=out_dir)

            self.assertEqual(rc_fail, 1)
            fail_data = json.loads((out_dir / "embedded.json").read_text(encoding="utf-8"))
            self.assertEqual(fail_data["status"], "FAIL")
            self.assertIs(fail_data["zero_heap"], False)
            self.assertIs(fail_data["no_libm"], True)


if __name__ == "__main__":
    unittest.main()
