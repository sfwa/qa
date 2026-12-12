"""Compiler-backed regressions for embedded verification and custom runners."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sfwa_qa.evidence import evaluate
from sfwa_qa.manifest import ManifestError, load_manifest
from sfwa_qa.resources import parse_callgraph_files, run_resources_check
from sfwa_qa.symbols import check_artifacts_symbols, resolve_artifacts, run_embedded_check
from sfwa_qa.target_test import run_target_test


class EmbeddedVerificationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "results"
        self.source = self.root / "app.c"
        self.source.write_text("int entry(void) {return 1;}\n")
        self.cmake = self.root / "CMakeLists.txt"
        self.cmake.write_text(
            "cmake_minimum_required(VERSION 3.18)\nproject(test C)\nadd_library(app STATIC app.c)\n"
        )

    def manifest(self, settings, sources=("app.c",)):
        path = self.root / ".sfwa-qa.toml"
        path.write_text(
            'schema_version=1\n[project]\nname="sfwa/example"\nlanguages=["c11"]\n'
            f'sources={json.dumps(sources)}\n'
            + settings
        )
        return load_manifest(path)

    def resources(self, settings, flags="-O0"):
        manifest = self.manifest(
            f'[embedded]\nenabled=true\nc_flags="-mcpu=cortex-m7 -mthumb {flags}"\n'
            'artifacts=["libapp.a"]\n[resources]\nenabled=true\n' + settings
        )
        result = run_resources_check(manifest, out_dir=self.out)
        report = json.loads((self.out / "resources.json").read_text())
        self.assertEqual(evaluate("resources", report, manifest=manifest).exit_code, result)
        return result, report

    def test_missing_policies_and_disabled_resources(self):
        with self.assertRaisesRegex(ManifestError, "artifacts"):
            self.manifest('[embedded]\nenabled=true\nforbidden_profiles=["zero-heap"]')
        with self.assertRaisesRegex(ManifestError, "embedded.enabled"):
            self.manifest("[resources]\nenabled=true")
        manifest = self.manifest("[embedded]\nenabled=true\n[resources]\nenabled=false")
        self.assertEqual(run_resources_check(manifest, cmake="missing-tool", out_dir=self.out), 0)
        self.assertFalse(self.out.exists())

    def test_each_pattern_required_and_deduplicated(self):
        marker = self.root / "libapp.a"
        marker.touch()
        with self.assertRaisesRegex(RuntimeError, "libmissing"):
            resolve_artifacts(self.root, ("*.a", "libmissing.a"))
        self.assertEqual(resolve_artifacts(self.root, ("*.a", "libapp.a")), [marker])

    def test_slim_lto_is_incomplete_even_with_tiny_budgets(self):
        result, report = self.resources(
            "max_flash_bytes=1\nmax_function_stack_bytes=1\nmax_call_path_stack_bytes=1",
            "-O2 -flto -fno-fat-lto-objects",
        )
        self.assertEqual(result, 1)
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["measurement_verified"])
        self.assertTrue(report["stack_summary"]["is_lower_bound"])
        self.assertIn("LTO", str(report["measurement_issues"]))

    def test_direct_compile_check_without_cmake_translation_units(self):
        self.cmake.write_text("cmake_minimum_required(VERSION 3.18)\nproject(test C)\nadd_library(app INTERFACE)\n")
        manifest = self.manifest(
            '[embedded]\nenabled=true\nartifacts=["app.o"]\n'
            '[[embedded.compile_checks]]\nsource="app.c"\nlang="c"\n'
            '[resources]\nenabled=true\nmax_call_path_stack_bytes=128'
        )
        self.assertEqual(run_resources_check(manifest, out_dir=self.out), 0)
        report = json.loads((self.out / "resources.json").read_text())
        self.assertTrue(report["measurement_verified"])

    def test_partial_missing_stack_measurement(self):
        (self.root / "second.c").write_text("int more(void) {return 2;}\n")
        self.cmake.write_text(
            self.cmake.read_text() +
            "target_sources(app PRIVATE second.c)\n"
            "add_custom_command(TARGET app POST_BUILD COMMAND cmake -E rename "
            "CMakeFiles/app.dir/second.c.su second.bak)\n"
        )
        manifest = self.manifest("[embedded]\nenabled=true\n[resources]\nenabled=true", ("app.c", "second.c"))
        result = run_resources_check(manifest, out_dir=self.out)
        report = json.loads((self.out / "resources.json").read_text())
        self.assertEqual(result, 1)
        self.assertIn("second.c", str(report["measurement_issues"]))

    def test_reachable_vendor_dynamic_frame_breaks_upper_bound(self):
        self.source.write_text("int hal(unsigned n);\nint entry(unsigned n) {return hal(n);}\n")
        (self.root / "hal.c").write_text(
            "int hal(unsigned n) {volatile char a[n]; a[0] = 1; return a[0];}\n"
        )
        self.cmake.write_text(self.cmake.read_text() + "target_sources(app PRIVATE hal.c)\n")
        rc, report = self.resources("forbid_dynamic_stack=true\nmax_call_path_stack_bytes=4096")
        self.assertEqual(rc, 1)
        self.assertEqual(report["stack_summary"]["dynamic_count"], 1)
        self.assertEqual(report["stack_summary"]["function_count"], 2)
        self.assertTrue(report["stack_summary"]["is_lower_bound"])
        self.assertIn("hal.c", str(report["budget_violations"]))
        rc, report = self.resources("forbid_dynamic_stack=false\nmax_call_path_stack_bytes=4096")
        self.assertEqual(rc, 1)
        self.assertIn("lower bound", str(report["budget_violations"]))

    def test_vendor_static_frame_counts_towards_budget(self):
        self.source.write_text("int hal(void);\nint entry(void) {return hal();}\n")
        (self.root / "hal.c").write_text("int hal(void) {volatile char a[512]; a[0] = 1; return a[0];}\n")
        self.cmake.write_text(self.cmake.read_text() + "target_sources(app PRIVATE hal.c)\n")
        rc, report = self.resources("max_function_stack_bytes=128")
        self.assertEqual(rc, 1)
        self.assertIn("hal.c", report["stack_summary"]["max_function"])

    def test_recursion_still_prevents_upper_bound_when_allowed(self):
        self.source.write_text("int entry(int n) {return n ? 1 + entry(n-1) : 0;}\n")
        rc, report = self.resources("forbid_recursion=false\nmax_call_path_stack_bytes=4096")
        self.assertEqual(rc, 1)
        self.assertTrue(report["stack_summary"]["is_lower_bound"])
        self.assertTrue(report["callgraph_summary"]["recursion_cycles"])

    def test_unresolved_external_independent_of_numeric_budget(self):
        self.source.write_text("int hal(void);\nint entry(void) {return hal();}\n")
        rc, report = self.resources("forbid_unbounded_calls=true")
        self.assertEqual(rc, 1)
        self.assertIn("Unbounded external call", str(report["budget_violations"]))
        rc, report = self.resources("[resources.external_stack_bounds]\nhal=32")
        self.assertEqual(rc, 0)
        self.assertTrue(report["measurement_verified"])
        self.assertIn("hal (32 B, external bound)", report["stack_summary"]["worst_call_path"])

    def test_deep_graph_with_repeated_edges(self):
        lines = []
        for n in range(1200):
            lines.append(f'node: {{ title: "f{n}" label: "f{n}\\n{self.source}:1:1\\n8 bytes (static)" }}')
            if n:
                lines.extend([f'edge: {{ sourcename: "f{n-1}" targetname: "f{n}" }}'] * 2)
        (self.root / "app.ci").write_text("\n".join(lines))
        graph = parse_callgraph_files(self.root, self.root)
        self.assertEqual(graph["max_call_path_stack_bytes"], 1200 * 8)
        self.assertEqual(len(graph["worst_call_path"]), 1200)
        self.assertFalse(graph["is_lower_bound"])

    def test_static_and_versioned_allocators_and_stripped_elf(self):
        self.source.write_text(
            "#include <stdlib.h>\nvoid *getmem(void) { return malloc(32); }\n"
            "int main(void) {return getmem() == NULL;}\n"
        )
        elf = self.root / "app.elf"
        subprocess.run(["gcc", "-O0", str(self.source), "-o", str(elf)], check=True)
        self.assertIn("malloc@", subprocess.check_output(["nm", "-u", str(elf)], text=True))
        self.assertEqual(check_artifacts_symbols([elf], profiles=("zero-heap",), nm_tool="nm")[0]["symbol"], "malloc")
        self.source.write_text(
            '#include <stdlib.h>\nvoid *malloc(size_t n) {return (void *)0;}\n'
            'int main(void) {return malloc(1) == NULL;}\n'
        )
        subprocess.run(["arm-none-eabi-gcc", "-fno-builtin", "-nostdlib", "-Wl,-e,main", str(self.source),
                        "-o", str(elf)], check=True)
        self.assertFalse(check_artifacts_symbols([elf], forbid_all_undefined=True))
        self.assertEqual(check_artifacts_symbols([elf], profiles=("zero-heap",))[0]["symbol"], "malloc")
        subprocess.run(["arm-none-eabi-strip", str(elf)], check=True)
        with self.assertRaises(RuntimeError):
            check_artifacts_symbols([elf], profiles=("zero-heap",))

    def test_embedded_records_artifact_digest(self):
        manifest = self.manifest(
            '[embedded]\nenabled=true\nartifacts=["libapp.a"]\nforbidden_profiles=["zero-heap"]'
        )
        self.assertEqual(run_embedded_check(manifest, out_dir=self.out), 0)
        report = json.loads((self.out / "embedded.json").read_text())
        self.assertTrue(report["zero_heap"])
        self.assertEqual(len(report["artifact_sha256"]["libapp.a"]), 64)
        self.assertTrue(evaluate("embedded", report, manifest=manifest).passed)

    def custom(self, stdout, budget=None):
        args = [sys.executable, "-c", f"print({stdout!r})"]
        manifest = self.manifest(
            '[target_test]\nenabled=true\nmode="custom_command"\n'
            + f"command={json.dumps(args)}\n"
            + (f"max_stack_hwm_bytes={budget}\n" if budget is not None else "")
        )
        result = run_target_test(manifest, out_dir=self.out)
        report = json.loads((self.out / "target_svr.json").read_text())
        self.assertEqual(evaluate("target_test", report, manifest=manifest).exit_code, result)
        self.assertNotIn("QEMU", (self.out / "target_svr.md").read_text())
        return result, report

    def test_custom_exit_only_cannot_satisfy_budget(self):
        rc, report = self.custom("ok")
        self.assertEqual(rc, 0)
        self.assertFalse(report["measurement_verified"])
        self.assertIsNone(report["trap_div_zero"])
        self.assertIsNone(report["machine"])
        rc, report = self.custom("ok", 0)
        self.assertEqual(rc, 1)
        self.assertIsNone(report["stack_hwm_bytes"])

    def test_custom_budget_requires_unique_well_typed_marker(self):
        record = dict(schema_version=1, target_exit_code=0, stack_hwm_bytes=120, machine="board", cpu="custom")
        marker = "[SFWA-TARGET] " + json.dumps(record)
        rc, report = self.custom(marker, 120)
        self.assertEqual(rc, 0)
        self.assertTrue(report["measurement_verified"])
        self.assertEqual(report["stack_hwm_bytes"], 120)
        self.assertEqual(self.custom(marker, 119)[0], 1)
        self.assertEqual(self.custom(marker + "\n" + marker)[0], 1)
        self.assertEqual(self.custom("[SFWA-TARGET] {}")[0], 1)
        for update in ({"stack_hwm_bytes": True}, {"stack_hwm_bytes": -1}, {"target_exit_code": 1}):
            self.assertEqual(self.custom("[SFWA-TARGET] " + json.dumps(record | update))[0], 1)
