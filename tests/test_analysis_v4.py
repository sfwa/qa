"""External checker evidence and multi-target analysis regressions."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

from sfwa_qa.cli import main
from sfwa_qa.coupling import _parse_ir_file
from sfwa_qa.do332 import _scan_conditionals
from sfwa_qa.evidence import evaluate, file_digest, read_report, stamp
from sfwa_qa.manifest import ManifestError, load_deviations, load_manifest
from sfwa_qa.misra import _parse_external_checker_payload, check_misra_baseline


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.manifest = self.root / ".sfwa-qa.toml"

    def project(self, sources, cmake, settings, *, cpp=False):
        language, standard = ("CXX", "c++17") if cpp else ("C", "c11")
        self.manifest.write_text(
            'schema_version = 1\n[project]\nname = "test/analysis"\n'
            f'languages = ["{standard}"]\nsources = {json.dumps(sources)}\n' + settings
        )
        (self.root / "CMakeLists.txt").write_text(
            f"cmake_minimum_required(VERSION 3.18)\nproject(example LANGUAGES {language})\n" + cmake
        )

    def check(self, kind, expected, *args):
        out = self.root / "reports"
        self.assertEqual(main(["--manifest", str(self.manifest), kind, "--out-dir", str(out), *args]), expected)
        report = read_report(out / f"{kind}.json")
        self.assertEqual(report["evidence"]["kind"], kind)
        self.assertEqual(evaluate(kind, report).exit_code, expected)
        return report

    @staticmethod
    def sarif():
        return {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Example", "version": "1", "rules": [{"id": "8.4"}]}},
                "artifacts": [{"location": {"uri": "lib.c"}}],
                "results": [{
                    "level": "error", "ruleIndex": 0, "message": {"text": "finding"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"index": 0}}}],
                }],
            }],
        }

    def external(self, report, code=0, extra=""):
        (self.root / "lib.c").write_text("int f(void) { return 1; }\n")
        (self.root / "checker.py").write_text(f"print({json.dumps(report)!r})\nraise SystemExit({code})\n")
        self.project(
            ["lib.c"], "add_library(example STATIC lib.c)\n",
            '[misra]\nmode = "strict"\nc_standard = "external-c2012"\n'
            f'external_c_checker = {json.dumps([sys.executable, "checker.py"])}\n'
            'deviations = "deviations.toml"\n' + extra,
        )

    def deviation(self, rule):
        path = self.root / "deviations.toml"
        path.write_text(
            f'schema_version = 1\n[[deviation]]\nid = "D1"\nrule = "{rule}"\nfiles = ["lib.c"]\n'
            'rationale = "mock"\nmitigation = "review"\napproved_by = "QA"\n'
        )
        return path

    def test_external_rule_references_and_invalid_results(self):
        payload = self.sarif()
        # The first location belongs to a dependency. The owned second
        # location is still a finding, and references its artifact by index.
        payload["runs"][0]["results"][0]["locations"].insert(
            0, {"physicalLocation": {"artifactLocation": {"uri": "vendor.c"}}}
        )
        (self.root / "vendor.c").write_text("int vendor(void);\n")
        self.external(payload)
        report = self.check("misra", 1)
        self.assertEqual(report["findings"][0]["rule"], "8.4")
        self.assertEqual(report["findings"][0]["file"], "lib.c")
        run = payload["runs"][0]
        for reference in ({"ruleIndex": 8}, {"ruleId": "9.1", "ruleIndex": 0}, {}, None):
            with self.subTest(reference=reference), self.assertRaises(RuntimeError):
                run["results"] = [reference]
                _parse_external_checker_payload(payload, root=self.root, allowed_files={"lib.c"}, tool_label="mock")

    def test_missing_artifacts_remain_visible_for_relaxed_gate(self):
        payload = self.sarif()
        payload["runs"][0].update(artifacts=[], results=[])
        self.external(payload, extra="require_all_sources_analyzed = false\n")
        report = self.check("misra", 0)
        self.assertFalse(report["source_coverage_complete"])
        self.assertFalse(report["compliance_summary"]["c_full_misra_claim"])
        self.assertEqual(report["mapped_sources_missing"], ["lib.c"])

    def test_nonzero_exit_requires_explicit_code_and_findings(self):
        payload = self.sarif()
        self.deviation("8.4")
        self.external(payload, 2)
        self.assertFalse(self.check("misra", 1)["analyzers"]["external_c"]["completed"])
        codes = "external_c_success_codes = [0, 2]\n"
        self.external(payload, 2, codes)
        self.assertTrue(self.check("misra", 0)["source_coverage_complete"])
        payload["runs"][0]["results"] = []
        self.external(payload, 2, codes)
        self.assertFalse(self.check("misra", 1)["analyzers"]["external_c"]["completed"])

    def test_mandatory_rule_aliases(self):
        for rule in ("9.1", "MISRA-C-2012-9.1", "misra-c2012-9.1"):
            with self.subTest(rule=rule), self.assertRaisesRegex(ManifestError, "Mandatory"):
                load_deviations(self.deviation(rule))

    def test_ratchet_does_not_downgrade_to_count_only(self):
        path = self.root / "baseline.json"
        for contents in ("[]", "{", '{"schema_version":2,"findings":{"a.c":{"rule":1}},"fingerprints":{}}'):
            path.write_text(contents)
            with self.subTest(contents=contents):
                self.assertFalse(check_misra_baseline([], path, root=self.root)[0])

    def test_clang_tidy_reports_root_and_globbed_headers(self):
        (self.root / "api").mkdir()
        for path, glob in (("api/lib.hpp", "**/*.hpp"), ("root.hpp", "root.hpp")):
            (self.root / path).write_text(
                "#ifndef LIB_HPP\n#define LIB_HPP\ninline int f(int x) { return x << 2; }\n#endif\n"
            )
            (self.root / "main.cpp").write_text(f'#include "{path}"\nint main() {{ return f(0); }}\n')
            self.project([glob], "add_executable(example main.cpp)\n", "[misra]\n", cpp=True)
            report = self.check("misra", 1)
            self.assertIn((path, "hicpp-signed-bitwise"), {(x["file"], x["rule"]) for x in report["findings"]})
            self.assertEqual(report["analyzers"]["clang_tidy"]["files_analyzed"], 1)

    def test_cppcheck_preserves_duplicate_path_commands(self):
        (self.root / "lib.c").write_text(
            "int f(int x);\nint f(int x) {\n#if MODE == 2\n"
            "  if (x) { return 1; }\n#endif\n  return 0;\n}\n"
        )
        self.project(
            ["lib.c"], "add_library(a STATIC lib.c)\ntarget_compile_definitions(a PRIVATE MODE=1)\n"
            "add_library(b STATIC lib.c)\ntarget_compile_definitions(b PRIVATE MODE=2)\n", "[misra]\n",
        )
        report = self.check("misra", 1)
        self.assertIn("misra-c2012-14.4", {item["rule"] for item in report["findings"]})
        self.assertEqual(report["analyzers"]["cppcheck"]["files_analyzed"], 1)

    def test_do332_cpp_h_and_repeated_commands(self):
        (self.root / "api.h").write_text(
            "struct A {}; struct B {};\n#if MODE == 2\nstruct C: A, B { virtual void f() = 0; };\n#endif\n"
        )
        (self.root / "main.cpp").write_text('#include "api.h"\nint main() { return 0; }\n')
        self.project(
            ["api.h"], "add_executable(a main.cpp)\ntarget_compile_definitions(a PRIVATE MODE=1)\n"
            "add_executable(b main.cpp)\ntarget_compile_definitions(b PRIVATE MODE=2)\n",
            "[do332]\nenabled = true\nforbid_virtual_dispatch = true\nfail_on_undocumented_ifdefs = false\n",
            cpp=True,
        )
        report = self.check("do332", 1)
        self.assertEqual(report["inheritance"][0]["file"], "api.h")
        self.assertEqual(report["inheritance"][0]["base_count"], 2)
        self.assertIn("Virtual dispatch forbidden", " ".join(report["violations"]))

    def test_coupling_rejects_assembly_and_wrong_compiler(self):
        ll = self.root / "bad.ll"
        ll.write_text('.file "lib.c"\n.text\n')
        with self.assertRaisesRegex(RuntimeError, "LLVM IR"):
            _parse_ir_file(ll, "lib.c", self.root)
        self.project(["lib.c"], "add_library(a STATIC lib.c)\n", "[coupling]\nenabled = true\n")
        (self.root / "lib.c").write_text("int f(void) { return 1; }\n")
        self.assertEqual(main(["--manifest", str(self.manifest), "coupling", "--cc", "gcc"]), 1)

    def test_coupling_checks_each_target_and_requested_configuration(self):
        (self.root / "lib.c").write_text(
            "#if MODE == 2 && ENABLE_FEATURE\nint state;\n#endif\nint f(void) { return 1; }\n"
        )
        self.project(
            ["lib.c"], "add_library(a STATIC lib.c)\ntarget_compile_definitions(a PRIVATE MODE=1)\n"
            "add_library(b STATIC lib.c)\ntarget_compile_definitions(b PRIVATE MODE=2 ENABLE_FEATURE=${FEATURE})\n",
            '[[coverage.configs]]\nname = "first"\ncmake_args = ["-DFEATURE=0"]\n'
            '[[coverage.configs]]\nname = "second"\ncmake_args = ["-DFEATURE=1"]\n'
            "[coupling]\nenabled = true\nforbid_mutable_globals = true\nrequire_all_controls_covered = false\n",
        )
        self.assertEqual(self.check("coupling", 0, "--config", "first")["config"], "first")
        report = self.check("coupling", 1, "--config", "second")
        self.assertEqual(report["summary"]["translation_unit_count"], 2)
        self.assertEqual(report["mutable_globals"][0]["symbol"], "state")

    def test_coupling_rejects_a_shared_override_for_one_coverage_configuration(self):
        (self.root / "lib.c").write_text("int main(void) {return 0;}\n")
        self.project(
            ["lib.c"], "enable_testing()\nadd_executable(example lib.c)\nadd_test(NAME run COMMAND example)\n",
            '[[coverage.configs]]\nname="no-libm"\ncmake_args=["-DNO_LIBM=ON"]\n'
            '[[coverage.configs]]\nname="libm"\ncmake_args=["-DNO_LIBM:BOOL=OFF"]\n'
            '[coupling]\nenabled=true\ncmake_args=["-D", "NO_LIBM=ON"]\n',
        )
        base = ["--manifest", str(self.manifest)]
        self.assertEqual(main(base + ["validate"]), 1)
        self.assertEqual(main(base + ["coverage", "--config", "libm", "--no-html"]), 0)
        args = ["coupling", "--config", "libm", "--coverage-dir", str(self.root / "build-coverage-libm/coverage")]
        self.assertEqual(main(base + args), 1)
        self.assertFalse((self.root / "build-coupling/coupling/coupling.json").exists())
        # A matching request is allowed for its own configuration.
        self.assertEqual(main(base + ["coverage", "--config", "no-libm", "--no-html"]), 0)
        self.assertEqual(main(base + ["coupling", "--config", "no-libm", "--coverage-dir",
                                      str(self.root / "build-coverage-no-libm/coverage")]), 0)

    def test_dynamic_coupling_uses_only_the_original_built_variants(self):
        (self.root / "lib.c").write_text(
            '#include "generated.h"\n#if FEATURE && defined(__OPTIMIZE__) && defined(__LLVM_INSTR_PROFILE_GENERATE)\n'
            'int state;\n#endif\n'
            'int main(void) {return 0;}\n'
        )
        self.project(
            ["lib.c"], 'enable_testing()\nadd_executable(example lib.c)\n'
            'file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/generated.h" "#define FEATURE ${FEATURE}")\n'
            'target_include_directories(example PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")\n'
            'file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/options.rsp" "-O2")\n'
            'target_compile_options(example PRIVATE "@${CMAKE_CURRENT_BINARY_DIR}/options.rsp")\n'
            'add_test(NAME run COMMAND example)\n'
            'add_library(unbuilt STATIC EXCLUDE_FROM_ALL lib.c)\n',
            '[coupling]\nenabled=true\nforbid_mutable_globals=true\n',
        )
        base = ["--manifest", str(self.manifest)]
        build = self.root / "build"
        self.assertEqual(main(base + ["coverage", "--build-dir", str(build), "--no-html",
                                      "--cmake-arg=-DFEATURE=1"]), 0)
        args = ["--coverage-dir", str(build / "coverage"), "--cmake", "no-second-configure"]
        report = self.check("coupling", 1, *args)
        self.assertEqual(report["summary"]["translation_unit_count"], 1)
        self.assertEqual(report["mutable_globals"][0]["symbol"], "state")
        # Reconfiguration, editing generated inputs or losing the database
        # must never silently produce a different graph using the old counts.
        for name in ("generated.h", "options.rsp", "CMakeCache.txt", "compile_commands.json"):
            with self.subTest(name=name):
                path = build / name
                data = path.read_bytes()
                path.write_bytes(data + b" ")
                self.assertEqual(main(base + ["coupling", *args]), 1)
                self.assertFalse((self.root / "build-coupling/coupling/coupling.json").exists())
                path.write_bytes(data)
        # A newly added file can shadow a generated header without changing it.
        shadow = self.root / "generated.h"
        shadow.write_text("#define FEATURE 0\n")
        self.assertEqual(main(base + ["coupling", *args]), 1)
        self.assertFalse((self.root / "build-coupling/coupling/coupling.json").exists())
        shadow.unlink()
        (build / "compile_commands.json").unlink()
        self.assertEqual(main(base + ["coupling", *args]), 1)
        self.assertEqual(main(base + ["coverage", "--from-dir", str(build / "coverage")]), 0)

    def test_dynamic_coupling_checks_the_effective_cache_including_cli_arguments(self):
        (self.root / "lib.c").write_text("int main(void) {return 0;}\n")
        self.project(
            ["lib.c"], "enable_testing()\nadd_executable(example lib.c)\nadd_test(NAME run COMMAND example)\n",
            '[coverage]\ncmake_args=["-DFEATURE=OFF"]\n'
            '[coupling]\nenabled=true\ncmake_args=["-DFEATURE:BOOL=ON"]\n',
        )
        base = ["--manifest", str(self.manifest)]
        args = ["coupling", "--coverage-dir", str(self.root / "build-coverage-default/coverage")]
        self.assertEqual(main(base + ["coverage", "--no-html"]), 0)
        self.assertEqual(main(base + args), 1)
        self.assertEqual(main(base + ["coverage", "--no-html", "--cmake-arg=-DFEATURE=ON"]), 0)
        self.assertEqual(main(base + args), 0)
        out = self.root / "build-coupling/coupling/coupling.json"
        self.assertTrue(out.exists())
        (self.root / "build-coverage-default/compile_commands.json").write_text("[]")
        self.assertEqual(main(base + args), 1)
        self.assertFalse(out.exists())

    def test_coupling_verifies_dynamic_export_identity(self):
        (self.root / "lib.c").write_text("int f(void) { return 1; }\n")
        (self.root / "test.c").write_text("int f(void);\nint main(void) { return f() - 1; }\n")
        self.project(
            ["lib.c"], "enable_testing()\nadd_executable(example lib.c test.c)\n"
            "add_test(NAME example COMMAND example)\n",
            '[[coverage.configs]]\nname = "first"\n[[coverage.configs]]\nname = "second"\n'
            "[coupling]\nenabled = true\nrequire_all_controls_covered = true\n",
        )
        base = ["--manifest", str(self.manifest)]
        build = self.root / "cov"
        self.assertEqual(main(base + ["coverage", "--config", "first", "--build-dir", str(build), "--no-html"]), 0)
        cov_args = ["--coverage-dir", str(build / "coverage")]
        report = self.check("coupling", 0, *cov_args)
        self.assertEqual(report["config"], "first")
        self.assertEqual(main(base + ["coupling", *cov_args, "--config", "second"]), 1)
        (build / "coverage" / "coverage.json").write_text("{}")
        self.assertEqual(main(base + ["coupling", *cov_args]), 1)

    def test_do332_skips_standalone_probes_of_c_only_h_in_mixed_project(self):
        (self.root / "c.h").write_text("int f(int *restrict value);\n")
        (self.root / "lib.c").write_text('#include "c.h"\nint f(int *restrict value) { return *value; }\n')
        (self.root / "lib.cpp").write_text("int g() { return 1; }\n")
        self.project(
            ["lib.c", "c.h", "lib.cpp"],
            "enable_language(CXX)\nadd_library(example STATIC lib.c lib.cpp)\n",
            "[do332]\nenabled = true\n",
        )
        self.manifest.write_text(self.manifest.read_text().replace('["c11"]', '["c11", "c++17"]'))
        self.check("do332", 0)

    def test_do332_reports_real_conditional_symbols_with_physical_lines(self):
        self.project(["api.h"], "", "[do332]\nenabled = true\n")
        header = self.root / "api.h"
        header.write_text(
            "/*\n#ifdef PHANTOM\n*/\n#ifndef API_H\n#define API_H\n"
            "#if(defined(FIRST) || \\\n    defined(SECOND)) // COMMENT\n"
            "#elif(THIRD)\n#endif\n#ifdef API_H\n#endif\n#endif\n"
        )
        items = _scan_conditionals(load_manifest(self.manifest), [header])
        self.assertEqual(
            [(row["line"], row["symbol"]) for row in items],
            [(6, "FIRST"), (6, "SECOND"), (8, "THIRD"), (10, "API_H")],
        )
        header.write_text("#ifndef OPTION\n#define OPTION\n#endif\nint outside(void);\n")
        self.assertEqual(_scan_conditionals(load_manifest(self.manifest), [header])[0]["symbol"], "OPTION")

    def test_do332_constant_false_requires_explicit_registry_entry(self):
        self.project(["lib.c"], "add_library(lib STATIC lib.c)\n",
                     '[do332]\nenabled = true\ndeactivated_code = "registry.toml"\n')
        (self.root / "lib.c").write_text(
            "#if 0\nint disabled;\n#elif(0U)\nint also_disabled;\n#endif\nint f(void) { return 0; }\n"
        )
        registry = self.root / "registry.toml"
        registry.write_text(
            'schema_version = 1\n[[entry]]\nid = "DECL"\nkind = "defensive_code"\nsymbol = "*"\n'
            'files = ["lib.c"]\nrationale = "Excluded test instrumentation"\nverification = "Reviewed"\n'
        )
        report = self.check("do332", 1)
        self.assertEqual([item["symbol"] for item in report["conditionals"]], ["0", "0"])
        self.assertEqual(report["deactivated_registry"][0]["matched_count"], 0)
        registry.write_text(registry.read_text().replace('symbol = "*"', 'symbol = "0"'))
        report = self.check("do332", 0)
        self.assertEqual(report["deactivated_registry"][0]["matched_count"], 2)
        self.assertIsNone(report["coverage_result_sha256"])

    def test_do332_binds_complete_coverage_matrix(self):
        self.project(
            ["lib.c"], "add_library(lib STATIC lib.c)\n",
            '[[coverage.configs]]\nname = "a"\n[[coverage.configs]]\nname = "b"\n[do332]\nenabled = true\n',
        )
        (self.root / "lib.c").write_text("int f(void) { return 0; }\n")
        path = self.root / "coverage_result.json"
        manifest = load_manifest(self.manifest)
        doc = {"schema_version": 2, "project": manifest.project.name, "status": "PASS",
               "primary_config": "host/a", "matrix": [], "configs": {}}
        for name, count in (("a", 1), ("b", 2)):
            doc["matrix"].append({"platform": "host", "name": name})
            metrics = {k: {"count": count, "covered": count, "missed": 0}
                       for k in ("regions", "lines", "branches", "mcdc", "instantiations")}
            doc["configs"][f"host/{name}"] = {"totals": metrics}
        args = ["--coverage-dir", str(self.root)]
        path.write_text(json.dumps(stamp(manifest, "coverage", doc)))
        report = self.check("do332", 0, *args)
        self.assertEqual(report["coverage_result_sha256"], file_digest(path))
        self.assertEqual(report["template_instantiations"], "3/3 (100.00%)")
        self.assertEqual(report["instantiations_by_config"]["host/b"]["count"], 2)
        doc["configs"]["host/b"]["totals"]["instantiations"]["count"] = 8
        path.write_text(json.dumps(stamp(manifest, "coverage", doc)))
        self.assertIsNone(self.check("do332", 1, *args)["coverage_result_sha256"])
        doc["matrix"].pop()
        del doc["configs"]["host/b"]
        path.write_text(json.dumps(stamp(manifest, "coverage", doc)))
        self.assertIn("configuration", " ".join(self.check("do332", 1, *args)["violations"]))
