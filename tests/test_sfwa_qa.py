"""End-to-end and unit test suite for `sfwa-qa`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

QA_ROOT = Path(__file__).resolve().parent.parent
if str(QA_ROOT) not in sys.path:
    sys.path.insert(0, str(QA_ROOT))

from sfwa_qa.cli import main as cli_main
from sfwa_qa.manifest import ManifestError, load_deviations, load_manifest


class ManifestAndSyncTests(unittest.TestCase):
    def test_manifest_validation_rejects_bad_language_and_missing_ratchet_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ".sfwa-qa.toml"
            p.write_text(
                'schema_version = 1\n[project]\nname = "demo"\nlanguages = ["rust"]\nsources = ["src/**"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_manifest(p)

            p.write_text(
                'schema_version = 1\n'
                '[project]\nname = "demo"\nlanguages = ["c99"]\nsources = ["src/**"]\n'
                '[misra]\nmode = "ratchet"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_manifest(p)

    def test_deviation_validation_requires_rationale_and_unique_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "deviations.toml"
            p.write_text(
                'schema_version = 1\n'
                '[[deviation]]\nid = "DEV-1"\nrule = "r1"\nfiles = ["a.c"]\nrationale = ""\nmitigation = "m"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_deviations(p)

            p.write_text(
                'schema_version = 1\n'
                '[[deviation]]\nid = "DEV-1"\nrule = "r1"\nfiles = ["a.c"]\nrationale = "r"\nmitigation = "m"\n'
                '[[deviation]]\nid = "DEV-1"\nrule = "r2"\nfiles = ["a.c"]\nrationale = "r"\nmitigation = "m"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_deviations(p)

    def test_sync_and_check_sync_detects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[misra]\nmode = "strict"\nsync_clang_tidy = ".clang-tidy"\n',
                encoding="utf-8",
            )
            self.assertEqual(cli_main(["--manifest", str(manifest), "validate"]), 0)
            self.assertEqual(cli_main(["--manifest", str(manifest), "check-sync"]), 1)
            self.assertEqual(cli_main(["--manifest", str(manifest), "sync"]), 0)
            self.assertEqual(cli_main(["--manifest", str(manifest), "check-sync"]), 0)

            ct = root / ".clang-tidy"
            ct.write_text(ct.read_text(encoding="utf-8") + "# manual drift\n", encoding="utf-8")
            self.assertEqual(cli_main(["--manifest", str(manifest), "check-sync"]), 1)


class CTestCoverageIntegrationTests(unittest.TestCase):
    def test_header_only_ctest_mcdc_and_offline_from_dir_and_unmapped_source_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "third_party").mkdir()
            (root / "tests").mkdir()

            # Third-party header with untested branch (must be excluded from coverage report)
            (root / "third_party" / "ext.hpp").write_text(
                "#ifndef EXT_HPP\n#define EXT_HPP\ninline int ext_unused(int x) { return x > 0 ? 1 : -1; }\n#endif\n",
                encoding="utf-8",
            )
            # Owned header-only C++17 library with a 2-condition MC/DC decision
            (root / "include" / "math_guard.hpp").write_text(
                "#ifndef MATH_GUARD_HPP\n#define MATH_GUARD_HPP\n"
                "inline bool in_band(int x, int lo, int hi) noexcept {\n"
                "    return (x >= lo) && (x <= hi);\n"
                "}\n#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_math.cpp").write_text(
                '#include "math_guard.hpp"\n#include "ext.hpp"\n'
                "int main() {\n"
                "    if (!in_band(5, 0, 10)) return 1;\n"
                "    if (in_band(-1, 0, 10)) return 2;\n"
                "    if (in_band(11, 0, 10)) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_hdr LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(demo_test tests/test_math.cpp)\n"
                "target_compile_features(demo_test PRIVATE cxx_std_17)\n"
                "target_include_directories(demo_test PRIVATE include third_party)\n"
                "add_test(NAME demo_test COMMAND demo_test)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-hdr"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n'
                'baseline = "docs/coverage_baseline.json"\nbaseline_md = "docs/coverage_baseline.md"\n',
                encoding="utf-8",
            )

            build_dir = root / "build-cov"
            rc = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "coverage",
                    "--build-dir",
                    str(build_dir),
                    "--no-html",
                    "--write-baseline",
                    "--write-baseline-md",
                ]
            )
            self.assertEqual(rc, 0)

            base_json = json.loads((root / "docs" / "coverage_baseline.json").read_text(encoding="utf-8"))
            self.assertEqual(base_json["schema_version"], 1)
            self.assertEqual(base_json["configs"]["default"]["totals"]["lines"]["percent"], 100.0)
            self.assertEqual(base_json["configs"]["default"]["totals"]["branches"]["percent"], 100.0)
            self.assertEqual(base_json["configs"]["default"]["totals"]["mcdc"]["percent"], 100.0)
            self.assertEqual([f["file"] for f in base_json["configs"]["default"]["files"]], ["include/math_guard.hpp"])

            # Offline --from-dir with empty PATH must succeed
            offline = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sfwa_qa",
                    "--manifest",
                    str(manifest),
                    "coverage",
                    "--from-dir",
                    str(build_dir / "coverage"),
                ],
                env={"PATH": "", "PYTHONPATH": str(QA_ROOT)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(offline.returncode, 0, offline.stdout + offline.stderr)

            # Disabling MC/DC against an MC/DC baseline must fail with MISSING
            rc_missing = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "coverage",
                    "--from-dir",
                    str(build_dir / "coverage"),
                    "--no-mcdc",
                ]
            )
            self.assertEqual(rc_missing, 1)

            # Adding an unlinked compiled source file under src/ must trigger require_all_sources_mapped failure
            (root / "src").mkdir()
            (root / "src" / "orphan.cpp").write_text("int orphan(int x) { return x + 1; }\n", encoding="utf-8")
            rc_unmapped = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "coverage",
                    "--from-dir",
                    str(build_dir / "coverage"),
                ]
            )
            self.assertEqual(rc_unmapped, 1)


class MisraAndSymbolsIntegrationTests(unittest.TestCase):
    def test_misra_c_cpp_structural_deviations_stale_and_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "docs").mkdir()

            # Deliberate #pragma once (structural) + C MISRA 7.2/10.4 + C++ const_cast (clang-tidy)
            (root / "include" / "api.hpp").write_text(
                "#pragma once\n"
                "#include <cstdint>\n"
                "int mutate_const(const int& x) noexcept;\n",
                encoding="utf-8",
            )
            (root / "src" / "api.cpp").write_text(
                '#include "api.hpp"\n'
                "int mutate_const(const int& x) noexcept {\n"
                "    int& ref = const_cast<int&>(x);\n"
                "    return ref;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src" / "prim.c").write_text(
                "#include <stdint.h>\n"
                "uint32_t mask_hi(uint32_t v) {\n"
                "    return v & 0x80000000;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_misra LANGUAGES C CXX)\n"
                "add_library(demo_c STATIC src/prim.c)\n"
                "target_compile_features(demo_c PUBLIC c_std_99)\n"
                "add_library(demo_cpp STATIC src/api.cpp)\n"
                "target_compile_features(demo_cpp PUBLIC cxx_std_17)\n"
                "target_include_directories(demo_cpp PUBLIC include)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-misra"\nlanguages = ["c99", "c++17"]\n'
                'sources = ["include/**/*.hpp", "src/**/*.c", "src/**/*.cpp"]\n'
                '[misra]\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "cpp2023"\n'
                'deviations = "docs/misra_deviations.toml"\nbaseline = "docs/misra_baseline.json"\n',
                encoding="utf-8",
            )

            # Strict mode fails with undeviated findings
            rc_strict_fail = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-misra")])
            self.assertEqual(rc_strict_fail, 1)

            # Switch to ratchet mode, capture baseline -> passes
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace('mode = "strict"', 'mode = "ratchet"'),
                encoding="utf-8",
            )
            rc_write = cli_main(
                ["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-misra"), "--write-baseline"]
            )
            self.assertEqual(rc_write, 0)
            baseline_data = json.loads((root / "docs" / "misra_baseline.json").read_text(encoding="utf-8"))
            self.assertIn("include/api.hpp", baseline_data["findings"])
            self.assertIn("misra-cpp2023-19.6.1", baseline_data["findings"]["include/api.hpp"])
            self.assertIn("src/api.cpp", baseline_data["findings"])
            self.assertIn("cppcoreguidelines-pro-type-const-cast", baseline_data["findings"]["src/api.cpp"])
            self.assertIn("src/prim.c", baseline_data["findings"])
            self.assertIn("misra-c2012-7.2", baseline_data["findings"]["src/prim.c"])

            # Verify no cppcheck dump files leaked into src/
            self.assertEqual(list((root / "src").glob("*.dump")), [])

            # Add a new unbraced if in api.cpp -> ratchet must fail!
            (root / "src" / "api.cpp").write_text(
                '#include "api.hpp"\n'
                "int mutate_const(const int& x) noexcept {\n"
                "    if (x == 0) return 0;\n"
                "    int& ref = const_cast<int&>(x);\n"
                "    return ref;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_regr = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-misra")])
            self.assertEqual(rc_regr, 1)

            # Revert api.cpp and add a stale deviation -> must fail on stale deviation!
            (root / "src" / "api.cpp").write_text(
                '#include "api.hpp"\n'
                "int mutate_const(const int& x) noexcept {\n"
                "    int& ref = const_cast<int&>(x);\n"
                "    return ref;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "docs" / "misra_deviations.toml").write_text(
                'schema_version = 1\n'
                '[[deviation]]\nid = "DEV-STALE"\nrule = "nonexistent-rule"\nfiles = ["src/api.cpp"]\n'
                'rationale = "test"\nmitigation = "test"\n',
                encoding="utf-8",
            )
            rc_stale = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-misra")])
            self.assertEqual(rc_stale, 1)

    def test_symbols_check_with_arm_none_eabi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_c = root / "clean.c"
            clean_o = root / "clean.o"
            clean_c.write_text("float addf(float a, float b) { return a + b; }\n", encoding="utf-8")

            bad_c = root / "bad.c"
            bad_o = root / "bad.o"
            bad_c.write_text("#include <stdlib.h>\nvoid* alloc_one(void) { return malloc(4); }\n", encoding="utf-8")

            flags = ["-mcpu=cortex-m7", "-mthumb", "-mfpu=fpv5-sp-d16", "-mfloat-abi=hard", "-O2", "-c"]
            subprocess.run(["arm-none-eabi-gcc", *flags, str(clean_c), "-o", str(clean_o)], check=True)
            subprocess.run(["arm-none-eabi-gcc", *flags, str(bad_c), "-o", str(bad_o)], check=True)

            self.assertEqual(
                cli_main(["symbols", "--profile", "zero-heap", "--profile", "no-double-softfloat", str(clean_o)]),
                0,
            )
            self.assertEqual(
                cli_main(["symbols", "--profile", "zero-heap", str(bad_o)]),
                1,
            )


class Phase1PrequalificationTests(unittest.TestCase):
    def test_resources_stack_usage_dynamic_rejection_and_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "leaf.c").write_text(
                "int add_buf(int x) {\n"
                "    volatile int buf[16];\n"
                "    buf[0] = x;\n"
                "    return buf[0];\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_res LANGUAGES C)\n"
                "add_library(demo_leaf STATIC src/leaf.c)\n"
                "target_compile_features(demo_leaf PUBLIC c_std_99)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-res"\nlanguages = ["c99"]\nsources = ["src/**/*.c"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"\n'
                'artifacts = ["libdemo_leaf.a"]\n'
                '[resources]\nenabled = true\nforbid_dynamic_stack = true\n'
                'max_function_stack_bytes = 256\nmax_flash_bytes = 4096\nmax_ram_bytes = 256\n',
                encoding="utf-8",
            )

            out_dir = root / "res-out"
            rc_ok = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "resources",
                    "--build-dir",
                    str(root / "b-res"),
                    "--out-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc_ok, 0)
            rep = json.loads((out_dir / "resources.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["stack_summary"]["dynamic_count"], 0)
            self.assertGreaterEqual(rep["stack_summary"]["max_function_stack_bytes"], 64)
            self.assertTrue((out_dir / "resources.md").is_file())

            # Exceeding max_function_stack_bytes budget must fail
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace(
                    "max_function_stack_bytes = 256", "max_function_stack_bytes = 16"
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-res")]),
                1,
            )

            # Restoring budget but adding a dynamic VLA function must fail forbid_dynamic_stack
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace(
                    "max_function_stack_bytes = 16", "max_function_stack_bytes = 256"
                ),
                encoding="utf-8",
            )
            (root / "src" / "leaf.c").write_text(
                "int bad_vla(int n) {\n"
                "    volatile int arr[n];\n"
                "    arr[0] = n;\n"
                "    return arr[0];\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-res")]),
                1,
            )

    def test_svr_and_release_pack_and_safety_manual_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "docs").mkdir()
            (root / "spec").mkdir()

            (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            (root / "spec" / "spec.md").write_text("# Spec\n", encoding="utf-8")
            (root / "include" / "ok.hpp").write_text(
                "#ifndef OK_HPP\n#define OK_HPP\ninline int ok_val(int x) noexcept { return x + 1; }\n#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_ok.cpp").write_text(
                '#include "ok.hpp"\nint main() { return ok_val(1) == 2 ? 0 : 1; }\n',
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_qdp LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_ok tests/test_ok.cpp)\n"
                "target_compile_features(test_ok PRIVATE cxx_std_17)\n"
                "target_include_directories(test_ok PRIVATE include)\n"
                "add_test(NAME test_ok COMMAND test_ok)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-qdp"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[prequal]\nspdx_license = "MIT"\nsafety_manual = "docs/safety_manual.md"\n',
                encoding="utf-8",
            )

            # Incomplete safety manual must fail `validate`
            (root / "docs" / "safety_manual.md").write_text("# Incomplete\n## Scope & Pre-Qualification Boundary\n", encoding="utf-8")
            self.assertEqual(cli_main(["--manifest", str(manifest), "validate"]), 1)

            # Copy official template -> `validate` passes
            template = (QA_ROOT / "configs" / "safety-manual-template.md").read_text(encoding="utf-8")
            (root / "docs" / "safety_manual.md").write_text(template, encoding="utf-8")
            self.assertEqual(cli_main(["--manifest", str(manifest), "validate"]), 0)

            # Generate SVR via `test-report`
            svr_dir = root / "svr-out"
            rc_svr = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "test-report",
                    "--build-dir",
                    str(root / "b-svr"),
                    "--out-dir",
                    str(svr_dir),
                ]
            )
            self.assertEqual(rc_svr, 0)
            svr = json.loads((svr_dir / "svr.json").read_text(encoding="utf-8"))
            self.assertEqual(svr["summary"]["overall_status"], "PASS")
            self.assertEqual(svr["summary"]["passed"], 1)
            self.assertEqual(len(svr["test_binaries"]), 1)
            self.assertEqual(len(svr["test_binaries"][0]["sha256"]), 64)

            # Assemble QDP via `release-pack` with sample OPR export + tarball
            opr_in = root / "oprs.json"
            opr_in.write_text(
                json.dumps(
                    [
                        {"number": 7, "title": "Bounds check", "labels": [{"name": "safety-impact"}], "state": "OPEN"},
                        {"number": 8, "title": "Docs typo", "labels": [{"name": "docs"}], "state": "OPEN"},
                    ]
                ),
                encoding="utf-8",
            )
            qdp_dir = root / "qdp-out"
            tar_path = root / "qdp.tar.gz"
            rc_qdp = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "release-pack",
                    "--out-dir",
                    str(qdp_dir),
                    "--release-version",
                    "v0.1.0-test",
                    "--opr-file",
                    str(opr_in),
                    "--svr-dir",
                    str(svr_dir),
                    "--tarball",
                    str(tar_path),
                ]
            )
            self.assertEqual(rc_qdp, 0)
            self.assertTrue(tar_path.is_file())

            sci = json.loads((qdp_dir / "SCI.json").read_text(encoding="utf-8"))
            self.assertEqual(sci["spdx_license"], "MIT")
            self.assertTrue(sci["license_file_present"])
            self.assertEqual([i["path"] for i in sci["items"]["sources"]], ["include/ok.hpp"])

            opr = json.loads((qdp_dir / "OPR.json").read_text(encoding="utf-8"))
            self.assertEqual(opr["open_count"], 2)
            self.assertEqual(opr["safety_relevant_count"], 1)

            # Verify every line in SHA256SUMS.txt matches actual file hash on disk
            from sfwa_qa.test_report import sha256_file

            sums_lines = (qdp_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(sums_lines), 6)
            for line in sums_lines:
                expected_hash, rel_path = line.split("  ", 1)
                self.assertEqual(sha256_file(qdp_dir / rel_path), expected_hash)


if __name__ == "__main__":
    unittest.main()
