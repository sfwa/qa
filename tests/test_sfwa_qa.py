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

    def test_init_scaffolds_cpp_prequal_and_c11_repos_without_clobbering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpp_root = Path(tmp) / "cpp-lib"
            cpp_root.mkdir()
            rc = cli_main(
                [
                    "init",
                    "--dir",
                    str(cpp_root),
                    "--name",
                    "sfwa/demo-cpp",
                    "--lang",
                    "c++17",
                    "--embedded",
                    "--prequal",
                    "--dal",
                    "B",
                ]
            )
            self.assertEqual(rc, 0)
            mpath = cpp_root / ".sfwa-qa.toml"
            self.assertTrue(mpath.is_file())
            self.assertTrue((cpp_root / ".clang-tidy").is_file())
            self.assertTrue((cpp_root / "docs" / "safety_manual.md").is_file())
            self.assertTrue((cpp_root / "docs" / "misra_deviations.toml").is_file())
            self.assertTrue((cpp_root / "docs" / "misra_baseline.json").is_file())
            self.assertTrue((cpp_root / "docs" / "deactivated_code.toml").is_file())
            self.assertTrue((cpp_root / "spec" / "reqs" / "core.toml").is_file())
            self.assertTrue((cpp_root / ".github" / "workflows" / "ci.yml").is_file())
            self.assertEqual(cli_main(["--manifest", str(mpath), "validate"]), 0)
            self.assertEqual(cli_main(["--manifest", str(mpath), "check-sync"]), 0)

            # Re-running without --force must preserve existing files
            (cpp_root / "docs" / "misra_deviations.toml").write_text("schema_version = 1\n# custom\n", encoding="utf-8")
            self.assertEqual(
                cli_main(["init", "--dir", str(cpp_root), "--name", "sfwa/demo-cpp", "--lang", "c++17", "--embedded", "--prequal"]),
                0,
            )
            self.assertIn("# custom", (cpp_root / "docs" / "misra_deviations.toml").read_text(encoding="utf-8"))

            # Pure C11 repo should not generate .clang-tidy and must pass validate
            c_root = Path(tmp) / "c-lib"
            c_root.mkdir()
            self.assertEqual(
                cli_main(["init", "--dir", str(c_root), "--name", "sfwa/demo-c", "--lang", "c11", "--misra-mode", "strict", "--embedded"]),
                0,
            )
            self.assertFalse((c_root / ".clang-tidy").exists())
            self.assertEqual(cli_main(["--manifest", str(c_root / ".sfwa-qa.toml"), "validate"]), 0)

    def test_docker_context_sha256_respects_dockerignore_and_detects_input_changes(self) -> None:
        from sfwa_qa.release_pack import compute_docker_context_sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / "sfwa_qa").mkdir()
            (root / "tests").mkdir()
            (root / ".dockerignore").write_text(".git\n.github\nREADME.md\ntests\n**/*.pyc\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM ubuntu:24.04\n", encoding="utf-8")
            (root / "sfwa_qa" / "__init__.py").write_text('__version__ = "0.1.1"\n', encoding="utf-8")
            (root / ".github" / "workflows" / "embedded-qa.yml").write_text("image: a\n", encoding="utf-8")
            (root / "README.md").write_text("# v1\n", encoding="utf-8")
            (root / "tests" / "test_x.py").write_text("# t1\n", encoding="utf-8")

            h1 = compute_docker_context_sha256(root)

            # Editing ignored workflow/doc/test files must NOT change the Docker context hash
            (root / ".github" / "workflows" / "embedded-qa.yml").write_text("image: b\n", encoding="utf-8")
            (root / "README.md").write_text("# v2\n", encoding="utf-8")
            (root / "tests" / "test_x.py").write_text("# t2\n", encoding="utf-8")
            self.assertEqual(compute_docker_context_sha256(root), h1)

            # Editing Python source MUST change the hash
            (root / "sfwa_qa" / "__init__.py").write_text('__version__ = "0.1.1"\n# fix\n', encoding="utf-8")
            h2 = compute_docker_context_sha256(root)
            self.assertNotEqual(h2, h1)

            # Editing Dockerfile MUST change the hash
            (root / "Dockerfile").write_text("FROM ubuntu:24.04\nRUN true\n", encoding="utf-8")
            self.assertNotEqual(compute_docker_context_sha256(root), h2)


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
                '[misra]\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "clang-tidy-safety"\n'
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
                'rationale = "test"\nmitigation = "test"\napproved_by = "qa-lead"\n',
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


class Phase2And3PrequalificationTests(unittest.TestCase):
    def test_trace_bidirectional_rtm_and_gap_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "spec" / "reqs").mkdir(parents=True)
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "spec" / "reqs" / "core.toml").write_text(
                'schema_version = 1\n'
                '[[requirement]]\n'
                'id = "REQ-HLR-001"\nlevel = "HLR"\ntitle = "Clamp value"\n'
                'text = "The library shall clamp values into [lo, hi]."\n'
                'verification = ["test"]\ntest_types = ["normal", "robustness"]\n'
                '[[requirement]]\n'
                'id = "REQ-LLR-001"\nlevel = "LLR"\nparent = "REQ-HLR-001"\ntitle = "Bound ordering"\n'
                'text = "When lo > hi, clamp shall return lo."\n'
                'verification = ["test"]\ntest_types = ["normal", "robustness"]\n'
                '[[requirement]]\n'
                'id = "CON-001"\nlevel = "CON"\ntitle = "Caller validates range"\n'
                'text = "Integrator shall ensure deterministic invocation."\n'
                'verification = ["inspection"]\n',
                encoding="utf-8",
            )
            (root / "src" / "clamp.cpp").write_text(
                "// @implements REQ-HLR-001, REQ-LLR-001\n"
                "int clamp_val(int x, int lo, int hi) noexcept {\n"
                "    if (lo > hi) { return lo; }\n"
                "    return x < lo ? lo : (x > hi ? hi : x);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_clamp.cpp").write_text(
                "// @verifies REQ-HLR-001 [normal, robustness]\n"
                "// @verifies REQ-LLR-001 [normal, robustness]\n"
                "int main() { return 0; }\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-trace"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[trace]\nenabled = true\nspecs = ["spec/reqs/*.toml"]\ntest_files = ["tests/**/*.cpp"]\n'
                'require_all_sources_traced = true\nrequire_all_tests_traced = true\nrequire_robustness_tests = true\n',
                encoding="utf-8",
            )

            out_dir = root / "trace-out"
            self.assertEqual(cli_main(["--manifest", str(manifest), "validate"]), 0)
            self.assertEqual(cli_main(["--manifest", str(manifest), "trace", "--out-dir", str(out_dir)]), 0)
            rtm = json.loads((out_dir / "rtm.json").read_text(encoding="utf-8"))
            self.assertEqual(rtm["summary"]["total_requirements"], 3)
            self.assertEqual(rtm["summary"]["violation_count"], 0)
            self.assertTrue((out_dir / "rtm.md").is_file())

            # Remove robustness tag -> must fail
            (root / "tests" / "test_clamp.cpp").write_text(
                "// @verifies REQ-HLR-001 [normal]\n"
                "// @verifies REQ-LLR-001 [normal, robustness]\n"
                "int main() { return 0; }\n",
                encoding="utf-8",
            )
            self.assertEqual(cli_main(["--manifest", str(manifest), "trace", "--out-dir", str(out_dir)]), 1)

            # Restore robustness tag, add dangling anchor -> must fail
            (root / "tests" / "test_clamp.cpp").write_text(
                "// @verifies REQ-HLR-001 [normal, robustness]\n"
                "// @verifies REQ-LLR-001 [normal, robustness]\n"
                "// @verifies REQ-DOES-NOT-EXIST [normal]\n"
                "int main() { return 0; }\n",
                encoding="utf-8",
            )
            self.assertEqual(cli_main(["--manifest", str(manifest), "trace", "--out-dir", str(out_dir)]), 1)

            # Restore test file, add untraced source -> must fail
            (root / "tests" / "test_clamp.cpp").write_text(
                "// @verifies REQ-HLR-001 [normal, robustness]\n"
                "// @verifies REQ-LLR-001 [normal, robustness]\n"
                "int main() { return 0; }\n",
                encoding="utf-8",
            )
            (root / "src" / "untraced.cpp").write_text("int untraced() { return 1; }\n", encoding="utf-8")
            self.assertEqual(cli_main(["--manifest", str(manifest), "trace", "--out-dir", str(out_dir)]), 1)

    def test_target_test_qemu_cortex_m_stack_hwm_and_custom_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "sum.hpp").write_text(
                "#ifndef SUM_HPP\n#define SUM_HPP\n#include <cstdint>\n"
                "std::uint32_t sum_two(std::uint32_t a, std::uint32_t b) noexcept;\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "sum.cpp").write_text(
                '#include "sum.hpp"\n'
                "std::uint32_t sum_two(std::uint32_t a, std::uint32_t b) noexcept { return a + b; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_a.cpp").write_text(
                '#include "sum.hpp"\n#include <cstdio>\n'
                'int main() { std::printf("test_a ok\\n"); return sum_two(2U, 3U) == 5U ? 0 : 1; }\n',
                encoding="utf-8",
            )
            (root / "tests" / "test_b.cpp").write_text(
                '#include "sum.hpp"\n#include <cstdio>\n'
                'int main() { std::printf("test_b ok\\n"); return sum_two(10U, 20U) == 30U ? 0 : 2; }\n',
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_qemu LANGUAGES CXX)\n"
                "add_library(demo_sum STATIC src/sum.cpp)\n"
                "target_compile_features(demo_sum PUBLIC cxx_std_17)\n"
                "target_include_directories(demo_sum PUBLIC include)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-qemu"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2 -ffunction-sections -fdata-sections"\n'
                'cxx_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2 -fno-exceptions -fno-rtti -fno-threadsafe-statics -ffunction-sections -fdata-sections"\n'
                'artifacts = ["libdemo_sum.a"]\n'
                '[target_test]\nenabled = true\nmode = "qemu_cortex_m"\nmachine = "mps2-an500"\ncpu = "cortex-m7"\n'
                'trap_unaligned = true\ninclude_dirs = ["include"]\n'
                'test_sources = ["tests/test_a.cpp", "tests/test_b.cpp"]\n'
                'max_stack_hwm_bytes = 65536\n',
                encoding="utf-8",
            )

            out_dir = root / "tgt-out"
            rc_ok = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "target-test",
                    "--build-dir",
                    str(root / "b-tgt"),
                    "--out-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc_ok, 0)
            rep = json.loads((out_dir / "target_svr.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "PASS")
            self.assertEqual(rep["target_exit_code"], 0)
            self.assertGreater(rep["stack_hwm_bytes"], 0)
            self.assertIn("test_a ok", rep["console_output"])
            self.assertIn("test_b ok", rep["console_output"])
            self.assertEqual(len(rep["elf_sha256"]), 64)

            # Impossibly small stack HWM budget must fail
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace("max_stack_hwm_bytes = 65536", "max_stack_hwm_bytes = 4"),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "target-test", "--build-dir", str(root / "b-tgt"), "--out-dir", str(out_dir)]),
                1,
            )

            # Failing test must return non-zero
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace("max_stack_hwm_bytes = 4", "max_stack_hwm_bytes = 65536"),
                encoding="utf-8",
            )
            (root / "tests" / "test_b.cpp").write_text("int main() { return 7; }\n", encoding="utf-8")
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "target-test", "--build-dir", str(root / "b-tgt"), "--out-dir", str(out_dir)]),
                1,
            )

            # custom_command mode
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-custom"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[target_test]\nenabled = true\nmode = "custom_command"\n'
                'command = ["python3", "-c", "print(\'custom target ok\')"]\n',
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "target-test", "--out-dir", str(out_dir)]),
                0,
            )

    def test_coupling_dynamic_coverage_and_mutable_global_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "b.hpp").write_text(
                "#ifndef B_HPP\n#define B_HPP\nint helper_b(int x) noexcept;\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "b.cpp").write_text(
                '#include "b.hpp"\nint helper_b(int x) noexcept { return x * 2; }\n',
                encoding="utf-8",
            )
            (root / "include" / "a.hpp").write_text(
                "#ifndef A_HPP\n#define A_HPP\nint entry_a(int x, bool flag) noexcept;\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "a.cpp").write_text(
                '#include "a.hpp"\n#include "b.hpp"\n'
                "int entry_a(int x, bool flag) noexcept {\n"
                "    if (x > 0 && flag) { return helper_b(x) + 1; }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_ab.cpp").write_text(
                '#include "a.hpp"\n'
                "int main() {\n"
                "    if (entry_a(3, true) != 7) return 1;\n"
                "    if (entry_a(0, true) != 0) return 2;\n"
                "    if (entry_a(3, false) != 0) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_cpl LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_library(demo_ab STATIC src/a.cpp src/b.cpp)\n"
                "target_compile_features(demo_ab PUBLIC cxx_std_17)\n"
                "target_include_directories(demo_ab PUBLIC include)\n"
                "add_executable(test_ab tests/test_ab.cpp)\n"
                "target_link_libraries(test_ab PRIVATE demo_ab)\n"
                "add_test(NAME test_ab COMMAND test_ab)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-cpl"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n'
                '[coupling]\nenabled = true\nforbid_mutable_globals = true\nrequire_all_controls_covered = true\n',
                encoding="utf-8",
            )

            cov_build = root / "b-cov"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(cov_build), "--no-html"]),
                0,
            )

            cpl_out = root / "cpl-out"
            rc_cpl = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "coupling",
                    "--build-dir",
                    str(root / "b-cpl"),
                    "--out-dir",
                    str(cpl_out),
                    "--coverage-dir",
                    str(cov_build / "coverage"),
                ]
            )
            self.assertEqual(rc_cpl, 0)
            rep = json.loads((cpl_out / "coupling.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["control_edge_count"], 1)
            self.assertEqual(rep["summary"]["covered_control_edges"], 1)
            self.assertEqual(rep["summary"]["mutable_global_count"], 0)
            self.assertEqual(rep["control_couplings"][0]["caller_module"], "src/a.cpp")
            self.assertEqual(rep["control_couplings"][0]["callee_module"], "src/b.cpp")

            # Add mutable global -> must fail forbid_mutable_globals
            (root / "src" / "b.cpp").write_text(
                '#include "b.hpp"\nint g_mutable_state = 0;\nint helper_b(int x) noexcept { return x * 2 + g_mutable_state; }\n',
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(manifest),
                        "coupling",
                        "--build-dir",
                        str(root / "b-cpl"),
                        "--out-dir",
                        str(cpl_out),
                    ]
                ),
                1,
            )

    def test_do332_oot_inventory_deactivated_code_and_scorecard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "docs").mkdir()

            (root / "include" / "iface.hpp").write_text(
                "#ifndef IFACE_HPP\n#define IFACE_HPP\n"
                "class Base {\n"
                "public:\n"
                "    virtual ~Base() = default;\n"
                "    virtual int eval(int x) const noexcept = 0;\n"
                "};\n"
                "class Impl final : public Base {\n"
                "public:\n"
                "    int eval(int x) const noexcept override;\n"
                "};\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "iface.cpp").write_text(
                '#include "iface.hpp"\n'
                "int Impl::eval(int x) const noexcept {\n"
                "#ifdef DEMO_FAST_PATH\n"
                "    return x;\n"
                "#else\n"
                "    return x + 1;\n"
                "#endif\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_d3 LANGUAGES CXX)\n"
                "add_library(demo_d3 STATIC src/iface.cpp)\n"
                "target_compile_features(demo_d3 PUBLIC cxx_std_17)\n"
                "target_include_directories(demo_d3 PUBLIC include)\n",
                encoding="utf-8",
            )
            (root / "docs" / "deactivated_code.toml").write_text(
                'schema_version = 1\n'
                '[[entry]]\n'
                'id = "DEACT-001"\nkind = "compile_option"\nsymbol = "DEMO_FAST_PATH"\nfiles = ["src/iface.cpp"]\n'
                'rationale = "Optional fast-path configuration."\n'
                'verification = "Disabled in flight configuration."\n',
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-d3"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'cxx_flags = "-mcpu=cortex-m7 -mthumb -O2 -fno-exceptions -fno-rtti -fno-threadsafe-statics"\n'
                'artifacts = ["libdemo_d3.a"]\n'
                '[do332]\nenabled = true\ndeactivated_code = "docs/deactivated_code.toml"\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )

            d3_out = root / "d3-out"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "do332", "--build-dir", str(root / "b-d3"), "--out-dir", str(d3_out)]),
                0,
            )
            d3 = json.loads((d3_out / "do332.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(d3["virtual_methods"]), 1)
            self.assertEqual(len(d3["object_inspection"]["rtti_symbols"]), 0)
            self.assertEqual(len(d3["object_inspection"]["exception_symbols"]), 0)
            self.assertEqual(len(d3["object_inspection"]["init_array_sections"]), 0)
            self.assertEqual(d3["deactivated_registry"][0]["matched_count"], 1)

            # Scorecard DAL A vs DAL C
            sc_out = root / "sc-out"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--do332-dir", str(d3_out), "--out-dir", str(sc_out)]),
                0,
            )
            sc_a = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(sc_a["catalog_total_objectives"], 71)
            self.assertEqual(sc_a["applicable_count"], 71)
            self.assertEqual(sc_a["independence_count"], 30)
            a7_5 = next(o for o in sc_a["objectives"] if o["id"] == "A-7.5")
            a7_9 = next(o for o in sc_a["objectives"] if o["id"] == "A-7.9")
            self.assertEqual(a7_5["status"], "MISSING")
            self.assertEqual(a7_9["status"], "INTEGRATOR_OWNED")
            # --fail-on-missing must exit 1 when required objectives are missing
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--do332-dir", str(d3_out), "--out-dir", str(sc_out), "--fail-on-missing"]),
                1,
            )
            # DAL C marks MC/DC (A-7.5) and additional generated object code (A-7.9) as N/A
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--dal", "C", "--do332-dir", str(d3_out), "--out-dir", str(sc_out)]),
                0,
            )
            sc_c = json.loads((sc_out / "scorecard_dal_C.json").read_text(encoding="utf-8"))
            self.assertEqual(sc_c["applicable_count"], 62)
            self.assertEqual(sc_c["independence_count"], 5)
            self.assertEqual(next(o for o in sc_c["objectives"] if o["id"] == "A-7.5")["status"], "N/A")
            self.assertEqual(next(o for o in sc_c["objectives"] if o["id"] == "A-7.9")["status"], "N/A")

            # Undocumented #ifdef must fail do332
            (root / "src" / "iface.cpp").write_text(
                (root / "src" / "iface.cpp").read_text(encoding="utf-8") + "#ifdef SECRET_SWITCH\n#endif\n",
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "do332", "--build-dir", str(root / "b-d3"), "--out-dir", str(d3_out)]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
