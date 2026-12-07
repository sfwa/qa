"""Known-bad and correctness regression tests for every finding in the v0.2.0 reviews.

Covers:
  - R1: Unincluded executable headers & uninstantiated class-template methods in coverage.
  - R2: Call-site dynamic control coupling (caller & callee covered separately, call-site count == 0)
        and missing --coverage-dir fail-closed behavior.
  - R3: Missing ratchet coverage baseline fails closed.
  - R4 & A-4.6: Header-only traceability (untraced executable header, 0/0 rejection, LLR->HLR parent check).
  - R5 & M6: Whole-program cppcheck cross-TU MISRA C:2012 Rule 8.6 + --platform=arm32-wchar_t4.
  - R6: Zero-count metrics reported as n/a (not 0.0% false failure) + --no-mcdc threshold vs baseline.
  - R7: Glob-based forbidden symbol profiles (C++17 aligned new/delete, __aeabi_dcmplt, libm atanf/fmodf).
  - R8: Preprocessor comment stripping, exact include-guard shape (19.2.1), #pragma & _Pragma (19.6.1).
  - R9 & T4: Clang AST OOT analysis (multi-line MI caught, template base P<int, float> clean,
        transitive max_inheritance_depth, recursive *.a discovery in subdirectories, empty archive guard).
  - R10: Exact raw-count coverage gating (29,999/30,000 fails 100% threshold & baseline regression).
  - M1-M6: Rejection of c2023/cpp2023, deviation hardening (no '*', no Mandatory rules, approved_by required,
        no repo-wide files globs, no global_clang_tidy_disable), mapped-sources completeness in MISRA,
        same-file violation swap-in & --fail-on-loose-baseline, clang-tidy error exit code never ignored.
  - C1/C2/C3: min_region gating, per-file baseline regression, wrapped CTest command unwrapping.
  - T1 & SVR/host-tests: Empty CTest selection fails host-tests, skipped test fails test-report without
        --allow-skipped-reason, --from-junit revision provenance verification & reuse justification,
        trace --svr-dir verification against passing SVR test cases.
  - T2: Cross-module global read/write data coupling & header-only template/inline control coupling.
  - T3 & .noinit: -fcallgraph-info=su worst-case call-path stack depth, recursion detection,
        and ELF SHF_ALLOC .noinit RAM accounting.
  - T5 & QEMU HWM: DIV_0_TRP default faults on divide-by-zero, default trap_unaligned=false parity,
        and exact stack HWM calibration (>= 505 B depth fails 505 B budget).
  - S1-S6 & QDP safety: Complete 71-objective catalog counts (DAL A/B/C/D), live-evidence-only scorecard,
        C++ A-5.4 capped at PARTIAL vs pure-C strict PREQUALIFIED, cross-artifact git_commit provenance check,
        release-pack data-loss guard refusing to wipe unrelated non-empty --out-dir, workflow audit, and
        full end-to-end pure-C pre-qualification pipeline passing `scorecard --fail-on-missing`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

QA_ROOT = Path(__file__).resolve().parent.parent
if str(QA_ROOT) not in sys.path:
    sys.path.insert(0, str(QA_ROOT))

from sfwa_qa.cli import main as cli_main
from sfwa_qa.coverage import (
    _metric_meets_threshold,
    _metric_regressed,
    check_against_baseline,
)
from sfwa_qa.manifest import ManifestError, load_deviations, load_manifest


def _git_init_and_commit(root: Path, msg: str = "initial") -> str:
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.email", "test@sfwa.local"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.name", "SFWA Test"], cwd=str(root), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(root), check=True)
    subprocess.run(["git", "commit", "-qm", msg], cwd=str(root), check=True)
    return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=str(root), text=True).strip()


class ManifestAndDeviationHardeningTests(unittest.TestCase):
    """M1, M2, M3: Standards honesty and strict deviation validation."""

    def test_rejects_c2023_and_cpp2023_standards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ".sfwa-qa.toml"
            p.write_text(
                'schema_version = 1\n'
                '[project]\nname = "demo"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[misra]\nmode = "strict"\nc_standard = "c2023"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError) as cm:
                load_manifest(p)
            self.assertIn("c2012", str(cm.exception))

            p.write_text(
                'schema_version = 1\n'
                '[project]\nname = "demo"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[misra]\nmode = "strict"\ncpp_standard = "cpp2023"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError) as cm2:
                load_manifest(p)
            self.assertIn("clang-tidy-safety", str(cm2.exception))

    def test_deviation_rejects_wildcards_mandatory_rules_missing_approver_and_global_disable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dev.toml"
            bad_cases = [
                # Missing approved_by
                (
                    'schema_version = 1\n[[deviation]]\nid = "D1"\nrule = "misra-c2012-7.2"\n'
                    'files = ["src/a.c"]\nrationale = "r"\nmitigation = "m"\n',
                    "approved_by",
                ),
                # Wildcard rule
                (
                    'schema_version = 1\n[[deviation]]\nid = "D2"\nrule = "*"\n'
                    'files = ["src/a.c"]\nrationale = "r"\nmitigation = "m"\napproved_by = "lead"\n',
                    "wildcard",
                ),
                # Mandatory MISRA C:2012 rule (9.1)
                (
                    'schema_version = 1\n[[deviation]]\nid = "D3"\nrule = "misra-c2012-9.1"\n'
                    'files = ["src/a.c"]\nrationale = "r"\nmitigation = "m"\napproved_by = "lead"\n',
                    "Mandatory",
                ),
                # Repo-wide file glob
                (
                    'schema_version = 1\n[[deviation]]\nid = "D4"\nrule = "misra-c2012-7.2"\n'
                    'files = ["**/*"]\nrationale = "r"\nmitigation = "m"\napproved_by = "lead"\n',
                    "repo-wide",
                ),
                # global_clang_tidy_disable
                (
                    'schema_version = 1\n[[deviation]]\nid = "D5"\nrule = "bugprone-narrowing-conversions"\n'
                    'files = ["src/a.cpp"]\nrationale = "r"\nmitigation = "m"\napproved_by = "lead"\n'
                    'global_clang_tidy_disable = true\n',
                    "global_clang_tidy_disable",
                ),
            ]
            for content, expected_substr in bad_cases:
                p.write_text(content, encoding="utf-8")
                with self.assertRaises(ManifestError, msg=f"Expected failure for {expected_substr}") as cm:
                    load_deviations(p)
                self.assertIn(expected_substr, str(cm.exception))

            # Valid, tightly scoped deviation passes
            p.write_text(
                'schema_version = 1\n[[deviation]]\nid = "D-OK"\nrule = "misra-c2012-7.2"\n'
                'files = ["src/a.c"]\nrationale = "bitmask literal"\nmitigation = "static assert"\n'
                'approved_by = "safety-lead"\n',
                encoding="utf-8",
            )
            devs = load_deviations(p)
            self.assertEqual(len(devs), 1)
            self.assertEqual(devs[0].approved_by, "safety-lead")


class CoverageHardeningTests(unittest.TestCase):
    """R1, R3, R6, R10, C1, C2, C3."""

    def test_r10_raw_count_exact_threshold_and_regression(self) -> None:
        # 29,999 / 30,000 rounds to 100.00% at 2 decimal places, but missed=1 MUST fail 100.0!
        m_29999 = {"count": 30000, "covered": 29999, "missed": 1, "percent": 100.0}
        m_30000 = {"count": 30000, "covered": 30000, "missed": 0, "percent": 100.0}
        self.assertFalse(_metric_meets_threshold(m_29999, 100.0))
        self.assertTrue(_metric_meets_threshold(m_30000, 100.0))
        self.assertTrue(_metric_regressed(m_30000, m_29999))
        self.assertFalse(_metric_regressed(m_30000, m_30000))
        # R6: zero-count metric is vacuously met (n/a)
        m_zero = {"count": 0, "covered": 0, "missed": 0, "percent": None}
        self.assertTrue(_metric_meets_threshold(m_zero, 100.0))

    def test_c2_per_file_baseline_regression_caught_even_when_total_rises(self) -> None:
        baseline = {
            "configs": {
                "default": {
                    "totals": {
                        "regions": {"count": 10, "covered": 8, "missed": 2, "percent": 80.0},
                        "functions": {"count": 2, "covered": 2, "missed": 0, "percent": 100.0},
                        "lines": {"count": 10, "covered": 8, "missed": 2, "percent": 80.0},
                        "branches": {"count": 4, "covered": 3, "missed": 1, "percent": 75.0},
                        "mcdc": {"count": 0, "covered": 0, "missed": 0, "percent": None},
                    },
                    "files": [
                        {
                            "file": "src/a.cpp",
                            "regions": {"count": 4, "covered": 4, "missed": 0, "percent": 100.0},
                            "functions": {"count": 1, "covered": 1, "missed": 0, "percent": 100.0},
                            "lines": {"count": 4, "covered": 4, "missed": 0, "percent": 100.0},
                            "branches": {"count": 2, "covered": 2, "missed": 0, "percent": 100.0},
                            "mcdc": {"count": 0, "covered": 0, "missed": 0, "percent": None},
                        },
                        {
                            "file": "src/b.cpp",
                            "regions": {"count": 6, "covered": 4, "missed": 2, "percent": 66.67},
                            "functions": {"count": 1, "covered": 1, "missed": 0, "percent": 100.0},
                            "lines": {"count": 6, "covered": 4, "missed": 2, "percent": 66.67},
                            "branches": {"count": 2, "covered": 1, "missed": 1, "percent": 50.0},
                            "mcdc": {"count": 0, "covered": 0, "missed": 0, "percent": None},
                        },
                    ],
                }
            }
        }
        # Total improves from 8/10 to 9/10, BUT src/a.cpp regressed from 4/4 to 3/4!
        current = {
            "configs": {
                "default": {
                    "totals": {
                        "regions": {"count": 10, "covered": 9, "missed": 1, "percent": 90.0},
                        "functions": {"count": 2, "covered": 2, "missed": 0, "percent": 100.0},
                        "lines": {"count": 10, "covered": 9, "missed": 1, "percent": 90.0},
                        "branches": {"count": 4, "covered": 3, "missed": 1, "percent": 75.0},
                        "mcdc": {"count": 0, "covered": 0, "missed": 0, "percent": None},
                    },
                    "files": [
                        {
                            "file": "src/a.cpp",
                            "regions": {"count": 4, "covered": 3, "missed": 1, "percent": 75.0},
                            "functions": {"count": 1, "covered": 1, "missed": 0, "percent": 100.0},
                            "lines": {"count": 4, "covered": 3, "missed": 1, "percent": 75.0},
                            "branches": {"count": 2, "covered": 1, "missed": 1, "percent": 50.0},
                            "mcdc": {"count": 0, "covered": 0, "missed": 0, "percent": None},
                        },
                        {
                            "file": "src/b.cpp",
                            "regions": {"count": 6, "covered": 6, "missed": 0, "percent": 100.0},
                            "functions": {"count": 1, "covered": 1, "missed": 0, "percent": 100.0},
                            "lines": {"count": 6, "covered": 6, "missed": 0, "percent": 100.0},
                            "branches": {"count": 2, "covered": 2, "missed": 0, "percent": 100.0},
                            "mcdc": {"count": 0, "covered": 0, "missed": 0, "percent": None},
                        },
                    ],
                }
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "baseline.json"
            bpath.write_text(json.dumps(baseline), encoding="utf-8")
            self.assertFalse(check_against_baseline(current, bpath))

    def test_r1_unincluded_header_uninstantiated_template_r3_r6_c1_c3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()

            # Executable header #1 (included & fully covered, single-condition -> 0 MC/DC conditions for R6)
            (root / "include" / "used.hpp").write_text(
                "#ifndef USED_HPP\n#define USED_HPP\n"
                "inline int clamp_pos(int x) noexcept { return x > 0 ? x : 0; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Executable header #2 (NOT included by any test -> R1 must catch!)
            (root / "include" / "orphan_hdr.hpp").write_text(
                "#ifndef ORPHAN_HDR_HPP\n#define ORPHAN_HDR_HPP\n"
                "inline int never_tested(int x) noexcept { return x * 3; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_used.cpp").write_text(
                '#include "used.hpp"\n'
                "int main() {\n"
                "    if (clamp_pos(5) != 5) return 1;\n"
                "    if (clamp_pos(-2) != 0) return 2;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            # C3: wrap test binary via `cmake -E env`
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_cov_reg LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_used tests/test_used.cpp)\n"
                "target_compile_features(test_used PRIVATE cxx_std_17)\n"
                "target_include_directories(test_used PRIVATE include)\n"
                'add_test(NAME test_used_wrapped COMMAND ${CMAKE_COMMAND} -E env SFWA_WRAP=1 $<TARGET_FILE:test_used>)\n',
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/cov-reg"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n'
                'baseline = "docs/coverage_baseline.json"\n',
                encoding="utf-8",
            )

            # R1: unincluded executable header must fail coverage
            rc_uninc = cli_main(
                ["--manifest", str(manifest), "coverage", "--build-dir", str(root / "b1"), "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_uninc, 1)

            # Remove orphan header -> now C3 (wrapped CTest) + R6 (0 MC/DC conditions = n/a) MUST PASS!
            (root / "include" / "orphan_hdr.hpp").unlink()
            rc_ok = cli_main(
                ["--manifest", str(manifest), "coverage", "--build-dir", str(root / "b1"), "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_ok, 0)

            # R3: ratchet mode with missing baseline MUST FAIL
            manifest_ratchet = root / ".sfwa-ratchet.toml"
            manifest_ratchet.write_text(
                manifest.read_text(encoding="utf-8").replace('mode = "strict"', 'mode = "ratchet"'),
                encoding="utf-8",
            )
            rc_r3 = cli_main(
                ["--manifest", str(manifest_ratchet), "coverage", "--from-dir", str(root / "b1" / "coverage")]
            )
            self.assertEqual(rc_r3, 1)

            # C1: miss one branch of ternary on a single line (100% line coverage, <100% region coverage)
            (root / "tests" / "test_used.cpp").write_text(
                '#include "used.hpp"\nint main() { return clamp_pos(5) == 5 ? 0 : 1; }\n',
                encoding="utf-8",
            )
            manifest_c1 = root / ".sfwa-c1.toml"
            manifest_c1.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/cov-c1"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 0\nmin_mcdc = 0\n',
                encoding="utf-8",
            )
            rc_c1 = cli_main(
                ["--manifest", str(manifest_c1), "coverage", "--build-dir", str(root / "b-c1"), "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_c1, 1)
            cres = json.loads((root / "b-c1" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(cres["configs"]["default"]["totals"]["lines"]["missed"], 0)
            self.assertGreater(cres["configs"]["default"]["totals"]["regions"]["missed"], 0)

            # R1: uninstantiated class-template member method fails check_uninstantiated_templates
            (root / "include" / "used.hpp").write_text(
                "#ifndef USED_HPP\n#define USED_HPP\n"
                "template <typename T>\n"
                "struct Filter {\n"
                "    T used(T x) const noexcept { return x + T{1}; }\n"
                "    T dead_untested(T x) const noexcept { return x > T{0} ? x : -x; }\n"
                "};\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_used.cpp").write_text(
                '#include "used.hpp"\n'
                "int main() { Filter<int> f{}; return f.used(4) == 5 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            rc_tpl_fail = cli_main(
                ["--manifest", str(manifest), "coverage", "--build-dir", str(root / "b-tpl"), "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_tpl_fail, 1)
            tpl_res = json.loads((root / "b-tpl" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertTrue(
                any("dead_untested" in u["name"] for u in tpl_res["uninstantiated_templates"]["default"]),
                tpl_res["uninstantiated_templates"],
            )

            # Adding explicit instantiation + testing it makes coverage pass
            (root / "tests" / "test_used.cpp").write_text(
                '#include "used.hpp"\n'
                "template struct Filter<int>;\n"
                "int main() {\n"
                "    Filter<int> f{};\n"
                "    if (f.used(4) != 5) return 1;\n"
                "    if (f.dead_untested(3) != 3) return 2;\n"
                "    if (f.dead_untested(-3) != 3) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_tpl_ok = cli_main(
                ["--manifest", str(manifest), "coverage", "--build-dir", str(root / "b-tpl"), "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_tpl_ok, 0)


class MisraAndSymbolsHardeningTests(unittest.TestCase):
    """R5, R7, R8, M4, M5, M6."""

    def test_r5_whole_program_cppcheck_rule_8_6_and_m4_uncompiled_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "docs").mkdir()
            # Two TUs defining the same declared external object -> MISRA C:2012 Rule 8.6 (whole-program)
            (root / "include" / "shared.h").write_text(
                "#ifndef SHARED_H\n#define SHARED_H\nextern int dup_global;\nint get_a(void);\nint get_b(void);\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "a.c").write_text(
                '#include "shared.h"\nint dup_global = 1;\nint get_a(void) { return dup_global; }\n',
                encoding="utf-8",
            )
            (root / "src" / "b.c").write_text(
                '#include "shared.h"\nint dup_global = 2;\nint get_b(void) { return dup_global; }\n',
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_r5 LANGUAGES C)\n"
                "add_library(demo_a STATIC src/a.c)\n"
                "target_include_directories(demo_a PUBLIC include)\n"
                "add_library(demo_b STATIC src/b.c)\n"
                "target_include_directories(demo_b PUBLIC include)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-r5"\nlanguages = ["c11"]\nsources = ["include/**/*.h", "src/**/*.c"]\n'
                '[misra]\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "none"\n'
                '[embedded]\nenabled = true\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-m"), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 1)
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["cppcheck_platform"], "arm32-wchar_t4")
            rules = {f["rule"] for f in rep["findings"]}
            self.assertIn("misra-c2012-8.6", rules)
            self.assertIn("misra_c_mandatory", rep["compliance_summary"]["undeviated"])
            self.assertGreaterEqual(rep["compliance_summary"]["undeviated"]["misra_c_required"], 2)

            # M4: adding an uncompiled .c source matching [project].sources must be flagged as missing!
            (root / "src" / "uncompiled.c").write_text("int unused_fn(void) { return 0; }\n", encoding="utf-8")
            rc_m4 = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-m"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_m4, 1)
            rep_m4 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertIn("src/uncompiled.c", rep_m4["mapped_sources_missing"])

    def test_r8_include_guard_and_pragma_checks_and_m5_m6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "docs").mkdir()

            # R8: #ifndef NDEBUG is NOT a valid include guard; #pragma and _Pragma both fail 19.6.1;
            # comment mentioning #pragma must NOT trigger!
            (root / "include" / "bad_hdr.hpp").write_text(
                '// Comment mentioning #pragma once and _Pragma("foo")\n'
                "#ifndef NDEBUG\n"
                "int debug_only_helper(const int& x) noexcept;\n"
                "#endif\n"
                "#pragma GCC diagnostic push\n"
                '_Pragma("GCC diagnostic pop")\n',
                encoding="utf-8",
            )
            (root / "src" / "impl.cpp").write_text(
                '#include "bad_hdr.hpp"\n'
                "int debug_only_helper(const int& x) noexcept {\n"
                "    int& r = const_cast<int&>(x);\n"
                "    return r;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_r8 LANGUAGES CXX)\n"
                "add_library(demo_r8 STATIC src/impl.cpp)\n"
                "target_compile_features(demo_r8 PUBLIC cxx_std_17)\n"
                "target_include_directories(demo_r8 PUBLIC include)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-r8"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[misra]\nmode = "ratchet"\nc_standard = "none"\ncpp_standard = "clang-tidy-safety"\n'
                'baseline = "docs/misra_baseline.json"\n',
                encoding="utf-8",
            )
            out_dir = root / "m-out"
            rc_w = cli_main(
                ["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-r8"), "--out-dir", str(out_dir), "--write-baseline"]
            )
            self.assertEqual(rc_w, 0)
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            hdr_rules = [f["rule"] for f in rep["findings"] if f["file"] == "include/bad_hdr.hpp"]
            self.assertIn("misra-cpp2023-19.2.1", hdr_rules)
            self.assertEqual(hdr_rules.count("misra-cpp2023-19.6.1"), 2)  # #pragma + _Pragma, NOT comment!

            # M5: same-file violation swap-in (same count=1 for const-cast in src/impl.cpp, different line content)
            (root / "src" / "impl.cpp").write_text(
                '#include "bad_hdr.hpp"\n'
                "int debug_only_helper(const int& x) noexcept {\n"
                "    const int y = x + 1;\n"
                "    int& swapped_ref = const_cast<int&>(y);\n"
                "    return swapped_ref;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_swap = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-r8"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_swap, 1)

            # M5: --fail-on-loose-baseline catches improvement not written back
            (root / "src" / "impl.cpp").write_text(
                '#include "bad_hdr.hpp"\n'
                "int debug_only_helper(const int& x) noexcept { return x; }\n",
                encoding="utf-8",
            )
            rc_loose = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "misra",
                    "--build-dir",
                    str(root / "b-r8"),
                    "--out-dir",
                    str(out_dir),
                    "--fail-on-loose-baseline",
                ]
            )
            self.assertEqual(rc_loose, 1)

            # M6: compiler syntax error inside TU must fail even when warnings are also present!
            (root / "src" / "impl.cpp").write_text(
                '#include "bad_hdr.hpp"\n'
                "int debug_only_helper(const int& x) noexcept {\n"
                "    int& r = const_cast<int&>(x);\n"
                "    return undefined_identifier_causes_error + r;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_err = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-r8"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_err, 1)
            rep_err = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertFalse(rep_err["analyzers"]["clang_tidy"]["completed"])

    def test_r7_glob_forbidden_symbols_aligned_new_double_cmp_and_libm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flags = ["-mcpu=cortex-m7", "-mthumb", "-mfpu=fpv5-sp-d16", "-mfloat-abi=hard", "-O2", "-c"]

            # C++17 aligned new/delete (_ZnwjSt11align_val_t / _ZdlPvjSt11align_val_t)
            aligned_cpp = root / "aligned.cpp"
            aligned_o = root / "aligned.o"
            aligned_cpp.write_text(
                "struct alignas(64) Big { int v; };\n"
                "Big* mk() { return new Big{1}; }\n"
                "void rm(Big* p) { delete p; }\n",
                encoding="utf-8",
            )
            subprocess.run(["arm-none-eabi-g++", "-std=c++17", *flags, str(aligned_cpp), "-o", str(aligned_o)], check=True)
            self.assertEqual(cli_main(["symbols", "--profile", "zero-heap", str(aligned_o)]), 1)

            # Double soft-float comparison (__aeabi_dcmplt / __aeabi_dcmpgt)
            dbl_c = root / "dbl.c"
            dbl_o = root / "dbl.o"
            dbl_c.write_text("int cmp_d(double a, double b) { return a < b; }\n", encoding="utf-8")
            subprocess.run(["arm-none-eabi-gcc", *flags, str(dbl_c), "-o", str(dbl_o)], check=True)
            self.assertEqual(cli_main(["symbols", "--profile", "no-double-softfloat", str(dbl_o)]), 1)

            # libm single-precision functions (atanf, fmodf)
            libm_c = root / "libm_use.c"
            libm_o = root / "libm_use.o"
            libm_c.write_text("#include <math.h>\nfloat f(float x, float y) { return atanf(x) + fmodf(x, y); }\n", encoding="utf-8")
            subprocess.run(["arm-none-eabi-gcc", *flags, str(libm_c), "-o", str(libm_o)], check=True)
            self.assertEqual(cli_main(["symbols", "--profile", "no-libm", str(libm_o)]), 1)


class HostTestsSvrProvenanceAndTraceTests(unittest.TestCase):
    """sfwa-qa.md #1, host-tests empty selection, SVR skipped tests, R4, A-4.6, T1."""

    def test_host_tests_empty_selection_and_svr_skip_and_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests" / "test_ok.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_prov LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_ok tests/test_ok.cpp)\n"
                "add_test(NAME test_ok COMMAND test_ok)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-prov"\nlanguages = ["c++17"]\nsources = ["tests/**/*.cpp"]\n'
                '[[host_tests.matrix]]\nname = "clang-dbg"\ncompiler = "clang"\nbuild_type = "Debug"\n'
                'ctest_regex = "DOES_NOT_MATCH_ANYTHING"\n',
                encoding="utf-8",
            )
            commit_a = _git_init_and_commit(root, "commit A (passing)")

            # Empty CTest selection must fail host-tests (--no-tests=error)
            self.assertEqual(cli_main(["--manifest", str(manifest), "host-tests", "--build-root", str(root / "bh")]), 1)

            # Generate passing SVR at commit A
            svr_a = root / "svr-a"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "test-report", "--build-dir", str(root / "bs-a"), "--out-dir", str(svr_a)]),
                0,
            )
            prov_path = svr_a / "junit.provenance.json"
            self.assertTrue(prov_path.is_file())
            prov = json.loads(prov_path.read_text(encoding="utf-8"))
            self.assertEqual(prov["git_commit"], commit_a)

            # Commit B breaks the test; importing A's JUnit on B MUST FAIL without --reuse-justification!
            (root / "tests" / "test_ok.cpp").write_text("int main() { return 1; }\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-qm", "commit B (broken)"], cwd=str(root), check=True)
            commit_b = subprocess.check_output(["git", "rev-parse", "--short=12", "HEAD"], cwd=str(root), text=True).strip()
            self.assertNotEqual(commit_a, commit_b)

            svr_b_fail = root / "svr-b-fail"
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(manifest),
                        "test-report",
                        "--from-junit",
                        str(svr_a / "junit.xml"),
                        "--out-dir",
                        str(svr_b_fail),
                    ]
                ),
                1,
            )

            # With explicit --reuse-justification, import succeeds AND preserves commit_a (NOT commit_b!)
            svr_b_reuse = root / "svr-b-reuse"
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(manifest),
                        "test-report",
                        "--from-junit",
                        str(svr_a / "junit.xml"),
                        "--reuse-justification",
                        "Doc-only change verified by impact analysis",
                        "--out-dir",
                        str(svr_b_reuse),
                    ]
                ),
                0,
            )
            svr_reused = json.loads((svr_b_reuse / "svr.json").read_text(encoding="utf-8"))
            self.assertEqual(svr_reused["git_commit"], commit_a)
            self.assertEqual(svr_reused["provenance_mode"], "imported_reused_with_justification")

            # Skipped-only JUnit XML must fail unless --allow-skipped-reason is provided
            skipped_xml = root / "skipped.xml"
            skipped_xml.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<testsuite name="suite" tests="1" failures="0" errors="0" skipped="1">\n'
                '  <testcase name="disabled_test" classname="suite" status="notrun"><skipped message="disabled"/></testcase>\n'
                '</testsuite>\n',
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(manifest),
                        "test-report",
                        "--from-junit",
                        str(skipped_xml),
                        "--reuse-justification",
                        "Imported external run",
                        "--out-dir",
                        str(root / "svr-skip-fail"),
                    ]
                ),
                1,
            )

    def test_r4_header_only_trace_a4_6_llr_parent_and_t1_svr_linkage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "spec" / "reqs").mkdir(parents=True)

            (root / "include" / "h1.hpp").write_text(
                "// @implements REQ-LLR-1\n#ifndef H1_HPP\n#define H1_HPP\ninline int f1(int x) { return x + 1; }\n#endif\n",
                encoding="utf-8",
            )
            # Second executable header with NO @implements -> R4 must fail!
            (root / "include" / "h2.hpp").write_text(
                "#ifndef H2_HPP\n#define H2_HPP\ninline int f2(int x) { return x * 2; }\n#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_h.cpp").write_text(
                '#include "h1.hpp"\n'
                "// @verifies REQ-HLR-1, REQ-LLR-1 [normal, robustness] (test_h)\n"
                "int main() { return f1(1) == 2 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            # LLR missing HLR parent -> A-4.6 must fail!
            (root / "spec" / "reqs" / "core.toml").write_text(
                'schema_version = 1\n'
                '[[requirement]]\nid = "REQ-HLR-1"\nlevel = "HLR"\ntitle = "Top"\ntext = "Shall compute."\nverification = ["test"]\n'
                '[[requirement]]\nid = "REQ-LLR-1"\nlevel = "LLR"\ntitle = "Leaf"\ntext = "Shall add 1."\nverification = ["test"]\n',
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-r4"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[trace]\nenabled = true\nspecs = ["spec/reqs/*.toml"]\ntests = ["tests/**/*.cpp"]\n'
                'require_robustness_tests = true\n',
                encoding="utf-8",
            )

            out_dir = root / "tr-out"
            self.assertEqual(cli_main(["--manifest", str(manifest), "trace", "--out-dir", str(out_dir)]), 1)
            rtm = json.loads((out_dir / "rtm.json").read_text(encoding="utf-8"))
            joined = "\n".join(rtm["violations"])
            self.assertIn("include/h2.hpp", joined)
            self.assertIn("A-4.6", joined)

            # Fix h2.hpp + parent link -> passes without SVR
            (root / "include" / "h2.hpp").write_text(
                "// @implements REQ-LLR-1\n#ifndef H2_HPP\n#define H2_HPP\ninline int f2(int x) { return x * 2; }\n#endif\n",
                encoding="utf-8",
            )
            (root / "spec" / "reqs" / "core.toml").write_text(
                'schema_version = 1\n'
                '[[requirement]]\nid = "REQ-HLR-1"\nlevel = "HLR"\ntitle = "Top"\ntext = "Shall compute."\nverification = ["test"]\n'
                '[[requirement]]\nid = "REQ-LLR-1"\nlevel = "LLR"\nparent = "REQ-HLR-1"\ntitle = "Leaf"\ntext = "Shall add 1."\nverification = ["test"]\n',
                encoding="utf-8",
            )
            self.assertEqual(cli_main(["--manifest", str(manifest), "trace", "--out-dir", str(out_dir)]), 0)

            # T1: with --svr-dir where `test_h` did NOT pass (only `other_test` passed), trace MUST FAIL!
            svr_dir = root / "fake-svr"
            svr_dir.mkdir()
            (svr_dir / "svr.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "summary": {"overall_status": "PASS", "passed": 1, "total": 1, "failed": 0, "errors": 0, "skipped": 0},
                        "test_cases": [{"name": "other_test", "classname": "", "status": "passed"}],
                        "test_binaries": [],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "trace", "--svr-dir", str(svr_dir), "--out-dir", str(out_dir)]),
                1,
            )

            # Once `test_h` is recorded as passed in svr.json -> trace --svr-dir PASSES!
            (svr_dir / "svr.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "summary": {"overall_status": "PASS", "passed": 1, "total": 1, "failed": 0, "errors": 0, "skipped": 0},
                        "test_cases": [{"name": "test_h", "classname": "", "status": "passed"}],
                        "test_binaries": [],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "trace", "--svr-dir", str(svr_dir), "--out-dir", str(out_dir)]),
                0,
            )


class CouplingDo332ResourcesTargetTests(unittest.TestCase):
    """R2, T2, R9, T4, T3, .noinit, T5, QEMU stack HWM."""

    def test_r2_call_site_coupling_and_t2_data_coupling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "b.hpp").write_text(
                "#ifndef B_HPP\n#define B_HPP\nextern int g_shared;\nint callee_b(int x) noexcept;\n#endif\n",
                encoding="utf-8",
            )
            (root / "include" / "a.hpp").write_text(
                "#ifndef A_HPP\n#define A_HPP\nint caller_a(int flag, int x) noexcept;\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "b.cpp").write_text(
                '#include "b.hpp"\nint g_shared = 0;\nint callee_b(int x) noexcept { g_shared += x; return g_shared; }\n',
                encoding="utf-8",
            )
            (root / "src" / "a.cpp").write_text(
                '#include "a.hpp"\n#include "b.hpp"\n'
                "int caller_a(int flag, int x) noexcept {\n"
                "    if (flag != 0) {\n"
                "        return callee_b(x);\n"
                "    }\n"
                "    return g_shared + x;\n"
                "}\n",
                encoding="utf-8",
            )
            # Test enters caller_a(0, 1) (SKIPPING call to callee_b!) and calls callee_b(2) directly!
            (root / "tests" / "test_ab.cpp").write_text(
                '#include "a.hpp"\n#include "b.hpp"\n'
                "int main() {\n"
                "    if (caller_a(0, 1) != 1) return 1;\n"
                "    if (callee_b(2) != 2) return 2;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_r2 LANGUAGES CXX)\n"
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
                '[project]\nname = "sfwa/demo-r2"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\nmin_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n'
                '[coupling]\nenabled = true\nforbid_mutable_globals = false\nrequire_all_controls_covered = true\n',
                encoding="utf-8",
            )
            cov_b = root / "b-cov"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(cov_b), "--no-html", "--no-check-baseline"]),
                0,
            )

            # R2: call site inside `if (flag != 0)` has execution count 0 -> coupling MUST FAIL!
            cpl_out = root / "cpl-out"
            rc_r2 = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "coupling",
                    "--build-dir",
                    str(root / "b-cpl"),
                    "--coverage-dir",
                    str(cov_b / "coverage"),
                    "--out-dir",
                    str(cpl_out),
                ]
            )
            self.assertEqual(rc_r2, 1)
            rep = json.loads((cpl_out / "coupling.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["control_edge_count"], 1)
            self.assertEqual(rep["summary"]["covered_control_edges"], 0)
            # T2: cross-module data coupling pair for g_shared (written in src/b.cpp, read in src/a.cpp)
            self.assertGreaterEqual(rep["summary"]["data_coupling_pair_count"], 1)
            self.assertTrue(any(d["symbol"] == "g_shared" for d in rep["data_couplings"]))

            # Now execute caller_a(1, 3) so the call site IS executed -> coupling PASSES!
            (root / "tests" / "test_ab.cpp").write_text(
                '#include "a.hpp"\n#include "b.hpp"\n'
                "int main() {\n"
                "    if (caller_a(0, 1) != 1) return 1;\n"
                "    if (caller_a(1, 3) != 3) return 2;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(cov_b), "--no-html", "--no-check-baseline"]),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(manifest),
                        "coupling",
                        "--build-dir",
                        str(root / "b-cpl"),
                        "--coverage-dir",
                        str(cov_b / "coverage"),
                        "--out-dir",
                        str(cpl_out),
                    ]
                ),
                0,
            )

    def test_t2_header_only_inline_template_control_coupling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "leaf.hpp").write_text(
                "#ifndef LEAF_HPP\n#define LEAF_HPP\n"
                "template <typename T> inline T scale_val(T x) noexcept { return x * T{2}; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "include" / "top.hpp").write_text(
                "#ifndef TOP_HPP\n#define TOP_HPP\n"
                '#include "leaf.hpp"\n'
                "template <typename T> inline T compute_top(T x) noexcept { return scale_val(x) + T{1}; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_hdr.cpp").write_text(
                '#include "top.hpp"\nint main() { return compute_top(3) == 7 ? 0 : 1; }\n',
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_t2_hdr LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_hdr tests/test_hdr.cpp)\n"
                "target_compile_features(test_hdr PRIVATE cxx_std_17)\n"
                "target_include_directories(test_hdr PRIVATE include)\n"
                "add_test(NAME test_hdr COMMAND test_hdr)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-t2-hdr"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\nmin_region = 100\nmin_line = 100\nmin_branch = 0\nmin_mcdc = 0\n'
                '[coupling]\nenabled = true\nrequire_all_controls_covered = true\n',
                encoding="utf-8",
            )
            cov_b = root / "b-cov"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(cov_b), "--no-html", "--no-check-baseline"]),
                0,
            )
            cpl_out = root / "cpl-out"
            rc = cli_main(
                [
                    "--manifest",
                    str(manifest),
                    "coupling",
                    "--build-dir",
                    str(root / "b-cpl"),
                    "--coverage-dir",
                    str(cov_b / "coverage"),
                    "--out-dir",
                    str(cpl_out),
                ]
            )
            self.assertEqual(rc, 0)
            rep = json.loads((cpl_out / "coupling.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["control_edge_count"], 1)
            self.assertEqual(rep["summary"]["covered_control_edges"], 1)
            edge = rep["control_couplings"][0]
            self.assertEqual(edge["caller_module"], "include/top.hpp")
            self.assertEqual(edge["callee_module"], "include/leaf.hpp")

    def test_r9_and_t4_do332_ast_inheritance_depth_and_subdir_init_array(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "sub").mkdir()

            # Single-inheritance template base with comma P<int, float> must PASS (R9)
            (root / "include" / "tpl.hpp").write_text(
                "#ifndef TPL_HPP\n#define TPL_HPP\n"
                "template <typename A, typename B> struct PairBase { A a; B b; };\n"
                "struct SingleTpl : public PairBase<int, float> { int c; };\n"
                "int use_tpl(SingleTpl s) noexcept;\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "sub" / "lib.cpp").write_text(
                '#include "tpl.hpp"\nint use_tpl(SingleTpl s) noexcept { return s.a + s.c; }\n',
                encoding="utf-8",
            )
            (root / "sub" / "CMakeLists.txt").write_text(
                "add_library(sublib STATIC lib.cpp)\n"
                "target_compile_features(sublib PUBLIC cxx_std_17)\n"
                "target_include_directories(sublib PUBLIC ${CMAKE_SOURCE_DIR}/include)\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_r9 LANGUAGES CXX)\n"
                "add_subdirectory(sub)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-r9"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp", "sub/**/*.cpp"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'cxx_flags = "-mcpu=cortex-m7 -mthumb -O2 -fno-exceptions -fno-rtti -fno-threadsafe-statics"\n'
                '[do332]\nenabled = true\nmax_inheritance_depth = 1\n',
                encoding="utf-8",
            )
            d3_out = root / "d3-out"
            rc_ok = cli_main(["--manifest", str(manifest), "do332", "--build-dir", str(root / "b-d3"), "--out-dir", str(d3_out)])
            self.assertEqual(rc_ok, 0)
            rep = json.loads((d3_out / "do332.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["object_inspection"]["archives_inspected"], ["sub/libsublib.a"])

            # R9 + T4: multi-line multiple inheritance AND depth > 1 must BOTH be caught!
            (root / "include" / "tpl.hpp").write_text(
                "#ifndef TPL_HPP\n#define TPL_HPP\n"
                "struct A { int a; };\n"
                "struct B : public A { int b; };\n"
                "struct C : public B { int c; };\n"
                "struct X { int x; };\n"
                "struct Multi\n"
                "    : public A,\n"
                "      public X { int m; };\n"
                "int use_tpl(C s) noexcept;\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "sub" / "lib.cpp").write_text(
                '#include "tpl.hpp"\nint use_tpl(C s) noexcept { return s.a + s.c; }\n',
                encoding="utf-8",
            )
            rc_bad = cli_main(["--manifest", str(manifest), "do332", "--build-dir", str(root / "b-d3"), "--out-dir", str(d3_out)])
            self.assertEqual(rc_bad, 1)
            rep_bad = json.loads((d3_out / "do332.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_bad["max_observed_inheritance_depth"], 2)
            vtext = "\n".join(rep_bad["violations"])
            self.assertIn("Multiple inheritance", vtext)
            self.assertIn("max_inheritance_depth=1", vtext)

            # T4: forbidden .init_array inside subdirectory archive sub/libsublib.a must be caught!
            (root / "include" / "tpl.hpp").write_text(
                "#ifndef TPL_HPP\n#define TPL_HPP\nint use_tpl(int x) noexcept;\n#endif\n",
                encoding="utf-8",
            )
            (root / "sub" / "lib.cpp").write_text(
                '#include "tpl.hpp"\n'
                "extern int ext_seed();\n"
                "int g_dyn_init = ext_seed();\n"
                "int use_tpl(int x) noexcept { return x + g_dyn_init; }\n",
                encoding="utf-8",
            )
            rc_init = cli_main(["--manifest", str(manifest), "do332", "--build-dir", str(root / "b-d3"), "--out-dir", str(d3_out)])
            self.assertEqual(rc_init, 1)
            rep_init = json.loads((d3_out / "do332.json").read_text(encoding="utf-8"))
            self.assertGreater(len(rep_init["object_inspection"]["init_array_sections"]), 0)

    def test_t3_callgraph_stack_depth_recursion_and_noinit_ram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            # Call chain top -> mid -> leaf + 4096 B .noinit buffer
            (root / "src" / "chain.c").write_text(
                '__attribute__((section(".noinit"))) unsigned char g_noinit_buf[4096];\n'
                "__attribute__((noinline)) int leaf_fn(int x) { volatile int a[32]; a[0] = x; return a[0]; }\n"
                "__attribute__((noinline)) int mid_fn(int x) { volatile int b[32]; b[0] = leaf_fn(x); return b[0]; }\n"
                "__attribute__((noinline)) int top_fn(int x) { volatile int c[32]; c[0] = mid_fn(x); return c[0] + (int)g_noinit_buf[0]; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_t3 LANGUAGES C)\n"
                "add_library(demo_t3 STATIC src/chain.c)\n"
                "target_compile_features(demo_t3 PUBLIC c_std_99)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            # Max single frame is ~136 B (<256 B), but call-path depth is ~400 B (>300 B) and .noinit RAM is 4096 B (>1024 B)!
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-t3"\nlanguages = ["c99"]\nsources = ["src/**/*.c"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"\n'
                '[resources]\nenabled = true\nforbid_dynamic_stack = true\nforbid_recursion = true\n'
                'max_function_stack_bytes = 256\nmax_call_path_stack_bytes = 300\n'
                'max_flash_bytes = 8192\nmax_ram_bytes = 1024\n',
                encoding="utf-8",
            )
            res_out = root / "res-out"
            rc = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-t3"), "--out-dir", str(res_out)])
            self.assertEqual(rc, 1)
            rep = json.loads((res_out / "resources.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(rep["sections_total"]["noinit"], 4096)
            self.assertGreaterEqual(rep["sections_total"]["ram"], 4096)
            self.assertGreater(
                rep["callgraph_summary"]["max_call_path_stack_bytes"],
                rep["stack_summary"]["max_function_stack_bytes"],
            )
            vtext = "\n".join(rep["budget_violations"])
            self.assertIn("call-path stack", vtext.lower())
            self.assertIn("ram", vtext.lower())

            # Recursion must be detected and rejected when forbid_recursion = true
            # (Use non-tail binary recursion so GCC -O2 cannot eliminate the recursive call into a loop.)
            (root / "src" / "chain.c").write_text(
                "__attribute__((noinline)) int rec_fn(int n) {\n"
                "    if (n <= 1) { return 1; }\n"
                "    return rec_fn(n - 1) + rec_fn(n - 2);\n"
                "}\n",
                encoding="utf-8",
            )
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace("max_call_path_stack_bytes = 300", "max_call_path_stack_bytes = 4096"),
                encoding="utf-8",
            )
            rc_rec = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-t3"), "--out-dir", str(res_out)])
            self.assertEqual(rc_rec, 1)
            rep_rec = json.loads((res_out / "resources.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(rep_rec["callgraph_summary"]["recursion_cycles"]), 1)

    def test_t5_qemu_div_zero_trap_default_and_exact_stack_hwm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "src" / "work.c").write_text(
                "__attribute__((noinline)) int burn_stack(int seed) {\n"
                "    volatile unsigned char buf[520];\n"
                "    for (int i = 0; i < 520; ++i) { buf[i] = (unsigned char)(seed + i); }\n"
                "    return (int)buf[0] + (int)buf[519];\n"
                "}\n"
                "__attribute__((noinline)) int do_div(int a, int b) { return a / b; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_hwm.c").write_text(
                "extern int burn_stack(int seed);\n"
                "int main(void) { return burn_stack(1) >= 0 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_div0.c").write_text(
                "extern int do_div(int a, int b);\n"
                "volatile int g_zero = 0;\n"
                "int main(void) { return do_div(42, g_zero); }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_t5 LANGUAGES C)\n"
                "add_library(demo_work STATIC src/work.c)\n"
                "target_compile_features(demo_work PUBLIC c_std_99)\n",
                encoding="utf-8",
            )
            # Defaults: trap_div_zero=true, trap_unaligned=false; budget=505 B MUST FAIL against >=520 B stack!
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-t5"\nlanguages = ["c99"]\nsources = ["src/**/*.c"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"\n'
                '[target_test]\nenabled = true\nmode = "qemu_cortex_m"\n'
                'test_sources = ["tests/test_hwm.c"]\nmax_stack_hwm_bytes = 505\n',
                encoding="utf-8",
            )
            m_obj = load_manifest(manifest)
            self.assertTrue(m_obj.target_test.trap_div_zero)
            self.assertFalse(m_obj.target_test.trap_unaligned)

            tgt_out = root / "tgt-out"
            rc_hwm = cli_main(["--manifest", str(manifest), "target-test", "--build-dir", str(root / "b-t5"), "--out-dir", str(tgt_out)])
            self.assertEqual(rc_hwm, 1)
            rep_hwm = json.loads((tgt_out / "target_svr.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(rep_hwm["stack_hwm_bytes"], 520)

            # Divide by zero MUST trap with Fault_Handler (EXIT=99 / FAULT) under default DIV_0_TRP=true!
            manifest_div = root / ".sfwa-div0.toml"
            manifest_div.write_text(
                manifest.read_text(encoding="utf-8")
                .replace('test_sources = ["tests/test_hwm.c"]', 'test_sources = ["tests/test_div0.c"]')
                .replace("max_stack_hwm_bytes = 505", "max_stack_hwm_bytes = 4096"),
                encoding="utf-8",
            )
            rc_div0 = cli_main(
                ["--manifest", str(manifest_div), "target-test", "--build-dir", str(root / "b-t5-d"), "--out-dir", str(tgt_out)]
            )
            self.assertEqual(rc_div0, 1)
            rep_div0 = json.loads((tgt_out / "target_svr.json").read_text(encoding="utf-8"))
            self.assertIn("FAULT", rep_div0["console_output"])


class ScorecardProvenanceReleasePackAndWorkflowTests(unittest.TestCase):
    """S1-S6, 71-objective DAL A-D counts, A-5.4 C++ cap, provenance, safe release-pack, and full E2E."""

    def test_71_objectives_dal_counts_live_evidence_and_cpp_a5_4_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "src" / "m.cpp").write_text("int f(int x) { return x; }\n", encoding="utf-8")
            # Committed baseline with 100% coverage must NOT satisfy scorecard without live --coverage-dir!
            (root / "docs" / "coverage_baseline.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "git_commit": "deadbeef",
                        "configs": {
                            "default": {
                                "totals": {
                                    "regions": {"count": 1, "covered": 1, "missed": 0, "percent": 100.0},
                                    "lines": {"count": 1, "covered": 1, "missed": 0, "percent": 100.0},
                                    "branches": {"count": 2, "covered": 2, "missed": 0, "percent": 100.0},
                                    "mcdc": {"count": 2, "covered": 2, "missed": 0, "percent": 100.0},
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/sc-test"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[misra]\nmode = "strict"\nc_standard = "none"\ncpp_standard = "clang-tidy-safety"\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)

            # Verify exact DO-178C Annex A objective & independence counts across all 4 DALs
            expected = {"A": (71, 30), "B": (69, 18), "C": (62, 5), "D": (26, 2)}
            sc_out = root / "sc-out"
            for dal, (exp_app, exp_indep) in expected.items():
                rc = cli_main(["--manifest", str(manifest), "scorecard", "--dal", dal, "--out-dir", str(sc_out)])
                self.assertEqual(rc, 0)
                sc = json.loads((sc_out / f"scorecard_dal_{dal}.json").read_text(encoding="utf-8"))
                self.assertEqual(sc["catalog_total_objectives"], 71)
                self.assertEqual(sc["applicable_count"], exp_app, f"DAL {dal} applicable")
                self.assertEqual(sc["independence_count"], exp_indep, f"DAL {dal} independent")

            # Without live misra.json or coverage_result.json, A-5.4 & A-7.5..A-7.7 MUST be MISSING!
            sc_a = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            by_id = {o["id"]: o for o in sc_a["objectives"]}
            self.assertEqual(by_id["A-5.4"]["status"], "MISSING")
            self.assertEqual(by_id["A-7.5"]["status"], "MISSING")
            self.assertEqual(by_id["A-7.7"]["status"], "MISSING")
            self.assertEqual(by_id["A-7.9"]["status"], "INTEGRATOR_OWNED")

            # Passing live misra.json for C++ clang-tidy-safety caps A-5.4 at PARTIAL!
            misra_dir = root / "misra-live"
            misra_dir.mkdir()
            (misra_dir / "misra.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/sc-test",
                        "git_commit": head,
                        "mode": "strict",
                        "c_standard": "none",
                        "cpp_standard": "clang-tidy-safety",
                        "status": "PASS",
                        "undeviated_count": 0,
                        "deviated_count": 0,
                        "mapped_sources_missing": [],
                        "analyzers": {"clang_tidy": {"enabled": True, "completed": True}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)]),
                0,
            )
            sc_cpp = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(next(o for o in sc_cpp["objectives"] if o["id"] == "A-5.4")["status"], "PARTIAL")

            # Pure-C strict misra.json awards PREQUALIFIED for A-5.4!
            manifest_c = root / ".sfwa-c.toml"
            manifest_c.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/sc-c"\nlanguages = ["c11"]\nsources = ["src/**/*.cpp"]\n'
                '[misra]\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "none"\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            (misra_dir / "misra.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/sc-c",
                        "git_commit": head,
                        "mode": "strict",
                        "c_standard": "c2012",
                        "cpp_standard": "none",
                        "status": "PASS",
                        "undeviated_count": 0,
                        "deviated_count": 0,
                        "mapped_sources_missing": [],
                        "analyzers": {"cppcheck": {"enabled": True, "completed": True}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest_c), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)]),
                0,
            )
            sc_c = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(next(o for o in sc_c["objectives"] if o["id"] == "A-5.4")["status"], "PREQUALIFIED")

            # Stale git_commit in misra.json MUST fail BOTH scorecard AND release-pack!
            (misra_dir / "misra.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/sc-c",
                        "git_commit": "000000000000",
                        "mode": "strict",
                        "c_standard": "c2012",
                        "cpp_standard": "none",
                        "status": "PASS",
                        "undeviated_count": 0,
                        "deviated_count": 0,
                        "mapped_sources_missing": [],
                        "analyzers": {"cppcheck": {"enabled": True, "completed": True}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest_c), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)]),
                1,
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest_c), "release-pack", "--misra-dir", str(misra_dir), "--out-dir", str(root / "qdp-bad")]),
                1,
            )

    def test_release_pack_refuses_to_delete_unrelated_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/qdp-safe"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n',
                encoding="utf-8",
            )
            _git_init_and_commit(root)

            # Pre-existing unrelated directory with important user file
            precious_dir = root / "shared-out"
            precious_dir.mkdir()
            precious_file = precious_dir / "do_not_delete.txt"
            precious_file.write_text("important user data\n", encoding="utf-8")

            rc = cli_main(["--manifest", str(manifest), "release-pack", "--out-dir", str(precious_dir)])
            self.assertEqual(rc, 1)
            self.assertTrue(precious_file.is_file())
            self.assertEqual(precious_file.read_text(encoding="utf-8"), "important user data\n")

            # Fresh dedicated QDP dir succeeds AND can be cleanly replaced on re-run
            qdp_dir = root / "dedicated-qdp"
            self.assertEqual(cli_main(["--manifest", str(manifest), "release-pack", "--out-dir", str(qdp_dir)]), 0)
            self.assertTrue((qdp_dir / ".sfwa-qdp-manifest").is_file())
            self.assertEqual(cli_main(["--manifest", str(manifest), "release-pack", "--out-dir", str(qdp_dir)]), 0)

    def test_end_to_end_full_prequal_pipeline_zero_missing_dal_a(self) -> None:
        """Exercise the complete embedded-qa.yml command sequence on a pure-C fixture -> 0 MISSING at DAL A."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "calc.h").write_text(
                "#ifndef CALC_H\n#define CALC_H\n#include <stdint.h>\n"
                "int32_t calc_clamp(int32_t x, int32_t lo, int32_t hi);\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "calc.c").write_text(
                "/* @implements REQ-CALC-001 */\n"
                '#include "calc.h"\n'
                "int32_t calc_clamp(int32_t x, int32_t lo, int32_t hi) {\n"
                "    int32_t res = x;\n"
                "    if (x < lo) {\n"
                "        res = lo;\n"
                "    } else if (x > hi) {\n"
                "        res = hi;\n"
                "    } else {\n"
                "        res = x;\n"
                "    }\n"
                "    return res;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_calc.c").write_text(
                '#include "calc.h"\n'
                "/* @verifies REQ-HLR-001, REQ-CALC-001 [normal, robustness] (test_calc) */\n"
                "int main(void) {\n"
                "    if (calc_clamp(5, 0, 10) != 5) { return 1; }\n"
                "    if (calc_clamp(-3, 0, 10) != 0) { return 2; }\n"
                "    if (calc_clamp(15, 0, 10) != 10) { return 3; }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.16)\n"
                "project(calc LANGUAGES C)\n"
                'option(BUILD_TESTING "Build tests" ON)\n'
                "add_library(calc STATIC src/calc.c)\n"
                "target_include_directories(calc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "if(BUILD_TESTING AND NOT CMAKE_CROSSCOMPILING)\n"
                "  enable_testing()\n"
                "  add_executable(test_calc tests/test_calc.c)\n"
                "  target_link_libraries(test_calc PRIVATE calc)\n"
                "  add_test(NAME test_calc COMMAND test_calc)\n"
                "endif()\n",
                encoding="utf-8",
            )

            self.assertEqual(
                cli_main(
                    [
                        "init",
                        "--dir",
                        str(root),
                        "--name",
                        "sfwa/e2e-calc",
                        "--lang",
                        "c11",
                        "--misra-mode",
                        "strict",
                        "--embedded",
                        "--prequal",
                    ]
                ),
                0,
            )
            (root / "spec" / "reqs" / "core.toml").write_text(
                'schema_version = 1\n'
                '[[requirement]]\nid = "REQ-HLR-001"\nlevel = "HLR"\ntitle = "Safe clamp"\n'
                'text = "Shall clamp values within bounds."\nverification = ["test"]\n'
                '[[requirement]]\nid = "REQ-CALC-001"\nlevel = "LLR"\nparent = "REQ-HLR-001"\n'
                'title = "calc_clamp"\ntext = "calc_clamp shall return lo, hi, or x."\nverification = ["test"]\n',
                encoding="utf-8",
            )
            mpath = root / ".sfwa-qa.toml"
            mtxt = mpath.read_text(encoding="utf-8")
            mtxt = mtxt.replace(
                '[target_test]\nenabled = false',
                '[target_test]\nenabled = true',
            )
            mtxt = mtxt.replace('test_sources = []', 'test_sources = ["tests/test_calc.c"]')
            mpath.write_text(mtxt, encoding="utf-8")
            _git_init_and_commit(root, "initial e2e fixture")

            self.assertEqual(cli_main(["--manifest", str(mpath), "validate"]), 0)
            self.assertEqual(cli_main(["--manifest", str(mpath), "check-sync"]), 0)
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "coverage", "--build-dir", str(root / "b-cov"), "--no-html", "--write-baseline"]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "misra", "--build-dir", str(root / "b-misra"), "--out-dir", str(root / "out-misra")]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "host-tests", "--build-root", str(root / "b-host")]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "test-report", "--build-dir", str(root / "b-svr"), "--out-dir", str(root / "out-svr")]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "trace", "--svr-dir", str(root / "out-svr"), "--out-dir", str(root / "out-trace")]),
                0,
            )
            self.assertEqual(cli_main(["--manifest", str(mpath), "embedded", "--build-dir", str(root / "b-emb")]), 0)
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "resources", "--build-dir", str(root / "b-res"), "--out-dir", str(root / "out-res")]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "target-test", "--build-dir", str(root / "b-tgt"), "--out-dir", str(root / "out-tgt")]),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(mpath),
                        "coupling",
                        "--build-dir",
                        str(root / "b-cpl"),
                        "--coverage-dir",
                        str(root / "b-cov" / "coverage"),
                        "--out-dir",
                        str(root / "out-cpl"),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(mpath),
                        "do332",
                        "--build-dir",
                        str(root / "b-d3"),
                        "--coverage-dir",
                        str(root / "b-cov" / "coverage"),
                        "--out-dir",
                        str(root / "out-d3"),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "release-pack", "--out-dir", str(root / "qdp")]),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(mpath),
                        "scorecard",
                        "--dal",
                        "A",
                        "--coverage-dir",
                        str(root / "b-cov" / "coverage"),
                        "--misra-dir",
                        str(root / "out-misra"),
                        "--trace-dir",
                        str(root / "out-trace"),
                        "--svr-dir",
                        str(root / "out-svr"),
                        "--target-svr-dir",
                        str(root / "out-tgt"),
                        "--resources-dir",
                        str(root / "out-res"),
                        "--coupling-dir",
                        str(root / "out-cpl"),
                        "--do332-dir",
                        str(root / "out-d3"),
                        "--qdp-dir",
                        str(root / "qdp"),
                        "--out-dir",
                        str(root / "out-sc"),
                        "--fail-on-missing",
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "--manifest",
                        str(mpath),
                        "release-pack",
                        "--out-dir",
                        str(root / "qdp"),
                        "--tarball",
                        str(root / "qdp.tar.gz"),
                        "--coverage-dir",
                        str(root / "b-cov" / "coverage"),
                        "--misra-dir",
                        str(root / "out-misra"),
                        "--trace-dir",
                        str(root / "out-trace"),
                        "--svr-dir",
                        str(root / "out-svr"),
                        "--target-svr-dir",
                        str(root / "out-tgt"),
                        "--resources-dir",
                        str(root / "out-res"),
                        "--coupling-dir",
                        str(root / "out-cpl"),
                        "--do332-dir",
                        str(root / "out-d3"),
                        "--scorecard-dir",
                        str(root / "out-sc"),
                    ]
                ),
                0,
            )
            sc = json.loads((root / "out-sc" / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(sc["counts"].get("MISSING", 0), 0)
            self.assertTrue((root / "qdp" / "evidence" / "misra" / "misra.json").is_file())
            self.assertTrue((root / "qdp" / "evidence" / "coverage" / "coverage_result.json").is_file())

    def test_workflows_pin_shas_gate_misra_and_avoid_v0_1_1_and_continue_on_error(self) -> None:
        wf_dir = QA_ROOT / ".github" / "workflows"
        emb = (wf_dir / "embedded-qa.yml").read_text(encoding="utf-8")
        # S1: release-pack depends on misra
        self.assertRegex(emb, r"needs:\s*\[[^\]]*\bmisra\b[^\]]*\]")
        # S4: zero continue-on-error and passes --fail-on-missing
        self.assertNotIn("continue-on-error", emb)
        self.assertIn("--fail-on-missing", emb)
        # S5: never calls external sfwa/qa@v* inside the container
        self.assertNotIn("uses: sfwa/qa@", emb)

        # S6: every third-party `uses:` across all workflows is pinned to a 40-hex commit SHA (excluding local `./`)
        for wf in sorted(wf_dir.glob("*.yml")):
            text = wf.read_text(encoding="utf-8")
            for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", text, re.MULTILINE):
                ref = m.group(1)
                if ref.startswith("./"):
                    continue
                self.assertRegex(
                    ref,
                    r"^[^@]+@[0-9a-f]{40}$",
                    f"{wf.name} has unpinned action reference: {ref}",
                )

        # S6: Dockerfile pins base image digest, apt versions, and Arm GNU 14.3.rel1 SHA-256
        df = (QA_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(
            df,
            re.compile(r"^FROM ubuntu:24\.04@sha256:[0-9a-f]{64}$", re.MULTILINE),
            msg="Base image must be digest-pinned",
        )
        self.assertIn("ARM_GNU_VERSION=14.3.rel1", df)
        self.assertIn("sha256sum -c -", df)
        self.assertIn("gcc-14=", df)


if __name__ == "__main__":
    unittest.main()
