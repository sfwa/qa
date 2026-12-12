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
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

QA_ROOT = Path(__file__).resolve().parent.parent
if str(QA_ROOT) not in sys.path:
    sys.path.insert(0, str(QA_ROOT))

from sfwa_qa.cli import main as cli_main
from sfwa_qa.evidence import stamp
from sfwa_qa.coverage import (
    COVERAGE_COUNTING_RULES_VERSION,
    _count_fn_lines_from_regions,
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
            "toolchain": "clang",
            "counting_rules_version": COVERAGE_COUNTING_RULES_VERSION,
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
            },
        }
        # Total improves from 8/10 to 9/10, BUT src/a.cpp regressed from 4/4 to 3/4!
        current = {
            "toolchain": "clang",
            "counting_rules_version": COVERAGE_COUNTING_RULES_VERSION,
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
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "baseline.json"
            bpath.write_text(json.dumps(baseline), encoding="utf-8")
            self.assertTrue(check_against_baseline(baseline, bpath))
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
                        "source_coverage_complete": True,
                        "analyzers": {"clang_tidy": {"enabled": True, "completed": True}},
                    }
                ),
                encoding="utf-8",
            )
            report = misra_dir / "misra.json"
            report.write_text(json.dumps(stamp(load_manifest(manifest), "misra", json.loads(report.read_text()))))
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)]),
                0,
            )
            sc_cpp = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(next(o for o in sc_cpp["objectives"] if o["id"] == "A-5.4")["status"], "PARTIAL")

            # Pure-C open-source cppcheck in strict mode is capped at PARTIAL for A-5.4 (N7)!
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
                        "git_dirty": False,
                        "mode": "strict",
                        "c_standard": "c2012",
                        "cpp_standard": "none",
                        "status": "PASS",
                        "undeviated_count": 0,
                        "deviated_count": 0,
                        "mapped_sources_missing": [],
                        "source_coverage_complete": True,
                        "analyzers": {"cppcheck": {"enabled": True, "completed": True}},
                    }
                ),
                encoding="utf-8",
            )
            report = misra_dir / "misra.json"
            report.write_text(json.dumps(stamp(load_manifest(manifest_c), "misra", json.loads(report.read_text()))))
            self.assertEqual(
                cli_main(["--manifest", str(manifest_c), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)]),
                0,
            )
            sc_c = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(next(o for o in sc_c["objectives"] if o["id"] == "A-5.4")["status"], "PARTIAL")

            # External SARIF-verified C checker in strict mode awards PREQUALIFIED for A-5.4 (N7)!
            manifest_c_ext = root / ".sfwa-c-ext.toml"
            manifest_c_ext.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/sc-c"\nlanguages = ["c11"]\nsources = ["src/**/*.cpp"]\n'
                '[misra]\nmode = "strict"\nc_standard = "external-c2012"\ncpp_standard = "none"\n'
                'external_c_checker = ["true"]\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            (misra_dir / "misra.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/sc-c",
                        "git_commit": head,
                        "git_dirty": False,
                        "mode": "strict",
                        "c_standard": "external-c2012",
                        "cpp_standard": "none",
                        "status": "PASS",
                        "undeviated_count": 0,
                        "deviated_count": 0,
                        "mapped_sources_missing": [],
                        "source_coverage_complete": True,
                        "analyzers": {
                            "external_c": {
                                "enabled": True,
                                "completed": True,
                                "sarif_parsed": True,
                                "tool_name": "Helix QAC",
                                "tool_version": "2025.2",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            report = misra_dir / "misra.json"
            report.write_text(json.dumps(stamp(load_manifest(manifest_c_ext), "misra", json.loads(report.read_text()))))
            self.assertEqual(
                cli_main(["--manifest", str(manifest_c_ext), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)]),
                0,
            )
            sc_c_ext = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(next(o for o in sc_c_ext["objectives"] if o["id"] == "A-5.4")["status"], "PREQUALIFIED")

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
                        "source_coverage_complete": True,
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
            (root / "opr.json").write_text("[]\n", encoding="utf-8")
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
                cli_main(["--manifest", str(mpath), "host-tests", "--build-root", str(root / "b-host"), "--out-dir", str(root / "out-svr")]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "test-report", "--build-dir", str(root / "b-svr"), "--out-dir", str(root / "out-single-svr")]),
                0,
            )
            self.assertEqual(
                cli_main(["--manifest", str(mpath), "trace", "--svr-dir", str(root / "out-svr"), "--out-dir", str(root / "out-trace")]),
                0,
            )
            self.assertEqual(cli_main(["--manifest", str(mpath), "embedded", "--build-dir", str(root / "b-emb"), "--out-dir", str(root / "out-emb")]), 0)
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
                cli_main(["--manifest", str(mpath), "release-pack", "--opr-file", str(root / "opr.json"), "--out-dir", str(root / "qdp")]),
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
                        "--embedded-dir",
                        str(root / "out-emb"),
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
                        "--opr-file", str(root / "opr.json"),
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
                        "--embedded-dir",
                        str(root / "out-emb"),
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


def _has_gcc14_mcdc() -> bool:
    import shutil

    gcc = shutil.which("gcc-14") or shutil.which("gcc")
    gxx = shutil.which("g++-14") or shutil.which("g++")
    gcov = shutil.which("gcov-14") or shutil.which("gcov")
    if not (gcc and gxx and gcov):
        return False
    res = subprocess.run([gcc, "--version"], capture_output=True, text=True)
    m = re.search(r"\b(\d+)\.\d+\.\d+\b", res.stdout)
    return bool(m and int(m.group(1)) >= 14)


class PR6ReviewRegressionTests(unittest.TestCase):
    """Regression tests for every PR #6 review finding (N1-N23) and Codex PR comment."""

    def test_n1_n14_n20_template_inventory_same_line_and_fail_closed(self) -> None:
        from sfwa_qa.clang_ast import collect_templates_from_ccdb

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inc = root / "include"
            inc.mkdir()
            hdr = inc / "same_line.hpp"
            hdr.write_text("// stub\n", encoding="utf-8")
            owned_abs = {str(hdr.resolve()): "include/same_line.hpp"}

            # N1: missing compile_commands.json MUST fail closed (RuntimeError), never return empty.
            with self.assertRaises(RuntimeError):
                collect_templates_from_ccdb(
                    ccdb_path=root / "missing_ccdb.json",
                    owned_abs=owned_abs,
                    mapped_owned={"include/same_line.hpp"},
                )

            # N1: unparseable C++ TU in compile_commands.json MUST fail closed (RuntimeError).
            bad_cpp = root / "bad.cpp"
            bad_cpp.write_text("template<typename T> int broken(T x) { return x + ; }\n", encoding="utf-8")
            bad_ccdb = root / "compile_commands.json"
            bad_ccdb.write_text(
                json.dumps([{"directory": str(root), "file": str(bad_cpp), "arguments": ["clang++-20", "-std=c++17", "-c", str(bad_cpp)]}]),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError):
                collect_templates_from_ccdb(
                    ccdb_path=bad_ccdb,
                    owned_abs={str(bad_cpp.resolve()): "bad.cpp"},
                    mapped_owned={"bad.cpp"},
                )

        # N14: Two template members on the SAME line — only one instantiated -> coverage MUST fail!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "pair.hpp").write_text(
                "#ifndef PAIR_HPP\n"
                "#define PAIR_HPP\n"
                "template<typename T>\n"
                "struct Pair {\n"
                "    static T a(T x) { return x + 1; } static T b(T x) { return x + 2; }\n"
                "};\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_pair.cpp").write_text(
                '#include "pair.hpp"\n'
                "int main() { return Pair<int>::a(1) == 2 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n14 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_pair tests/test_pair.cpp)\n"
                "target_include_directories(test_pair PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_pair PRIVATE cxx_std_17)\n"
                "add_test(NAME test_pair COMMAND test_pair)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n14"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 100.0\nmin_line = 100.0\nmin_branch = 100.0\nmin_mcdc = 100.0\n'
                'check_uninstantiated_templates = true\n',
                encoding="utf-8",
            )
            bdir = root / "b-n14"
            rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_fail, 1)
            res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            uninst = res["uninstantiated_templates"]["default"]
            self.assertTrue(any("b" in u["name"] for u in uninst), f"Expected Pair::b uninstantiated, got {uninst}")

            # Calling both same-line members MUST pass!
            (root / "tests" / "test_pair.cpp").write_text(
                '#include "pair.hpp"\n'
                "int main() { return (Pair<int>::a(1) == 2 && Pair<int>::b(1) == 3) ? 0 : 1; }\n",
                encoding="utf-8",
            )
            rc_pass = cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_pass, 0)

    def test_n2_n3_n4_n12_workflow_and_dockerfile_hardening(self) -> None:
        wf_dir = QA_ROOT / ".github" / "workflows"
        emb = (wf_dir / "embedded-qa.yml").read_text(encoding="utf-8")
        jobs_section = emb.split("\njobs:\n", 1)[1]
        job_blocks = re.split(r"(?m)^(?=  [a-z0-9_-]+:\s*$)", jobs_section)
        container_jobs = 0
        for blk in job_blocks:
            m = re.match(r"^  ([a-z0-9_-]+):\s*$", blk.splitlines()[0]) if blk.strip() else None
            if not m or "\n    container:\n" not in blk:
                continue
            container_jobs += 1
            # N2: every container job sets defaults.run.shell: bash
            self.assertIn("shell: bash", blk, f"Job {m.group(1)} missing shell: bash")
            # N3: every container job checks sfwa-qa --version against 0.4.0
            self.assertIn("sfwa-qa --version", blk, f"Job {m.group(1)} missing sfwa-qa version guard")
            self.assertIn("sfwa-qa 0.4.0", blk, f"Job {m.group(1)} missing 0.4.0 version check")
        self.assertEqual(container_jobs, 6)
        self.assertIn("--require-git-commit", emb)
        self.assertIn("--require-clean-git", emb)

        # N4: every docker run in ci.yml runs as runner UID:GID (--user) with HOME=/tmp
        ci_txt = (wf_dir / "ci.yml").read_text(encoding="utf-8")
        docker_runs = [line.strip() for line in ci_txt.splitlines() if "docker run " in line]
        self.assertGreaterEqual(len(docker_runs), 4)
        for line in docker_runs:
            self.assertIn("--user", line, f"docker run missing --user: {line}")
            self.assertIn("HOME=/tmp", line, f"docker run missing HOME=/tmp: {line}")
        # S5: ci.yml calls reusable embedded-qa.yml directly on the committed ci_sample fixture
        self.assertIn("uses: ./.github/workflows/embedded-qa.yml", ci_txt)
        self.assertIn("tests/fixtures/ci_sample/.sfwa-qa.toml", ci_txt)
        self.assertTrue((QA_ROOT / "tests" / "fixtures" / "ci_sample" / ".sfwa-qa.toml").is_file())
        self.assertIn("coverage_jobs:", emb)

        # N12 & N1: Dockerfile uses snapshot.ubuntu.com and pins libclang1-20 + python3-clang-20
        df = (QA_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/", df)
        self.assertIn("libclang1-20=", df)
        self.assertIn("python3-clang-20=", df)

    def test_n5_misra_c_two_pass_preserves_per_tu_defines_and_cross_tu_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            # a.c is compiled with -DUSE_FAST=1; b.c is NOT and has Rule 14.4 (`if (x)`) in #else!
            # Both also define declared external object `dup_val` (cross-TU Rule 8.6).
            (root / "include" / "shared.h").write_text(
                "#ifndef SHARED_H\n#define SHARED_H\nextern int dup_val;\nint fn_a(int x);\nint fn_b(int x);\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "a.c").write_text(
                '#include "shared.h"\n'
                "int dup_val = 1;\n"
                "int fn_a(int x) {\n"
                "#ifdef USE_FAST\n"
                "    return (x != 0) ? dup_val : 0;\n"
                "#else\n"
                "    return 0;\n"
                "#endif\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src" / "b.c").write_text(
                '#include "shared.h"\n'
                "int dup_val = 2;\n"
                "int fn_b(int x) {\n"
                "#ifdef USE_FAST\n"
                "    return dup_val;\n"
                "#else\n"
                "    if (x) { return dup_val; }\n"
                "    return 0;\n"
                "#endif\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n5 LANGUAGES C)\n"
                "add_library(lib_a STATIC src/a.c)\n"
                "target_include_directories(lib_a PUBLIC include)\n"
                "target_compile_definitions(lib_a PRIVATE USE_FAST=1)\n"
                "add_library(lib_b STATIC src/b.c)\n"
                "target_include_directories(lib_b PUBLIC include)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n5"\nlanguages = ["c11"]\nsources = ["include/**/*.h", "src/**/*.c"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "none"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n5"), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 1)
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            rules = {(f["file"], f["rule"]) for f in rep["findings"]}
            # Must catch per-TU Rule 14.4 in b.c (not suppressed by a.c's -DUSE_FAST=1)!
            self.assertTrue(any(fl == "src/b.c" and "14.4" in rl for fl, rl in rules), f"Missing b.c Rule 14.4 in {rules}")
            # Must ALSO catch cross-TU Rule 8.6 (duplicate external definition dup_val)!
            self.assertTrue(any("8.6" in rl for _, rl in rules), f"Missing cross-TU Rule 8.6 in {rules}")

    def test_n6_misra_unincluded_header_probed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "used.hpp").write_text(
                "#ifndef USED_HPP\n"
                "#define USED_HPP\n"
                "inline int used_fn(int x) noexcept { return x + 1; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Unincluded header with missing braces (readability-braces-around-statements)!
            (root / "include" / "dirty.hpp").write_text(
                "#ifndef DIRTY_HPP\n"
                "#define DIRTY_HPP\n"
                "inline int dirty_fn(int x) noexcept {\n"
                "    if (x > 0)\n"
                "        return x;\n"
                "    return 0;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_used.cpp").write_text(
                '#include "used.hpp"\n'
                "int main() { return used_fn(1) == 2 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n6 LANGUAGES CXX)\n"
                "add_executable(test_used tests/test_used.cpp)\n"
                "target_include_directories(test_used PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_used PRIVATE cxx_std_17)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n6"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "none"\ncpp_standard = "clang-tidy-safety"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n6"), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 1)
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertTrue(
                any(f["file"] == "include/dirty.hpp" for f in rep["findings"]),
                f"Expected finding in unincluded include/dirty.hpp, got {rep['findings']}",
            )

    def test_n7_external_checker_requires_sarif_applies_deviations_and_scores_a5_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "src" / "lib.cpp").write_text(
                "int add(int a, int b) noexcept { return a + b; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n7 LANGUAGES CXX)\n"
                "add_library(demo_n7 STATIC src/lib.cpp)\n",
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)

            # 1) External checker exiting 0 WITHOUT producing SARIF/JSON MUST FAIL!
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n7"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "none"\n'
                'cpp_standard = "external-cpp2023"\n'
                'external_cpp_checker = ["true"]\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc_nosarif = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n7"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_nosarif, 1)

            # 2) External checker emitting valid SARIF 2.1.0 with 1 finding -> fails strict mode & records tool metadata!
            sarif_script = root / "emit_sarif.py"
            sarif_script.write_text(
                "import json, sys\n"
                "out = sys.argv[1]\n"
                "sarif = {\n"
                '  "version": "2.1.0",\n'
                '  "runs": [{\n'
                '    "tool": {"driver": {"name": "MockMISRA", "version": "2026.1"}},\n'
                '    "artifacts": [{"location": {"uri": "src/lib.cpp"}}],\n'
                '    "results": [{\n'
                '      "ruleId": "MISRA-CPP-2023-6.4.1",\n'
                '      "level": "error",\n'
                '      "message": {"text": "Demo finding"},\n'
                '      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/lib.cpp"}, "region": {"startLine": 1}}}]\n'
                "    }]\n"
                "  }]\n"
                "}\n"
                'open(out, "w", encoding="utf-8").write(json.dumps(sarif))\n',
                encoding="utf-8",
            )
            sarif_out = root / "ext_cpp.sarif"
            cmd_toml = json.dumps([sys.executable, str(sarif_script), str(sarif_out)])
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n7"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "none"\n'
                'cpp_standard = "external-cpp2023"\n'
                f'external_cpp_checker = {cmd_toml}\n'
                f'external_cpp_sarif = "{sarif_out.name}"\n'
                'deviations = "docs/misra_deviations.toml"\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            (root / "docs" / "misra_deviations.toml").write_text("schema_version = 1\n", encoding="utf-8")
            rc_finding = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n7"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_finding, 1)
            rep_f = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_f["undeviated_count"], 1)
            self.assertEqual(rep_f["analyzers"]["external_cpp"]["tool_name"], "MockMISRA")
            self.assertEqual(rep_f["analyzers"]["external_cpp"]["tool_version"], "2026.1")
            self.assertTrue(rep_f["analyzers"]["external_cpp"]["sarif_parsed"])

            # 3) Deviating that finding -> passes strict mode and awards A-5.4 PREQUALIFIED!
            (root / "docs" / "misra_deviations.toml").write_text(
                "schema_version = 1\n\n"
                "[[deviation]]\n"
                'id = "DEV-EXT-001"\n'
                'rule = "MISRA-CPP-2023-6.4.1"\n'
                'files = ["src/lib.cpp"]\n'
                'rationale = "Reviewed benign case"\n'
                'mitigation = "Covered by unit test"\n'
                'approved_by = "Lead QA"\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-A"], cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-qm", "add sarif config"], cwd=str(root), check=True)
            rc_dev = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n7"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_dev, 0)
            sc_out = root / "sc-out"
            rc_sc = cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--misra-dir", str(out_dir), "--out-dir", str(sc_out)])
            self.assertEqual(rc_sc, 0)
            sc = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            self.assertEqual(next(o for o in sc["objectives"] if o["id"] == "A-5.4")["status"], "PREQUALIFIED")
            self.assertIsNotNone(head)

    def test_n8_trace_svr_rejects_cross_suite_collision_and_unpassed_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "spec" / "reqs").mkdir(parents=True)
            (root / "src" / "math.c").write_text(
                "/* @implements REQ-LLR-1 */\nint inc(int x) { return x + 1; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_math.c").write_text(
                "/* @verifies REQ-HLR-1 [normal, robustness] (A.X) */\n"
                "/* @verifies REQ-LLR-1 [normal, robustness] */\n"
                "int main(void) { return 0; }\n",
                encoding="utf-8",
            )
            (root / "spec" / "reqs" / "core.toml").write_text(
                "schema_version = 1\n\n"
                "[[requirement]]\n"
                'id = "REQ-HLR-1"\nlevel = "HLR"\ntitle = "HLR"\ntext = "HLR"\nverification = ["test"]\n\n'
                "[[requirement]]\n"
                'id = "REQ-LLR-1"\nlevel = "LLR"\nparent = "REQ-HLR-1"\ntitle = "LLR"\ntext = "LLR"\nverification = ["test"]\n',
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n8"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[trace]\nenabled = true\nrequirements_glob = ["spec/reqs/**/*.toml"]\n'
                'test_sources = ["tests/**/*.c"]\nrequire_robustness_tests = true\n',
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)
            svr_dir = root / "svr"
            svr_dir.mkdir()
            # Known-bad SVR: A.X is SKIPPED (even though B.X and A.Y PASSED), and test_math has 0 passed (only test_other passed)!
            (svr_dir / "svr.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/demo-n8",
                        "git_commit": head,
                        "git_dirty": False,
                        "summary": {"overall_status": "PASS", "total": 4, "passed": 2, "failed": 0, "errors": 0, "skipped": 2},
                        "test_binaries": [
                            {"name": "test_math", "passed": 0, "failed": 0, "errors": 0, "skipped": 1},
                            {"name": "test_other", "passed": 2, "failed": 0, "errors": 0, "skipped": 0},
                        ],
                        "test_cases": [
                            {"name": "X", "classname": "A", "status": "skipped", "binary": "test_math"},
                            {"name": "X", "classname": "B", "status": "passed", "binary": "test_other"},
                            {"name": "Y", "classname": "A", "status": "passed", "binary": "test_other"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rtm_out = root / "rtm"
            rc_bad = cli_main(["--manifest", str(manifest), "trace", "--svr-dir", str(svr_dir), "--out-dir", str(rtm_out)])
            self.assertEqual(rc_bad, 1)
            rtm = json.loads((rtm_out / "rtm.json").read_text(encoding="utf-8"))
            self.assertEqual(rtm["status"], "FAIL")
            vtxt = "\n".join(rtm["violations"])
            self.assertIn("REQ-HLR-1", vtxt)
            self.assertIn("REQ-LLR-1", vtxt)

            # Passing A.X in test_math satisfies BOTH REQ-HLR-1 and REQ-LLR-1!
            (svr_dir / "svr.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/demo-n8",
                        "git_commit": head,
                        "git_dirty": False,
                        "summary": {"overall_status": "PASS", "total": 2, "passed": 2, "failed": 0, "errors": 0, "skipped": 0},
                        "test_binaries": [
                            {"name": "test_math", "passed": 1, "failed": 0, "errors": 0, "skipped": 0},
                            {"name": "test_other", "passed": 1, "failed": 0, "errors": 0, "skipped": 0},
                        ],
                        "test_cases": [
                            {"name": "X", "classname": "A", "status": "passed", "binary": "test_math"},
                            {"name": "Y", "classname": "B", "status": "passed", "binary": "test_other"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "trace", "--svr-dir", str(svr_dir), "--out-dir", str(rtm_out)])
            self.assertEqual(rc_ok, 0)

    def test_n9_resources_unbounded_indirect_and_external_calls_fail_closed_and_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            # leaf_fn ~264 B, caller_fn ~136 B (calls via fp!), top_fn ~136 B -> direct=272 B (<400 B), real=536 B (>400 B)!
            (root / "src" / "ind.c").write_text(
                "extern int ext_lib_fn(int x);\n"
                "__attribute__((noinline)) int leaf_fn(int x) { volatile int a[64]; a[0] = x; return a[0]; }\n"
                "__attribute__((noinline)) int caller_fn(int (*fp)(int), int x) { volatile int b[32]; b[0] = fp(x); return b[0]; }\n"
                "__attribute__((noinline)) int top_fn(int (*fp)(int), int x) { volatile int c[32]; c[0] = caller_fn(fp, x); return c[0] + ext_lib_fn(x); }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n9 LANGUAGES C)\n"
                "add_library(demo_n9 STATIC src/ind.c)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n9"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"\n'
                '[resources]\nenabled = true\nmax_call_path_stack_bytes = 400\nforbid_unbounded_calls = true\n',
                encoding="utf-8",
            )
            out_dir = root / "res-out"
            # Unbounded indirect + external calls MUST fail even though direct depth < 400 B!
            rc_unbounded = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-n9"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_unbounded, 1)
            rep1 = json.loads((out_dir / "resources.json").read_text(encoding="utf-8"))
            self.assertEqual(rep1["status"], "FAIL")
            self.assertTrue(rep1["callgraph_summary"]["is_lower_bound"])
            vtxt1 = "\n".join(rep1["budget_violations"])
            self.assertIn("Unbounded indirect call", vtxt1)
            self.assertIn("Unbounded external call", vtxt1)

            # Declaring indirect_call_targets + external_stack_bounds resolves the true depth (> 400 B) -> still fails 400 B budget!
            manifest.write_text(
                manifest.read_text(encoding="utf-8")
                + '\n[resources.indirect_call_targets]\ncaller_fn = ["leaf_fn"]\n'
                + '\n[resources.external_stack_bounds]\next_lib_fn = 64\n',
                encoding="utf-8",
            )
            rc_resolved_over = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-n9"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_resolved_over, 1)
            rep2 = json.loads((out_dir / "resources.json").read_text(encoding="utf-8"))
            self.assertFalse(rep2["callgraph_summary"]["is_lower_bound"])
            self.assertGreater(rep2["callgraph_summary"]["max_call_path_stack_bytes"], 400)

            # Raising budget to 2048 B with all bounds declared -> PASS!
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace("max_call_path_stack_bytes = 400", "max_call_path_stack_bytes = 2048"),
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-n9"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ok, 0)

    def test_n10_do178c_catalog_table_a9_and_independence_markings(self) -> None:
        import tomllib

        raw = tomllib.loads((QA_ROOT / "configs" / "do178c-objectives.toml").read_text(encoding="utf-8"))
        objs = {o["id"]: o for o in raw["objective"]}
        self.assertEqual(len(objs), 71)
        # Table A-9 corrected numbering & DAL applicability
        self.assertEqual(objs["A-9.1"]["dals"], ["A", "B", "C"])
        self.assertIn("plans and standards", objs["A-9.1"]["title"].lower())
        self.assertEqual(objs["A-9.2"]["dals"], ["A", "B", "C", "D"])
        self.assertIn("plans", objs["A-9.2"]["title"].lower())
        self.assertEqual(objs["A-9.3"]["dals"], ["A", "B", "C"])
        self.assertIn("standards", objs["A-9.3"]["title"].lower())
        self.assertEqual(objs["A-9.4"]["dals"], ["A", "B", "C"])
        self.assertIn("transition", objs["A-9.4"]["title"].lower())
        self.assertEqual(objs["A-9.5"]["dals"], ["A", "B", "C", "D"])
        self.assertIn("conformity", objs["A-9.5"]["title"].lower())
        # A-5.1 (independent A & B) vs A-7.1 (independent A only)
        self.assertEqual(objs["A-5.1"]["independent_dals"], ["A", "B"])
        self.assertEqual(objs["A-7.1"]["independent_dals"], ["A"])
        # Exact DAL totals preserved
        for dal, exp_app, exp_ind in (("A", 71, 30), ("B", 69, 18), ("C", 62, 5), ("D", 26, 2)):
            app = sum(1 for o in objs.values() if dal in o["dals"])
            ind = sum(1 for o in objs.values() if dal in o["independent_dals"])
            self.assertEqual((app, ind), (exp_app, exp_ind), f"DAL {dal} mismatch")

    def test_n11_template_mcdc_gate_and_report_agree_per_instantiation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "band.hpp").write_text(
                "#ifndef BAND_HPP\n"
                "#define BAND_HPP\n"
                "template<typename T>\n"
                "inline bool in_band(T x, T lo, T hi) noexcept {\n"
                "    return (x >= lo) && (x <= hi);\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            # band<int> only shows cond1 independent; band<float> only shows cond2 independent -> 2/4 per-instantiation!
            (root / "tests" / "test_band.cpp").write_text(
                '#include "band.hpp"\n'
                "int main() {\n"
                "    int ok = 1;\n"
                "    ok &= in_band<int>(5, 0, 10) ? 1 : 0;\n"
                "    ok &= (!in_band<int>(-1, 0, 10)) ? 1 : 0;\n"
                "    ok &= in_band<float>(5.0f, 0.0f, 10.0f) ? 1 : 0;\n"
                "    ok &= (!in_band<float>(15.0f, 0.0f, 10.0f)) ? 1 : 0;\n"
                "    return ok ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n11 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_band tests/test_band.cpp)\n"
                "target_include_directories(test_band PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_band PRIVATE cxx_std_17)\n"
                "add_test(NAME test_band COMMAND test_band)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n11"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\nbaseline_md = "docs/coverage_baseline.md"\n'
                'min_region = 0.0\nmin_line = 0.0\nmin_branch = 0.0\nmin_mcdc = 100.0\n',
                encoding="utf-8",
            )
            bdir = root / "b-n11"
            rc_fail = cli_main(
                ["--manifest", str(manifest), "coverage", "--build-dir", str(bdir), "--no-html", "--no-check-baseline", "--write-baseline-md"]
            )
            self.assertEqual(rc_fail, 1)
            res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            mcdc = res["configs"]["default"]["totals"]["mcdc"]
            self.assertEqual(mcdc["count"], 4)
            self.assertEqual(mcdc["covered"], 2)
            self.assertEqual(mcdc["missed"], 2)
            # Both instantiations must appear as uncovered in the rendered Markdown report (gate & report agree!).
            mcdc_md = (root / "docs" / "coverage_baseline.md").read_text(encoding="utf-8")
            self.assertIn("2 / 4 (50.00%)", mcdc_md)
            self.assertIn("in_band<int>", mcdc_md)
            self.assertIn("in_band<float>", mcdc_md)

            # Covering all MC/DC vectors for BOTH instantiations -> PASS (4/4)!
            (root / "tests" / "test_band.cpp").write_text(
                '#include "band.hpp"\n'
                "int main() {\n"
                "    int ok = 1;\n"
                "    ok &= in_band<int>(5, 0, 10) ? 1 : 0;\n"
                "    ok &= (!in_band<int>(-1, 0, 10)) ? 1 : 0;\n"
                "    ok &= (!in_band<int>(15, 0, 10)) ? 1 : 0;\n"
                "    ok &= in_band<float>(5.0f, 0.0f, 10.0f) ? 1 : 0;\n"
                "    ok &= (!in_band<float>(-1.0f, 0.0f, 10.0f)) ? 1 : 0;\n"
                "    ok &= (!in_band<float>(15.0f, 0.0f, 10.0f)) ? 1 : 0;\n"
                "    return ok ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_pass = cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_pass, 0)

    def test_n13_do332_inspects_explicit_class_template_specializations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "include" / "api.hpp").write_text(
                "#ifndef API_HPP\n"
                "#define API_HPP\n"
                "struct BaseA { int a{1}; };\n"
                "struct BaseB { int b{2}; };\n"
                "template<typename T> struct Api { int val() const noexcept { return 0; } };\n"
                "template<> struct Api<int> : BaseA, BaseB {\n"
                "    virtual int val() const noexcept { return a + b; }\n"
                "};\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "use.cpp").write_text(
                '#include "api.hpp"\n'
                "int get_v() noexcept { Api<int> x; return x.val(); }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n13 LANGUAGES CXX)\n"
                "add_library(demo_n13 STATIC src/use.cpp)\n"
                "target_include_directories(demo_n13 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(demo_n13 PUBLIC cxx_std_17)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n13"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp", "src/**/*.cpp"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'cxx_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2 -fno-exceptions -fno-rtti"\n'
                '[do332]\nenabled = true\nforbid_multiple_inheritance = true\nforbid_virtual_dispatch = true\n',
                encoding="utf-8",
            )
            out_dir = root / "d3-out"
            rc = cli_main(["--manifest", str(manifest), "do332", "--build-dir", str(root / "b-n13"), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 1)
            rep = json.loads((out_dir / "do332.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "FAIL")
            mi = [item for item in rep["inheritance"] if len(item.get("bases", [])) > 1]
            self.assertGreaterEqual(len(mi), 1, f"Expected multiple inheritance on Api<int>, got {rep['inheritance']}")
            self.assertGreaterEqual(len(rep["virtual_methods"]), 1)

    def test_n15_coupling_macro_expansion_uncovered_cross_file_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "limit.h").write_text(
                "#ifndef LIMIT_H\n"
                "#define LIMIT_H\n"
                "int limit_val(int x);\n"
                "#define SAFE_LIMIT(x) ((x) > 1000 ? limit_val(x) : (x))\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "limit.c").write_text(
                '#include "limit.h"\n'
                "int limit_val(int x) { return x > 1000 ? 1000 : x; }\n",
                encoding="utf-8",
            )
            (root / "src" / "scale.c").write_text(
                '#include "limit.h"\n'
                "int scale_val(int x) { return SAFE_LIMIT(x); }\n",
                encoding="utf-8",
            )
            # Only calls scale_val(50) so limit_val(x) inside SAFE_LIMIT never executes!
            (root / "tests" / "test_scale.c").write_text(
                '#include "limit.h"\n'
                "int scale_val(int x);\n"
                "int main(void) { return (scale_val(50) == 50 && limit_val(1200) == 1000) ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n15 LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(demo_n15 STATIC src/limit.c src/scale.c)\n"
                "target_include_directories(demo_n15 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "add_executable(test_scale tests/test_scale.c)\n"
                "target_link_libraries(test_scale PRIVATE demo_n15)\n"
                "add_test(NAME test_scale COMMAND test_scale)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n15"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 0.0\nmin_line = 0.0\nmin_branch = 0.0\nmin_mcdc = 0.0\n'
                '[coupling]\nenabled = true\nrequire_all_controls_covered = true\n',
                encoding="utf-8",
            )
            cov_b = root / "b-cov"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(cov_b), "--no-html", "--no-check-baseline"]),
                0,
            )
            cpl_out = root / "cpl-out"
            rc_uncov = cli_main(
                ["--manifest", str(manifest), "coupling", "--build-dir", str(root / "b-cpl"), "--coverage-dir", str(cov_b / "coverage"), "--out-dir", str(cpl_out)]
            )
            self.assertEqual(rc_uncov, 1)
            rep_u = json.loads((cpl_out / "coupling.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_u["status"], "FAIL")
            self.assertEqual(rep_u["control_couplings"][0]["dynamic_status"], "UNCOVERED")

            # Now also exercise scale_val(2000) -> SAFE_LIMIT calls limit_val -> COVERED!
            (root / "tests" / "test_scale.c").write_text(
                '#include "limit.h"\n'
                "int scale_val(int x);\n"
                "int main(void) { return (scale_val(50) == 50 && scale_val(2000) == 1000) ? 0 : 1; }\n",
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(cov_b), "--no-html", "--no-check-baseline"]),
                0,
            )
            rc_cov = cli_main(
                ["--manifest", str(manifest), "coupling", "--build-dir", str(root / "b-cpl"), "--coverage-dir", str(cov_b / "coverage"), "--out-dir", str(cpl_out)]
            )
            self.assertEqual(rc_cov, 0)

    def test_n16_deviation_segment_aware_glob_and_broad_pattern_rejection(self) -> None:
        from sfwa_qa.manifest import match_rel_glob

        self.assertFalse(match_rel_glob("src/sub/a.c", "src/*.c"))
        self.assertFalse(match_rel_glob("src/sub/a.c", "src/a*.c"))
        self.assertTrue(match_rel_glob("src/a.c", "src/a.c"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_pat in ("*.c", "src/*", "src/*.c", "**/*.c", "*"):
                dev = root / "dev.toml"
                dev.write_text(
                    "schema_version = 1\n\n"
                    "[[deviation]]\n"
                    'id = "DEV-BAD"\n'
                    'rule = "14.4"\n'
                    f'files = ["{bad_pat}"]\n'
                    'rationale = "r"\n'
                    'mitigation = "m"\n'
                    'approved_by = "Lead"\n',
                    encoding="utf-8",
                )
                with self.assertRaises(ManifestError, msg=f"Pattern {bad_pat!r} should be rejected"):
                    load_deviations(dev)

    def test_n17_n18_provenance_dirty_tree_require_git_commit_and_failed_subreports(self) -> None:
        from sfwa_qa.coverage import is_git_dirty

        # 1) Untracked directory does NOT mark git dirty; tracked edit DOES; dirty evidence rejected.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n17"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)
            (root / "build-untracked").mkdir()
            (root / "build-untracked" / "tmp.o").write_text("obj", encoding="utf-8")
            self.assertFalse(is_git_dirty(root))

            misra_dir = root / "misra"
            misra_dir.mkdir()
            (misra_dir / "misra.json").write_text(
                json.dumps({"schema_version": 2, "git_commit": head, "git_dirty": True, "status": "PASS", "mode": "strict"}),
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--misra-dir", str(misra_dir), "--out-dir", str(root / "sc")]),
                1,
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "release-pack", "--misra-dir", str(misra_dir), "--out-dir", str(root / "qdp")]),
                1,
            )

            # N18: release-pack MUST reject failed trace, resources, coupling, do332 even without top-level status="FAIL"!
            bad_cases = [
                ("--trace-dir", "rtm.json", {"git_commit": head, "git_dirty": False, "summary": {"violation_count": 1}}),
                ("--resources-dir", "resources.json", {"git_commit": head, "git_dirty": False, "budget_violations": ["stack > budget"]}),
                ("--coupling-dir", "coupling.json", {"git_commit": head, "git_dirty": False, "violations": ["uncovered edge"]}),
                ("--do332-dir", "do332.json", {"git_commit": head, "git_dirty": False, "violations": ["virtual method"]}),
            ]
            for flag, fname, payload in bad_cases:
                d = root / f"bad-{fname}"
                d.mkdir()
                (d / fname).write_text(json.dumps(payload), encoding="utf-8")
                rc = cli_main(["--manifest", str(manifest), "release-pack", flag, str(d), "--out-dir", str(root / f"qdp-{fname}")])
                self.assertEqual(rc, 1, f"release-pack should have rejected failed {fname}")

            # Tracked file modification marks git dirty!
            (root / "src" / "a.c").write_text("int a(void) { return 2; }\n", encoding="utf-8")
            self.assertTrue(is_git_dirty(root))

        # 2) Non-git directory fails with --require-git-commit in both scorecard and release-pack.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-nogit"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n',
                encoding="utf-8",
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "scorecard", "--require-git-commit", "--out-dir", str(root / "sc")]),
                1,
            )
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "release-pack", "--require-git-commit", "--out-dir", str(root / "qdp")]),
                1,
            )

    def test_n19_coupling_static_globals_qualified_per_tu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.c").write_text(
                "static int state = 0;\n"
                "void set_a(int v) { state = v; }\n"
                "int get_a(void) { return state; }\n",
                encoding="utf-8",
            )
            (root / "src" / "b.c").write_text(
                "static int state = 0;\n"
                "void set_b(int v) { state = v; }\n"
                "int get_b(void) { return state; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n19 LANGUAGES C)\n"
                "add_library(demo_n19 STATIC src/a.c src/b.c)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n19"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[coupling]\nenabled = true\nforbid_mutable_globals = false\nrequire_all_controls_covered = false\n',
                encoding="utf-8",
            )
            cpl_out = root / "cpl-out"
            rc = cli_main(["--manifest", str(manifest), "coupling", "--build-dir", str(root / "b-n19"), "--out-dir", str(cpl_out)])
            self.assertEqual(rc, 0)
            rep = json.loads((cpl_out / "coupling.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["data_coupling_pair_count"], 0)
            keys = {dc["key"] for dc in rep["data_couplings"]}
            self.assertEqual(keys, {"src/a.c::state", "src/b.c::state"})

    def test_n21_misra_cpp2023_matrix_sections_aligned(self) -> None:
        mat = (QA_ROOT / "configs" / "misra-cpp2023-coverage-matrix.md").read_text(encoding="utf-8")
        self.assertIn("8.2", mat)
        self.assertIn("8.1", mat)
        self.assertIn("9.5", mat)
        self.assertIn("9.6", mat)
        self.assertIn("PARTIAL", mat)

    @unittest.skipUnless(_has_gcc14_mcdc(), "requires gcc-14 / gcov-14 with -fcondition-coverage")
    def test_n22_gcc14_fcondition_coverage_mcdc_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "gate.cpp").write_text(
                "bool allow_cmd(int a, int b) noexcept {\n"
                "    if ((a > 0) && (b > 0)) {\n"
                "        return true;\n"
                "    }\n"
                "    return false;\n"
                "}\n",
                encoding="utf-8",
            )
            # Partial MC/DC (only T&&T and F&&T, missing T&&F!)
            (root / "tests" / "test_gate.cpp").write_text(
                "bool allow_cmd(int a, int b) noexcept;\n"
                "int main() {\n"
                "    if (!allow_cmd(1, 1)) return 1;\n"
                "    if (allow_cmd(0, 1)) return 2;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n22 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_library(demo_n22 STATIC src/gate.cpp)\n"
                "add_executable(test_gate tests/test_gate.cpp)\n"
                "target_link_libraries(test_gate PRIVATE demo_n22)\n"
                "add_test(NAME test_gate COMMAND test_gate)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n22"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[coverage]\nrunner = "ctest"\ntoolchain = "gcc"\n'
                'min_region = 0.0\nmin_line = 100.0\nmin_branch = 0.0\nmin_mcdc = 100.0\n'
                'check_uninstantiated_templates = false\n',
                encoding="utf-8",
            )
            bdir = root / "b-gcc"
            rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_fail, 1)
            res_f = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_f["toolchain"], "gcc")
            self.assertGreater(res_f["configs"]["default"]["totals"]["mcdc"]["missed"], 0)

            # Complete MC/DC vectors (T&&T, F&&T, T&&F) -> PASS!
            (root / "tests" / "test_gate.cpp").write_text(
                "bool allow_cmd(int a, int b) noexcept;\n"
                "int main() {\n"
                "    if (!allow_cmd(1, 1)) return 1;\n"
                "    if (allow_cmd(0, 1)) return 2;\n"
                "    if (allow_cmd(1, 0)) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_pass = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_pass, 0)
            res_p = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_p["configs"]["default"]["totals"]["mcdc"]["missed"], 0)
            self.assertGreaterEqual(res_p["configs"]["default"]["totals"]["mcdc"]["count"], 4)

            # Offline --from-dir must also work on GCC coverage export!
            rc_off = cli_main(["--manifest", str(manifest), "coverage", "--from-dir", str(bdir / "coverage"), "--no-check-baseline"])
            self.assertEqual(rc_off, 0)

    def test_n23_floor_percent_never_rounds_shortfall_to_100(self) -> None:
        from sfwa_qa.coverage import _fmt_compact, _fmt_metric, clean_metric, floor_percent

        self.assertEqual(floor_percent(29999, 30000), 99.99)
        self.assertEqual(floor_percent(30000, 30000), 100.0)
        m = clean_metric({"count": 30000, "covered": 29999, "notcovered": 1, "percent": 99.9966667})
        self.assertEqual(m["percent"], 99.99)
        self.assertIn("99.99%", _fmt_metric(m))
        self.assertNotIn("100.00%", _fmt_metric(m))
        self.assertIn("99.99%", _fmt_compact(m))
        self.assertNotIn("100.00%", _fmt_compact(m))


class PR6ReReviewRegressionTests(unittest.TestCase):
    """Regression tests for every PR #6 re-review finding (N24-N36), constexpr policy, and --jobs."""

    def test_n24_mixed_c_cpp_header_classification_and_unincluded_h_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            # Pure-C header included only by src/a.c
            (root / "include" / "c_api.h").write_text(
                "#ifndef C_API_H\n"
                "#define C_API_H\n"
                "#include <stdint.h>\n"
                "int32_t c_add(int32_t a, int32_t b);\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "a.c").write_text(
                '#include "c_api.h"\n'
                "int32_t c_add(int32_t a, int32_t b) {\n"
                "    return a + b;\n"
                "}\n",
                encoding="utf-8",
            )
            # C++ header named `.h` included ONLY by src/b.cpp (must NOT be probed as C by cppcheck!)
            (root / "include" / "widget.h").write_text(
                "#ifndef WIDGET_H\n"
                "#define WIDGET_H\n"
                "#include <cstdint>\n"
                "namespace mixh {\n"
                "class Widget {\n"
                "  public:\n"
                "    explicit Widget(std::int32_t v) noexcept : val_(v) {}\n"
                "    std::int32_t value() const noexcept { return val_; }\n"
                "  private:\n"
                "    std::int32_t val_;\n"
                "};\n"
                "}  // namespace mixh\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "b.cpp").write_text(
                '#include "widget.h"\n'
                "std::int32_t use_widget(std::int32_t v) noexcept {\n"
                "    const mixh::Widget w(v);\n"
                "    return w.value();\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n24 LANGUAGES C CXX)\n"
                "add_library(demo_c STATIC src/a.c)\n"
                "target_include_directories(demo_c PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(demo_c PUBLIC c_std_99)\n"
                "add_library(demo_cpp STATIC src/b.cpp)\n"
                "target_include_directories(demo_cpp PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(demo_cpp PUBLIC cxx_std_17)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n24"\nlanguages = ["c99", "c++17"]\n'
                'sources = ["include/**/*.h", "src/**/*.c", "src/**/*.cpp"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "c2012"\n'
                'cpp_standard = "clang-tidy-safety"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n24"), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0, (out_dir / "misra.json").read_text(encoding="utf-8"))
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["mapped_sources_missing"], [])
            self.assertEqual(rep["undeviated_count"], 0)

            # Unincluded C++ `.h` header succeeds when `unincluded_h_language = "cpp"`.
            (root / "include" / "orphan_cpp.h").write_text(
                "#ifndef ORPHAN_CPP_H\n"
                "#define ORPHAN_CPP_H\n"
                "#include <cstdint>\n"
                "namespace orph {\n"
                "struct Box { std::int32_t x{0}; };\n"
                "}  // namespace orph\n"
                "#endif\n",
                encoding="utf-8",
            )
            manifest.write_text(
                manifest.read_text(encoding="utf-8") + 'unincluded_h_language = "cpp"\n',
                encoding="utf-8",
            )
            rc2 = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n24"), "--out-dir", str(out_dir)])
            self.assertEqual(rc2, 0, (out_dir / "misra.json").read_text(encoding="utf-8"))

    def test_n25_external_checker_unmapped_paths_prefix_map_execution_status_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.c").write_text("int fn_a(int x) { return x + 1; }\n", encoding="utf-8")
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n25 LANGUAGES C)\n"
                "add_library(demo_n25 STATIC src/a.c)\n",
                encoding="utf-8",
            )
            _git_init_and_commit(root)

            # Helper script emits a configurable SARIF payload and exits 0.
            emit_py = root / "emit.py"
            emit_py.write_text(
                "import json, sys\n"
                "mode, out = sys.argv[1], sys.argv[2]\n"
                "sarif = {'version': '2.1.0', 'runs': [{\n"
                "  'tool': {'driver': {'name': 'ExtMISRA', 'version': '2026.2'}},\n"
                "  'invocations': [{'executionSuccessful': mode != 'exec_fail'}],\n"
                "  'artifacts': [] if mode == 'no_artifacts' else [{'location': {'uri': 'file:///work/src/a.c'}}],\n"
                "  'results': [] if mode in ('exec_fail', 'no_artifacts', 'clean') else [\n"
                "    {'ruleId': 'MISRA-C-2012-14.4', 'level': 'error', 'message': {'text': 'f1'},\n"
                "     'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'file:///work/src/a.c'}, 'region': {'startLine': 1}}}]},\n"
                "    {'ruleId': 'MISRA-C-2012-15.5', 'level': 'warning', 'message': {'text': 'f2'},\n"
                "     'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'file:///work/src/a.c'}, 'region': {'startLine': 1}}}]}\n"
                "  ],\n"
                "}]}\n"
                "open(out, 'w', encoding='utf-8').write(json.dumps(sarif))\n",
                encoding="utf-8",
            )
            sarif_out = root / "ext_c.sarif"
            manifest = root / ".sfwa-qa.toml"
            out_dir = root / "misra-out"

            def _write_manifest(mode: str, with_map: bool = False) -> None:
                cmd = json.dumps([sys.executable, str(emit_py), mode, str(sarif_out)])
                extra = '\n[misra.external_path_prefix_map]\n"/work" = ""\n' if with_map else ""
                manifest.write_text(
                    'schema_version = 1\n'
                    '[project]\nname = "sfwa/demo-n25"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                    '[misra]\nenabled = true\nmode = "strict"\nc_standard = "external-c2012"\ncpp_standard = "none"\n'
                    f'external_c_checker = {cmd}\nexternal_c_sarif = "{sarif_out.name}"\n'
                    + extra,
                    encoding="utf-8",
                )

            # 1) Unmapped `file:///work/src/a.c` findings with exit 0 MUST FAIL CLOSED (never silently dropped!).
            _write_manifest("findings", with_map=False)
            rc_unmapped = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n25"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_unmapped, 1)
            rep1 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertFalse(rep1["analyzers"]["external_c"]["completed"])
            self.assertIn("could not be mapped", "\n".join(rep1["errors"]))

            # 2) With external_path_prefix_map, BOTH findings resolve and fail strict mode with undeviated_count == 2!
            _write_manifest("findings", with_map=True)
            rc_mapped = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n25"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_mapped, 1)
            rep2 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertTrue(rep2["analyzers"]["external_c"]["completed"])
            self.assertEqual(rep2["undeviated_count"], 2)

            # 3) SARIF invocations[].executionSuccessful == false MUST FAIL CLOSED!
            _write_manifest("exec_fail", with_map=True)
            rc_ef = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n25"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ef, 1)
            rep3 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertIn("executionSuccessful=false", "\n".join(rep3["errors"]))

            # 4) Empty SARIF `artifacts: []` MUST FAIL mapped_sources_missing (never faked from `sources`)!
            _write_manifest("no_artifacts", with_map=True)
            rc_na = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n25"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_na, 1)
            rep4 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertIn("src/a.c", rep4["mapped_sources_missing"])

            # 5) Clean SARIF with `artifacts` mapped via prefix_map -> PASSES with files_analyzed == 1!
            _write_manifest("clean", with_map=True)
            rc_ok = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n25"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ok, 0)
            rep5 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep5["analyzers"]["external_c"]["files_analyzed"], 1)

    def test_n26_resources_unbounded_calls_through_vendor_code_outside_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "vendor").mkdir()
            (root / "vendor" / "hal.h").write_text(
                "#ifndef HAL_H\n#define HAL_H\n#include <stddef.h>\n"
                "void hal_send(void (*cb)(void), void *dst, const void *src, size_t n);\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Vendor HAL compiled into the build, OUTSIDE [project].sources, calls memcpy + function pointer!
            (root / "vendor" / "hal.c").write_text(
                '#include "hal.h"\n#include <string.h>\n'
                "__attribute__((noinline)) void hal_send(void (*cb)(void), void *dst, const void *src, size_t n) {\n"
                "    volatile unsigned char tmp[64];\n"
                "    memcpy(dst, src, n);\n"
                "    tmp[0] = ((const unsigned char *)src)[0];\n"
                "    if (cb != NULL) { cb(); }\n"
                "    (void)tmp[0];\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src" / "app.c").write_text(
                '#include "hal.h"\n'
                "__attribute__((noinline)) void cb_impl(void) { volatile int k = 1; (void)k; }\n"
                "__attribute__((noinline)) void app_step(void (*cb)(void), void *dst, const void *src, size_t n) {\n"
                "    volatile int local[16];\n"
                "    local[0] = (int)n;\n"
                "    hal_send(cb, dst, src, n);\n"
                "    (void)local[0];\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n26 LANGUAGES C)\n"
                "add_library(demo_n26 STATIC src/app.c vendor/hal.c)\n"
                "target_include_directories(demo_n26 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/vendor)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n26"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[embedded]\nenabled = true\nname = "cortex-m7"\n'
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"\n'
                '[resources]\nenabled = true\nmax_call_path_stack_bytes = 2048\nforbid_unbounded_calls = true\n',
                encoding="utf-8",
            )
            out_dir = root / "res-out"
            rc_fail = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-n26"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_fail, 1)
            rep1 = json.loads((out_dir / "resources.json").read_text(encoding="utf-8"))
            self.assertTrue(rep1["callgraph_summary"]["is_lower_bound"])
            vtxt = "\n".join(rep1["budget_violations"])
            self.assertIn("hal_send", vtxt)
            self.assertIn("Unbounded indirect call", vtxt)
            self.assertIn("memcpy", vtxt)

            # Declaring bounds for hal_send's indirect target and memcpy resolves is_lower_bound -> PASS!
            manifest.write_text(
                manifest.read_text(encoding="utf-8")
                + '\n[resources.indirect_call_targets]\nhal_send = ["cb_impl"]\n'
                + '\n[resources.external_stack_bounds]\nmemcpy = 64\n',
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "resources", "--build-dir", str(root / "b-n26"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ok, 0)
            rep2 = json.loads((out_dir / "resources.json").read_text(encoding="utf-8"))
            self.assertFalse(rep2["callgraph_summary"]["is_lower_bound"])

    @unittest.skipUnless(_has_gcc14_mcdc(), "requires gcc-14 / gcov-14 with -fcondition-coverage")
    def test_n27_n14_gcc_out_of_line_template_and_same_line_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "box.hpp").write_text(
                "#ifndef BOX_HPP\n"
                "#define BOX_HPP\n"
                "template <typename T>\n"
                "struct Box {\n"
                "    T v;\n"
                "    T get() const;\n"
                "};\n"
                "template <typename T>\n"
                "T Box<T>::get() const {\n"
                "    return v;\n"
                "}\n"
                "template <typename T>\n"
                "struct Pair {\n"
                "    static T a(T x) { return x + 1; } static T b(T x) { return x + 2; }\n"
                "};\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Call Box<int>::get() and Pair<int>::a(), leaving same-line Pair<int>::b() uninstantiated!
            (root / "tests" / "test_box.cpp").write_text(
                '#include "box.hpp"\n'
                "int main() {\n"
                "    Box<int> bx{7};\n"
                "    return (bx.get() == 7 && Pair<int>::a(1) == 2) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n27 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_box tests/test_box.cpp)\n"
                "target_include_directories(test_box PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_box PRIVATE cxx_std_17)\n"
                "add_test(NAME test_box COMMAND test_box)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n27"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\ntoolchain = "gcc"\n'
                'min_region = 0.0\nmin_line = 100.0\nmin_branch = 100.0\nmin_mcdc = 100.0\n'
                'check_uninstantiated_templates = true\n',
                encoding="utf-8",
            )
            bdir = root / "b-n27-gcc"
            rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_fail, 1)
            res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            uninst_names = [u["name"] for u in res["uninstantiated_templates"]["default"]]
            # Out-of-line Box::get MUST NOT be flagged as uninstantiated (N27), while Pair::b MUST be flagged (N14)!
            self.assertFalse(any("get" in n for n in uninst_names), f"False uninstantiated Box::get: {uninst_names}")
            self.assertTrue(any("b" in n for n in uninst_names), f"Expected Pair::b uninstantiated: {uninst_names}")

            # Calling Pair<int>::b() too -> PASSES under GCC with check_uninstantiated_templates = true!
            (root / "tests" / "test_box.cpp").write_text(
                '#include "box.hpp"\n'
                "int main() {\n"
                "    Box<int> bx{7};\n"
                "    return (bx.get() == 7 && Pair<int>::a(1) == 2 && Pair<int>::b(1) == 3) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_pass = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_pass, 0)

    @unittest.skipUnless(_has_gcc14_mcdc(), "requires gcc-14 / gcov-14 with -fcondition-coverage")
    def test_n28_gcc_single_line_unexecuted_block_fails_statement_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "oneline.c").write_text(
                "int sign_one_line(int x) {\n"
                "    int r = 0;\n"
                "    if (x > 0) { r = 1; } else { r = -1; }\n"
                "    return r;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_one.c").write_text(
                "int sign_one_line(int x);\n"
                "int main(void) { return sign_one_line(5) == 1 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n28 LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(demo_n28 STATIC src/oneline.c)\n"
                "add_executable(test_one tests/test_one.c)\n"
                "target_link_libraries(test_one PRIVATE demo_n28)\n"
                "add_test(NAME test_one COMMAND test_one)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            # DAL C statement-only gate (min_branch=0, min_mcdc=0, min_region=0, min_line=100)
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n28"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[coverage]\nrunner = "ctest"\ntoolchain = "gcc"\n'
                'min_region = 0.0\nmin_line = 100.0\nmin_branch = 0.0\nmin_mcdc = 0.0\n',
                encoding="utf-8",
            )
            bdir = root / "b-n28"
            rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_fail, 1)
            res_f = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(res_f["configs"]["default"]["totals"]["lines"]["missed"], 1)

            # Exercising both single-line blocks -> PASSES!
            (root / "tests" / "test_one.c").write_text(
                "int sign_one_line(int x);\n"
                "int main(void) { return (sign_one_line(5) == 1 && sign_one_line(-2) == -1) ? 0 : 1; }\n",
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc_ok, 0)

    def test_n29_clang_coverage_configures_when_cmake_enables_c_on_cpp_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "math_u.hpp").write_text(
                "#ifndef MATH_U_HPP\n#define MATH_U_HPP\n"
                "inline int inc_u(int x) noexcept { return x + 1; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_u.cpp").write_text(
                '#include "math_u.hpp"\nint main() { return inc_u(2) == 3 ? 0 : 1; }\n',
                encoding="utf-8",
            )
            # Deliberately call `project(demo_n29)` WITHOUT `LANGUAGES CXX` (enables C as well, like sfwa/ukf!).
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n29)\n"
                "enable_testing()\n"
                "add_executable(test_u tests/test_u.cpp)\n"
                "target_include_directories(test_u PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_u PRIVATE cxx_std_17)\n"
                "add_test(NAME test_u COMMAND test_u)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n29"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 100.0\nmin_line = 100.0\nmin_branch = 100.0\nmin_mcdc = 100.0\n',
                encoding="utf-8",
            )
            rc = cli_main(["--manifest", str(manifest), "coverage", "--build-dir", str(root / "b-n29"), "--no-html", "--no-check-baseline"])
            self.assertEqual(rc, 0)

    def test_n30_template_branch_coverage_per_instantiation_clang_and_gcc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "sel.hpp").write_text(
                "#ifndef SEL_HPP\n"
                "#define SEL_HPP\n"
                "template <typename T>\n"
                "T sel(T x) noexcept {\n"
                "    if (x > T(0)) {\n"
                "        return x;\n"
                "    }\n"
                "    return T(0);\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            # sel<int> covers T & F, sel<float> covers ONLY T -> 3/4 branches (75%) under BOTH toolchains!
            (root / "tests" / "test_sel.cpp").write_text(
                '#include "sel.hpp"\n'
                "int main() {\n"
                "    if (sel<int>(5) != 5) return 1;\n"
                "    if (sel<int>(-1) != 0) return 2;\n"
                "    if (sel<float>(3.0f) != 3.0f) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n30 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_sel tests/test_sel.cpp)\n"
                "target_include_directories(test_sel PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_sel PRIVATE cxx_std_17)\n"
                "add_test(NAME test_sel COMMAND test_sel)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n30"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 0.0\nmin_line = 0.0\nmin_branch = 100.0\nmin_mcdc = 100.0\n',
                encoding="utf-8",
            )
            toolchains = ["clang"] + (["gcc"] if _has_gcc14_mcdc() else [])
            for tc in toolchains:
                bdir = root / f"b-n30-{tc}"
                rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
                self.assertEqual(rc_fail, 1, f"{tc} should fail when sel<float> false branch is uncovered")
                res_f = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                br = res_f["configs"]["default"]["totals"]["branches"]
                self.assertEqual((br["covered"], br["count"], br["missed"]), (3, 4, 1), f"{tc} branches={br}")

            # Covering sel<float>(-1.0f) too -> PASSES 4/4 under BOTH toolchains!
            (root / "tests" / "test_sel.cpp").write_text(
                '#include "sel.hpp"\n'
                "int main() {\n"
                "    if (sel<int>(5) != 5) return 1;\n"
                "    if (sel<int>(-1) != 0) return 2;\n"
                "    if (sel<float>(3.0f) != 3.0f) return 3;\n"
                "    if (sel<float>(-1.0f) != 0.0f) return 4;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            for tc in toolchains:
                bdir = root / f"b-n30-{tc}"
                rc_ok = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
                self.assertEqual(rc_ok, 0, f"{tc} should pass when both instantiations cover all branches")
                res_p = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                br = res_p["configs"]["default"]["totals"]["branches"]
                self.assertEqual((br["covered"], br["count"], br["missed"]), (4, 4, 0), f"{tc} branches={br}")

    def test_constexpr_compile_time_only_counts_uncovered_clang_and_gcc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "ce.hpp").write_text(
                "#ifndef CE_HPP\n"
                "#define CE_HPP\n"
                "template <typename T>\n"
                "constexpr T sq(T x) noexcept { return x * x; }\n"
                "constexpr int dbl(int x) noexcept { return x + x; }\n"
                "inline int runtime_ok(int x) noexcept { return x + 1; }\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Only static_assert calls sq/dbl at compile time -> MUST count as uncovered under BOTH Clang and GCC!
            (root / "tests" / "test_ce.cpp").write_text(
                '#include "ce.hpp"\n'
                "static_assert(sq(3) == 9);\n"
                "static_assert(dbl(4) == 8);\n"
                "int main() { return runtime_ok(1) == 2 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_ce LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_ce tests/test_ce.cpp)\n"
                "target_include_directories(test_ce PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_ce PRIVATE cxx_std_17)\n"
                "add_test(NAME test_ce COMMAND test_ce)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-ce"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 100.0\nmin_line = 100.0\nmin_branch = 100.0\nmin_mcdc = 100.0\n'
                'check_uninstantiated_templates = true\n',
                encoding="utf-8",
            )
            toolchains = ["clang"] + (["gcc"] if _has_gcc14_mcdc() else [])
            for tc in toolchains:
                bdir = root / f"b-ce-{tc}"
                rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
                self.assertEqual(rc_fail, 1, f"{tc} must treat compile-time-only constexpr as uncovered")

            # Calling constexpr functions at runtime satisfies both Clang and GCC!
            (root / "tests" / "test_ce.cpp").write_text(
                '#include "ce.hpp"\n'
                "static_assert(sq(3) == 9);\n"
                "static_assert(dbl(4) == 8);\n"
                "int main() {\n"
                "    volatile int a = 3;\n"
                "    volatile int b = 4;\n"
                "    return (runtime_ok(1) == 2 && sq<int>(a) == 9 && dbl(b) == 8) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            for tc in toolchains:
                bdir = root / f"b-ce-{tc}"
                rc_ok = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
                self.assertEqual(rc_ok, 0, f"{tc} should pass once constexpr functions are called at runtime")

    def test_n31_scorecard_a5_4_caps_partial_when_listed_language_standard_is_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
            (root / "src" / "b.cpp").write_text("int b() noexcept { return 2; }\n", encoding="utf-8")
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n31"\nlanguages = ["c11", "c++17"]\nsources = ["src/**/*.c", "src/**/*.cpp"]\n'
                '[misra]\nmode = "strict"\nc_standard = "none"\ncpp_standard = "external-cpp2023"\n'
                'external_cpp_checker = ["true"]\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)
            misra_dir = root / "misra"
            misra_dir.mkdir()
            (misra_dir / "misra.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/demo-n31",
                        "git_commit": head,
                        "git_dirty": False,
                        "mode": "strict",
                        "c_standard": "none",
                        "cpp_standard": "external-cpp2023",
                        "status": "PASS",
                        "undeviated_count": 0,
                        "deviated_count": 0,
                        "mapped_sources_missing": [],
                        "analyzers": {
                            "external_cpp": {
                                "enabled": True,
                                "completed": True,
                                "sarif_parsed": True,
                                "tool_name": "Helix QAC",
                                "tool_version": "2026.1",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            report = misra_dir / "misra.json"
            report.write_text(json.dumps(stamp(load_manifest(manifest), "misra", json.loads(report.read_text()))))
            sc_out = root / "sc-out"
            rc = cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--misra-dir", str(misra_dir), "--out-dir", str(sc_out)])
            self.assertEqual(rc, 0)
            sc = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            a54 = next(o for o in sc["objectives"] if o["id"] == "A-5.4")
            self.assertEqual(a54["status"], "PARTIAL")
            self.assertIn("not checked", a54["evidence"].lower())

    def test_n32_missing_libclang_fails_closed_without_json_fallback(self) -> None:
        from unittest import mock

        from sfwa_qa.clang_ast import collect_oot_from_project, collect_templates_from_ccdb

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dummy_ccdb = root / "compile_commands.json"
            dummy_ccdb.write_text("[]", encoding="utf-8")
            with mock.patch("sfwa_qa.clang_ast.load_libclang", return_value=None):
                with self.assertRaises(RuntimeError) as cm1:
                    collect_templates_from_ccdb(ccdb_path=dummy_ccdb, owned_abs={}, mapped_owned=set())
                self.assertIn("python3-clang-20", str(cm1.exception))

                with self.assertRaises(RuntimeError) as cm2:
                    collect_oot_from_project(
                        ccdb_path=dummy_ccdb,
                        cpp_files=[],
                        root=root,
                        owned_abs={},
                        std_flag="-std=c++17",
                    )
                self.assertIn("python3-clang-20", str(cm2.exception))

    def test_n33_trace_bare_case_name_does_not_match_other_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "spec" / "reqs").mkdir(parents=True)
            (root / "src" / "a.cpp").write_text("// @implements REQ-LLR-1\nint f(int x) { return x; }\n", encoding="utf-8")
            (root / "tests" / "test_a.cpp").write_text(
                "// @verifies REQ-HLR-1, REQ-LLR-1 [normal, robustness] (X)\n"
                "int main() { return 0; }\n",
                encoding="utf-8",
            )
            (root / "spec" / "reqs" / "core.toml").write_text(
                "schema_version = 1\n"
                '[[requirement]]\nid = "REQ-HLR-1"\nlevel = "HLR"\ntitle = "H"\ntext = "H"\nverification = ["test"]\n'
                '[[requirement]]\nid = "REQ-LLR-1"\nlevel = "LLR"\nparent = "REQ-HLR-1"\ntitle = "L"\ntext = "L"\nverification = ["test"]\n',
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n33"\nlanguages = ["c++17"]\nsources = ["src/**/*.cpp"]\n'
                '[trace]\nenabled = true\nspecs = ["spec/reqs/*.toml"]\ntests = ["tests/**/*.cpp"]\n',
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)
            svr_dir = root / "svr"
            svr_dir.mkdir()
            # Only B.X in another binary `test_b` passed -> bare `(X)` in `tests/test_a.cpp` MUST NOT match!
            (svr_dir / "svr.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/demo-n33",
                        "git_commit": head,
                        "git_dirty": False,
                        "summary": {"overall_status": "PASS", "total": 1, "passed": 1, "failed": 0, "errors": 0, "skipped": 0},
                        "test_binaries": [
                            {"name": "test_a", "passed": 0, "failed": 0, "errors": 0, "skipped": 0},
                            {"name": "test_b", "passed": 1, "failed": 0, "errors": 0, "skipped": 0},
                        ],
                        "test_cases": [{"name": "X", "classname": "B", "status": "passed", "binary": "test_b"}],
                    }
                ),
                encoding="utf-8",
            )
            out_dir = root / "rtm"
            rc_bad = cli_main(["--manifest", str(manifest), "trace", "--svr-dir", str(svr_dir), "--out-dir", str(out_dir)])
            self.assertEqual(rc_bad, 1)

            # Passing case `X` inside `test_a` (matching `tests/test_a.cpp` stem) -> PASSES!
            (svr_dir / "svr.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "project": "sfwa/demo-n33",
                        "git_commit": head,
                        "git_dirty": False,
                        "summary": {"overall_status": "PASS", "total": 1, "passed": 1, "failed": 0, "errors": 0, "skipped": 0},
                        "test_binaries": [{"name": "test_a", "passed": 1, "failed": 0, "errors": 0, "skipped": 0}],
                        "test_cases": [{"name": "X", "classname": "A", "status": "passed", "binary": "test_a"}],
                    }
                ),
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "trace", "--svr-dir", str(svr_dir), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ok, 0)

    def test_n34_do332_header_parse_flags_preserves_separate_i_and_d(self) -> None:
        from sfwa_qa.clang_ast import _collect_header_parse_flags, collect_oot_from_project

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inc = root / "custom_inc"
            inc.mkdir()
            (inc / "defs.hpp").write_text("struct BaseFlag { int x; };\n", encoding="utf-8")
            (root / "include").mkdir()
            # Unincluded header that depends on BOTH `-I custom_inc` and `-D NEED_DEF=1`!
            uninc = root / "include" / "need_flags.hpp"
            uninc.write_text(
                "#ifndef NEED_DEF\n"
                '#error "Missing NEED_DEF"\n'
                "#endif\n"
                '#include "defs.hpp"\n'
                "struct ChildFlag : public BaseFlag { int y; };\n",
                encoding="utf-8",
            )
            tu_cpp = root / "tu.cpp"
            tu_cpp.write_text("int ok_tu() { return 0; }\n", encoding="utf-8")
            ccdb = root / "compile_commands.json"
            args_list = [
                "clang++-20",
                "-std=c++17",
                "-I",
                str(inc.resolve()),
                "-D",
                "NEED_DEF=1",
                "-c",
                str(tu_cpp),
            ]
            entries = [{"directory": str(root), "file": str(tu_cpp), "arguments": args_list}]
            ccdb.write_text(json.dumps(entries), encoding="utf-8")
            flags: list[str] = []
            _collect_header_parse_flags(args_list, flags)
            self.assertIn(f"-I{inc.resolve()}", flags)
            self.assertIn("-DNEED_DEF=1", flags)

            # End-to-end DO-332 AST parse of unincluded header succeeds using those separate flags!
            inh, _virts, _haz = collect_oot_from_project(
                ccdb_path=ccdb,
                cpp_files=[uninc],
                root=root,
                owned_abs={str(uninc.resolve()): "include/need_flags.hpp"},
                std_flag="-std=c++17",
            )
            self.assertTrue(any(item["class"] == "ChildFlag" for item in inh), inh)

    def test_n35_scorecard_coverage_failure_names_non_threshold_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "include" / "a.hpp").write_text("inline int f() { return 1; }\n", encoding="utf-8")
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n35"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[scorecard]\nenabled = true\ndefault_dal = "A"\n',
                encoding="utf-8",
            )
            head = _git_init_and_commit(root)
            cov_dir = root / "cov"
            cov_dir.mkdir()
            (cov_dir / "coverage_result.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "project": "sfwa/demo-n35",
                        "git_commit": head,
                        "git_dirty": False,
                        "status": "FAIL",
                        "primary_config": "default",
                        "mcdc_enabled": True,
                        "threshold_failures": [],
                        "missing_sources": {"default": ["include/orphan.hpp"]},
                        "uninstantiated_templates": {"default": [{"file": "include/a.hpp", "decl_line": 1, "name": "Foo::bar"}]},
                        "baseline_ok": True,
                        "configs": {"default": {"totals": {}}},
                    }
                ),
                encoding="utf-8",
            )
            sc_out = root / "sc"
            cli_main(["--manifest", str(manifest), "scorecard", "--dal", "A", "--coverage-dir", str(cov_dir), "--out-dir", str(sc_out)])
            sc = json.loads((sc_out / "scorecard_dal_A.json").read_text(encoding="utf-8"))
            a75 = next(o for o in sc["objectives"] if o["id"] == "A-7.5")
            self.assertEqual(a75["status"], "MISSING")
            self.assertIn("FAILED", a75["evidence"])
            self.assertIn("unmapped_sources", a75["evidence"])
            self.assertIn("uninstantiated_templates", a75["evidence"])
            self.assertNotIn("threshold_failures=[]", a75["evidence"])

    @unittest.skipUnless(_has_gcc14_mcdc(), "requires gcc-14 / gcov-14 with -fcondition-coverage")
    def test_n36_toolchain_switch_in_same_build_dir_and_parallel_jobs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "sw.c").write_text(
                "int sw_fn(int x) { return x > 0 ? x : 0; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_sw.c").write_text(
                "int sw_fn(int x);\n"
                "int main(void) { return (sw_fn(2) == 2 && sw_fn(-1) == 0) ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n36 LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(demo_n36 STATIC src/sw.c)\n"
                "add_executable(test_sw tests/test_sw.c)\n"
                "target_link_libraries(test_sw PRIVATE demo_n36)\n"
                "add_test(NAME test_sw COMMAND test_sw)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n36"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 100.0\nmin_line = 100.0\nmin_branch = 100.0\nmin_mcdc = 100.0\n'
                'parallel_jobs = 1\n',
                encoding="utf-8",
            )
            shared_dir = root / "b-shared"
            # Run Clang first, then switch to GCC in the EXACT SAME build directory -> must clear stale cache & PASS!
            rc_clang = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(shared_dir), "--jobs", "1", "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_clang, 0)
            rc_gcc = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(shared_dir), "--jobs", "1", "--no-html", "--no-check-baseline"]
            )
            self.assertEqual(rc_gcc, 0)

    def test_n37_header_only_c_library_is_checked_by_cppcheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            # Header-only C library with MISRA C:2012 Rule 14.4 (`if (x)` on int)!
            (root / "include" / "lib.h").write_text(
                "#ifndef LIB_H\n"
                "#define LIB_H\n"
                "#include <stdint.h>\n"
                "static inline int32_t lib_pos(int32_t x) {\n"
                "    if (x) {\n"
                "        return x;\n"
                "    }\n"
                "    return 0;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Test TU includes lib.h AND has its own Rule 14.4 (must be ignored since tests/ is not in sources).
            (root / "tests" / "test_lib.c").write_text(
                '#include "lib.h"\n'
                "int main(void) {\n"
                "    int32_t r = lib_pos(1);\n"
                "    if (r) { return 0; }\n"
                "    return 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n37 LANGUAGES C)\n"
                "add_executable(test_lib tests/test_lib.c)\n"
                "target_include_directories(test_lib PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_lib PRIVATE c_std_99)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n37"\nlanguages = ["c99"]\nsources = ["include/**/*.h"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "none"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc_fail = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n37"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_fail, 1)
            rep_f = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertTrue(rep_f["analyzers"]["cppcheck"]["completed"])
            rules = {(f["file"], f["rule"]) for f in rep_f["findings"]}
            self.assertTrue(any(fl == "include/lib.h" and "14.4" in rl for fl, rl in rules), rules)
            # Non-owned test file findings must NOT leak into findings.
            self.assertFalse(any(fl == "tests/test_lib.c" for fl, _ in rules), rules)

            # Fix include/lib.h -> strict mode PASSES with 1 file analyzed and 0 findings!
            (root / "include" / "lib.h").write_text(
                "#ifndef LIB_H\n"
                "#define LIB_H\n"
                "#include <stdint.h>\n"
                "static inline int32_t lib_pos(int32_t x) {\n"
                "    int32_t res = 0;\n"
                "    if (x != 0) {\n"
                "        res = x;\n"
                "    }\n"
                "    return res;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n37"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ok, 0, (out_dir / "misra.json").read_text(encoding="utf-8"))
            rep_ok = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_ok["analyzers"]["cppcheck"]["files_analyzed"], 1)
            self.assertEqual(rep_ok["mapped_sources_missing"], [])

            # Adding an unincluded header with Rule 14.4 must ALSO be probed and caught!
            (root / "include" / "orphan.h").write_text(
                "#ifndef ORPHAN_H\n"
                "#define ORPHAN_H\n"
                "static inline int orphan_bad(int x) {\n"
                "    if (x) { return 1; }\n"
                "    return 0;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            rc_orph = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n37"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_orph, 1)
            rep_o = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertTrue(any(f["file"] == "include/orphan.h" and "14.4" in f["rule"] for f in rep_o["findings"]))

    def test_n38_template_statement_coverage_per_instantiation_clang_and_gcc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "tpl_stmt.hpp").write_text(
                "#ifndef TPL_STMT_HPP\n"
                "#define TPL_STMT_HPP\n"
                "#include <type_traits>\n"
                "template <typename T>\n"
                "T sel_noelse(T x) noexcept {\n"
                "    T r = T(0);\n"
                "    if (x > T(0)) {\n"
                "        r = x;\n"
                "    }\n"
                "    return r;\n"
                "}\n"
                "template <typename T>\n"
                "T sel_ret(T x) noexcept {\n"
                "    if (x > T(0)) {\n"
                "        return x;\n"
                "    }\n"
                "    return T(0);\n"
                "}\n"
                "template <typename T>\n"
                "T ifc_scale(T x) noexcept {\n"
                "    if constexpr (std::is_floating_point_v<T>) {\n"
                "        return x * T(2);\n"
                "    } else {\n"
                "        return x + 1;\n"
                "    }\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            # sel_noelse<int> takes true (100% of its body), sel_noelse<float> takes false (misses `r = x;`);
            # sel_ret<int> takes true only, sel_ret<float> takes false only.
            # Under DAL C statement-only thresholds (branch=0, mcdc=0), BOTH Clang and GCC MUST FAIL!
            (root / "tests" / "test_stmt.cpp").write_text(
                '#include "tpl_stmt.hpp"\n'
                "int main() {\n"
                "    if (sel_noelse<int>(5) != 5) return 1;\n"
                "    if (sel_noelse<float>(-1.0f) != 0.0f) return 2;\n"
                "    if (sel_ret<int>(5) != 5) return 3;\n"
                "    if (sel_ret<float>(-1.0f) != 0.0f) return 4;\n"
                "    if (ifc_scale<int>(2) != 3) return 5;\n"
                "    if (ifc_scale<float>(2.0f) != 4.0f) return 6;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n38 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_stmt tests/test_stmt.cpp)\n"
                "target_include_directories(test_stmt PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n"
                "target_compile_features(test_stmt PRIVATE cxx_std_17)\n"
                "add_test(NAME test_stmt COMMAND test_stmt)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n38"\nlanguages = ["c++17"]\nsources = ["include/**/*.hpp"]\n'
                '[coverage]\nrunner = "ctest"\nmin_region = 100.0\nmin_line = 100.0\nmin_branch = 0.0\nmin_mcdc = 0.0\n',
                encoding="utf-8",
            )
            toolchains = ["clang"] + (["gcc"] if _has_gcc14_mcdc() else [])
            for tc in toolchains:
                bdir = root / f"b-n38-{tc}"
                rc_fail = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
                self.assertEqual(rc_fail, 1, f"{tc} must fail DAL C statement gate on partial template instantiations")
                res_f = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                tots = res_f["configs"]["default"]["totals"]
                self.assertGreater(tots["lines"]["missed"], 0, f"{tc} lines={tots['lines']}")
                if tc == "clang":
                    self.assertGreater(tots["regions"]["missed"], 0, f"clang regions={tots['regions']}")

            # Covering all statements of EVERY instantiation (while if constexpr still has 1 compiled branch per type) -> PASSES under BOTH!
            (root / "tests" / "test_stmt.cpp").write_text(
                '#include "tpl_stmt.hpp"\n'
                "int main() {\n"
                "    if (sel_noelse<int>(5) != 5) return 1;\n"
                "    if (sel_noelse<float>(-1.0f) != 0.0f) return 2;\n"
                "    if (sel_noelse<float>(2.0f) != 2.0f) return 3;\n"
                "    if (sel_ret<int>(5) != 5) return 4;\n"
                "    if (sel_ret<int>(-1) != 0) return 5;\n"
                "    if (sel_ret<float>(2.0f) != 2.0f) return 6;\n"
                "    if (sel_ret<float>(-1.0f) != 0.0f) return 7;\n"
                "    if (ifc_scale<int>(2) != 3) return 8;\n"
                "    if (ifc_scale<float>(2.0f) != 4.0f) return 9;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            for tc in toolchains:
                bdir = root / f"b-n38-{tc}"
                rc_ok = cli_main(["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html", "--no-check-baseline"])
                self.assertEqual(rc_ok, 0, f"{tc} should pass once every instantiation covers its statements")

    def test_n39_external_checker_locationless_result_recorded_as_project_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "src" / "a.c").write_text("int fn_a(int x) { return x + 1; }\n", encoding="utf-8")
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(demo_n39 LANGUAGES C)\n"
                "add_library(demo_n39 STATIC src/a.c)\n",
                encoding="utf-8",
            )
            emit_py = root / "emit_dir41.py"
            emit_py.write_text(
                "import json, sys\n"
                "out = sys.argv[1]\n"
                "sarif = {'version': '2.1.0', 'runs': [{\n"
                "  'tool': {'driver': {'name': 'ExtMISRA', 'version': '2026.2'}},\n"
                "  'invocations': [{'executionSuccessful': True}],\n"
                "  'artifacts': [{'location': {'uri': 'src/a.c'}}],\n"
                "  'results': [\n"
                "    {'ruleId': 'MISRA-C-2012-Dir-4.1', 'level': 'note',\n"
                "     'message': {'text': 'Run-time failures shall be minimized (project directive)'}},\n"
                "    {'ruleId': 'MISRA-C-2012-Info', 'level': 'none',\n"
                "     'message': {'text': 'Informational summary with level=none'}}\n"
                "  ],\n"
                "}]}\n"
                "open(out, 'w', encoding='utf-8').write(json.dumps(sarif))\n",
                encoding="utf-8",
            )
            sarif_out = root / "ext_c.sarif"
            cmd = json.dumps([sys.executable, str(emit_py), str(sarif_out)])
            (root / "docs" / "misra_deviations.toml").write_text("schema_version = 1\n", encoding="utf-8")
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n39"\nlanguages = ["c11"]\nsources = ["src/**/*.c"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "external-c2012"\ncpp_standard = "none"\n'
                f'external_c_checker = {cmd}\nexternal_c_sarif = "{sarif_out.name}"\n'
                'deviations = "docs/misra_deviations.toml"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc_fail = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n39"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_fail, 1)
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            # Must NOT crash the analyzer or blame path mapping or drop analyzed_files!
            self.assertTrue(rep["analyzers"]["external_c"]["completed"])
            self.assertEqual(rep["analyzers"]["external_c"]["files_analyzed"], 1)
            self.assertEqual(rep["mapped_sources_missing"], [])
            err_text = "\n".join(rep["errors"])
            self.assertNotIn("could not be mapped", err_text)
            self.assertNotIn("external_path_prefix_map", err_text)
            self.assertIn("project-level", err_text)
            # Only Dir-4.1 is retained (level='none' skipped) under file='<project>'.
            self.assertEqual(rep["undeviated_count"], 1)
            self.assertEqual(rep["findings"][0]["file"], "<project>")
            self.assertEqual(rep["findings"][0]["rule"], "MISRA-C-2012-Dir-4.1")

            # Formally deviating Dir-4.1 on `<project>` passes strict mode!
            (root / "docs" / "misra_deviations.toml").write_text(
                "schema_version = 1\n\n"
                "[[deviation]]\n"
                'id = "DEV-DIR-4.1"\n'
                'rule = "MISRA-C-2012-Dir-4.1"\n'
                'files = ["<project>"]\n'
                'rationale = "Run-time failure minimization documented in safety manual"\n'
                'mitigation = "Bounds checks and DIV_0_TRP verified on target"\n'
                'approved_by = "Lead QA"\n',
                encoding="utf-8",
            )
            rc_ok = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n39"), "--out-dir", str(out_dir)])
            self.assertEqual(rc_ok, 0, (out_dir / "misra.json").read_text(encoding="utf-8"))
            rep_ok = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_ok["deviated_count"], 1)
            self.assertEqual(rep_ok["undeviated_count"], 0)


class Round4ReReviewRegressionTests(unittest.TestCase):
    """Regression tests for round-4 re-review findings N40-N45."""

    def test_n40_static_inline_c_header_merged_across_tus_and_cpp_and_lambdas_distinct(self) -> None:
        # Part 1: C `static inline` in header included by calling `.c`, non-calling `.c`,
        # calling `.cpp` (partial branches), and non-calling `.cpp` (trical layout).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "util.h").write_text(
                "#ifndef UTIL_H\n#define UTIL_H\n"
                "static inline int clamp_pos(int x) {\n"
                "    if (x < 0) {\n"
                "        return 0;\n"
                "    }\n"
                "    return x;\n"
                "}\n"
                "static inline int inc_leaf(int x) {\n"
                "    return x + 1;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "a.c").write_text(
                '#include "util.h"\n'
                "int run_a(void) {\n"
                "    return clamp_pos(5) + clamp_pos(-3) + inc_leaf(1);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src" / "b.c").write_text(
                '#include "util.h"\n'
                "int run_b(void) {\n"
                "    return 42;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_cpp1.cpp").write_text(
                '#include "util.h"\n'
                'extern "C" int run_a(void);\n'
                'extern "C" int run_b(void);\n'
                "int run_cpp2(void);\n"
                "int main() {\n"
                "    int v = run_a() + run_b() + run_cpp2() + clamp_pos(2);\n"
                "    return v == 58 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_cpp2.cpp").write_text(
                '#include "util.h"\n'
                "int run_cpp2(void) {\n"
                "    return 7;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n40_p1 LANGUAGES C CXX)\n"
                "enable_testing()\n"
                "add_library(u STATIC src/a.c src/b.c)\n"
                "target_include_directories(u PUBLIC include)\n"
                "add_executable(test_u tests/test_cpp1.cpp tests/test_cpp2.cpp)\n"
                "target_link_libraries(test_u PRIVATE u)\n"
                "add_test(NAME test_u COMMAND test_u)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n40-p1"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            for tc, bname in (("clang", "b-clang"), ("gcc", "b-gcc")):
                bdir = root / bname
                rc = cli_main(
                    ["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html"]
                )
                self.assertEqual(rc, 0, f"N40 part 1 failed under {tc}")
                res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                totals = res["configs"]["default"]["totals"]
                self.assertEqual(totals["lines"]["missed"], 0, f"{tc}: {totals}")
                self.assertEqual(totals["branches"]["missed"], 0, f"{tc}: {totals}")
                self.assertEqual(totals["functions"]["missed"], 0, f"{tc}: {totals}")
                self.assertEqual(totals["instantiations"]["missed"], 0, f"{tc}: {totals}")
                if tc == "clang":
                    self.assertEqual(totals["regions"]["missed"], 0, f"{tc}: {totals}")
                    # 2 functions in util.h + 2 in a.c/b.c = 4 functions & 4 instantiations (not 10!)
                    self.assertEqual(totals["functions"]["count"], 4)
                    self.assertEqual(totals["instantiations"]["count"], 4)

            # Part 1b: A truly uncalled `static inline` function must STILL fail strict coverage!
            (root / "include" / "util.h").write_text(
                (root / "include" / "util.h").read_text(encoding="utf-8").replace(
                    "#endif",
                    "static inline int dead_inline(int x) {\n    return x * 2;\n}\n#endif",
                ),
                encoding="utf-8",
            )
            rc_dead = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(root / "b-dead"), "--no-html"]
            )
            self.assertEqual(rc_dead, 1, "Uncalled static inline function must still fail strict coverage")

        # Part 2: Complementary `band()` calls across a.c and b.c (branches + MC/DC merged across TUs).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "util.h").write_text(
                "#ifndef UTIL_H\n#define UTIL_H\n"
                "static inline int band(int x, int lo, int hi) {\n"
                "    return (x >= lo) && (x <= hi);\n"
                "}\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "a.c").write_text(
                '#include "util.h"\n'
                "int call_a(void) {\n"
                "    return band(5, 0, 10) + band(-1, 0, 10);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src" / "b.c").write_text(
                '#include "util.h"\n'
                "int call_b(void) {\n"
                "    return band(11, 0, 10);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "main.c").write_text(
                "int call_a(void);\nint call_b(void);\n"
                "int main(void) { return (call_a() + call_b()) == 1 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n40_p2 LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(u STATIC src/a.c src/b.c)\n"
                "target_include_directories(u PUBLIC include)\n"
                "add_executable(test_u tests/main.c)\n"
                "target_link_libraries(test_u PRIVATE u)\n"
                "add_test(NAME test_u COMMAND test_u)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n40-p2"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            for tc, bname in (("clang", "b-clang"), ("gcc", "b-gcc")):
                bdir = root / bname
                rc = cli_main(
                    ["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html"]
                )
                self.assertEqual(rc, 0, f"N40 complementary band() failed under {tc}")
                res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                totals = res["configs"]["default"]["totals"]
                self.assertEqual(totals["branches"]["missed"], 0, f"{tc}: {totals}")
                self.assertEqual(totals["mcdc"]["missed"], 0, f"{tc}: {totals}")
                self.assertEqual(totals["branches"]["count"], 4, f"{tc}: {totals}")
                if tc == "clang":
                    self.assertEqual(totals["mcdc"]["count"], 2)

            # Removing the (T, F) vector from b.c must STILL fail MC/DC under Clang!
            (root / "src" / "b.c").write_text(
                '#include "util.h"\n'
                "int call_b(void) {\n"
                "    return band(6, 0, 10) - 1;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_miss = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(root / "b-miss"), "--no-html"]
            )
            self.assertEqual(rc_miss, 1, "Missing (T, F) MC/DC pair must still fail strict coverage")

        # Part 3: C++ template instantiated on TWO TU-local lambdas must stay DISTINCT under Clang (ukf case).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "tpl.hpp").write_text(
                "#ifndef TPL_HPP\n#define TPL_HPP\n"
                "template <typename Fn>\n"
                "int apply(Fn fn, int x) noexcept {\n"
                "    if (x > 0) {\n"
                "        return fn(x);\n"
                "    }\n"
                "    return 0;\n"
                "}\n#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "ta.cpp").write_text(
                '#include "tpl.hpp"\n'
                "int run_ta() {\n"
                "    auto fn = [](int v) { return v + 1; };\n"
                "    return apply(fn, 5);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "tb.cpp").write_text(
                '#include "tpl.hpp"\n'
                "int run_ta();\n"
                "int run_tb() {\n"
                "    auto fn = [](int v) { return v + 2; };\n"
                "    return apply(fn, -5);\n"
                "}\n"
                "int main() {\n"
                "    return (run_ta() == 6 && run_tb() == 0) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n40_p3 LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_tpl tests/ta.cpp tests/tb.cpp)\n"
                "target_compile_features(test_tpl PRIVATE cxx_std_17)\n"
                "target_include_directories(test_tpl PRIVATE include)\n"
                "add_test(NAME test_tpl COMMAND test_tpl)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n40-p3"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            bdir = root / "b-clang"
            rc_fail = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(bdir), "--no-html"]
            )
            self.assertEqual(rc_fail, 1, "Distinct TU-local lambda instantiations must NOT be merged")
            res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            totals = res["configs"]["default"]["totals"]
            self.assertEqual(totals["instantiations"]["count"], 2)
            self.assertGreater(totals["lines"]["missed"], 0)
            self.assertGreater(totals["branches"]["missed"], 0)

    def test_n41_clang_line_counter_matches_llvm_cov_on_if_constexpr_gap_and_fold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "torture.cpp"
            src.write_text(
                "#include <cstdint>\n"
                "template <bool Flag>\n"
                "int constexpr_branch(int x) {\n"
                "    int acc = x;\n"
                "    if constexpr (Flag) {\n"
                "        acc += 10;\n"
                "    } else {\n"
                "        acc -= 10;\n"
                "    }\n"
                "    return acc;\n"
                "}\n"
                "template <bool Early>\n"
                "int gap_after_if_constexpr(int x) {\n"
                "    if constexpr (Early) {\n"
                "        return x + 1;\n"
                "    }\n"
                "    int y = x * 2;\n"
                "    return y + 3;\n"
                "}\n"
                "template <int... Ns>\n"
                "int fold_sum(int x) {\n"
                "    int acc = 0;\n"
                "    ((x >= Ns ? (acc += Ns) : 0), ...);\n"
                "    return acc;\n"
                "}\n"
                "int col1_test(int x) {\n"
                "if (x > 0)\n"
                "return x;\n"
                "return -x;\n"
                "}\n"
                "int main() {\n"
                "    int r = constexpr_branch<true>(5) + constexpr_branch<false>(5);\n"
                "    r += gap_after_if_constexpr<true>(3) + gap_after_if_constexpr<false>(3);\n"
                "    r += fold_sum<1, 2, 10, 3, 20>(5);\n"
                "    r += col1_test(2);\n"
                "    return r > 0 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            exe = root / "torture"
            profraw = root / "torture.profraw"
            profdata = root / "torture.profdata"
            subprocess.run(
                ["clang++-20", "-std=c++17", "-O0", "-g", "-fprofile-instr-generate", "-fcoverage-mapping", str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], env={"LLVM_PROFILE_FILE": str(profraw)}, check=True)
            subprocess.run(["llvm-profdata-20", "merge", "-sparse", str(profraw), "-o", str(profdata)], check=True)
            cov_json = json.loads(
                subprocess.run(
                    ["llvm-cov-20", "export", "-format=text", f"-instr-profile={profdata}", str(exe), "--", str(src)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
            )
            fn_report = subprocess.run(
                ["llvm-cov-20", "report", "--show-functions", f"-instr-profile={profdata}", str(exe), "--", str(src)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout

            expected: dict[tuple[str, str], tuple[int, int]] = {}
            cur_file = None
            for line in fn_report.splitlines():
                m_file = re.match(r"File '(.*)':", line)
                if m_file:
                    cur_file = m_file.group(1)
                    continue
                parts = line.split()
                if len(parts) >= 10 and parts[0] not in ("Name", "TOTAL") and not parts[0].startswith("---"):
                    try:
                        expected.setdefault((cur_file or "", parts[0]), (int(parts[4]), int(parts[4]) - int(parts[5])))
                    except ValueError:
                        pass

            checked = 0
            diffs: list[str] = []
            for fn in cov_json["data"][0]["functions"]:
                regs = fn["regions"]
                expanded = {int(r[6]) for r in regs if int(r[7]) == 1}
                main_fid = next((k for k in range(len(fn["filenames"])) if k not in expanded), None)
                if main_fid is None:
                    continue
                key = (fn["filenames"][main_fid], fn["name"])
                if key not in expected:
                    continue
                counts = _count_fn_lines_from_regions(regs, main_fid)
                got = (len(counts), sum(1 for v in counts.values() if v > 0))
                checked += 1
                if got != expected[key]:
                    diffs.append(f"{fn['name']}: llvm-cov={expected[key]} got={got}")
            self.assertGreaterEqual(checked, 6, f"Expected >= 6 functions checked, got {checked}")
            self.assertEqual(diffs, [], f"Line counter disagreed with llvm-cov: {diffs}")

    def test_n42_sarif_artifact_index_resolved_and_broken_physical_location_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "src" / "a.c").write_text(
                "#include <stdint.h>\n"
                "int32_t f(int32_t x) {\n"
                "    int32_t r = 0;\n"
                "    if (x) { r = 1; }\n"
                "    return r;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n42_demo LANGUAGES C)\n"
                "add_library(a STATIC src/a.c)\n"
                "target_compile_features(a PUBLIC c_std_99)\n",
                encoding="utf-8",
            )
            sarif_out = root / "ext_c.sarif"
            emit_py = root / "emit_sarif.py"
            manifest = root / ".sfwa-qa.toml"
            cmd = json.dumps([sys.executable, str(emit_py), str(sarif_out)])
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n42"\nlanguages = ["c99"]\nsources = ["src/**/*.c"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "external-c2012"\ncpp_standard = "none"\n'
                f'external_c_checker = {cmd}\nexternal_c_sarif = "{sarif_out.name}"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"

            # Case 1: Result locates file SOLELY via `artifactLocation.index` into `run.artifacts` (with uriBaseId).
            emit_py.write_text(
                "import json, sys\n"
                "sarif = {'version': '2.1.0', 'runs': [{\n"
                "  'tool': {'driver': {'name': 'CertMISRA', 'version': '4.2.0'}},\n"
                "  'originalUriBaseIds': {'SRCROOT': {'uri': 'src/'}},\n"
                "  'artifacts': [{'location': {'uri': 'a.c', 'uriBaseId': 'SRCROOT'}}],\n"
                "  'invocations': [{'executionSuccessful': True}],\n"
                "  'results': [{'ruleId': 'MISRA-C-2012-14.4', 'level': 'error',\n"
                "    'message': {'text': 'Condition is not essentially Boolean'},\n"
                "    'locations': [{'physicalLocation': {'artifactLocation': {'index': 0}, 'region': {'startLine': 4, 'startColumn': 9}}}]}]\n"
                "}]}\n"
                "open(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(sarif))\n",
                encoding="utf-8",
            )
            rc1 = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b1"), "--out-dir", str(out_dir)])
            self.assertEqual(rc1, 1)
            rep1 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertTrue(rep1["analyzers"]["external_c"]["completed"])
            self.assertEqual(rep1["undeviated_count"], 1)
            self.assertEqual(rep1["findings"][0]["file"], "src/a.c")
            self.assertEqual(rep1["findings"][0]["line"], 4)
            self.assertEqual(rep1["findings"][0]["column"], 9)

            # Case 2: Result has `physicalLocation` with empty `artifactLocation` -> MUST fail closed (NOT `<project>`)!
            emit_py.write_text(
                "import json, sys\n"
                "sarif = {'version': '2.1.0', 'runs': [{\n"
                "  'tool': {'driver': {'name': 'CertMISRA', 'version': '4.2.0'}},\n"
                "  'artifacts': [{'location': {'uri': 'src/a.c'}}],\n"
                "  'invocations': [{'executionSuccessful': True}],\n"
                "  'results': [{'ruleId': 'MISRA-C-2012-14.4', 'level': 'error',\n"
                "    'message': {'text': 'Broken location'},\n"
                "    'locations': [{'physicalLocation': {'artifactLocation': {}, 'region': {'startLine': 4}}}]}]\n"
                "}]}\n"
                "open(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(sarif))\n",
                encoding="utf-8",
            )
            rc2 = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b1"), "--out-dir", str(out_dir)])
            self.assertEqual(rc2, 1)
            rep2 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertFalse(rep2["analyzers"]["external_c"]["completed"], "Empty physicalLocation.artifactLocation must fail closed")
            self.assertIn("could not be mapped", "\n".join(rep2["errors"]))

            # Case 3: Out-of-range `artifactLocation.index` -> MUST fail closed!
            emit_py.write_text(
                "import json, sys\n"
                "sarif = {'version': '2.1.0', 'runs': [{\n"
                "  'tool': {'driver': {'name': 'CertMISRA', 'version': '4.2.0'}},\n"
                "  'artifacts': [{'location': {'uri': 'src/a.c'}}],\n"
                "  'invocations': [{'executionSuccessful': True}],\n"
                "  'results': [{'ruleId': 'MISRA-C-2012-14.4', 'level': 'error',\n"
                "    'message': {'text': 'Bad artifact index'},\n"
                "    'locations': [{'physicalLocation': {'artifactLocation': {'index': 99}, 'region': {'startLine': 4}}}]}]\n"
                "}]}\n"
                "open(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(sarif))\n",
                encoding="utf-8",
            )
            rc3 = cli_main(["--manifest", str(manifest), "misra", "--build-dir", str(root / "b1"), "--out-dir", str(out_dir)])
            self.assertEqual(rc3, 1)
            rep3 = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertFalse(rep3["analyzers"]["external_c"]["completed"], "Out-of-range artifactLocation.index must fail closed")
            self.assertIn("artifactIndex=99", "\n".join(rep3["errors"]))

    def test_n43_c_library_tested_from_cpp_checks_cpp_only_included_h_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "lib.h").write_text(
                "#ifndef LIB_H\n#define LIB_H\n"
                "#include <stdint.h>\n"
                "int32_t lib_add(int32_t a, int32_t b);\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "lib.c").write_text(
                '#include "lib.h"\n'
                "int32_t lib_add(int32_t a, int32_t b) {\n"
                "    return a + b;\n"
                "}\n",
                encoding="utf-8",
            )
            # Only included by C++ test file, contains MISRA C:2012 Rule 14.4 violation (`if (x)`).
            (root / "include" / "inl.h").write_text(
                "#ifndef INL_H\n#define INL_H\n"
                "#include <stdint.h>\n"
                "static inline int32_t bad_inline(int32_t x) {\n"
                "    int32_t res = 0;\n"
                "    if (x) {\n"
                "        res = 1;\n"
                "    }\n"
                "    return res;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_lib.cpp").write_text(
                'extern "C" {\n#include "lib.h"\n#include "inl.h"\n}\n'
                "int main() {\n"
                "    return (lib_add(1, 2) == 3 && bad_inline(1) == 1) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n43_demo LANGUAGES C CXX)\n"
                "add_library(clib STATIC src/lib.c)\n"
                "target_compile_features(clib PUBLIC c_std_99)\n"
                "target_include_directories(clib PUBLIC include)\n"
                "add_executable(test_clib tests/test_lib.cpp)\n"
                "target_link_libraries(test_clib PRIVATE clib)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n43"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "none"\n',
                encoding="utf-8",
            )
            out_dir = root / "misra-out"
            rc_bad = cli_main(
                ["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n43"), "--out-dir", str(out_dir)]
            )
            self.assertEqual(rc_bad, 1, "C .h header included only by C++ tests must be MISRA-checked as C")
            rep_bad = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_bad["analyzers"]["cppcheck"]["files_analyzed"], 3)
            self.assertEqual(rep_bad["mapped_sources_missing"], [])
            self.assertTrue(
                any(f["file"] == "include/inl.h" and f["rule"] == "misra-c2012-14.4" for f in rep_bad["findings"]),
                f"Expected misra-c2012-14.4 in include/inl.h, got: {rep_bad['findings']}",
            )

            # Fixing Rule 14.4 makes strict MISRA pass.
            (root / "include" / "inl.h").write_text(
                "#ifndef INL_H\n#define INL_H\n"
                "#include <stdint.h>\n"
                "static inline int32_t bad_inline(int32_t x) {\n"
                "    int32_t res = 0;\n"
                "    if (x != 0) {\n"
                "        res = 1;\n"
                "    }\n"
                "    return res;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            rc_ok = cli_main(
                ["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n43"), "--out-dir", str(out_dir)]
            )
            self.assertEqual(rc_ok, 0, (out_dir / "misra.json").read_text(encoding="utf-8"))

    def test_n44_default_misra_deviations_loaded_when_key_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "src" / "a.c").write_text(
                "#include <stdint.h>\n"
                "int32_t check_x(int32_t x);\n"
                "int32_t check_x(int32_t x) {\n"
                "    int32_t r = 0;\n"
                "    if (x) {\n"
                "        r = 1;\n"
                "    }\n"
                "    return r;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n44_demo LANGUAGES C)\n"
                "add_library(a STATIC src/a.c)\n"
                "target_compile_features(a PUBLIC c_std_99)\n",
                encoding="utf-8",
            )
            (root / "docs" / "misra_deviations.toml").write_text(
                "schema_version = 1\n\n"
                "[[deviation]]\n"
                'id = "DEV-14-4"\n'
                'rule = "misra-c2012-14.4"\n'
                'files = ["src/a.c"]\n'
                'rationale = "Intentional regression fixture for default deviations path"\n'
                'mitigation = "Covered by unit test"\n'
                'approved_by = "Lead QA"\n',
                encoding="utf-8",
            )
            # Notice `[misra]` intentionally OMITS `deviations = ...`!
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n44"\nlanguages = ["c99"]\nsources = ["src/**/*.c"]\n'
                '[misra]\nenabled = true\nmode = "strict"\nc_standard = "c2012"\ncpp_standard = "none"\n',
                encoding="utf-8",
            )
            parsed = load_manifest(manifest)
            self.assertEqual(parsed.misra.deviations, "docs/misra_deviations.toml")

            out_dir = root / "misra-out"
            rc_ok = cli_main(
                ["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n44"), "--out-dir", str(out_dir)]
            )
            self.assertEqual(rc_ok, 0, (out_dir / "misra.json").read_text(encoding="utf-8"))
            rep = json.loads((out_dir / "misra.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["deviated_count"], 1)
            self.assertEqual(rep["undeviated_count"], 0)

            # Fixing src/a.c makes the default-loaded deviation stale -> strict mode must fail!
            (root / "src" / "a.c").write_text(
                "#include <stdint.h>\n"
                "int32_t check_x(int32_t x);\n"
                "int32_t check_x(int32_t x) {\n"
                "    int32_t r = 0;\n"
                "    if (x != 0) {\n"
                "        r = 1;\n"
                "    }\n"
                "    return r;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_stale = cli_main(
                ["--manifest", str(manifest), "misra", "--build-dir", str(root / "b-n44"), "--out-dir", str(out_dir)]
            )
            self.assertEqual(rc_stale, 1, "Stale deviation in default docs/misra_deviations.toml must fail strict mode")

            # Explicit `deviations = ""` opts out cleanly.
            manifest.write_text(
                manifest.read_text(encoding="utf-8") + 'deviations = ""\n',
                encoding="utf-8",
            )
            self.assertIsNone(load_manifest(manifest).misra.deviations)

    def test_n45_coverage_baseline_rejects_toolchain_and_counting_rules_mismatch(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "calc.c").write_text(
                "int abs_pos(int x) {\n"
                "    if (x < 0) {\n"
                "        return -x;\n"
                "    }\n"
                "    return x;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_calc.c").write_text(
                "int abs_pos(int x);\n"
                "int main(void) {\n"
                "    return (abs_pos(3) == 3 && abs_pos(-4) == 4) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n45_demo LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(calc STATIC src/calc.c)\n"
                "add_executable(test_calc tests/test_calc.c)\n"
                "target_link_libraries(test_calc PRIVATE calc)\n"
                "add_test(NAME test_calc COMMAND test_calc)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n45"\nlanguages = ["c99"]\nsources = ["src/**/*.c"]\n'
                '[coverage]\nmode = "ratchet"\nrunner = "ctest"\n'
                'baseline = "docs/coverage_baseline.json"\n',
                encoding="utf-8",
            )
            b_clang = root / "b-clang"
            rc_write = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b_clang), "--no-html", "--write-baseline"]
            )
            self.assertEqual(rc_write, 0)
            base_path = root / "docs" / "coverage_baseline.json"
            base = json.loads(base_path.read_text(encoding="utf-8"))
            self.assertEqual(base["toolchain"], "clang")
            self.assertEqual(base["counting_rules_version"], COVERAGE_COUNTING_RULES_VERSION)
            self.assertEqual(base["counting_rules"], "per-instantiation-v3")
            self.assertEqual(base["statement_policy"], "per-instantiation")
            self.assertEqual(base["branch_policy"], "per-instantiation")

            # Same toolchain + matching counting rules passes cleanly.
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--from-dir", str(b_clang / "coverage")]),
                0,
            )

            # Legacy baseline missing `counting_rules_version` must be refused with rewrite guidance.
            legacy = dict(base)
            legacy.pop("counting_rules_version", None)
            base_path.write_text(json.dumps(legacy, indent=2) + "\n", encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_legacy = cli_main(["--manifest", str(manifest), "coverage", "--from-dir", str(b_clang / "coverage")])
            self.assertEqual(rc_legacy, 1)
            self.assertIn("--write-baseline", err_buf.getvalue())
            self.assertIn("counting_rules_version", err_buf.getvalue())

            # Version 1 baseline must also be refused.
            v1 = dict(base, counting_rules_version=1)
            base_path.write_text(json.dumps(v1, indent=2) + "\n", encoding="utf-8")
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--from-dir", str(b_clang / "coverage")]),
                1,
            )

            # Restore v2 Clang baseline; comparing a GCC run against the Clang baseline must be refused!
            base_path.write_text(json.dumps(base, indent=2) + "\n", encoding="utf-8")
            err_tc = io.StringIO()
            with contextlib.redirect_stderr(err_tc):
                rc_gcc_vs_clang = cli_main(
                    ["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(root / "b-gcc"), "--no-html"]
                )
            self.assertEqual(rc_gcc_vs_clang, 1)
            self.assertIn("toolchain", err_tc.getvalue())
            self.assertIn("--write-baseline", err_tc.getvalue())


class Round5ReReviewRegressionTests(unittest.TestCase):
    """Regression tests for round-5 re-review findings N46-N50."""

    def test_n46_and_n50_macro_only_header_counted_and_mcdc_file_and_third_party_excluded(self) -> None:
        from sfwa_qa.coverage import load_coverage_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "third_party").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            # Macro-only owned header with NO functions (N46) + MC/DC macro decision (N50).
            (root / "include" / "m.h").write_text(
                "#ifndef M_H\n"
                "#define M_H\n"
                "#define IN_RANGE(x, lo, hi) (((x) >= (lo)) && ((x) <= (hi)))\n"
                "#define SET_IF_POS(dst, v) do { if ((v) > 0) { (dst) = (v); } } while (0)\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Third-party macro NOT in [project].sources; its MC/DC decision must NOT leak into project metrics (N50).
            (root / "third_party" / "ext_m.h").write_text(
                "#ifndef EXT_M_H\n"
                "#define EXT_M_H\n"
                "#define EXT_CHECK(a, b) (((a) > 0) && ((b) > 0))\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "m.c").write_text(
                '#include "m.h"\n'
                '#include "ext_m.h"\n'
                "int run_m(int x) {\n"
                "    int out = 0;\n"
                "    SET_IF_POS(out, x);\n"
                "    if (IN_RANGE(x, 0, 10)) {\n"
                "        out += 1;\n"
                "    }\n"
                "    if (EXT_CHECK(x, 1)) {\n"
                "        out += 2;\n"
                "    }\n"
                "    return out;\n"
                "}\n",
                encoding="utf-8",
            )
            # Partial test: calls run_m(5) and run_m(-1) -> misses (x <= 10) == false and EXT_CHECK false!
            (root / "tests" / "test_m.c").write_text(
                "int run_m(int x);\n"
                "int main(void) {\n"
                "    int a = run_m(5);\n"
                "    int b = run_m(-1);\n"
                "    return (a == 8 && b == 0) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n46_demo LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(mlib STATIC src/m.c)\n"
                "target_include_directories(mlib PUBLIC include third_party)\n"
                "add_executable(test_m tests/test_m.c)\n"
                "target_link_libraries(test_m PRIVATE mlib)\n"
                "add_test(NAME test_m COMMAND test_m)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n46"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            b_partial = root / "b-partial"
            rc_fail = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b_partial), "--no-html"]
            )
            self.assertEqual(rc_fail, 1, "Untested macro outcomes in macro-only header must fail strict coverage")
            res_p = json.loads((b_partial / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            files_map = {f["file"]: f for f in res_p["configs"]["default"]["files"]}
            self.assertIn("include/m.h", files_map, f"Macro-only header dropped from files: {list(files_map)}")
            self.assertNotIn("third_party/ext_m.h", files_map)
            # include/m.h: SET_IF_POS (5 regs, 3 non-folded branch sides) + IN_RANGE (3 regs, 4 branch sides) = 8 regs, 7 br
            self.assertEqual(files_map["include/m.h"]["regions"]["count"], 8)
            self.assertEqual(files_map["include/m.h"]["branches"]["count"], 7)
            self.assertGreater(files_map["include/m.h"]["branches"]["missed"], 0)
            self.assertEqual(files_map["include/m.h"]["mcdc"]["count"], 2)
            self.assertGreater(files_map["include/m.h"]["mcdc"]["missed"], 0)

            # Verify N50: MC/DC decision is attributed to include/m.h:3 (with real expression), NOT src/m.c:3,
            # and third_party/ext_m.h is completely excluded!
            loaded = load_coverage_dir(
                b_partial / "coverage",
                manifest=load_manifest(manifest),
                config_name="default",
                config_description="test",
                compiler_ver="clang",
                llvm_cov_ver="llvm-cov",
                mcdc_enabled=True,
                source_roots=(root.resolve(),),
            )
            self.assertEqual(len(loaded["mcdc_decisions"]), 1, f"Unexpected decisions: {loaded['mcdc_decisions']}")
            dec = loaded["mcdc_decisions"][0]
            self.assertEqual(dec["file"], "include/m.h")
            self.assertEqual(dec["start_line"], 3)
            self.assertIn(">=", dec["expression"])
            self.assertIn("<=", dec["expression"])

            # Now also test x = 15 (covers IN_RANGE (T, F) and SET_IF_POS true/false);
            # third_party EXT_CHECK never takes its second condition false, yet project passes 100%!
            (root / "tests" / "test_m.c").write_text(
                "int run_m(int x);\n"
                "int main(void) {\n"
                "    int a = run_m(5);\n"
                "    int b = run_m(-1);\n"
                "    int c = run_m(15);\n"
                "    return (a == 8 && b == 0 && c == 17) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_ok = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(root / "b-full"), "--no-html"]
            )
            self.assertEqual(rc_ok, 0, "Covering all owned macro outcomes must pass strict Clang coverage")

        # Also verify N46's .c-local macro case: a macro defined inside a .c file and expanded in two
        # functions must NOT multiply the macro definition lines per calling function (matches llvm-cov).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "local_mac.c").write_text(
                "#define ADD_ONE(v) \\\n"
                "    do { \\\n"
                "        (v) += 1; \\\n"
                "    } while (0)\n"
                "int f1(int x) {\n"
                "    ADD_ONE(x);\n"
                "    return x;\n"
                "}\n"
                "int f2(int x) {\n"
                "    ADD_ONE(x);\n"
                "    return x + 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_local_mac.c").write_text(
                "int f1(int x); int f2(int x);\n"
                "int main(void) { return (f1(1) == 2 && f2(1) == 3) ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n46_local_mac LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(lm STATIC src/local_mac.c)\n"
                "add_executable(test_lm tests/test_local_mac.c)\n"
                "target_link_libraries(test_lm PRIVATE lm)\n"
                "add_test(NAME test_lm COMMAND test_lm)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n46-local"\nlanguages = ["c99"]\n'
                'sources = ["src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            b_lm = root / "b-lm"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b_lm), "--no-html"]),
                0,
            )
            res_lm = json.loads((b_lm / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            # f1 (4 lines: 5-8) + f2 (4 lines: 9-12) = 8 lines (NOT 8 + 2*3 = 14 from ADD_ONE!).
            self.assertEqual(res_lm["configs"]["default"]["totals"]["lines"]["count"], 8)
            self.assertEqual(res_lm["configs"]["default"]["totals"]["lines"]["missed"], 0)
            # do-while(0) constant-folded branches in both callers leave 2 active branch sides (0 missed).
            self.assertEqual(res_lm["configs"]["default"]["totals"]["branches"]["missed"], 0)

    def test_n47_constant_folded_branches_and_mcdc_excluded(self) -> None:
        from sfwa_qa.coverage import load_coverage_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()

            # Fixture 1: while(1), do-while(0), sizeof in MC/DC decision, and template constant branch
            # `if (N > 2)` — all testable paths covered -> MUST pass 100% under Clang MC/DC, GCC MC/DC, and --no-mcdc!
            (root / "include" / "folded.hpp").write_text(
                "#ifndef FOLDED_HPP\n"
                "#define FOLDED_HPP\n"
                "inline int loop_while1(int x) noexcept {\n"
                "    int s = 0;\n"
                "    while (1) {\n"
                "        if (x <= 0) {\n"
                "            break;\n"
                "        }\n"
                "        s += x;\n"
                "        x -= 1;\n"
                "    }\n"
                "    return s;\n"
                "}\n"
                "inline int loop_dowhile0(int x) noexcept {\n"
                "    int r = 0;\n"
                "    do {\n"
                "        if (x > 0) {\n"
                "            r = 1;\n"
                "        }\n"
                "    } while (0);\n"
                "    return r;\n"
                "}\n"
                "inline int sizeof_mcdc(int x) noexcept {\n"
                "    if ((sizeof(int) == 4u) && (x > 0)) {\n"
                "        return 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n"
                "template <int N>\n"
                "int tpl_const_branch(int x) noexcept {\n"
                "    if (N > 2) {\n"
                "        return x + 1;\n"
                "    }\n"
                "    return x - 1;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_folded.cpp").write_text(
                '#include "folded.hpp"\n'
                "int main() {\n"
                "    if (loop_while1(3) != 6) return 1;\n"
                "    if (loop_dowhile0(1) != 1) return 2;\n"
                "    if (loop_dowhile0(-1) != 0) return 3;\n"
                "    if (sizeof_mcdc(2) != 1 || sizeof_mcdc(-2) != 0) return 4;\n"
                "    if (tpl_const_branch<3>(5) != 6 || tpl_const_branch<1>(5) != 4) return 5;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n47_demo LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_folded tests/test_folded.cpp)\n"
                "target_compile_features(test_folded PRIVATE cxx_std_17)\n"
                "target_include_directories(test_folded PRIVATE include)\n"
                "add_test(NAME test_folded COMMAND test_folded)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n47"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            for tc, bname in (("clang", "b-clang"), ("gcc", "b-gcc")):
                bdir = root / bname
                rc = cli_main(
                    ["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html"]
                )
                self.assertEqual(rc, 0, f"N47 constant-folded branches/MC/DC failed under {tc}")
                res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                totals = res["configs"]["default"]["totals"]
                self.assertEqual(totals["branches"]["missed"], 0, f"{tc}: {totals}")
                self.assertEqual(totals["mcdc"]["missed"], 0, f"{tc}: {totals}")
                if tc == "clang":
                    # while1(3) + dowhile0(3) + sizeof(3) + tpl<3>(1) + tpl<1>(1) = 11 branch sides (NOT 16!)
                    self.assertEqual(totals["branches"]["count"], 11, totals)
                    # sizeof_mcdc(1 non-folded) = 1 MC/DC condition (NOT 2!)
                    self.assertEqual(totals["mcdc"]["count"], 1, totals)

            # Also verify --no-mcdc under Clang still drops constant-folded branch sides (11/11 = 100%).
            b_nomcdc = root / "b-nomcdc"
            rc_nomcdc = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--no-mcdc", "--build-dir", str(b_nomcdc), "--no-html"]
            )
            self.assertEqual(rc_nomcdc, 0, "N47 folded branch sides must also be excluded under --no-mcdc")
            res_nm = json.loads((b_nomcdc / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_nm["configs"]["default"]["totals"]["branches"]["count"], 11)
            self.assertEqual(res_nm["configs"]["default"]["totals"]["branches"]["missed"], 0)

        # Fixture 2: assert(cond && "message") and (cond && "message") drop the constant-folded string side & MC/DC condition.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "chk.hpp").write_text(
                "#ifndef CHK_HPP\n#define CHK_HPP\n#include <cassert>\n"
                "inline int checked_inc(int x) noexcept {\n"
                '    assert(x >= 0 && "must be non-negative");\n'
                "    return x + 1;\n"
                "}\n"
                "inline int str_guard(int x) noexcept {\n"
                '    if ((x >= 0) && "must be non-negative") {\n'
                "        return x;\n"
                "    }\n"
                "    return -x;\n"
                "}\n#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_chk.cpp").write_text(
                '#include "chk.hpp"\n'
                "int main() {\n"
                "    if (checked_inc(5) != 6) return 1;\n"
                "    if (str_guard(4) != 4 || str_guard(-4) != 4) return 2;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n47_assert LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_chk tests/test_chk.cpp)\n"
                "target_compile_features(test_chk PRIVATE cxx_std_17)\n"
                "target_include_directories(test_chk PRIVATE include)\n"
                "add_test(NAME test_chk COMMAND test_chk)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n47-assert"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n',
                encoding="utf-8",
            )
            bdir = root / "b-assert"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(bdir), "--no-html"]),
                0,
            )
            loaded = load_coverage_dir(
                bdir / "coverage",
                manifest=load_manifest(manifest),
                config_name="default",
                config_description="test",
                compiler_ver="clang",
                llvm_cov_ver="llvm-cov",
                mcdc_enabled=True,
                source_roots=(root.resolve(),),
            )
            # checked_inc: 5 branch sides (NOT 6) + 1 MC/DC cond (1 folded).
            # str_guard: 3 branch sides (NOT 4) + 1 MC/DC cond (1 folded, 1/1 covered).
            self.assertEqual(loaded["totals"]["branches"]["count"], 8)
            self.assertEqual(loaded["totals"]["mcdc"]["count"], 2)
            self.assertEqual(loaded["totals"]["mcdc"]["covered"], 1)
            self.assertEqual(len(loaded["mcdc_decisions"]), 2)
            self.assertTrue(all(d["folded_conditions"] == 1 for d in loaded["mcdc_decisions"]))

    def test_n48_float_and_double_builds_stay_distinct_under_clang_and_gcc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "angle.hpp").write_text(
                "#ifndef ANGLE_HPP\n#define ANGLE_HPP\n"
                "namespace UKF {\n"
                "namespace Detail {\n"
                "inline real_t wrap_angle(real_t x) noexcept {\n"
                "    if (x > static_cast<real_t>(3)) {\n"
                "        return x - static_cast<real_t>(6);\n"
                "    }\n"
                "    if (x < static_cast<real_t>(-3)) {\n"
                "        return x + static_cast<real_t>(6);\n"
                "    }\n"
                "    return x;\n"
                "}\n"
                "} // namespace Detail\n"
                "} // namespace UKF\n"
                "#endif\n",
                encoding="utf-8",
            )
            # Double test exercises all 3 paths (x > 3, x < -3, mid).
            (root / "tests" / "test_double.cpp").write_text(
                '#include "angle.hpp"\n'
                "int main() {\n"
                "    if (UKF::Detail::wrap_angle(4.0) != -2.0) return 1;\n"
                "    if (UKF::Detail::wrap_angle(-4.0) != 2.0) return 2;\n"
                "    if (UKF::Detail::wrap_angle(1.0) != 1.0) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            # Float test NEVER takes x < -3 true! Must NOT be hidden by the double build!
            (root / "tests" / "test_float.cpp").write_text(
                '#include "angle.hpp"\n'
                "int main() {\n"
                "    if (UKF::Detail::wrap_angle(4.0f) != -2.0f) return 1;\n"
                "    if (UKF::Detail::wrap_angle(1.0f) != 1.0f) return 2;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n48_demo LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_double tests/test_double.cpp)\n"
                "target_compile_features(test_double PRIVATE cxx_std_17)\n"
                "target_compile_definitions(test_double PRIVATE real_t=double)\n"
                "target_include_directories(test_double PRIVATE include)\n"
                "add_test(NAME test_double COMMAND test_double)\n"
                "add_executable(test_float tests/test_float.cpp)\n"
                "target_compile_features(test_float PRIVATE cxx_std_17)\n"
                "target_compile_definitions(test_float PRIVATE real_t=float)\n"
                "target_include_directories(test_float PRIVATE include)\n"
                "add_test(NAME test_float COMMAND test_float)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n48"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            for tc, bname in (("clang", "b-clang"), ("gcc", "b-gcc")):
                bdir = root / bname
                rc_fail = cli_main(
                    ["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html"]
                )
                self.assertEqual(rc_fail, 1, f"Float build miss must NOT be hidden by double build under {tc}")
                res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                totals = res["configs"]["default"]["totals"]
                self.assertEqual(totals["instantiations"]["count"], 2, f"{tc}: {totals}")
                self.assertGreater(totals["lines"]["missed"], 0, f"{tc}: {totals}")
                self.assertGreater(totals["branches"]["missed"], 0, f"{tc}: {totals}")

            # Adding the missing float test makes both toolchains pass 100%!
            (root / "tests" / "test_float.cpp").write_text(
                '#include "angle.hpp"\n'
                "int main() {\n"
                "    if (UKF::Detail::wrap_angle(4.0f) != -2.0f) return 1;\n"
                "    if (UKF::Detail::wrap_angle(-4.0f) != 2.0f) return 2;\n"
                "    if (UKF::Detail::wrap_angle(1.0f) != 1.0f) return 3;\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            for tc, bname in (("clang", "b-clang-ok"), ("gcc", "b-gcc-ok")):
                rc_ok = cli_main(
                    ["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(root / bname), "--no-html"]
                )
                self.assertEqual(rc_ok, 0, f"Covering both float and double must pass 100% under {tc}")

    def test_n49_namespaced_static_with_template_param_merges_across_tus(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "ns_util.hpp").write_text(
                "#ifndef NS_UTIL_HPP\n#define NS_UTIL_HPP\n"
                "#include <array>\n"
                "namespace ns {\n"
                "static inline int sum3(const std::array<int, 3>& a) noexcept {\n"
                "    return a[0] + a[1] + a[2];\n"
                "}\n"
                "} // namespace ns\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "ta.cpp").write_text(
                '#include "ns_util.hpp"\n'
                "int run_ta() {\n"
                "    std::array<int, 3> v{1, 2, 3};\n"
                "    return ns::sum3(v);\n"
                "}\n",
                encoding="utf-8",
            )
            # tb.cpp includes ns_util.hpp WITHOUT calling ns::sum3 (produces Clang placeholder record).
            (root / "tests" / "tb.cpp").write_text(
                '#include "ns_util.hpp"\n'
                "int run_ta();\n"
                "int main() {\n"
                "    return run_ta() == 6 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n49_demo LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_ns tests/ta.cpp tests/tb.cpp)\n"
                "target_compile_features(test_ns PRIVATE cxx_std_17)\n"
                "target_include_directories(test_ns PRIVATE include)\n"
                "add_test(NAME test_ns COMMAND test_ns)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n49"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            bdir = root / "b-clang"
            rc = cli_main(
                ["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(bdir), "--no-html"]
            )
            self.assertEqual(rc, 0, "Namespaced static function with std::array parameter must merge across TUs")
            res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            totals = res["configs"]["default"]["totals"]
            self.assertEqual(totals["instantiations"]["count"], 1, totals)
            self.assertEqual(totals["instantiations"]["missed"], 0, totals)
            self.assertEqual(totals["lines"]["missed"], 0, totals)
            self.assertEqual(totals["regions"]["missed"], 0, totals)


class Round6ReReviewRegressionTests(unittest.TestCase):
    """Regression tests for round-6 re-review findings N51-N53 and same-span MC/DC separation."""

    def test_n51_test_code_macro_uses_do_not_count_against_owned_headers(self) -> None:
        # Both src_tmacro (macro-only header) and src_tmacro2 (macro header + static inline function):
        # Project code covers all outcomes in include/m.h; a test helper in tests/test_m.c also expands
        # IN_RANGE with only one outcome. That test expansion must NOT inflate or fail project metrics!
        for include_static_inline in (False, True):
            with self.subTest(include_static_inline=include_static_inline), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "include").mkdir()
                (root / "src").mkdir()
                (root / "tests").mkdir()

                extra_fn = (
                    "static inline int id_val(int x) { return x; }\n"
                    if include_static_inline
                    else ""
                )
                (root / "include" / "m.h").write_text(
                    "#ifndef M_H\n"
                    "#define M_H\n"
                    "#define IN_RANGE(x, lo, hi) (((x) >= (lo)) && ((x) <= (hi)))\n"
                    "#define SET_IF_POS(dst, v) do { if ((v) > 0) { (dst) = (v); } } while (0)\n"
                    f"{extra_fn}"
                    "#endif\n",
                    encoding="utf-8",
                )
                call_id = "    out = id_val(out);\n" if include_static_inline else ""
                (root / "src" / "m.c").write_text(
                    '#include "m.h"\n'
                    "int run_m(int x) {\n"
                    "    int out = 0;\n"
                    "    SET_IF_POS(out, x);\n"
                    "    if (IN_RANGE(x, 0, 10)) {\n"
                    "        out += 1;\n"
                    "    }\n"
                    f"{call_id}"
                    "    return out;\n"
                    "}\n",
                    encoding="utf-8",
                )
                # Test helper expands IN_RANGE with only (5 in [0, 10]) -> would add 2 missed branches &
                # 2 missed MC/DC conditions to include/m.h if non-owned test functions were counted (N51)!
                (root / "tests" / "test_m.c").write_text(
                    '#include "m.h"\n'
                    "int run_m(int x);\n"
                    "static int test_helper(int v) {\n"
                    "    return IN_RANGE(v, 0, 10) ? 1 : 0;\n"
                    "}\n"
                    "int main(void) {\n"
                    "    int h = test_helper(5);\n"
                    "    int a = run_m(5);\n"
                    "    int b = run_m(-1);\n"
                    "    int c = run_m(15);\n"
                    "    return (h == 1 && a == 6 && b == 0 && c == 15) ? 0 : 1;\n"
                    "}\n",
                    encoding="utf-8",
                )
                (root / "CMakeLists.txt").write_text(
                    "cmake_minimum_required(VERSION 3.18)\n"
                    "project(n51_demo LANGUAGES C)\n"
                    "enable_testing()\n"
                    "add_library(mlib STATIC src/m.c)\n"
                    "target_include_directories(mlib PUBLIC include)\n"
                    "add_executable(test_m tests/test_m.c)\n"
                    "target_link_libraries(test_m PRIVATE mlib)\n"
                    "add_test(NAME test_m COMMAND test_m)\n",
                    encoding="utf-8",
                )
                manifest = root / ".sfwa-qa.toml"
                manifest.write_text(
                    'schema_version = 1\n'
                    '[project]\nname = "sfwa/demo-n51"\nlanguages = ["c99"]\n'
                    'sources = ["include/**/*.h", "src/**/*.c"]\n'
                    '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                    'min_region = 100\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                    encoding="utf-8",
                )
                for tc, bname in (("clang", "b-clang"), ("gcc", "b-gcc")):
                    bdir = root / bname
                    rc = cli_main(
                        ["--manifest", str(manifest), "coverage", "--toolchain", tc, "--build-dir", str(bdir), "--no-html"]
                    )
                    self.assertEqual(rc, 0, f"Test macro expansion must not fail strict {tc} coverage")
                    res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                    totals = res["configs"]["default"]["totals"]
                    self.assertEqual(totals["branches"]["missed"], 0, f"{tc}: {totals}")
                    self.assertEqual(totals["mcdc"]["missed"], 0, f"{tc}: {totals}")
                    if tc == "clang":
                        # Exactly 7/7 branches (NOT 9/11) and 2/2 MC/DC (NOT 2/4)!
                        self.assertEqual(totals["branches"]["count"], 7, totals)
                        self.assertEqual(totals["mcdc"]["count"], 2, totals)

    def test_n52_folded_flags_matched_in_export_order_across_placeholder_and_macro(self) -> None:
        # Reproduces src_mix2: macro POS_COUNT used with a constant in h_const() and with a variable
        # in static inline f_inline() copied into two TUs (b.c placeholder + a.c real), plus a test
        # expansion of POS_COUNT linked FIRST in one build and LAST in another!
        for link_test_first in (False, True):
            with self.subTest(link_test_first=link_test_first), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "include").mkdir()
                (root / "src").mkdir()
                (root / "tests").mkdir()

                (root / "include" / "mix.h").write_text(
                    "#ifndef MIX_H\n"
                    "#define MIX_H\n"
                    "#define POS_COUNT(x) ((x) > 0 ? 1 : 0)\n"
                    "static inline int f_inline(int x) {\n"
                    "    return POS_COUNT(x);\n"
                    "}\n"
                    "#endif\n",
                    encoding="utf-8",
                )
                # b.c creates an uncalled placeholder for f_inline AND calls POS_COUNT with a constant.
                (root / "src" / "b.c").write_text(
                    '#include "mix.h"\n'
                    "int b_noop(void) { return 0; }\n"
                    "int h_const(void) { return POS_COUNT(1); }\n",
                    encoding="utf-8",
                )
                # a.c calls f_inline(2) -> variable false side is NEVER taken (1 real miss!).
                (root / "src" / "a.c").write_text(
                    '#include "mix.h"\n'
                    "int call_f(int x) { return f_inline(x); }\n",
                    encoding="utf-8",
                )
                # tests/t.c also uses POS_COUNT with a constant; must consume its own top-level show entry
                # without stealing h_const's Folded flag or leaking into project counts!
                (root / "tests" / "t.c").write_text(
                    '#include "mix.h"\n'
                    "int b_noop(void); int h_const(void); int call_f(int x);\n"
                    "int main(void) {\n"
                    "    int t = POS_COUNT(5);\n"
                    "    return (t == 1 && b_noop() == 0 && h_const() == 1 && call_f(2) == 1) ? 0 : 1;\n"
                    "}\n",
                    encoding="utf-8",
                )
                srcs_order = (
                    "tests/t.c src/b.c src/a.c" if link_test_first else "src/b.c src/a.c tests/t.c"
                )
                (root / "CMakeLists.txt").write_text(
                    "cmake_minimum_required(VERSION 3.18)\n"
                    "project(n52_demo LANGUAGES C)\n"
                    "enable_testing()\n"
                    f"add_executable(test_mix {srcs_order})\n"
                    "target_include_directories(test_mix PRIVATE include)\n"
                    "add_test(NAME test_mix COMMAND test_mix)\n",
                    encoding="utf-8",
                )
                manifest = root / ".sfwa-qa.toml"
                manifest.write_text(
                    'schema_version = 1\n'
                    '[project]\nname = "sfwa/demo-n52"\nlanguages = ["c99"]\n'
                    'sources = ["include/**/*.h", "src/**/*.c"]\n'
                    '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                    'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n',
                    encoding="utf-8",
                )
                bdir = root / "b-clang"
                self.assertEqual(
                    cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(bdir), "--no-html"]),
                    0,
                )
                res = json.loads((bdir / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                totals = res["configs"]["default"]["totals"]
                # h_const: [True: 1, Folded] (1/1) + f_inline: [True: 1, False: 0] (1/2) = 2/3 branches (1 miss)!
                self.assertEqual(totals["branches"]["count"], 3, totals)
                self.assertEqual(totals["branches"]["covered"], 2, totals)
                self.assertEqual(totals["branches"]["missed"], 1, totals)

    def test_n53_glibc_gnu_c_assert_sizeof_copy_filtered_without_touching_iso_c_or_cpp(self) -> None:
        from sfwa_qa.coverage import load_coverage_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "src" / "chk.c").write_text(
                "#include <assert.h>\n"
                "#define MY_ASSERT(x, y) assert((x) > 0 && (y) > 0)\n"
                "int f_single(int x) {\n"
                "    assert(x > 0);\n"
                "    return x;\n"
                "}\n"
                "int f_not(int x) {\n"
                "    assert(!x);\n"
                "    return x;\n"
                "}\n"
                "int f_const(int x) {\n"
                "    assert(1);\n"
                "    return x;\n"
                "}\n"
                "int f_and(int a, int b) {\n"
                "    assert(a > 0 && b > 0);\n"
                "    return a + b;\n"
                "}\n"
                "int f_or(int a, int b) {\n"
                "    assert(a > 0 || b > 0);\n"
                "    return a + b;\n"
                "}\n"
                "int f_three(int a, int b, int c) {\n"
                "    assert((a > 0 && b > 0) || c > 0);\n"
                "    return a + b + c;\n"
                "}\n"
                "int f_multiline(int a, int b) {\n"
                "    assert(\n"
                "        a > 0 &&\n"
                "        b > 0\n"
                "    );\n"
                "    return a;\n"
                "}\n"
                "int f_two_on_line(int a, int b) {\n"
                "    assert(a > 0); assert(b > 0);\n"
                "    return a + b;\n"
                "}\n"
                "int f_macro(int a, int b) {\n"
                "    MY_ASSERT(a, b);\n"
                "    return a + b;\n"
                "}\n"
                "int f_uncalled(int a, int b) {\n"
                "    assert(a > 0 && b > 0);\n"
                "    return a - b;\n"
                "}\n",
                encoding="utf-8",
            )
            # Note f_or(0, 1) specifically exercises ISO C `--no-mcdc` [(0, 1), (1, 0)] so we verify
            # ISO C `assert(a || b)` is NEVER falsely mistaken for a duplicated single-condition assert!
            (root / "tests" / "test_chk.c").write_text(
                "int f_single(int); int f_not(int); int f_const(int);\n"
                "int f_and(int, int); int f_or(int, int); int f_three(int, int, int);\n"
                "int f_multiline(int, int); int f_two_on_line(int, int); int f_macro(int, int);\n"
                "int main(void) {\n"
                "    f_single(1); f_not(0); f_const(1);\n"
                "    f_and(1, 1); f_or(0, 1); f_three(1, 1, 0);\n"
                "    f_multiline(1, 1); f_two_on_line(1, 1); f_macro(1, 1);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n53_demo LANGUAGES C)\n"
                "enable_testing()\n"
                "option(USE_ISO_C99 \"Compile with strict ISO C99\" OFF)\n"
                "add_library(chk STATIC src/chk.c)\n"
                "if(USE_ISO_C99)\n"
                "  target_compile_options(chk PRIVATE -std=c99)\n"
                "else()\n"
                "  target_compile_options(chk PRIVATE -std=gnu17)\n"
                "endif()\n"
                "add_executable(test_chk tests/test_chk.c)\n"
                "target_link_libraries(test_chk PRIVATE chk)\n"
                "add_test(NAME test_chk COMMAND test_chk)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n'
                '[project]\nname = "sfwa/demo-n53"\nlanguages = ["c99"]\n'
                'sources = ["src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n'
                '[[coverage.configs]]\nname = "gnu17"\ncmake_args = ["-DUSE_ISO_C99=OFF"]\n'
                '[[coverage.configs]]\nname = "iso99"\ncmake_args = ["-DUSE_ISO_C99=ON"]\n',
                encoding="utf-8",
            )

            # With MC/DC enabled: GNU C branch & MC/DC totals MUST equal ISO C99 1-for-1!
            b_mcdc = root / "b-mcdc"
            self.assertEqual(
                cli_main(
                    [
                        "--manifest", str(manifest),
                        "coverage", "--toolchain", "clang",
                        "--config", "gnu17", "--config", "iso99",
                        "--build-dir", str(b_mcdc), "--no-html",
                    ]
                ),
                0,
            )
            res_mcdc = json.loads((b_mcdc / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            gnu_t = res_mcdc["configs"]["gnu17"]["totals"]
            iso_t = res_mcdc["configs"]["iso99"]["totals"]
            self.assertEqual(gnu_t["regions"], iso_t["regions"], f"gnu={gnu_t} vs iso={iso_t}")
            self.assertEqual(gnu_t["branches"], iso_t["branches"], f"gnu={gnu_t} vs iso={iso_t}")
            self.assertEqual(gnu_t["mcdc"], iso_t["mcdc"], f"gnu={gnu_t} vs iso={iso_t}")
            # 6 multi-condition asserts (f_and, f_or, f_three, f_multiline, f_macro, f_uncalled) -> 6 decisions, NOT 12!
            loaded_gnu = load_coverage_dir(
                b_mcdc / "gnu17" / "coverage",
                manifest=load_manifest(manifest),
                config_name="gnu17",
                config_description="gnu17",
                compiler_ver="clang",
                llvm_cov_ver="llvm-cov",
                mcdc_enabled=True,
                source_roots=(root.resolve(),),
            )
            self.assertEqual(len(loaded_gnu["mcdc_decisions"]), 6, loaded_gnu["mcdc_decisions"])
            self.assertEqual(gnu_t["mcdc"]["count"], 13, gnu_t)

            # Without MC/DC (`--no-mcdc`): GNU C region & branch totals STILL equal ISO C99 1-for-1!
            b_nomcdc = root / "b-nomcdc"
            self.assertEqual(
                cli_main(
                    [
                        "--manifest", str(manifest),
                        "coverage", "--toolchain", "clang", "--no-mcdc",
                        "--config", "gnu17", "--config", "iso99",
                        "--build-dir", str(b_nomcdc), "--no-html",
                    ]
                ),
                0,
            )
            res_nm = json.loads((b_nomcdc / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(
                res_nm["configs"]["gnu17"]["totals"]["regions"],
                res_nm["configs"]["iso99"]["totals"]["regions"],
                res_nm,
            )
            self.assertEqual(
                res_nm["configs"]["gnu17"]["totals"]["branches"],
                res_nm["configs"]["iso99"]["totals"]["branches"],
                res_nm,
            )

        # Also verify GNU C `assert(1)` reaches 100% branches (1/1, dropping sizeof's [True: 0, Folded]).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "c1.c").write_text(
                "#include <assert.h>\nint ok(int x) { assert(1); return x; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "t1.c").write_text(
                "int ok(int); int main(void) { return ok(0); }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\nproject(n53_c1 LANGUAGES C)\nenable_testing()\n"
                "add_library(c1 STATIC src/c1.c)\ntarget_compile_options(c1 PRIVATE -std=gnu17)\n"
                "add_executable(t1 tests/t1.c)\ntarget_link_libraries(t1 PRIVATE c1)\n"
                "add_test(NAME t1 COMMAND t1)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-n53-c1"\nlanguages = ["c99"]\n'
                'sources = ["src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            b1 = root / "b1"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b1), "--no-html"]),
                0,
            )
            res1 = json.loads((b1 / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res1["configs"]["default"]["totals"]["branches"]["count"], 1)
            self.assertEqual(res1["configs"]["default"]["totals"]["branches"]["missed"], 0)

    def test_n54_wrapper_macro_iso_c_no_mcdc_preserves_real_branches_and_regions(self) -> None:
        # Reproduces src_wrap (N54): CHECK2(a, b) wraps `assert((a) > 0 || (b) > 0)` and is called
        # with (0, 1) alongside a direct `assert(a > 0 || b > 0)`. Under ISO C with `--no-mcdc`,
        # CHECK2's never-true `a > 0` branch must NOT be mistaken for a GNU C sizeof copy:
        # both ISO C and GNU C must report 4/8 branches (NOT 3/6!) and identical regions!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "wrap.h").write_text(
                "#ifndef WRAP_H\n#define WRAP_H\n"
                "#include <assert.h>\n"
                "#define CHECK2(a, b) assert((a) > 0 || (b) > 0)\n"
                "#define CHECK_EXPR(c) assert(c)\n"
                "#define OUTER_CHECK2(a, b) CHECK_EXPR((a) > 0 || (b) > 0)\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "wrap.c").write_text(
                '#include "wrap.h"\n'
                "int via_wrap(int a, int b) {\n"
                "    CHECK2(a, b);\n"
                "    return a + b;\n"
                "}\n"
                "int via_direct(int a, int b) {\n"
                "    assert(a > 0 || b > 0);\n"
                "    return a + b;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_wrap.c").write_text(
                "int via_wrap(int, int); int via_direct(int, int);\n"
                "int main(void) {\n"
                "    return (via_wrap(0, 1) == 1 && via_direct(0, 1) == 1) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n54_wrap LANGUAGES C)\n"
                "enable_testing()\n"
                "option(USE_ISO_C99 \"ISO C99\" OFF)\n"
                "add_library(wlib STATIC src/wrap.c)\n"
                "target_include_directories(wlib PUBLIC include)\n"
                "if(USE_ISO_C99)\n"
                "  target_compile_options(wlib PRIVATE -std=c99)\n"
                "else()\n"
                "  target_compile_options(wlib PRIVATE -std=gnu17)\n"
                "endif()\n"
                "add_executable(test_wrap tests/test_wrap.c)\n"
                "target_link_libraries(test_wrap PRIVATE wlib)\n"
                "add_test(NAME test_wrap COMMAND test_wrap)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-n54"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n'
                '[[coverage.configs]]\nname = "gnu17"\ncmake_args = ["-DUSE_ISO_C99=OFF"]\n'
                '[[coverage.configs]]\nname = "iso99"\ncmake_args = ["-DUSE_ISO_C99=ON"]\n',
                encoding="utf-8",
            )

            for extra_flags, bname in (([], "b-mcdc"), (["--no-mcdc"], "b-nomcdc")):
                bdir = root / bname
                self.assertEqual(
                    cli_main(
                        [
                            "--manifest", str(manifest),
                            "coverage", "--toolchain", "clang", *extra_flags,
                            "--config", "gnu17", "--config", "iso99",
                            "--build-dir", str(bdir), "--no-html",
                        ]
                    ),
                    0,
                )
                res = json.loads((bdir / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                gnu_t = res["configs"]["gnu17"]["totals"]
                iso_t = res["configs"]["iso99"]["totals"]
                # Exact 4/8 branches (NOT 3/6!) and identical regions under BOTH MC/DC and --no-mcdc!
                self.assertEqual(iso_t["branches"]["covered"], 4, f"{bname} iso={iso_t}")
                self.assertEqual(iso_t["branches"]["count"], 8, f"{bname} iso={iso_t}")
                self.assertEqual(gnu_t["branches"], iso_t["branches"], f"{bname} gnu={gnu_t} vs iso={iso_t}")
                self.assertEqual(gnu_t["regions"], iso_t["regions"], f"{bname} gnu={gnu_t} vs iso={iso_t}")

            # Also verify transitive wrapper (`OUTER_CHECK2`), single-arg call-site expression (`CHECK_EXPR`),
            # and uncalled `CHECK2` under ISO C `--no-mcdc` vs GNU C `--no-mcdc`!
            (root / "src" / "wrap.c").write_text(
                '#include "wrap.h"\n'
                "int via_wrap(int a, int b) { CHECK2(a, b); return a + b; }\n"
                "int via_direct(int a, int b) { assert(a > 0 || b > 0); return a + b; }\n"
                "int via_expr(int a, int b) { CHECK_EXPR(a > 0 || b > 0); return a + b; }\n"
                "int via_outer(int a, int b) { OUTER_CHECK2(a, b); return a + b; }\n"
                "int uncalled_wrap(int a, int b) { CHECK2(a, b); return a - b; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_wrap.c").write_text(
                "int via_wrap(int, int); int via_direct(int, int);\n"
                "int via_expr(int, int); int via_outer(int, int);\n"
                "int main(void) {\n"
                "    return (via_wrap(0, 1) == 1 && via_direct(0, 1) == 1\n"
                "            && via_expr(0, 1) == 1 && via_outer(0, 1) == 1) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            b_ext = root / "b-nomcdc-ext"
            self.assertEqual(
                cli_main(
                    [
                        "--manifest", str(manifest),
                        "coverage", "--toolchain", "clang", "--no-mcdc",
                        "--config", "gnu17", "--config", "iso99",
                        "--build-dir", str(b_ext), "--no-html",
                    ]
                ),
                0,
            )
            res_ext = json.loads((b_ext / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            gnu_e = res_ext["configs"]["gnu17"]["totals"]
            iso_e = res_ext["configs"]["iso99"]["totals"]
            # 4 executed two-cond asserts (8/16) + 1 uncalled two-cond assert (0/4) = 8/20 branches!
            self.assertEqual(iso_e["branches"]["covered"], 8, iso_e)
            self.assertEqual(iso_e["branches"]["count"], 20, iso_e)
            self.assertEqual(gnu_e["branches"], iso_e["branches"], f"gnu={gnu_e} vs iso={iso_e}")
            self.assertEqual(gnu_e["regions"], iso_e["regions"], f"gnu={gnu_e} vs iso={iso_e}")

    def test_same_span_decisions_kept_distinct_clang_fold_and_gcc_multiline(self) -> None:
        # 1. Clang: C++17 comma fold expression emits 2 MC/DC decisions with identical span in one function.
        # Covering only arg 1 (2/2) while leaving arg 2 constant (0/2) MUST report 2/4 and fail strict!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "tests").mkdir()
            (root / "include" / "fold.hpp").write_text(
                "#ifndef FOLD_HPP\n#define FOLD_HPP\n"
                "template <typename... Args>\n"
                "int count_in_range(Args... args) noexcept {\n"
                "    int n = 0;\n"
                "    (((args > 0 && args < 10) ? ++n : 0), ...);\n"
                "    return n;\n"
                "}\n#endif\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_fold.cpp").write_text(
                '#include "fold.hpp"\n'
                "int main() {\n"
                "    int a = count_in_range(5, 5);\n"
                "    int b = count_in_range(-1, 5);\n"
                "    int c = count_in_range(20, 5);\n"
                "    return (a == 2 && b == 1 && c == 1) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(same_span_clang LANGUAGES CXX)\n"
                "enable_testing()\n"
                "add_executable(test_fold tests/test_fold.cpp)\n"
                "target_compile_features(test_fold PRIVATE cxx_std_17)\n"
                "target_include_directories(test_fold PRIVATE include)\n"
                "add_test(NAME test_fold COMMAND test_fold)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-fold"\nlanguages = ["c++17"]\n'
                'sources = ["include/**/*.hpp"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 100\nmin_branch = 100\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            b_fail = root / "b-fail"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b_fail), "--no-html"]),
                1,
                "Uncovered second pack element in fold expression must NOT merge with covered first element",
            )
            res_f = json.loads((b_fail / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_f["configs"]["default"]["totals"]["mcdc"]["count"], 4)
            self.assertEqual(res_f["configs"]["default"]["totals"]["mcdc"]["covered"], 2)

            # Now also vary arg 2 so both fold decisions reach 100% (4/4).
            (root / "tests" / "test_fold.cpp").write_text(
                '#include "fold.hpp"\n'
                "int main() {\n"
                "    int a = count_in_range(5, 5);\n"
                "    int b = count_in_range(-1, -1);\n"
                "    int c = count_in_range(20, 20);\n"
                "    return (a == 2 && b == 0 && c == 0) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            b_ok = root / "b-ok"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b_ok), "--no-html"]),
                0,
            )
            res_ok = json.loads((b_ok / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_ok["configs"]["default"]["totals"]["mcdc"]["count"], 4)
            self.assertEqual(res_ok["configs"]["default"]["totals"]["mcdc"]["missed"], 0)

        # 2. GCC: two MC/DC decisions on the exact same line share span (line, 1, line, 1).
        # Covering only the first decision (4/4) while leaving the second at 2/4 MUST report 6/8 and fail strict!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "two.c").write_text(
                "int two_on_line(int a, int b, int c, int d) {\n"
                "    return ((a > 0 && b > 0) ? 1 : 0) + ((c > 0 && d > 0) ? 2 : 0);\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_two.c").write_text(
                "int two_on_line(int, int, int, int);\n"
                "int main(void) {\n"
                "    int r1 = two_on_line(1, 1, 1, 1);\n"
                "    int r2 = two_on_line(0, 1, 1, 1);\n"
                "    int r3 = two_on_line(1, 0, 1, 1);\n"
                "    return (r1 == 3 && r2 == 2 && r3 == 2) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(same_span_gcc LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(two STATIC src/two.c)\n"
                "add_executable(test_two tests/test_two.c)\n"
                "target_link_libraries(test_two PRIVATE two)\n"
                "add_test(NAME test_two COMMAND test_two)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-two-gcc"\nlanguages = ["c99"]\n'
                'sources = ["src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 100\nmin_branch = 0\nmin_mcdc = 100\n',
                encoding="utf-8",
            )
            b_fail = root / "b-gcc-fail"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(b_fail), "--no-html"]),
                1,
                "Second decision on the same line under GCC must NOT merge with first decision",
            )
            res_gf = json.loads((b_fail / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_gf["configs"]["default"]["totals"]["mcdc"]["count"], 8)
            self.assertEqual(res_gf["configs"]["default"]["totals"]["mcdc"]["covered"], 6)

            # Now also vary c and d so both same-line decisions reach 8/8 (100%).
            (root / "tests" / "test_two.c").write_text(
                "int two_on_line(int, int, int, int);\n"
                "int main(void) {\n"
                "    int r1 = two_on_line(1, 1, 1, 1);\n"
                "    int r2 = two_on_line(0, 1, 0, 1);\n"
                "    int r3 = two_on_line(1, 0, 1, 0);\n"
                "    return (r1 == 3 && r2 == 0 && r3 == 0) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            b_ok = root / "b-gcc-ok"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "gcc", "--build-dir", str(b_ok), "--no-html"]),
                0,
            )
            res_gok = json.loads((b_ok / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            self.assertEqual(res_gok["configs"]["default"]["totals"]["mcdc"]["count"], 8)
            self.assertEqual(res_gok["configs"]["default"]["totals"]["mcdc"]["missed"], 0)


class Round8ReReviewRegressionTests(unittest.TestCase):
    """Regression tests for round-8 re-review findings N55-N57."""

    def test_n55_iso_c_assert_shapes_never_filtered_and_match_llvm_cov(self) -> None:
        # All five N55 shapes (tern.c, mix4.c, range.c, probe8c, okm.c) compiled under both
        # ISO C (-std=c99) and GNU C (-std=gnu17), with MC/DC on and with --no-mcdc:
        # 1) ISO C must NEVER drop any real item (exact match to llvm-cov summary.json).
        # 2) GNU C must match ISO C 1-for-1 on regions, lines, branches, and MC/DC (N56).
        # 3) Offline --from-dir must reproduce the exact same numbers from metadata.json!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "shapes.h").write_text(
                "#ifndef SHAPES_H\n#define SHAPES_H\n"
                "#include <assert.h>\n"
                "#define CHECK_RANGE(x) do { assert((x) >= 0); assert((x) < 10); } while (0)\n"
                "#define CHECK_BOTH(a, b, c, d) do { assert((a) > 0 || (b) > 0); assert((c) > 0 || (d) > 0); } while (0)\n"
                "#define OK2(a, b) ((a) > 0 || (b) > 0)\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "shapes.c").write_text(
                '#include "shapes.h"\n'
                "int tern_called(int p, int a, int b) { assert(p ? a : b); return a; }\n"
                "int tern_uncalled(int p, int a, int b) { assert(p ? a : b); return b; }\n"
                "int mix4_called(int p, int q, int r, int s) { assert((p > 0 || q > 0) && (r > 0 || s > 0)); return p; }\n"
                "int range_called(int x) { CHECK_RANGE(x); return x; }\n"
                "int range_uncalled(int x) { CHECK_RANGE(x); return x; }\n"
                "int both_called(int a, int b, int c, int d) { CHECK_BOTH(a, b, c, d); return a; }\n"
                "int both_uncalled(int a, int b, int c, int d) { CHECK_BOTH(a, b, c, d); return a; }\n"
                "int okm_called(int a, int b) { assert(OK2(a, b)); return a; }\n"
                "int okm_uncalled(int a, int b) { assert(OK2(a, b)); return a; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_shapes.c").write_text(
                "int tern_called(int, int, int); int mix4_called(int, int, int, int);\n"
                "int range_called(int); int both_called(int, int, int, int); int okm_called(int, int);\n"
                "int main(void) {\n"
                "    tern_called(0, 0, 1);\n"
                "    mix4_called(1, 0, 1, 0);\n"
                "    range_called(5);\n"
                "    both_called(0, 1, 0, 1);\n"
                "    okm_called(0, 1);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n55_shapes LANGUAGES C)\n"
                "enable_testing()\n"
                "option(USE_ISO_C99 \"ISO C99\" OFF)\n"
                "add_library(shapes STATIC src/shapes.c)\n"
                "target_include_directories(shapes PUBLIC include)\n"
                "if(USE_ISO_C99)\n"
                "  target_compile_options(shapes PRIVATE -std=c99)\n"
                "else()\n"
                "  target_compile_options(shapes PRIVATE -std=gnu17)\n"
                "endif()\n"
                "add_executable(test_shapes tests/test_shapes.c)\n"
                "target_link_libraries(test_shapes PRIVATE shapes)\n"
                "add_test(NAME test_shapes COMMAND test_shapes)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-n55"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n'
                '[[coverage.configs]]\nname = "gnu17"\ncmake_args = ["-DUSE_ISO_C99=OFF"]\n'
                '[[coverage.configs]]\nname = "iso99"\ncmake_args = ["-DUSE_ISO_C99=ON"]\n',
                encoding="utf-8",
            )

            for extra_flags, bname in (([], "b-mcdc"), (["--no-mcdc"], "b-nomcdc")):
                bdir = root / bname
                self.assertEqual(
                    cli_main(
                        [
                            "--manifest", str(manifest),
                            "coverage", "--toolchain", "clang", *extra_flags,
                            "--config", "gnu17", "--config", "iso99",
                            "--build-dir", str(bdir), "--no-html",
                        ]
                    ),
                    0,
                )
                res = json.loads((bdir / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                gnu_t = res["configs"]["gnu17"]["totals"]
                iso_t = res["configs"]["iso99"]["totals"]

                # Check ISO C matches llvm-cov's own summary.json on regions, lines, branches, and MC/DC!
                iso_summary = json.loads((bdir / "iso99" / "coverage" / "summary.json").read_text(encoding="utf-8"))
                llvm_tot = iso_summary["data"][0]["totals"]
                for metric in ("regions", "lines", "branches"):
                    self.assertEqual(iso_t[metric]["count"], llvm_tot[metric]["count"], f"{bname} iso {metric}: {iso_t} vs {llvm_tot}")
                    self.assertEqual(iso_t[metric]["covered"], llvm_tot[metric]["covered"], f"{bname} iso {metric}: {iso_t} vs {llvm_tot}")
                if not extra_flags:
                    self.assertEqual(iso_t["mcdc"]["count"], llvm_tot["mcdc"]["count"], f"{bname} iso mcdc")
                    self.assertEqual(iso_t["mcdc"]["covered"], llvm_tot["mcdc"]["covered"], f"{bname} iso mcdc")

                # GNU C must match ISO C 1-for-1 across every metric!
                self.assertEqual(gnu_t["regions"], iso_t["regions"], f"{bname} gnu={gnu_t} vs iso={iso_t}")
                self.assertEqual(gnu_t["lines"], iso_t["lines"], f"{bname} gnu={gnu_t} vs iso={iso_t}")
                self.assertEqual(gnu_t["branches"], iso_t["branches"], f"{bname} gnu={gnu_t} vs iso={iso_t}")
                self.assertEqual(gnu_t["mcdc"], iso_t["mcdc"], f"{bname} gnu={gnu_t} vs iso={iso_t}")

                # Verify offline --from-dir (copied without compile_commands.json!) reproduces exact same results!
                offline_cov = root / f"offline-{bname}"
                shutil.copytree(bdir / "gnu17" / "coverage", offline_cov)
                self.assertEqual(
                    cli_main(
                        [
                            "--manifest", str(manifest),
                            "coverage", "--config", "gnu17",
                            "--from-dir", str(offline_cov),
                        ]
                    ),
                    0,
                )
                off_res = json.loads((offline_cov / "coverage_result.json").read_text(encoding="utf-8"))
                self.assertEqual(off_res["configs"]["gnu17"]["totals"], gnu_t, f"offline {bname}")

    def test_n56_gnu_c_external_wrapper_mixed_wrappers_and_dual_target_ccdb(self) -> None:
        # Tests N56 edge cases:
        # 1) Vendored wrapper macro OUTSIDE [project].sources (`vendor/ext.h`), called & uncalled.
        # 2) Mixed multi-assert wrappers in BOTH orders (`CHECK_MIX` & `CHECK_MIX_REV`) + ternary in MC/DC.
        # 3) Dual-target CMakeLists (like trical): static lib builds src/dual.c with -std=c99 while
        #    the executed test binary compiles src/dual.c with default gnu17.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "vendor").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "vendor" / "ext.h").write_text(
                "#ifndef EXT_H\n#define EXT_H\n#include <assert.h>\n"
                "#define EXT_CHECK(a, b) assert((a) > 0 || (b) > 0)\n#endif\n",
                encoding="utf-8",
            )
            (root / "include" / "mixwrap.h").write_text(
                "#ifndef MIXWRAP_H\n#define MIXWRAP_H\n#include <assert.h>\n"
                "#define CHECK_MIX(x, a, b) do { assert((x) >= 0); assert((a) > 0 || (b) > 0); } while (0)\n"
                "#define CHECK_MIX_REV(a, b, x) do { assert((a) > 0 || (b) > 0); assert((x) >= 0); } while (0)\n"
                "#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "ext_mix.c").write_text(
                '#include "ext.h"\n#include "mixwrap.h"\n'
                "int f_ext_called(int a, int b) { EXT_CHECK(a, b); return a; }\n"
                "int f_ext_uncalled(int a, int b) { EXT_CHECK(a, b); return b; }\n"
                "int f_mix(int x, int a, int b) { CHECK_MIX(x, a, b); return x; }\n"
                "int f_mix_rev(int a, int b, int x) { CHECK_MIX_REV(a, b, x); return x; }\n"
                "int f_tern_mcdc(int p, int a, int b, int c) { assert((p ? a : b) && c); return a; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_em.c").write_text(
                "int f_ext_called(int, int); int f_mix(int, int, int);\n"
                "int f_mix_rev(int, int, int); int f_tern_mcdc(int, int, int, int);\n"
                "int main(void) {\n"
                "    f_ext_called(0, 1);\n"
                "    f_mix(5, 0, 1);\n"
                "    f_mix_rev(0, 1, 5);\n"
                "    f_tern_mcdc(1, 1, 0, 1);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n56_ext_mix LANGUAGES C)\n"
                "enable_testing()\n"
                "option(USE_ISO_C99 \"ISO C99\" OFF)\n"
                "add_library(em STATIC src/ext_mix.c)\n"
                "target_include_directories(em PUBLIC include vendor)\n"
                "if(USE_ISO_C99)\n"
                "  target_compile_options(em PRIVATE -std=c99)\n"
                "else()\n"
                "  target_compile_options(em PRIVATE -std=gnu17)\n"
                "endif()\n"
                "add_executable(test_em tests/test_em.c)\n"
                "target_link_libraries(test_em PRIVATE em)\n"
                "add_test(NAME test_em COMMAND test_em)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-n56"\nlanguages = ["c99"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n'
                '[[coverage.configs]]\nname = "gnu17"\ncmake_args = ["-DUSE_ISO_C99=OFF"]\n'
                '[[coverage.configs]]\nname = "iso99"\ncmake_args = ["-DUSE_ISO_C99=ON"]\n',
                encoding="utf-8",
            )
            for extra_flags, bname in (([], "b-mcdc"), (["--no-mcdc"], "b-nomcdc")):
                bdir = root / bname
                self.assertEqual(
                    cli_main(
                        [
                            "--manifest", str(manifest),
                            "coverage", "--toolchain", "clang", *extra_flags,
                            "--config", "gnu17", "--config", "iso99",
                            "--build-dir", str(bdir), "--no-html",
                        ]
                    ),
                    0,
                )
                res = json.loads((bdir / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                gnu_t = res["configs"]["gnu17"]["totals"]
                iso_t = res["configs"]["iso99"]["totals"]
                self.assertEqual(gnu_t["regions"], iso_t["regions"], f"{bname} gnu={gnu_t} vs iso={iso_t}")
                self.assertEqual(gnu_t["branches"], iso_t["branches"], f"{bname} gnu={gnu_t} vs iso={iso_t}")
                self.assertEqual(gnu_t["mcdc"], iso_t["mcdc"], f"{bname} gnu={gnu_t} vs iso={iso_t}")

        # Dual-target CMakeLists (trical pattern): library uses -std=c99, unittest compiles same .c with default gnu17.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "dual.c").write_text(
                "#include <assert.h>\n"
                "int dual_fn(int a, int b) { assert(a > 0 && b > 0); return a + b; }\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_dual.c").write_text(
                "int dual_fn(int, int); int main(void) { return dual_fn(1, 2) == 3 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n56_dual LANGUAGES C)\n"
                "enable_testing()\n"
                "add_library(duallib STATIC src/dual.c)\n"
                "target_compile_options(duallib PRIVATE -std=c99)\n"
                "add_executable(unittest src/dual.c tests/test_dual.c)\n"
                "add_test(NAME unittest COMMAND unittest)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-n56-dual"\nlanguages = ["c99"]\n'
                'sources = ["src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n',
                encoding="utf-8",
            )
            b_dual = root / "b-dual"
            self.assertEqual(
                cli_main(["--manifest", str(manifest), "coverage", "--toolchain", "clang", "--build-dir", str(b_dual), "--no-html"]),
                0,
            )
            meta = json.loads((b_dual / "coverage" / "metadata.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["c_tu_mode"].get("src/dual.c"), "gnu", meta)
            res = json.loads((b_dual / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
            totals = res["configs"]["default"]["totals"]
            # Filtered to exact single-evaluation ISO C counts: 2/4 branches, 0/2 MC/DC, 7/12 regions!
            self.assertEqual(totals["branches"]["count"], 4, totals)
            self.assertEqual(totals["branches"]["covered"], 2, totals)
            self.assertEqual(totals["mcdc"]["count"], 2, totals)

    def test_n57_shared_c_and_cpp_header_assert_merges_branches_by_kind(self) -> None:
        # Reproduces probe8b (N57): static inline header function with `assert(a > 0 || b > 0)`
        # called from C with (0, 1) and from C++ with (1, 0). C++'s extra `static_cast<bool>` kind-4
        # branch must NOT misalign against C's kind-6 MC/DC condition branches when merged:
        # both MC/DC on and --no-mcdc must report 4/6 branches (NOT 3/6!).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()

            (root / "include" / "shared_assert.h").write_text(
                "#ifndef SHARED_ASSERT_H\n#define SHARED_ASSERT_H\n"
                "#include <assert.h>\n"
                "static inline int chk_or(int a, int b) {\n"
                "    assert(a > 0 || b > 0);\n"
                "    return a + b;\n"
                "}\n#endif\n",
                encoding="utf-8",
            )
            (root / "src" / "use_c.c").write_text(
                '#include "shared_assert.h"\n'
                "int call_from_c(int a, int b) { return chk_or(a, b); }\n",
                encoding="utf-8",
            )
            (root / "tests" / "use_cpp.cpp").write_text(
                '#include "shared_assert.h"\n'
                'extern "C" int call_from_c(int, int);\n'
                "int main() {\n"
                "    int r1 = call_from_c(0, 1);\n"
                "    int r2 = chk_or(1, 0);\n"
                "    return (r1 == 1 && r2 == 1) ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.18)\n"
                "project(n57_probe8b LANGUAGES C CXX)\n"
                "enable_testing()\n"
                "option(USE_ISO_C99 \"ISO C99\" OFF)\n"
                "add_library(clib STATIC src/use_c.c)\n"
                "target_include_directories(clib PUBLIC include)\n"
                "if(USE_ISO_C99)\n"
                "  target_compile_options(clib PRIVATE -std=c99)\n"
                "else()\n"
                "  target_compile_options(clib PRIVATE -std=gnu17)\n"
                "endif()\n"
                "add_executable(test_p8b tests/use_cpp.cpp)\n"
                "target_compile_features(test_p8b PRIVATE cxx_std_17)\n"
                "target_link_libraries(test_p8b PRIVATE clib)\n"
                "add_test(NAME test_p8b COMMAND test_p8b)\n",
                encoding="utf-8",
            )
            manifest = root / ".sfwa-qa.toml"
            manifest.write_text(
                'schema_version = 1\n[project]\nname = "sfwa/demo-n57"\nlanguages = ["c99", "c++17"]\n'
                'sources = ["include/**/*.h", "src/**/*.c"]\n'
                '[coverage]\nmode = "strict"\nrunner = "ctest"\n'
                'min_region = 0\nmin_line = 0\nmin_branch = 0\nmin_mcdc = 0\n'
                '[[coverage.configs]]\nname = "gnu17"\ncmake_args = ["-DUSE_ISO_C99=OFF"]\n'
                '[[coverage.configs]]\nname = "iso99"\ncmake_args = ["-DUSE_ISO_C99=ON"]\n',
                encoding="utf-8",
            )
            for extra_flags, bname in (([], "b-mcdc"), (["--no-mcdc"], "b-nomcdc")):
                bdir = root / bname
                self.assertEqual(
                    cli_main(
                        [
                            "--manifest", str(manifest),
                            "coverage", "--toolchain", "clang", *extra_flags,
                            "--config", "gnu17", "--config", "iso99",
                            "--build-dir", str(bdir), "--no-html",
                        ]
                    ),
                    0,
                )
                res = json.loads((bdir / "gnu17" / "coverage" / "coverage_result.json").read_text(encoding="utf-8"))
                for cfg in ("gnu17", "iso99"):
                    br = res["configs"][cfg]["totals"]["branches"]
                    self.assertEqual(br["count"], 6, f"{bname}/{cfg}: {br}")
                    self.assertEqual(br["covered"], 4, f"{bname}/{cfg}: {br}")


if __name__ == "__main__":
    unittest.main()
