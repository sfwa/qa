"""End-to-end regressions for counting rules v3 and offline provenance."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sfwa_qa.cli import main
from sfwa_qa.coverage import check_against_baseline
from sfwa_qa.evidence import evaluate, git_head
from sfwa_qa.manifest import load_manifest


class CoverageV4Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / ".sfwa-qa.toml"
        self.out = self.root / "build" / "coverage"
        self.result = self.out / "coverage_result.json"

    def project(self, sources, *, extra="", cmake="", cpp=False, files="app.c"):
        language, standard = ("CXX", "c++17") if cpp else ("C", "c99")
        self.manifest.write_text(
            'schema_version=1\n[project]\nname="demo"\n'
            f'languages=["{standard}"]\nsources={json.dumps(sources)}\n[coverage]\n{extra}\n',
            encoding="utf-8",
        )
        (self.root / "CMakeLists.txt").write_text(
            f"cmake_minimum_required(VERSION 3.18)\nproject(demo LANGUAGES {language})\n"
            f"enable_testing()\nadd_executable(example {files})\n{cmake}\n"
            "add_test(NAME run COMMAND example)\n", encoding="utf-8"
        )

    def coverage(self, *args):
        return main(["--manifest", str(self.manifest), "coverage", "--no-html", *args])

    def build(self, toolchain="gcc", *args):
        return self.coverage("--build-dir", str(self.out.parent), "--toolchain", toolchain, *args)

    def replay(self, *args):
        return self.coverage("--from-dir", str(self.out), *args)

    def totals(self):
        return json.loads(self.result.read_text())["configs"]["default"]["totals"]

    def test_rejects_unknown_and_duplicate_subset_and_missing_baseline_config(self):
        self.project(["app.c"])
        for other in ("typo", "default"):
            self.assertEqual(self.coverage("--config", "default", "--config", other), 1)
        baseline = self.root / "base.json"
        baseline.write_text(json.dumps({"counting_rules_version": 3, "primary_config": "default",
                                        "configs": {"default": {"totals": {}}}}))
        self.assertFalse(check_against_baseline({"configs": {"new": {"totals": {}}}}, baseline,
                                                single_config_mode=True))

    def test_raw_import_cannot_create_or_replace_live_evidence(self):
        self.project(["app.c"])
        self.out.mkdir(parents=True)
        (self.out / "coverage.json").write_text('{"data":[{"files":[],"totals":{}}]}')
        self.assertEqual(self.replay(), 1)
        self.assertFalse(self.result.exists())
        self.result.write_text("prior report")
        (self.out / "metadata.json").write_text("invalid")
        self.assertEqual(self.replay(), 1)
        self.assertEqual(self.result.read_text(), "prior report")

    @unittest.skipUnless(shutil.which("gcc-14") and shutil.which("git"), "needs gcc-14 and git")
    def test_bound_offline_replay_preserves_original_report_and_detects_stale_inputs(self):
        self.project(["app.c"], extra='[[coverage.configs]]\nname="one"\n[[coverage.configs]]\nname="two"')
        src = self.root / "app.c"
        src.write_text("int main(void) {return 0;}\n")

        def git(*args):
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                           cwd=self.root, check=True)

        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "A")
        with patch.dict(os.environ, {"SFWA_QA_PLATFORM": "test-platform"}):
            self.assertEqual(self.build("gcc", "--config", "one"), 0)
        original = self.result.read_bytes()
        doc = json.loads(original)
        meta_path = self.out / "metadata.json"
        meta = json.loads(meta_path.read_text())
        self.assertEqual(meta["evidence"]["platform"], "test-platform")
        self.assertEqual(doc["export_sha256"]["one"], meta["evidence"]["sha256"])
        self.assertTrue(evaluate("coverage", doc, head=git_head(self.root),
                                 manifest=load_manifest(self.manifest), strict=True).passed)
        with patch.dict(os.environ, {"PATH": ""}):
            self.assertEqual(self.replay("--config", "one"), 0)
        self.assertEqual(self.replay("--config", "two"), 1)
        self.assertEqual(self.replay("--config", "one", "--config", "two"), 1)
        self.assertEqual(self.replay("--toolchain", "clang"), 1)
        meta_path.write_text(json.dumps(dict(meta, config="two")))
        self.assertEqual(self.replay("--config", "two"), 1)
        meta_path.write_text(json.dumps(meta))
        raw = self.out / "coverage.json"
        data = raw.read_bytes()
        raw.write_bytes(data + b" ")
        self.assertEqual(self.replay(), 1)
        raw.write_bytes(data)
        src.write_text("int main(void){return 1;}\n")
        with patch.dict(os.environ, {"PATH": ""}):
            self.assertEqual(self.replay(), 1)
        git("commit", "-qam", "B")
        self.assertEqual(self.replay(), 1)
        self.assertEqual(self.result.read_bytes(), original)

    @unittest.skipUnless(shutil.which("gcc-14"), "needs gcc-14")
    def test_differing_macro_variants_are_counted_separately_in_either_order(self):
        self.project(["shared.h"], files="a.c b.c")
        (self.root / "shared.h").write_text("static inline int f(int a,int b,int c){return P(a,b,c);}\n")
        simple = '#define P(a,b,c) ((a)&&(b))\n#include "shared.h"\nint ext(void);\n' \
                 'int main(void){f(1,1,0);f(1,0,0);f(0,1,0);return ext();}\n'
        extended = '#define P(a,b,c) (((a)&&(b))||(c))\n#include "shared.h"\n' \
                   'int ext(void){f(1,1,0);f(1,0,1);f(0,1,1);f(0,0,0);return 0;}\n'
        for first, second in ((simple, extended), (extended, simple)):
            (self.root / "a.c").write_text(first)
            (self.root / "b.c").write_text(second)
            self.assertEqual(self.build(), 1)
            mcdc = self.totals()["mcdc"]
            self.assertEqual((mcdc["covered"], mcdc["count"]), (9, 10))
        (self.root / "a.c").write_text(extended.replace("return 0", "f(1,0,0);return 0"))
        self.assertEqual(self.build(), 0)
        self.assertEqual(self.totals()["mcdc"]["covered"], 10)

    @unittest.skipUnless(shutil.which("gcc-14"), "needs gcc-14")
    def test_gcc_unused_inline_and_compile_time_only_non_template_constexpr(self):
        for cpp in (False, True):
            with self.subTest(cpp=cpp):
                app, header = ("app.cpp", "ce.hpp") if cpp else ("app.c", "ce.h")
                self.project([header], cpp=cpp, files=app)
                decl = "constexpr" if cpp else "static inline"
                (self.root / header).write_text(
                    f"{decl} int dbl(int x){{return x+x;}}\nstatic inline int inc(int x){{return x+1;}}\n"
                )
                prelude = f'#include "{header}"\n' + ("static_assert(dbl(2)==4);\n" if cpp else "")
                src = self.root / app
                src.write_text(prelude + "int main(){return inc(1)-2;}\n")
                self.assertEqual(self.build(), 1)
                self.assertEqual(self.totals()["functions"]["missed"], 1)
                src.write_text(prelude + "int main(){volatile int a=1; return inc(1)-dbl(a);}\n")
                self.assertEqual(self.build(), 0)
                self.assertEqual(self.totals()["functions"]["covered"], 2)

    @unittest.skipUnless(shutil.which("gcc-14"), "needs gcc-14")
    def test_gcc_refused_instrumentation_fails_even_with_another_covered_decision(self):
        self.project(["app.c"])
        src = self.root / "app.c"
        src.write_text("int main(void){return 0;}\n")
        self.assertEqual(self.build(), 0)
        self.assertTrue(self.result.exists())
        terms = "&&".join(f"a[{i}]" for i in range(64))
        src.write_text(f"int f(int *a){{return ({terms})||a[64];}}\n"
                       "int g(int a,int b){return a&&b;}\n"
                       "int main(void){int a[65];for(int i=0;i<65;i++)a[i]=1; f(a);"
                       "g(1,1);g(1,0);g(0,1);for(int i=0;i<64;i++){a[i]=0;a[64]=i%2;f(a);a[i]=1;}return 0;}\n")
        self.assertEqual(self.build(), 1)
        self.assertFalse(self.result.exists())

    @unittest.skipUnless(shutil.which("clang-20"), "needs clang-20")
    def test_clang_skipped_instrumentation_cannot_pass_on_rebuild(self):
        self.project(["app.c"], cmake="target_compile_options(example PRIVATE -Xclang -fmcdc-max-conditions=1)")
        (self.root / "app.c").write_text(
            "int g(int x,int y){return x&&y;} int main(void){g(1,0);g(0,1);g(1,1);return 0;}\n"
        )
        for _ in range(2):
            self.assertEqual(self.build("clang"), 1)
            self.assertFalse(self.result.exists())

    @unittest.skipUnless(shutil.which("clang-20") and shutil.which("gcc-14"), "needs clang-20 and gcc-14")
    def test_defines_are_effective_and_recorded(self):
        self.project(["app.c"], extra='defines=["NDEBUG","LIMIT=3"]')
        (self.root / "app.c").write_text(
            "#if !defined(NDEBUG) || LIMIT != 3\n#error definitions missing\n#endif\nint main(){return 0;}\n"
        )
        for tc in ("gcc", "clang"):
            self.assertEqual(self.build(tc), 0)
            doc = json.loads(self.result.read_text())
            self.assertEqual(doc["counting_rules_version"], 3)
            self.assertEqual(doc["configs"]["default"]["defines"], ["NDEBUG", "LIMIT=3"])

    @unittest.skipUnless(shutil.which("clang-20"), "needs clang-20")
    def test_cmake_renamed_executable_resolves_linked_or_included_dialect(self):
        self.project(["lib.c"], cmake="""
            add_library(iso STATIC lib.c)
            target_compile_options(iso PRIVATE -std=c99)
            add_library(other STATIC lib.c)
            target_compile_options(other PRIVATE -std=gnu17)
            set_target_properties(example PROPERTIES OUTPUT_NAME renamed)
            target_link_libraries(example PRIVATE iso)
        """)
        (self.root / "lib.c").write_text("int f(void){return 0;}\n")
        (self.root / "app.c").write_text("int f(void); int main(void){return f();}\n")
        self.assertEqual(self.build("clang"), 0)
        self.assertEqual(json.loads((self.out / "metadata.json").read_text())["c_tu_mode"]["lib.c"], "iso")
        self.project(["lib.c"], cmake="""
            add_library(iso STATIC lib.c)
            target_compile_options(iso PRIVATE -std=c99)
            set_target_properties(example PROPERTIES OUTPUT_NAME renamed)
        """)
        (self.root / "app.c").write_text('#include "lib.c"\nint main(void){return f();}\n')
        self.assertEqual(self.build("clang"), 0)
        self.assertEqual(json.loads((self.out / "metadata.json").read_text())["c_tu_mode"]["lib.c"], "gnu")

    @unittest.skipUnless(shutil.which("clang-20"), "needs clang-20")
    def test_unpaired_assert_warning_is_preserved(self):
        self.project(["app.c"], extra="min_region=0\nmin_line=0\nmin_mcdc=0\nmin_branch=0")
        (self.root / "app.c").write_text(
            "#include <assert.h>\nint g(int v){return v+1;}\n"
            "void test(int a,int b){assert(g(a>0 && b>0));}\nint main(void){test(1,1);return 0;}\n"
        )
        self.assertEqual(self.build("clang"), 0)
        warnings = json.loads(self.result.read_text())["warnings"]["default"]
        self.assertIn("app.c:3:", warnings[0])
        self.assertIn(warnings[0], (self.out / "report.txt").read_text())
        self.assertEqual(warnings, json.loads((self.out / "summary.json").read_text())["sfwa_warnings"])
