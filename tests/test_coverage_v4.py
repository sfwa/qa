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
from sfwa_qa.coverage import _check_instrumentation, check_against_baseline
from sfwa_qa.evidence import evaluate, file_digest, git_head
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
    def test_replay_checks_undeclared_compilation_inputs_without_build_tree(self):
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        (Path(external.name) / "external.h").write_text("#define OUTSIDE 1\n")
        build = self.out.parent
        self.project(["owned.h"], files="driver/main.c", cmake=f"""
            file(WRITE "{build}/generated.h" "#define GENERATED 1")
            target_include_directories(example PRIVATE "{self.root}" "{build}" "{external.name}")
            add_library(unused STATIC EXCLUDE_FROM_ALL unused.c)
        """)
        (self.root / "unused.c").write_text("int unused(void){return 1;}\n")
        owned = self.root / "owned.h"
        owned.write_text("static inline int inc(int n){return n+1;}\n")
        driver = self.root / "driver/main.c"
        options = driver.parent / "support/options.h"
        options.parent.mkdir(parents=True)
        nested = options.parent / "nested value.inc"
        nested.write_text("#define INPUT 1\n")
        options.write_text('#include "nested value.inc"\n')
        driver.write_text('#include "owned.h"\n#include "support/options.h"\n#include "generated.h"\n'
                          '#include "external.h"\n#include <stdint.h>\n'
                          'int main(void){return inc(INPUT)-GENERATED-OUTSIDE;}\n')
        self.assertEqual(self.build(), 0)
        meta = json.loads((self.out / "metadata.json").read_text())
        self.assertEqual(meta["compilation_inputs"], {
            p.relative_to(self.root).as_posix(): file_digest(p) for p in (owned, driver, options, nested)
        })
        for name in ("generated.h", "CMakeCache.txt"):
            self.assertEqual(meta["build_inputs"][name], file_digest(build / name))
        ccdb = build / "compile_commands.json"
        self.assertEqual(meta["compile_commands_sha256"], file_digest(ccdb))
        self.assertEqual(list(map(int, meta["built_commands"])), [
            i for i, cmd in enumerate(json.loads(ccdb.read_text())) if Path(cmd["file"]).name == "main.c"
        ])
        self.assertNotIn("driver/main.c", meta["evidence"]["inputs"])
        portable = self.root / "portable"
        shutil.copytree(self.out, portable)
        build.rename(self.root / "parked-build")
        external.cleanup()
        with patch.dict(os.environ, {"PATH": ""}):
            self.assertEqual(self.coverage("--from-dir", str(portable)), 0)
            for path in (driver, options, nested):
                with self.subTest(changed=path):
                    original = path.read_bytes()
                    path.write_bytes(original + b"/* changed */\n")
                    self.assertEqual(self.coverage("--from-dir", str(portable)), 1)
                    path.write_bytes(original)
            nested.rename(nested.with_suffix(".old"))
            self.assertEqual(self.coverage("--from-dir", str(portable)), 1)

    @unittest.skipUnless(shutil.which("gcc-14"), "needs gcc-14")
    def test_make_and_consumed_depfiles_capture_both_variants_without_writing_outputs(self):
        self.project(["app.c"])
        (self.root / "app.c").write_text(
            '#if MODE\n#include "a.h"\n#else\n#include "b.h"\n#endif\nint f(void){return V;}\n'
        )
        for i, header in enumerate(("a.h", "b.h")):
            (self.root / header).write_text(f"#define V {i}\n")
        build = self.out.parent
        build.mkdir()
        entries = []
        for mode in (0, 1):
            args = ["gcc-14", "--coverage", "-fcondition-coverage", "-fkeep-inline-functions",
                    "-fkeep-static-functions", f"-DMODE={mode}", "-MD", "-MP", f"-MFobj{mode}.d",
                    "-c", "../app.c", f"-oobj{mode}.o"]
            subprocess.run(args, cwd=build, check=True)
            entries.append({"directory": str(build), "file": "../app.c", "arguments": args})
        (build / "obj1.d").rename(build / "consumed.d")
        (build / "compile_commands.json").write_text(json.dumps(entries))

        def outputs():
            return {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in build.iterdir()}

        original = outputs()
        compilation = _check_instrumentation(build, load_manifest(self.manifest), "gcc", True)
        self.assertEqual(set(compilation.project_inputs), {"app.c", "a.h", "b.h"})
        self.assertEqual(list(compilation.built_commands), [0, 1])
        self.assertEqual(outputs(), original)

    def test_rejects_exports_without_any_built_commands(self):
        self.project(["app.c"])
        (self.root / "app.c").write_text("int main(void){return 0;}\n")
        build = self.out.parent
        build.mkdir()
        entry = {"file": "../app.c", "directory": str(build), "command": "cc -c ../app.c -oapp.o"}
        (build / "compile_commands.json").write_text(json.dumps([entry]))
        with self.assertRaisesRegex(RuntimeError, r"No built C/C\+\+ commands"):
            _check_instrumentation(build, load_manifest(self.manifest), "gcc", True)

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
    def test_uninstrumented_vendor_and_fetched_dependencies_are_out_of_scope(self):
        self.project(["app.c", "api.h", "vendor/*.c"], cmake="""
            set(fetched "${CMAKE_BINARY_DIR}/_deps/helper-src")
            file(MAKE_DIRECTORY "${fetched}")
            file(WRITE "${fetched}/helper.c" "int helper(void){return 0;}")
            add_library(vendor STATIC vendor/lib.c "${fetched}/helper.c")
            if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
                target_compile_options(vendor PRIVATE -fno-condition-coverage)
            else()
                target_compile_options(vendor PRIVATE -fno-coverage-mcdc)
            endif()
            target_link_libraries(example PRIVATE vendor)
        """)
        self.manifest.write_text(self.manifest.read_text().replace(
            "[coverage]", 'exclude=["vendor/**"]\n[coverage]'))
        (self.root / "vendor").mkdir()
        (self.root / "api.h").write_text("int lib(void); int helper(void);\n")
        (self.root / "vendor/lib.c").write_text('#include "../api.h"\nint lib(void){return helper();}\n')
        (self.root / "app.c").write_text('#include "api.h"\nint main(void){return lib();}\n')
        for tc in ("clang", "gcc"):
            with self.subTest(toolchain=tc):
                self.assertEqual(self.build(tc), 0)
                self.assertGreater(self.totals()["lines"]["covered"], 0)
                report = json.loads(self.result.read_text())["configs"]["default"]
                self.assertEqual([file["file"] for file in report["files"]], ["app.c"])

    @unittest.skipUnless(shutil.which("clang-20"), "needs clang-20")
    def test_missing_instrumentation_still_fails_for_direct_and_included_code(self):
        self.project(["app.c", "lib.c", "inline.h"])
        (self.root / "inline.h").write_text("static inline int inc(int n){return n+1;}\n")
        (self.root / "forward.h").write_text('#include "inline.h"\n')
        (self.root / "lib.c").write_text("int lib(void){return 0;}\n")
        (self.root / "app.c").write_text("int main(void){return 0;}\n")
        (self.root / "consumer.c").write_text('#include "forward.h"\n')
        (self.root / "unity.c").write_text('#include "lib.c"\n')
        manifest = load_manifest(self.manifest)
        build = self.out.parent
        build.mkdir()
        for filename in ("app.c", "consumer.c", "unity.c"):
            with self.subTest(source=filename):
                args = ["clang-20", "-fprofile-instr-generate", "-fcoverage-mapping",
                        "-fcoverage-mcdc", "-fno-coverage-mcdc", "-c", f"../{filename}", "-o", f"{filename}.o"]
                # Exercise both retained Make depfiles and the fallback for consumed depfiles.
                if filename == "consumer.c":
                    args.extend(["-MD", "-MP"])
                entry = {"file": f"../{filename}", "directory": str(build), "arguments": args}
                (build / "compile_commands.json").write_text(json.dumps([entry]))
                subprocess.run(args, cwd=build, check=True)
                with self.assertRaisesRegex(RuntimeError, "coverage compile option '-fcoverage-mcdc'"):
                    _check_instrumentation(build, manifest, "clang", True)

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
