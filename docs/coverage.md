# Coverage in sfwa-qa 0.4

Version 0.4 uses **counting rules 3** (`per-instantiation-v3`). A previous 100% result can change when GCC now emits an unused function or two macro variants produce different decisions. Regenerate the baseline from source and review the changed counts before accepting them.

## Upgrade an existing project

1. Keep the existing manifest schema at `schema_version = 1`. Run `sfwa-qa validate` and correct unknown keys. Review any existing `coverage.defines` because 0.4 applies those definitions to the build.
2. Run every configuration with the same compiler family used in CI. The first command below checks the configured thresholds and completeness without comparing incompatible baselines. The second refreshes the configured JSON and Markdown snapshots. Run both from the project root.

   ```sh
   sfwa-qa coverage --no-html --no-check-baseline
   sfwa-qa coverage --no-html --write-baseline --write-baseline-md
   git diff -- docs/coverage_baseline.json docs/coverage_baseline.md
   ```

3. Inspect new misses, changed denominators, unmapped sources and warnings. In `ratchet` mode, `--no-check-baseline` also turns off the regression check. Review every difference against the previous snapshot before adopting the replacement. A refresh records `baseline_ok` as `null` because it skips comparison against the file being replaced.
4. Commit the reviewed manifest and baseline. Rerun `sfwa-qa coverage --no-html` from a clean checkout to verify the new baseline and produce release evidence. Rebuild every required platform and configuration in CI.

A failed gate leaves the prior JSON baseline intact. Markdown can still be generated for diagnosis. An explicit `--check-baseline PATH` compares the supplied file before any successful JSON update. Use a separate baseline path for each compiler family.

## Configure the build

This example assumes a CMake project with CTest tests and a project option named `USE_FAST_PATH`.

```toml
schema_version = 1

[project]
name = "example/math"
languages = ["c99", "c++17"]
sources = ["src/**/*.c", "src/**/*.cpp", "include/**/*.h", "include/**/*.hpp"]

[coverage]
runner = "ctest"
toolchain = "clang"
mode = "strict"
mcdc = true
defines = ["MAX_CHANNELS=4"]
parallel_jobs = 2
require_all_sources_mapped = true
check_uninstantiated_templates = true

[[coverage.configs]]
name = "default"
cmake_args = ["-DUSE_FAST_PATH=OFF"]

[[coverage.configs]]
name = "fast"
cmake_args = ["-DUSE_FAST_PATH=ON"]
```

`defines` accepts unique macro names in the form `NAME` or `NAME=value`, without a `-D` prefix, whitespace or semicolons. Definitions apply to C and C++ across the coverage configurations. Use `cmake_args` for CMake cache variables. The coverage runner inspects `compile_commands.json` for missing or overridden coverage flags and definitions on built translation units. Choose a CMake generator that exports the compilation database, such as Ninja or Unix Makefiles.

| Runner | Project setup | Execution |
| --- | --- | --- |
| `ctest` | Register tests with CTest | Builds selected targets and runs CTest with `--no-tests=error`. Use `ctest_regex` to select tests and `objects` to supply executable globs when Clang discovery cannot unwrap a test command. |
| `executable_target` | Set `target` to an executable target | Builds and runs the named executable. |
| `cmake_target` | Set `target` to a custom target | The target runs the tests. A Clang target supplies its own instrumentation and full LLVM export under `<build-dir>/coverage`. For GCC, the runner reads the generated gcov data. |

With no `[[coverage.configs]]`, the implicit name is `default`. Omit `--config` to build the full matrix or repeat it for distinct declared names. A typo in any selected name fails the whole request. Use `--jobs N` to override `parallel_jobs`, or `coverage_jobs` in the reusable workflow. The workflow's `coverage_configs` should list every declared configuration, for example `'["default","fast"]'`.

```sh
sfwa-qa coverage --config fast --jobs 1 --no-html
sfwa-qa coverage --config default --config fast --build-dir build-check --no-html
```

The first command writes `build-coverage-fast/coverage/`. The second writes per-configuration exports below `build-check/default/` and `build-check/fast/`. A single configuration with an explicit `--build-dir` uses that directory directly. GCC defaults to `build-coverage-gcc-<name>/coverage/`.

## Understand the measurements

The runner checks instrumentation flags on built translation units that compile code selected by `project.sources` after applying `project.exclude`. Vendored and fetched dependencies can disable instrumentation when they compile only their own code. A test or dependency that includes a selected source file or an executable project header still needs the flags. When a flag is missing, the runner checks compiler dependencies to distinguish these cases.

- **Clang 20** measures source regions, lines, branches and MC/DC per instantiation. It excludes constant-folded outcomes, distinguishes decisions sharing a span by occurrence and separates different condition counts at the same location. Shared non-template inline definitions can combine coverage across translation units. Distinct C++ parameter signatures, template instantiations and translation-unit-local lambdas retain separate identities.
- **GCC 14** uses gcov block-complete lines, branches and true/false condition outcomes. Regions are unavailable. A shared inline definition with different branch topology or condition counts gets separate records. For example, two macro variants with 4/4 and 5/6 outcomes yield **9/10**, so a 100% gate fails regardless of object order. Compiler records cannot distinguish every semantic change that preserves the same structure. Use separate configurations when variants need independent evidence.
- **MC/DC instrumentation** uses a clean rebuild to surface compiler warnings that cached objects can hide. GCC treats `-Wcoverage-too-many-conditions` as an error. The runner also checks build output for diagnostics such as Clang's unsupported MC/DC expression warning. If the compiler skips a decision, simplify the expression or use a supported toolchain and rerun. A smaller fully covered decision cannot compensate for a detected omission.
- **Completeness** checks compiled sources and headers with executable bodies against the mapping. C++ template inventory requires libclang and its Python bindings, including on GCC runs. GCC uses `-fkeep-inline-functions` and `-fkeep-static-functions` so unused inline functions and runtime-eligible `constexpr` functions exercised only by `static_assert` can appear with zero hits. Add a runtime test with a runtime input. These flags and clean MC/DC builds can increase compile time and object size.

`strict` defaults to 100% for `min_region`, `min_line`, `min_branch` and `min_mcdc`. `ratchet` checks the stored aggregate and per-file counts for regressions and applies any explicit minima. Thresholds use raw counts. A 100% minimum requires zero misses. Displayed percentages round down. A metric with zero instrumented items displays as unavailable and adds no threshold failure by itself.

Comparisons require the same project, compiler family, counting rules, MC/DC mode and definitions. An unmatched configuration fails. If a configuration was deliberately renamed, specify its previous name as `baseline_config` in that configuration's table for the comparison. Remove the mapping when adopting a baseline using the new name.

## Review GNU C assertions

The [dialect and assertion cases tracked in issue #7](https://github.com/sfwa/qa/issues/7) concern glibc's GNU C expansion of `assert`. It includes an unevaluated `sizeof` copy. The runner excludes structurally matched duplicates while retaining the executed check. ISO C and C++ use their own mappings.

- Clang coverage uses the CMake File API to associate renamed test executables with their targets and dependencies. Compiler dependency files identify included `.c` files. When depfiles are unavailable, direct literal includes can be resolved from the source and include paths. A translation-unit prefix helps identify the dialect of an included definition.
- When dialects remain mixed, only unambiguous pairs are filtered. Some expressions, including nested call arguments or GNU omitted-middle ternaries, can remain unpaired and contribute extra misses. Review the source locations in `coverage_result.json` under `warnings`, `summary.json` under `sfwa_warnings`, `report.txt` and the optional Markdown report.
- To remove ambiguity, compile the affected C targets consistently. For ISO C99, use `set_target_properties(my_target PROPERTIES C_STANDARD 99 C_EXTENSIONS OFF)`. Add `"NDEBUG"` to `coverage.defines` only when the intended build disables assertions. This also disables assertions in tests compiled with that definition.

## Verify an existing export

Keep each configuration's `coverage/` directory together. From the same source revision, run one offline check per directory.

```sh
sfwa-qa coverage --config fast --from-dir build-coverage-fast/coverage
```

The producing build writes `metadata.json` with the configuration, toolchain, MC/DC setting, definitions, CMake arguments, source root, platform, revision when available, manifest hash and input inventory. It binds `coverage.json` plus any `functions.txt`, `mcdc.txt` and `template_inventory.json` used for replay. The live `coverage_result.json` references each export checksum under `export_sha256`. These hashes detect mismatches and depend on a trusted producer.

Offline analysis verifies the supplied files and manifest, checks the input inventory and checks the full revision when Git is available. It can run with an empty `PATH` using the original metadata. The recorded configuration is selected automatically. If supplied, `--config` and `--toolchain` must match. A missing or corrupt sidecar, a legacy export, a different source inventory or a changed export fails verification. A missing C dialect map on a legacy Clang export produces a warning. Regenerate the export with 0.4.

The input inventory includes the files selected by `prequal.spec_files` and `prequal.test_files`. Use these globs for model tables and test vectors, even when they contain no executable code. Each coverage export also records the project files read by built C/C++ translation units, including transitive headers and test drivers. Changing or removing a recorded input invalidates replay.

Offline analysis preserves the original live report. It works without the build tree, a compiler or Git. It can check the recorded project files but cannot discover newly resolved includes or verify external toolchain files. Release credit requires a verified clean revision.

## Run coupling against live Clang coverage

Run dynamic coupling in the same checkout before moving or cleaning the coverage build.

```sh
sfwa-qa coverage --config fast --no-html
sfwa-qa coupling --config fast --coverage-dir build-coverage-fast/coverage
```

Coupling uses the original build's `compile_commands.json` and the commands that generated objects. It checks the CMake cache, generated inputs and resolved dependencies before accepting the call graph. If you selected a custom Clang compiler, pass the same `--cc` and `--cxx` options to both commands.

Put shared CMake options in `build.cmake_args` or `coverage.cmake_args` and variant options in the relevant `[[coverage.configs]]` entry. For example, if one configuration sets `-DUSE_FAST_PATH=OFF` and another sets it to `ON`, remove any shared `USE_FAST_PATH` assignment from `coupling.cmake_args`. Dynamic coupling accepts only `-D` assignments matching the selected build's cache. A standalone static coupling check still configures its own build.
