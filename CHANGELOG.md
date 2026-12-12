# Release notes

## v0.4.0 · 2026-12-12

This release ties QA decisions to the inputs and executions that produced them. The CLI, GitHub workflows, package format and coverage baselines change together.

### Migrating from v0.3.0

1. Keep `schema_version = 1`. Run `sfwa-qa validate` and fix unknown fields, invalid scalar types and duplicate configuration names. Use `trace.specs` and `trace.test_files`. Include every coverage configuration in the workflow’s `coverage_configs` input.
2. Review `coverage.defines`, which now affect compilation. [Regenerate and review coverage baselines](docs/coverage.md) with counting rules 3. Run live coverage and host tests from a clean, committed checkout. Old exports and unverified JUnit files cannot receive strict evidence credit.
3. Run `host-tests --out-dir build-svr/svr` and link that result to `trace --svr-dir build-svr/svr`. Supply the embedded symbol report to both the scorecard and package. [Run coupling in each live Clang build](docs/coverage.md#run-coupling-against-live-clang-coverage) before cleaning it. Remove contradictory `coupling.cmake_args` overrides. Run DO-332 against the coverage result selected for the scorecard.
4. Supply an open problem report export through `opr_file` in CI or `--opr-file` locally. An unqueried issue tracker leaves A-8.3 missing. For an initial assessment set `scorecard_fail_on_missing: false`, then enable strict scoring once the required inputs are ready.
5. Review the [embedded measurement requirements](docs/embedded.md). Call-path budgets need a verified upper bound. A custom target command must report its measurements to receive target credit. Register deliberately disabled `#if 0` blocks with an exact `symbol = "0"` entry.
6. Regenerate artifacts in a fresh output directory. A previous package can be replaced only if it verifies as an intact package for this project. Keep the hidden `.sfwa-qdp-manifest` file when moving an expanded package. Run [the package verification checks](docs/evidence.md) after download.

### Changes

- Bound coverage replay to declared specification and test inputs and to the project files read by the compiler. Dynamic coupling now uses the original compilation database and rejects mismatched options or changed dependencies. Regenerate exports created by earlier development builds of 0.4.0.
- Added a shared verification plan, report identity and gate verdicts. The package verifier checks report bindings, matrix members, raw data, selected scorecard inputs and the file inventory. Identical packaged inputs produce reproducible archives. A failed replacement preserves the prior output.
- Retained actual compiler, build type, platform and case results. An empty or entirely skipped test run fails. Trace and scorecard credit depend on passing tests of the relevant type. Badges report partial and integrator-owned objectives separately.
- Added coverage replay validation, GCC instrumentation checks, effective configuration names and source coverage checks. CMake target discovery and diagnostics cover renamed test binaries, included C sources and ambiguous GNU assertions from [issue #7](https://github.com/sfwa/qa/issues/7).
- Extended checks for reachable dynamic frames and recursion, unavailable LTO measurements, linked image memory, forbidden symbols, custom runners, analyzer completion, header coverage, SARIF references, virtual dispatch and conditional compilation.
- Added `merge-matrix` and `verify-package`, isolated wheel and action tests, profile-aware onboarding and native architecture checks before an image can receive a release tag.
