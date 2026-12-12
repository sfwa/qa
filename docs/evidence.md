# Verification evidence in v0.4.0

## What a passing result means

Each producer records its measurements and the source revision, toolkit version, manifest hash, selected input hashes and platform in its JSON report. A shared policy evaluates that information. A project gate can pass at a configured threshold below 100%. The DAL A coverage objective still requires complete coverage across the selected matrix.

| Result | Interpretation |
| --- | --- |
| `PASS` | The supplied measurements satisfy the check. |
| `FAIL` | An observed result violates policy. |
| `INCOMPLETE` | Data is missing, unverified or insufficient for credit. |
| `ERROR` | Evaluation could not complete reliably. |
| `SKIPPED` | A check did not run. |
| `NOT_APPLICABLE` | The policy excludes the check. |

Only `PASS` earns a passing gate. The scorecard separately classifies each objective as `PREQUALIFIED`, `PARTIAL`, `INTEGRATOR_OWNED`, `MISSING` or `N/A`. For instance, the sample below has 4 prequalified, 26 partial, 41 integrator-owned and 0 missing objectives at DAL A. Independent review, tool qualification and flight hardware evidence remain the applicant’s responsibility.

Use `--require-git-commit` for release checks. A clean checkout and the complete originating revision are required. Commit controlled sources, tests, specifications, the manifest, safety manual, baselines and relevant build files first. Untracked build products can stay outside those inputs. A diagnostic scorecard may be written with missing objectives. Add `--fail-on-missing` to make those gaps fail CI.

## Generate and verify a package

Use Bash in a clean [sample checkout](../tests/fixtures/ci_sample) with the SFWA toolchain installed. Run the following from the directory containing the sample manifest. It has a single coverage configuration and two host compiler configurations. The fixture’s empty issue export represents an explicitly checked empty set. Use a current export from your own tracker for a real project.

```bash
set -euo pipefail
sfwa-qa validate
sfwa-qa check-sync
sfwa-qa coverage --config default --build-dir build-coverage-default --no-html
cov=build-coverage-default/coverage
sfwa-qa coverage --config default --from-dir "$cov"
sfwa-qa host-tests --out-dir build-svr/svr
sfwa-qa trace --svr-dir build-svr/svr --out-dir build-trace/trace
sfwa-qa misra --out-dir build-misra/misra
sfwa-qa embedded --out-dir build-embedded/embedded
sfwa-qa resources --out-dir build-resources/resources
sfwa-qa target-test --out-dir build-target-svr/target_svr
sfwa-qa coupling --config default --coverage-dir "$cov" --out-dir build-coupling/coupling
sfwa-qa do332 --coverage-dir "$cov" --out-dir build-do332/do332

evidence=(
  --coverage-dir "$cov" --misra-dir build-misra/misra
  --svr-dir build-svr/svr --trace-dir build-trace/trace
  --embedded-dir build-embedded/embedded --resources-dir build-resources/resources
  --target-svr-dir build-target-svr/target_svr
  --coupling-dir build-coupling/coupling --do332-dir build-do332/do332
)
package=(--require-clean-git --require-git-commit --opr-file docs/opr.json --out-dir build-qdp)
sfwa-qa release-pack "${package[@]}"
sfwa-qa scorecard --dal A --require-git-commit --fail-on-missing \
  --qdp-dir build-qdp --out-dir build-scorecard "${evidence[@]}"
sfwa-qa release-pack "${package[@]}" "${evidence[@]}" \
  --scorecard-dir build-scorecard --tarball build-qdp.tar.gz
sfwa-qa verify-package build-qdp
sfwa-qa verify-package build-qdp.tar.gz
```

The first package supplies the software configuration index (SCI), version description document (VDD) and open problem reports (OPR). The second attaches the scored reports. Use the same version, environment and issue export both times. The scorecard records the digests of its inputs, including the SCI and OPR. A changed inventory or different export requires a fresh scorecard.

A local `--fetch-gh-issues` query uses the GitHub CLI and paginates open issues, excluding pull requests. A saved export can be a JSON array of issues or an object with an `issues` array. Each issue needs a `number` or `id`. No export or query leaves the count unknown. Review safety labels, currency and disposition independently.

Both `verify-package` commands work on downloaded artifacts without the project checkout. Verification checks the stored inventory, digests and report relationships. Keep the hidden package marker. A successful integrity check can describe a partial assessment. Inspect the scorecard, the evidence included and the package’s strictness before relying on it. Store the archive digest independently to detect replacement of an entire bundle. The checksums alone do not authenticate the producer.

## Multiple platforms and configurations

The reusable workflow supplies the expected matrix separately from the downloaded artifacts. A missing platform, extra cell, duplicate name, different manifest or inconsistent coverage export stops the merge. A runner label identifies the configured job. Independent verification of the machine comes from the CI runner and image controls.

When invoking manually, set `SFWA_QA_PLATFORM` consistently in each producing job. For example, collect `matrix-svr-linux`, `matrix-coverage-linux--default` and, if enabled, `matrix-coupling-linux--default` beneath `downloads/`. Preserve nested `entries/`, metadata and raw files. Supply the complete expected sets and choose a fresh destination.

```bash
sfwa-qa merge-matrix --inputs downloads --out-dir merged \
  --coverage-runners '["linux"]' --coverage-configs '["default"]' \
  --host-runners '["linux"]'
sfwa-qa trace --svr-dir merged/svr --out-dir merged/trace
sfwa-qa do332 --coverage-dir merged/coverage --out-dir merged/do332
```

Use those merged directories for scoring and packaging. Each coverage cell contributes its own numerator and denominator. DO-332 binds its live instantiation summary to that complete report. Its registry checks inspect source directives. The integrator must separately verify which feature states executed. Coupling requires Clang coverage from the matching configuration.

## Reviewing imported results

- Offline coverage requires the original metadata and matching files. The import checks the recorded inputs and never updates the live result. See [coverage replay and migration](coverage.md).
- `test-report --from-junit` uses the originating provenance sidecar. A documented cross-revision reuse retains the original revision. A strict release still requires current results.
- `trace` records the digest of the SVR it used. The scorecard checks that digest and rechecks requirement links against passing cases. Declare `test_types = ["normal", "robustness"]` on requirements that require both. A tag alone cannot establish execution.
- The badge workflow verifies the downloaded package when present. An explicit gate override cannot turn missing or failed evidence into a pass. Use `publish-badges --dry-run --require-git-commit` to inspect the JSON before publishing.
