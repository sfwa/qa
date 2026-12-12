# Embedded verification in 0.4.0

Use all three checks when you need evidence about the compiled library, its static resource bounds, and the tests run on a target. Each answers a different question.

| Command | What it checks | Report |
| --- | --- | --- |
| `embedded` | Cross-compilation and configured forbidden symbols in selected artifacts | `embedded.json` |
| `resources` | Allocated sections, stack frames and maximum stack along modeled call paths | `resources.json`, `resources.md` |
| `target-test` | Test completion and stack high-water mark during a particular run | `target_svr.json`, `target_svr.md` |

## Try the Cortex-M7 sample

The [sample project](../tests/fixtures/ci_sample) builds `libcalc.a` with CMake. This example adapts its [manifest](../tests/fixtures/ci_sample/.sfwa-qa.toml) to select that archive by name. Adjust the artifact paths, compiler flags and budgets to match your build. Supply C++ flags as well for C++ projects.

```toml
[embedded]
enabled = true
name = "cortex-m7"
c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -ffreestanding -O2"
cmake_args = ["-DBUILD_TESTING=OFF"]
artifacts = ["libcalc.a"]
forbidden_profiles = ["zero-heap", "no-exceptions"]

[resources]
enabled = true
forbid_dynamic_stack = true
forbid_recursion = true
forbid_unbounded_calls = true
max_function_stack_bytes = 256
max_call_path_stack_bytes = 256
max_flash_bytes = 4096
max_ram_bytes = 1024

[target_test]
enabled = true
mode = "qemu_cortex_m"
machine = "mps2-an500"
cpu = "cortex-m7"
test_sources = ["tests/test_calc.c"]
max_stack_hwm_bytes = 4096
timeout_seconds = 60
```

Run from the sample directory with `sfwa-qa`, CMake, the Arm GNU Toolchain and `qemu-system-arm` on the search path.

```sh
sfwa-qa validate
sfwa-qa embedded --out-dir build-embedded/embedded
sfwa-qa resources --out-dir build-resources/resources
sfwa-qa target-test --out-dir build-target-svr/target_svr
```

Use separate build directories for different configurations. Keep the JSON reports intact for downstream validation. A disabled command can exit successfully without producing evidence.

The sample illustrates why the two stack figures can differ. With Arm GCC 14.3.1 at `-O2`, the compiler reported a 0-byte stack frame for `calc_clamp`. The QEMU test run touched 240 bytes including the test harness. Other toolchains can produce different figures. Check `stack_summary.function_count` to distinguish a measured zero from missing instrumentation.

## Select artifacts and check symbols

The `embedded.artifacts` patterns are relative to the build directory. Every pattern must match at least one file. For example, `["libcore.a", "drivers/libio.a"]` requires both archives. Overlapping patterns count a file once. When an enabled symbol policy uses `forbidden_profiles` or `extra_forbidden_symbols`, the manifest must specify artifacts.

`embedded` checks both imports and definitions, including versioned symbols such as `malloc@GLIBC_2.2.5` and statically linked allocators. Supply unstripped artifacts. Review `artifacts_checked`, `artifact_sha256` and `violations` in the report. A null profile result means that profile was not checked. The `zero-heap` profile checks known names in the selected binaries. Review project-specific allocators, inlining and runtime behavior separately.

## Interpret the stack and memory report

`resources.enabled` defaults to `embedded.enabled`. Enabling resource checks requires the embedded build. Numeric limits are inclusive and expressed in bytes.

The resource build requests GCC `-fstack-usage` and `-fcallgraph-info=su`. It checks for both `.su` and `.ci` files for compiled project units. It follows calls from project functions into compiled vendor code and includes those reachable frames in the single-function and call-path checks. Two sequential calls to the same function use one child frame at a time. Inspect `callgraph_summary.worst_call_path` for the path that determines the reported depth.

### Resolve external and indirect calls

Use the caller names and unresolved symbols recorded in `callgraph_summary`. Suppose `dispatch` can call either `handle_a` or `handle_b` through a function pointer. Both handlers are compiled into the build. An external function `vendor_send` has a separately verified maximum stack cost of 192 bytes, including its callees.

```toml
[resources.indirect_call_targets]
dispatch = ["handle_a", "handle_b"]

[resources.external_stack_bounds]
vendor_send = 192
```

List every possible target of the caller. The checker trusts your target list and supplied byte bounds. Keep the rationale and supporting measurements with the project, and review them whenever optimization flags or dependencies change.

| Outcome | What to do |
| --- | --- |
| `FAIL` | Inspect `budget_violations` for the policy or numeric limit that failed. |
| `INCOMPLETE` | Inspect `measurement_issues` for missing stack records, unsupported intermediate LTO objects or missing section data. Rebuild with instrumentation and `readelf` available. |
| `PASS` with `stack_summary.is_lower_bound = true` | Only the enabled checks passed. This depth cannot establish a maximum and strict evidence validation rejects it. |
| `PASS` with `measurement_verified = true` | Review the accepted upper bound, input assumptions and artifact scope before using it in system budgets. |

`forbid_unbounded_calls = true` rejects unresolved indirect or external calls even without a numeric stack limit. Recursion, unbounded stack allocation and unresolved calls prevent a verified upper bound. Turning off the corresponding prohibition cannot make a lower bound satisfy `max_call_path_stack_bytes`.

An intermediate link-time optimization (LTO) archive may contain compiler data without usable machine code. A non-LTO diagnostic build can help isolate the problem. Final LTO verification needs both the linked image and usable stack evidence. The `size` fallback alone cannot establish complete allocated-section totals.

Archive totals can include sections discarded at link time. Check final placement and totals against the linked image and linker map. Account separately for interrupt nesting, task stacks and other execution contexts outside the modeled call graph.

## Choose a target runner

### QEMU

The bundled linker script supports `mps2-an500`. List standalone test sources, each with a `main` function. The harness combines multiple suites into one ELF, records its SHA-256, and requires one completion marker with the target exit code and stack high-water mark. Faults, unexpected interrupts, a stack overflow indication, a nonzero exit, or a measurement over budget fail the check.

The runtime high-water mark reflects stack memory touched during this test run, including harness activity. Other inputs and interrupt schedules may use more. Verify final behavior on the intended hardware.

### Custom command

Replace the QEMU section with your runner. The command runs in the project root.

```toml
[target_test]
enabled = true
mode = "custom_command"
command = ["python3", "tools/run_board_tests.py"]
timeout_seconds = 120
max_stack_hwm_bytes = 2048
```

After executing the tests, print exactly one line beginning with `[SFWA-TARGET]` to standard output. Ordinary log lines may appear before or after it. The example shows a successful run with a measured high-water mark of 768 bytes.

```text
[SFWA-TARGET] {"schema_version":1,"machine":"board-a","cpu":"cortex-m7","target_exit_code":0,"stack_hwm_bytes":768,"trap_div_zero":true}
```

Use integer `schema_version` 1, nonempty strings for `machine` and `cpu`, an integer `target_exit_code` and a nonnegative integer `stack_hwm_bytes`. Optional `trap_div_zero` and `trap_unaligned` fields must be booleans. Omit any trap state the runner cannot establish.

Both the runner process and the target must exit successfully. An invalid or duplicate marker fails the check. A missing marker fails whenever a stack budget is configured. Without a budget, a successful command can return `PASS` with `measurement_verified = false`. That result establishes only command success and cannot serve as verified target evidence. The runner is responsible for obtaining accurate measurements and identifying the board it exercised.
