# MISRA C++:2023 Coverage Matrix for `sfwa/qa` (`clang-tidy-safety`)

This document states **what `sfwa-qa misra` actually checks for C++** and **what it does not check** when configured with `cpp_standard = "clang-tidy-safety"`.

> **Important (DO-178C Table A-5, Objective 4):** Open-source `clang-tidy` does **not** implement the MISRA C++:2023 rule set. Accordingly, `sfwa-qa scorecard` caps DO-178C `A-5.4` (*Source Code conforms to standards*) at **`PARTIAL`** for C++ projects using `clang-tidy-safety`. Full automated MISRA C++:2023 compliance requires a dedicated MISRA C++:2023 analyzer (such as Cppcheck Premium, Perforce Helix QAC, Parasoft C/C++test, or Gimpel PC-lint Plus), which can be integrated via `cpp_standard = "external-cpp2023"` and `external_cpp_checker`.

---

## Summary by MISRA C++:2023 Guideline Area

| MISRA C++:2023 Section | Guideline Family | Coverage Status | Enforcing `sfwa/qa` Mechanism | Key Gaps / Unchecked Rules |
| :--- | :--- | :---: | :--- | :--- |
| **§0 / §4** | Unused code, unreachable code, side-effect-free statements, undefined behavior | **Partial (proxy)** | `clang-analyzer-deadcode.*`, `bugprone-*`, compiler `-Wall -Wextra -Werror` | No formal MISRA decidability classification; template-dependent dead code and unused types/parameters not systematically checked against MISRA rules `0.1.x` / `0.2.x` |
| **§5** | Lexical conventions (trigraphs, comments, character sets, literals) | **Unchecked / Minimal** | Compiler warnings only | Octal literals, literal suffixes (`U`/`L`), comment nesting (`/*` inside comment), raw string / escape sequence rules (`5.7.x`–`5.13.x`) are not enforced |
| **§6** | Basic concepts (ODR, scopes, name hiding, storage duration, object lifetimes) | **Partial (proxy)** | `bugprone-use-after-move`, `clang-analyzer-core.*`, `clang-analyzer-cplusplus.*`, `cppcoreguidelines-init-variables` | Cross-TU identifier distinctness, identifier shadowing across scopes (`6.4.x`), linkage consistency (`6.2.x`), static init order (`do332` `.init_array` check catches dynamic init only) |
| **§7** | Expressions (conversions, casts, overflow, evaluation order, pointer arithmetic, bitwise) | **Partial (proxy)** | `cppcoreguidelines-pro-type-{cstyle,const,reinterpret}-cast`, `hicpp-signed-bitwise`, `hicpp-no-array-decay`, `bugprone-narrowing-conversions`, `bugprone-integer-division`, `cert-flp30-c` | MISRA C++:2023 type-system / numeric conversion model (`7.0.x` integral/floating promotions, implicit bool conversions, exact shift width checks) is **not** fully implemented |
| **§8** | Statements (`if`/`else`, `switch`, loops, `goto`, compound bodies) | **Partial (proxy)** | `hicpp-braces-around-statements`, `hicpp-multiway-paths-covered`, `bugprone-branch-clone`, `bugprone-switch-missing-default-case` | `if ... else if` mandatory trailing `else`, well-formed `for` loop counter rules (`8.5.x`), `goto` restrictions (`8.6.x`), single-exit/structured control flow rules |
| **§9** | Declarations (auto, structured bindings, enums, bitfields, namespaces) | **Unchecked / Minimal** | `cert-dcl*`, `bugprone-implicit-widening-of-multiplication-result` | Scoped enum requirements, bit-field signedness/types, `using namespace` restrictions, unnamed namespaces in headers |
| **§10** | Functions (parameters, return paths, recursion, variadics, lambdas) | **Partial (proxy)** | `cert-dcl50-cpp` (variadics), `bugprone-exception-escape`, `sfwa-qa resources` (`-fcallgraph-info=su` recursion detection), compiler `-Wreturn-type` | Lambda capture rules (`10.1.x` / `10.2.x`), default argument rules, unused return values across all non-void calls (`[[nodiscard]]` only) |
| **§11 / §12 / §13** | Classes, special member functions, inheritance, virtual dispatch, RTTI | **Partial (proxy + DO-332 AST)** | `hicpp-special-member-functions`, `cppcoreguidelines-slicing`, `sfwa-qa do332` Clang AST checks (single inheritance, depth limit, no virtual inheritance, no `dynamic_cast`, no `typeid`, no RTTI/vtable audit) | Rule-of-zero/five edge cases, member access visibility, implicit converting constructors, operator overloading constraints (`13.x`), friend usage |
| **§14 / §15** | Templates and overloading | **Unchecked / Minimal** | `sfwa-qa coverage` uninstantiated template detection (structural coverage only) | Template specialization visibility, SFINAE/overload resolution restrictions, forwarding reference rules (`14.x` / `15.x`) |
| **§16 / §17** | Templates / Exception handling | **Subset Enforced (No-Exceptions)** | `sfwa-qa do332` Clang AST check forbids `try`/`catch`/`throw`; `sfwa-qa embedded` `no-exceptions` symbol profile + `-fno-exceptions` | Only enforces the **no-exceptions** bare-metal subset; if exceptions were enabled, MISRA exception-safety rules (`18.x`) are unchecked |
| **§19** | Preprocessing directives (`#include`, include guards, macros, `#`/`##`, `#pragma`) | **Partial (deterministic lexical)** | `sfwa-qa misra` structural checks: `misra-cpp2023-19.0.2` (no function-like macros), `misra-cpp2023-19.2.1` (exact `#ifndef`/`#define`/`#endif` header guard shape), `misra-cpp2023-19.3.1` (no `#`/`##` macro ops), `misra-cpp2023-19.6.1` (forbid all `#pragma` and `_Pragma`) | Macro parameter parenthesization, `#undef` restrictions, header-name character restrictions, `#if` undefined-identifier checks, conditional directive scoping |
| **§21 / §22 / §28 / §30** | Standard library, dynamic memory, C stdlib, I/O, threading | **Partial (symbol + proxy)** | `sfwa-qa embedded` profiles (`zero-heap`, `no-exceptions`, `no-double-softfloat`, `no-libm`), `cert-err*`, `cert-msc*`, `bugprone-not-null-terminated-result` | `<cstring>` bounds/overlap rules, `<ctime>`/`<csignal>`/`<csetjmp>` header bans when not linking symbols, `<iostream>`/`<cstdio>` source-level bans, concurrency rules |

---

## Deterministic MISRA C++:2023 Structural Rule IDs Emitted by `sfwa/qa`

Only the following four rule IDs are directly checked by `sfwa/qa`'s deterministic lexical checker:

| Rule ID | MISRA C++:2023 Reference | Check Performed |
| :--- | :--- | :--- |
| `misra-cpp2023-19.0.2` | Function-like macros shall not be defined | Flags any `#define NAME(` (after comment/string stripping and line-continuation joining) |
| `misra-cpp2023-19.2.1` | Header file include guards | Requires every C++ header's first preprocessing directive to be `#ifndef GUARD`, immediately followed by `#define GUARD`, matched by a final `#endif` with no code outside the guard |
| `misra-cpp2023-19.3.1` | `#` and `##` operators should not be used | Flags `#` or `##` inside `#define` replacement lists (outside comments/strings) |
| `misra-cpp2023-19.6.1` | `#pragma` and `_Pragma` shall not be used | Flags **every** `#pragma` directive and `_Pragma(...)` operator (outside comments/strings) |

All other C++ findings emitted under `clang-tidy-safety` carry their native `clang-tidy` check ID (e.g., `cppcoreguidelines-pro-type-const-cast`, `hicpp-braces-around-statements`, `bugprone-*`, `cert-*`, `clang-analyzer-*`).

---

## Path to Full MISRA C++:2023 Compliance

1. Continue using `cpp_standard = "clang-tidy-safety"` for day-to-day open-source CI hygiene and pre-qualification evidence (DO-178C `A-5.4` reported as `PARTIAL` for C++).
2. When upgrading a component for formal DO-178C DAL A/B/C certification credit on C++ code, run a qualified or verified MISRA C++:2023 analyzer (Cppcheck Premium, Helix QAC, Parasoft C/C++test, or PC-lint Plus) via `cpp_standard = "external-cpp2023"` and attach its compliance matrix and deviation records to the QDP.
