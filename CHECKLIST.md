# Implementation checklist

## Working within the first milestone

- [x] Linux GPUI X11 workbench with background jobs, status, recent activity, function selection, assembly and IR panes. Smoke-tested restore, graph navigation, target switching, entry reconstruction and successful validation on Xvfb with Mesa.
- [x] Shared Rust CLI and library. Directory import, snapshot saves, input integrity checks and resume from an interrupted function queue.
- [x] Static x86-64 PE and ELF fixture parsing, entry traversal, direct calls, deduplication, conditional edges, instruction addresses and sizes.
- [x] ELF .eh_frame and PE .pdata candidate discovery. Tested with stripped functions unreachable by direct calls. Unwind ranges may include fragments.
- [x] Basic-block derivation, Graphviz DOT export and synchronized assembly/IR navigation. Both conditional paths smoke-tested in GPUI.
- [x] Exact byte subset documented in README lifted to unsigned C, compiled to a native object without AI. Tests reject unsupported functions and altered IR.
- [x] Typed u32 arithmetic steps and modular affine folding. Stripped optimized C and hand-written assembly tested against original instructions.
- [x] GCC register data flow, integer comparisons, conditional moves, logical shifts and signed/unsigned threshold branches. Differential tests include thresholds and neighbors.
- [x] Four-word mutable buffer ABI with fixed offsets. Standalone tests cover complete post-call contents and a wrong store with a matching return.
- [x] Guarded forward branches, constant returns and direct calls to pure helpers. Differential export tests include both positive and negative call displacements.
- [x] Static standalone Linux CLI export for a validated arithmetic function or bounded call graph. Tests cover detached execution, invalid inputs, wrapping and absence of dynamic linkage.
- [x] Freestanding process rebuild for the exact constant-input Linux exit startup in tiny.S. Compared actual fixture exit status and both output streams at -O0 and -O3.
- [x] GPUI and CLI buildability filtering, per-function validation history scoped to target, CPU and optimization setting.
- [x] Return-value comparison on 65,536 inputs, publish on success, persisted results and per-run CPU timings.
- [x] Negative differential test injects an incorrect zero branch, verifies the persisted counterexample and checks that the prior executable remains byte-for-byte intact.
- [x] Offline provider tests exercise context selection, persistent caching and spending guard.
- [x] Reproducible assembly fixture and local formatting, strict lint, build and test commands. GitHub Actions workflow added, remote execution unverified.

## Working beyond the original milestone

- [x] SQLite per-function persistence, reverse call index, dirty checkpoints, stale-writer rejection for saves and artifact publication, legacy snapshot import and rescan after raising a marked instruction cap.
- [x] Block-argument SSA with explicit loads, stores, ordered copies and instruction provenance. Local value numbering, constant folding and dead-value elimination preserve faulting operations.
- [x] x86-64 GPR aliases, tested carry and borrow chains, checked signed and unsigned division, multiply overflow, condition flags, dynamic addressing and stack frames. See README for operand limits.
- [x] Selected legacy XMM moves, logic, shuffles and packed 64-bit arithmetic. Differential tests cover overlapping vector loads and stores, an alignment failure, directional REP copies and register alias updates.
- [x] Worklist constant propagation and bounded local sets for register calls and read-only pointer tables. Cross-entry branch dependencies tested with separate unwind records and a shared return address.
- [x] Unicorn ELF probes capture paths, RAX, buffer changes and observed call pairs. A later discovery pass merges dynamic targets into the saved graph.
- [x] SSA process rebuild from a fixed-address ELF entry with loops, calls and proven exit or exit_group. Checked against emulation and trusted fixture executions at both optimization levels. Non-exit services fail preflight.
- [x] Static SSA runner generation with six SysV integer arguments, direct and indirect calls, branches, loops, recursion, mutable buffers and read-only ELF data. Compared against Unicorn on 97 cases per successful export.
- [x] Stripped GCC fixtures at -O0 and -O2 cover recursive partition sorting, indexed mutation, nested calls, double-width arithmetic, signed quotient and remainder. Detached runners execute after input deletion.
- [x] GPUI and CLI expose SSA, tracing, export, coverage and profile choice. Verified GPUI SSA export and coverage under Xvfb. Local coverage figures and limitations are in README.
- [x] Opt-in host compilation via -march=native. Tested stale builds cannot replace a published executable.
- [x] Bounded dependency-ordered OpenAI draft workflow and offline plan command. Offline provider tests cover cancellation, resume, dependency summaries, cycles, limits and cache reuse.
- [x] Direct C control flow and procedure calls with return checks, GCC LTO and a dispatcher oracle. Function export compares both eligible builds to Unicorn and reports warm timings.
- [x] ELF startup main recovery, PLT and GOT bindings, local relative relocations, global memory, environment, errno, stack guard and selected libc adapters. PE library and import inventory is inspection-only.
- [x] Hosted static rebuild of the stripped stream copier across four GCC configurations. GPUI Auto build smoke-tested on Xvfb with ten comparisons and case results visible.
- [x] Bounded guest heap translation for malloc, free, calloc, realloc, reallocarray and strdup. Growing-buffer application passed 16 comparisons using malloc, calloc, realloc, strdup and free.
- [x] Optional LLVM BOLT rewriting with automatic fallback on translation failure. GNU cat passed 22 cases, ls and sort eight each. Bubblewrap comparisons cover status, both streams and regular file contents.
- [x] Bounded trace exploration with configurable edge saturation, observed jump and call targets and guarded relative jump tables.
- [x] Selected SSE floating-point operations, packed arithmetic and AVX2 lanes. Hardware differential test covers a stripped application across 20 cases.
- [x] Typed u32 proposals with isolated compilation, counterexample correction, reviewed version selection, export revalidation and rollback using an offline test provider.
- [x] Indexed CLI inspection of one function with streaming input verification. Regression test confirms unrelated corrupt rows do not prevent inspection.
- [x] Four installed stripped Debian utilities recompiled from SSA and statically linked. All 51 isolated comparisons passed. GPUI Auto build verified with lessecho under Xvfb.
- [x] Standard streams via ELF COPY relocations, opaque file handles, selected stdio operations and checked integer and string formatting. Tested stack varargs and output files with and without fortification.
- [x] Inter-block bounded target sets, RELA and RELR evidence, relocated callback tables and guarded native multi-target calls. Missing-target regression preserves the prior artifact.
- [x] Per-site emulated call evidence, persisted indirect analysis version and CLI and GPUI indirect coverage counters.
- [x] Rotates, carry control, byte swaps, memory bit strings, directional STOS, SSE permutations and packed comparisons. Aligned atomic operations tested against Unicorn in single-threaded code.
- [x] Streaming SQLite coverage and parallel lifting with deterministic report aggregation. Measured memory and timing on a 4,096-candidate Python snapshot.

- [x] GNU cat rebuilt directly from SSA via Auto build and verified in GPUI. All 22 cases passed including binary pipes, option handling, error recovery and CRLF across file boundaries.
- [x] Twenty-eight additional GNU coreutils applications statically rebuilt on Debian 13. See the README for the exact 315-case matrix including cat.
- [x] GNU pattern compilation and search with translated captures. Tested forward and reverse search, syntax errors and piped input.
- [x] Symbolic link inputs, non-following target comparison and hard-link group comparison. Negative tests distinguish regular, hard-linked and symbolic files with identical content.
- [x] Interprocedural callback argument propagation through SysV registers, including recursive calls and indirect tail jumps. GNU tsort passed ten cases, and a stripped assembly test verifies both edges after reopening.
- [x] SSE and AVX sign masks, double returns through XMM0, selected locale and file services. Tests include fractional time parsing and a 9,000-byte suffix read through a pipe.
- [x] Shared GPUI and CLI Links report for Linux syscalls and freestanding ELF entry. Hosted reconstruction of selected constant-number I/O operations with checked buffers, negative errno and explicit continuations. Stripped assembly and C programs passed 36 isolated comparisons across optimization and startup variants.
- [x] Adjacent relative switch tables, guarded enum dispatch, byte and word vector arithmetic, saturating packs and checked string formatting. Tested against stripped applications and dedicated assembly and C fixtures.
- [x] Selected glibc option, environment, file metadata, buffered I/O and locale services. Exit and comparison callbacks re-enter translated code through checked destinations.
- [x] Local known-bit propagation for masks, shifts, sign extension, comparisons and selects. GCC adapter specialization reduced optimized static sizes on three measured programs. See README for C and ELF byte counts.
- [x] Terminal-call inference and backward state liveness across branches and loops. Generated code retains memory effects and complete state at external boundaries.
- [x] Workload import and repeated differential benchmarking in GPUI and CLI. Checks include stale suite writes, artifact mutation, persisted reports and per-case timings.

## Partial

- [ ] UI project management uses Zenity for file, search and model dialogs. New and Open dialog flows need full desktop regression tests. Discovery reports counts while running. Pause/resume/cancel act between functions. No task queue or full log viewer.
- [ ] One-hop call navigation shows up to 12 neighbors. GPUI provides block links without a graphical block layout. Symbols, entry, unwind records and direct calls are tracked together on each candidate. No calibrated confidence.
- [ ] Open loads all function bodies. Reports and drafts share a serialized history row. Full lazy loading, dependency invalidation beyond indirect discovery and crash recovery across SQLite, TOML and artifact publication remain open.
- [ ] OpenAI Responses API transport implemented. Live credentials and streaming unverified. Per-project model, effort, output limit and optional estimated budget. One GUI operation at a time. No automatic retries or provider-wide limiter. Cancellation waits for stream activity.
- [ ] Free-form drafts remain review-only. General candidate diffs, validation and rollback beyond pure u32 code remain open. Neighbor summaries are available without a recovered type system.
- [ ] CPU target toggle and optimization level affect GCC. Meteor Lake uses an approximate tune. Graphics selections are descriptive. Wall-clock comparisons include sandbox startup. Resource counters and statistical confidence analysis remain open.
- [ ] Basic validation covers scalar u32 and four-word buffers. SSA validation compares RAX and 256 bytes under bounded deterministic inputs. Hosted process checks depend on selected workloads and a flat filesystem. No general memory, side-effect or resource comparison.
- [ ] Runtime probes are bounded function emulation. Full process tracing, dynamic loading, arbitrary indirect jumps and path-directed input generation remain open.
- [ ] SSA handles selected integer and vector operations. Missing forms, multithreading, unaligned atomics, undefined flags, stack unwinding, ABI recovery, custom TLS and general memory mappings limit compilation.
- [ ] Additional relocations, unresolved imports, dynamic syscall numbers, full process initialization and full SSA reconstruction of larger utilities such as ls and sort. BOLT preserves parts of the input and its runtime.
- [ ] BOLT profile input is wired but untested. Profile collection and compiler-guided tuning remain open.

## Unimplemented

- [ ] General pointer scans and gap discovery.
- [ ] Full semantic and optimized IR, type and structure recovery, general decompilation and general whole-program linking.
- [ ] Automatic SIMD optimization, compiler PGO, cache layout, platform replacement, shader reconstruction, graphics generation and unified memory optimization.
- [ ] Global settings, additional OS/ABI targets, behavior-change permissions and AI optimization. No workload or quality modifications are applied.
