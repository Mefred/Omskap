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

## Partial

- [ ] UI project management uses Zenity for file, search and model dialogs. New and Open dialog flows need full desktop regression tests. Discovery reports counts while running. Pause/resume/cancel act between functions. No task queue or full log viewer.
- [ ] One-hop call navigation shows up to 12 neighbors. GPUI provides block links without a graphical block layout. Symbols, entry, unwind records and direct calls are tracked together on each candidate. No calibrated confidence.
- [ ] Open loads all function bodies. Reports and drafts share a serialized history row. Full lazy loading, per-analysis version invalidation and crash recovery across SQLite, TOML and artifact publication remain open.
- [ ] OpenAI Responses API transport implemented. Live credentials and streaming unverified. Per-project model, effort, output limit and optional estimated budget. One GUI operation at a time. No automatic retries or provider-wide limiter. Cancellation waits for stream activity.
- [ ] Structured drafts remain review-only. Historical drafts are retained in SQLite. Need version selection, diff, validation, acceptance and rollback. Neighbor summaries are available without a recovered type system.
- [ ] CPU target toggle and optimization level affect GCC. Meteor Lake uses an approximate tune. Graphics selections are descriptive. No performance guarantee or statistical benchmark suite.
- [ ] Basic validation covers scalar u32 and four-word buffers. SSA validation compares RAX and 256 bytes under bounded deterministic inputs. Process checks cover exit and captured output only for the basic startup contract and input-independent SSA exit programs. No general memory, side-effect or resource comparison.
- [ ] Runtime probes are bounded function emulation. Full process tracing, saturation thresholds, dynamic loading, general indirect jumps and automated input exploration remain open.
- [ ] SSA handles selected integer and vector operations. Missing forms, undefined flags, stack unwinding, ABI recovery, TLS initialization and general memory regions limit compilation.

## Unimplemented

- [ ] Relocations, pointer scans, gap discovery, imports and unresolved dependency resolution.
- [ ] Full semantic and optimized IR, type and structure recovery, general decompilation and general whole-program linking.
- [ ] Automatic SIMD optimization, PGO, LTO, cache layout, platform replacement, shader reconstruction, graphics generation and unified memory optimization.
- [ ] Global settings, additional OS/ABI targets, behavior-change permissions and AI optimization. No workload or quality modifications are applied.
