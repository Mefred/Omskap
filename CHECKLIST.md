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

## Partial

- [ ] UI project management uses Zenity for file, search and model dialogs. New and Open dialog flows need full desktop regression tests. Discovery reports counts while running. Pause/resume/cancel act between functions. No task queue or full log viewer.
- [ ] One-hop call navigation shows up to 12 neighbors. GPUI provides block links without a graphical block layout. Symbols, entry, unwind records and direct calls are tracked together on each candidate. No calibrated confidence.
- [ ] JSON snapshots are suitable for small projects. Need indexed storage, migration, concurrency control, per-function invalidation and durable operation history. Pseudocode regenerates from stored IR.
- [ ] OpenAI Responses API transport implemented. Live credentials and streaming unverified. Per-project model, effort, output limit and optional estimated budget. One GUI operation at a time. No automatic retries or provider-wide limiter. Cancellation waits for stream activity.
- [ ] Structured drafts remain review-only. Historical drafts are retained in JSON. Need version selection, diff, validation, acceptance and rollback. Neighbor summaries are available without a recovered type system.
- [ ] CPU target toggle and optimization level affect GCC. Meteor Lake uses an approximate tune. Graphics selections are descriptive. No performance guarantee or statistical benchmark suite.
- [ ] Validation supports scalar SysV u32 functions and a restricted four-word buffer ABI. Process checks cover exit and captured output only for the narrow startup contract. No general memory, side-effect or resource comparison.

## Unimplemented

- [ ] Runtime tracing, runtime state, saturation thresholds, indirect target recovery, targeted execution and abstract interpretation.
- [ ] Relocations, pointer scans, gap discovery, imports and unresolved dependency resolution.
- [ ] Full semantic and optimized IR, type and structure recovery, general decompilation and general whole-program linking.
- [ ] SIMD, PGO, LTO, cache layout, platform replacement, shader reconstruction, graphics generation and unified memory optimization.
- [ ] Global settings, additional OS/ABI targets, behavior-change permissions and AI optimization. No workload or quality modifications are applied.
