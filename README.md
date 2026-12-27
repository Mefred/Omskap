# Omskap

An experimental Linux x86-64 workbench for inspecting PE and ELF files and recompiling supported functions, freestanding programs and stripped Linux applications. The GPUI app and CLI use the same Rust analysis library. No API key is needed for discovery, compilation or tests.
![GPUI inspecting the stripped arithmetic fixture](docs/workbench.png)

## Run

Use current stable Rust with rustfmt and Clippy, GNU binutils with the i386pep linker emulation, GCC 12+, an X11 session (or XWayland), and a Vulkan driver. Debian 13 packages include:

```sh
sudo apt install build-essential binutils pkg-config libssl-dev libfontconfig-dev libxcb1-dev libxkbcommon-x11-dev mesa-vulkan-drivers zenity curl
cargo build --locked --workspace
cargo run --locked -p omskap
```

**New project** opens a Zenity file picker. Select an executable, then name a **new directory** in an existing parent. Discovery starts automatically. Open restores the whole directory. Discover resumes a checkpoint. Search filters names, hexadecimal addresses or discovery sources such as `unwind` and `direct call`. Click a caller or callee to navigate. Target cycles through Intel, generic and host profiles. Optimize switches between -O0 and -O3. When enabled, Omskap combines adjacent arithmetic into a wrapping multiply and add, preserving XOR boundaries. The pseudocode pane previews changed steps before validation. Validate builds, compares and times the selected supported function.

### Rebuild a Linux application

Use trusted inputs and projects on a development machine. Application comparison requires Linux user namespaces, Bubblewrap, util-linux, GNU coreutils and the Debian library layout. Hosted builds need GCC with static libc. Install LLVM BOLT for binary rewriting. Set `OMSKAP_BOLT` to override the default `llvm-bolt-19`.

```sh
sudo apt install bubblewrap util-linux coreutils libc6-dev bolt-19
tool=target/debug/omskap-core
work=$(mktemp -d)
gcc -O2 -s -fno-plt fixtures/stream.c -o "$work/stream"
"$tool" new "$work/project" "$work/stream"
"$tool" cases "$work/project" fixtures/workloads/stream.toml
"$tool" links "$work/project"
"$tool" host-c "$work/project" > "$work/recovered.c"
"$tool" hosted "$work/project"
"$tool" new "$work/cat" /bin/cat
"$tool" cases "$work/cat" fixtures/workloads/cat.toml
"$tool" auto "$work/cat"
"$tool" benchmark "$work/cat" 5
```

In GPUI use **Links** to review dependencies and select the entry for **Auto build**, **Hosted** or **BOLT**. Auto build tries hosted translation first. When translation fails it reports the blocker and tries BOLT. A failed compilation or behavioral comparison stops publication.

![GPUI benchmarking a static GNU cat build on 22 workloads](docs/gnu-cat.png)

**Hosted** finds main through glibc startup or starts at the entry of a freestanding ELF executable, follows direct calls across stripped fragments, binds recognized PLT and RIP-relative GOT calls, and statically links generated SSA code with libc. It needs no original executable at runtime. The bridge translates guest addresses before libc access. It models argc, argv, envp, getenv, errno, a stack guard, open with selected read, create, append and truncate flags, close, read, write, basic character I/O, memory and string operations. See [the adapter list](core/src/ssa/host.rs). Relative relocations initialize .data, .bss, .rodata and .data.rel.ro. The image limit is 16 MiB with a 64 KiB stack and 1 MiB argument and environment area. Heap slots support malloc, calloc, realloc, reallocarray, free and strdup with bounds checks, up to 65,536 live blocks, 16 MiB per block and 64 MiB total. The hosted path allows 256 translated procedures and 50 million block visits. Arbitrary dynamic binding, custom thread storage, constructors and unresolved indirect transfers remain unsupported.

**BOLT** or `bolt DIR` optimizes existing ELF machine code and requires a changed text section. It preserves dynamic dependencies and can leave functions untouched. An optional matching `profile.fdata` in the project enables ExtTSP block ordering. Only unprofiled rewriting was exercised locally.

**Comparison** runs each executable as /app in a separate Bubblewrap namespace with read-only system libraries, a fresh working directory, cleared environment and C locale. Limits include 8 seconds elapsed, 4 CPU seconds, 512 MiB address space and 8 MiB per file. Each trial compares status, stdout, stderr and the final files, hard-link groups and symbolic link targets in the flat work directory. One trial must succeed. Eight default trials cover empty and nonempty stdin, single and multiple files, file plus stdin, missing inputs, recovery and 256 KiB of binary data. Append up to 128 trials with [[case]] entries in cases.toml using name, args, env, stdin, files and optional expected status. See [cat cases](fixtures/workloads/cat.toml). These checks omit file metadata, external effects and untested paths. Toolchain and project files must be trusted.

### Direct Linux I/O from SSA

**Hosted** and **Auto build** support selected Linux x86-64 SYSCALL instructions inside glibc applications and freestanding fixed-address ELF programs. Use **Discover** on older projects, then **Links** to inspect the syscall numbers, resume addresses and terminal blocks. The CLI equivalent for a stripped stream copier is

```sh
cc -nostdlib -static -s fixtures/raw_io.S -o /tmp/raw-io
target/debug/omskap-core new /tmp/raw-project /tmp/raw-io
target/debug/omskap-core links /tmp/raw-project
target/debug/omskap-core hosted /tmp/raw-project
```

The translator requires a known service number and checks it again at runtime. It translates read, write, open, openat, close, lseek, pread64, pwrite64, exit and exit_group through typed calls with checked buffers. Returning operations update RAX with the result or negative errno and RCX with the resume address. R11 models the tracked flags and IF. Exact RFLAGS, fault behavior on invalid guest pointers, arbitrary open flags and dynamic syscall numbers are outside this subset. Discovery takes at most 16 rounds of successor expansion per function.

The raw entry path expects ET_EXEC with no .interp or .dynamic, supported .text and data sections and a proven exit. It builds a 16-byte-aligned initial stack with argc, argv, envp, AT_PAGESZ and AT_NULL. The vector limit is 4,096 slots including terminators. The generated executable uses static libc for I/O. The separate **SSA program** emulation workflow still requires exit-only services.

[The copier](fixtures/raw_io.S) passed nine isolated cases at each of O0 and O3, including a 256 KiB pipe, multiple files and missing-file recovery. [The C test](fixtures/sysio.c) passed nine cases each with glibc startup and with a freestanding entry. It checks positioned I/O, file contents, descriptor errors and environment access. The GPUI Links and Auto build workflow was exercised with the copier's eight default cases.

### GNU coreutils from SSA

The Debian 13 GNU coreutils 9.7 builds below passed **315 isolated comparisons across 29 static rebuilds**. Omskap compiled the reachable SSA and linked Linux libc. It did not embed the input executable. The regression tests check that .interp and .dynamic are absent. They cover the installed versions and selected workloads only. A different distribution or compiler can change the required instructions, imports and startup sequence.

| Program | Input SHA-256 prefix | Cases | Examples |
| --- | --- | ---: | --- |
| cat | 8a5c20c3400a | 22 | File concatenation, pipes, line numbering, escape display, CRLF boundaries and errors |
| echo | 416903b966ea | 14 | Escapes, no newline, POSIX environment, help and version |
| head | d75b123e441e | 12 | Pipe input, negative byte counts and NUL records |
| basename | b4f6fa4b123e | 10 | Suffix stripping and NUL delimiters |
| dirname | 088e052097e3 | 10 | Multiple paths and trailing slashes |
| printenv | 98e8691f429f | 10 | Custom variables and missing values |
| cut | f7f5511ede21 | 10 | Reordered field intervals and byte ranges |
| paste | 8c77451c5122 | 10 | Serial and parallel file merging |
| uniq | 97ff5eaefce9 | 11 | Group counts, field skips, file outputs and NUL records |
| tee | c56e1654da83 | 11 | Append, pipe input, file contents and write-path errors |
| tr | 38ae5272952e | 11 | Character classes, squeeze, delete and binary filtering |
| tail | ca27a636110b | 13 | Pipe suffixes, zero-delimited records, multi-file options and errors |
| sleep | 0637e6d47579 | 11 | Fractional durations, unit parsing and invalid intervals |
| join | 8886a23cb436 | 10 | Duplicate keys, unmatched rows and case folding |
| tsort | 5df9dff9e48e | 10 | Dependency diamond and cycle diagnostics |
| tac | 995cb01180b9 | 11 | Reverse regex searches, malformed patterns and pipe spooling |
| nl | 65b5cf1b0e28 | 11 | Regex filtering, numbering widths and invalid syntax |
| fmt | 6978518e8576 | 10 | Wrapping and split-only mode |
| readlink | 1dcaf494f4de | 11 | NUL output, chains and cyclic links |
| realpath | 43708156c686 | 10 | Canonical paths and missing targets |
| base64 | d366e0e50248 | 11 | Wrapping, decode and malformed input |
| base32 | 8231d307e288 | 10 | Wrapping and padded decode |
| comm | bf9159463e1c | 10 | Sorted inputs and common lines |
| fold | b5ea22849776 | 10 | Byte widths and breaking at spaces |
| expand | e0f08507cff3 | 10 | Explicit tab stops and leading tabs |
| unexpand | 1e9b51c41b9b | 10 | All spaces and leading spaces |
| link | 75d8b0595bec | 10 | New directory entries and duplicate names |
| unlink | 9a4436291a11 | 8 | File removal and errors |
| true | b381cc8c55ec | 8 | Exit status and empty output |

The paste, uniq, tee and tr static builds passed the same 43 cases at both O0 and O3. With three runs per case, the original and O3 median wall times in microseconds were 6,253 → 5,511 for paste, 8,109 → 7,303 for uniq, 7,741 → 6,959 for tee and 10,455 → 8,682 for tr. These include sandbox startup and vary with host load. They do not establish a throughput improvement.

New projects allow 4,096 instructions per function. Older projects may need max_instructions raised in project.toml and a fresh Discover for large routines such as tail main. The tail and sleep suites passed at both O0 and O3. Follow mode and timing accuracy are unverified.

The default suite uses disposable files. It compares each hard-link group by name across the two isolated runs and reads symlink targets without following them. Ownership, timestamps and file modes are outside the comparison. Passing these trials does not establish equivalence for every invocation. The rebuilt executables run with normal process privileges when launched directly. Use Omskap's isolated comparison for tests.

[The Linux runtime](core/src/ssa/libc.c) maps selected glibc services, including getopt and getopt_long, option globals, environ, fstat, descriptor operations, locale queries and translated callbacks for exit handlers and qsort. The runtime translates up to 256 poll descriptors, supports default and ignored signal dispositions, accepts null-buffer setvbuf and implements a restricted integer and string format language for sprintf and snprintf including fortified variants. Terminal-call analysis checks ELF unwind frame ends and follows branches and loops to avoid decoding padding after functions that cannot return. Callbacks can enter only generated procedures selected from discovered code addresses. The runtime supports up to 64 exit handlers, 16 nested callbacks and 4,096 arguments for option parsing. It expects the x86-64 glibc ABI. Locale behavior outside the tested C locale, arbitrary FILE internals, custom initialization and arbitrary callback signatures remain unsupported.

[GNU regex translation](core/src/ssa/regex.c) keeps up to 64 compiled expressions in host storage. It translates re_compile_pattern and re_search, including backward search, the re_syntax_options copy relocation and signed capture offsets. The guest receives opaque tokens. Pattern text is limited to 1 MiB and searches to 1,022 subexpressions. Custom translation tables, externally supplied compiled buffers and general POSIX regex APIs remain unsupported. Both tac and nl passed the suites at O0 and O3.

### Repeat a comparison

Use **Load cases** at the ELF entry or `omskap-core cases DIR FILE` to validate and replace the project's additional TOML trials. `omskap-core cases DIR` lists the active workload. Set `pipe = true` to connect both standard input and standard output to real pipes. `stdin_file = "binary"` feeds the 256 KiB binary fixture. A trial can instead name another regular file in its flat work directory. Add a symbolic link with `symlinks = { alias = "first" }`. Both names must be plain filenames and link names must be unused. See [readlink cases](fixtures/workloads/readlink.toml). Pipe I/O runs concurrently with bounded output. See [the cat workload](fixtures/workloads/cat.toml).

**Benchmark** repeats every case three times against the last published application for the selected profile. The CLI accepts 1–15 repetitions. A new build records its artifact hash. Benchmarking checks that hash, snapshots the artifact, alternates execution order and compares every repetition before reporting medians. Workload and artifact digests are saved with the report. Rebuild once if an older project has no recorded digest. Each number includes namespace and process startup. For even sample counts, the median averages the middle pair.

### Static build measurements

With GCC 14, `-O3 -flto -mtune=alderlake` and the same inputs, local bit analysis removed redundant masks and unsigned comparisons. The first two columns below measure generated C bytes. The final two measure static executable bytes. The native sizes were unchanged by bit analysis alone. Specializing each libc wrapper for its constant service number then allowed GCC to discard unused adapters and static library dependencies.

| Program | C before | C after | ELF before specialization | ELF after specialization |
| --- | ---: | ---: | ---: | ---: |
| cat | 555,384 | 514,976 | 1,094,480 | 951,360 |
| tail | 1,309,469 | 1,209,057 | 1,277,624 | 1,195,360 |
| tsort | 785,986 | 729,969 | 1,156,216 | 1,017,544 |

These builds passed 45 isolated comparisons. Five runs per case measured sandbox-inclusive median wall times in microseconds of 13,638 → 14,407 for cat, 11,398 → 11,856 for tail and 9,897 → 8,998 for tsort (original → rebuilt). The results vary with system load and do not show a consistent speedup. For a reproducible comparison, run `host-c DIR` into a file before and after the change, use `hosted DIR` for the linked artifact and keep the profile and input hash fixed.

In an earlier build on this host the optimized static cat executable shrank from 1,012,896 to 967,888 bytes after cross-block liveness. A five-repetition comparison after that change measured 12,893 µs for the original and 12,436 µs for the rebuild across the 22 case medians. Individual results varied. The 256 KiB pipe took 11,400 vs 9,410 µs, while the same data from a file took 12,595 vs 14,819 µs. These sandbox-inclusive numbers do not establish a general speedup.

### Other installed applications

On Debian 13, four additional stripped system utilities compiled from SSA using **Hosted**. The regression test checks each output for absence of both .interp and .dynamic and compares the original and rebuilt processes. All 51 cases passed. Only the listed builds and workloads were verified. Package upgrades can change both the code and required imports. Timings are median wall times across one run of each case including namespace startup. Two utilities were slower in this run. These numbers do not establish a general speedup.

| Utility | Input SHA-256 prefix | Cases | Original µs | Static µs | Additional behavior exercised |
| --- | --- | ---: | ---: | ---: | --- |
| lessecho | ea86a5f15922 | 13 | 8901 | 10078 | Quoting, metacharacters, custom delimiters and errors |
| kpseaccess | 07665aa7314e | 14 | 8365 | 10803 | Read, write and execute checks, missing files, help and version |
| kpsereadlink | 6d7fa5fa75cd | 13 | 10018 | 9049 | Two symlink targets in the sandbox, regular files, help and version |
| bdftruncate | 695546ae8733 | 11 | 11400 | 10016 | Font encoding thresholds and wide-character filtering |

```sh
sudo apt install less texlive-binaries xfonts-utils
tool=target/debug/omskap-core
work=$(mktemp -d)
for name in lessecho kpseaccess kpsereadlink bdftruncate
do
    "$tool" new "$work/$name" "/usr/bin/$name"
    cp "fixtures/workloads/$name.toml" "$work/$name/cases.toml"
    "$tool" hosted "$work/$name"
done
```

![GPUI Auto build reporting 13 passing comparisons for lessecho](docs/lessecho.png)

The [stdio bridge](core/src/ssa/stdio.c) uses opaque file handles, including stdin, stdout and stderr via ELF COPY relocations. It supports up to 61 extra streams, simple read/write/append modes, buffered reads and writes, line input, flushing and error checks. Read-only glibc stream views expose flag bits and empty buffer cursors for inlined character I/O. Formatted output reads SysV integer arguments from registers, the guest stack or a guest va_list. Supported conversions include decimal, hex, octal, characters, strings and precision-limited strings. Unsupported conversions abort. Guest formats never reach libc as format arguments. Fortified printf entry points use the same restricted formatter. Tests include 512-byte nonterminated strings and compare output file bytes at two compiler settings. Ctype lookup assumes glibc in the C locale.

### Local measurements

GCC 14 stripped builds of [stream](fixtures/stream.c) passed ten hosted comparisons each at -O0 non-PIE, -O2 with GOT calls, -O2 with stack protection and -Os PIE. [Reverse](fixtures/reverse.c) passed 16 cases with growing heap buffers. [Vectors](fixtures/vectors.c) passed 20 cases on AVX2 hardware. The following earlier BOLT measurements use its own function inventory and the original 13-case cat suite. The current BOLT regression exercises all 22 cases. Wall times are medians across heterogeneous single-run trials including sandbox startup. The mixed results give no reliable speedup estimate.

| Installed utility | BOLT functions rewritten | Cases passed | Original µs | Rewritten µs |
| --- | ---: | ---: | ---: | ---: |
| cat | 114 / 178 | 13 | 4595 | 4849 |
| ls | 327 / 446 | 8 | 5565 | 6012 |
| sort | 258 / 387 | 8 | 6827 | 5938 |

For SSA function exports, a separate warm benchmark compares the dispatcher and direct control flow. The local 53-step accumulator measured 128 vs 61 ns per call and a four-word transform measured 69 vs 62 ns. These medians use seven groups of 512 calls including timer overhead and excluding buffer reset. Both paths use generated code.

### Recompile a recursive sort

Install Python 3 with venv and GNU coreutils for tracing and SSA validation. The generated runner needs neither Python nor the original file. Use a new project directory for each import.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-trace.txt
export OMSKAP_PYTHON="$PWD/.venv/bin/python"
gcc -O2 -fno-tree-vectorize -nostdlib -static -s -Wl,-e,sort_words fixtures/loops.c -o /tmp/sort-words
entry=$(readelf -h /tmp/sort-words | awk '/Entry point/{print $4}')
tool=target/debug/omskap-core
"$tool" new /tmp/sort-project /tmp/sort-words
"$tool" ssa /tmp/sort-project "$entry"
"$tool" trace /tmp/sort-project "$entry" @ 10 : 9 0 8 2 3 1 8 7 4 5
"$tool" scan /tmp/sort-project
"$tool" ssa-c /tmp/sort-project "$entry" > /tmp/sort.c
"$tool" ssa-export /tmp/sort-project "$entry" @ 10 : 9 0 8 2 3 1 8 7 4 5
/tmp/sort-project/ssa-*-hybrid-O3 @ 10 : 9 0 8 2 3 1 8 7 4 5
# 5 0 1 2 3 4 5 7 8 8 9
target/debug/omskap /tmp/sort-project
```

Select **SSA** to inspect block arguments, values and exits. **Trace** and **SSA export** accept the arguments shown above. Supply up to six unsigned SysV integer arguments in decimal or hex. Each `@` points to the same 256-byte buffer. After `:`, supply up to 64 little-endian u32 words. Missing arguments and words default to zero. A runner prints RAX followed by the supplied words after execution. Run **Discover** after a trace to merge observed calls. The basic **Buildable only** filter, pseudocode, **Validate** and **Export** cover the older restricted backend independently of SSA eligibility.

### SSA and execution boundaries

- **Lifting** uses iced-x86 for decoding and emits bit-vector operations with local IDs, instruction provenance and explicit memory effects. Edges pass a sparse state tuple, with slot 0 for memory, 1–16 for general registers in x86 encoding order and 17–21 for CF, ZF, SF, OF and PF. Slots 22–23 hold symbolic FS and GS bases, 24–55 hold pairs of 64-bit XMM lanes, 56 holds DF and 57–88 store upper YMM lanes. Blocks split at calls. Loop backedges and joins pass updated values in parallel. The optimized path tracks definitely and possibly set bits within each block, folds constants, shares pure expressions and drops unused values while preserving ordered reads and writes. A backward liveness pass propagates slot dependencies around loops and through both branch arms. It preserves the complete state at calls, returns, unknown transfers and graph boundaries. On the tested cat build it reduced emitted state writes from 6,380 to 4,026 across 42 generated procedures. These counts describe generated C before GCC optimization.
- **Integer coverage** includes GPR aliases, MOV, MOVZX, MOVSX, MOVSXD, LEA, ADD, ADC, SUB, SBB, INC, DEC, NEG, AND, OR, XOR, NOT, TEST, CMP, MUL, IMUL, DIV, IDIV, SHL, SHR, SAR, CWD, CDQ, CQO, CDQE, ROL, ROR, CLC, STC, CMC, BSWAP, register and memory BT/BTC/BTR/BTS, BSF, BSR, CMOVcc, SETcc, Jcc, JMP, near CALL, plain RET, 64-bit PUSH, register POP, LEAVE, NOP and ENDBR64. Only selected operand forms are supported. Do not rely on architecturally undefined flags. Division checks zero divisors and quotient overflow. FS and GS references can lift but require a thread environment for export. Aligned memory XCHG and selected LOCK forms of CMPXCHG, XADD, ADD, SUB, INC, DEC, AND, OR and XOR lower to sequentially consistent GCC atomic operations. Tests compare single-threaded results, flags and memory with Unicorn. Guest thread scheduling, contention and unaligned atomic access remain unsupported.
- **Data movement** includes CLD, STD, directional MOVSB/W/D/Q and STOSB/W/D/Q with 64-bit addresses and optional REP, with a separate 50,000-element runner budget. Legacy XMM support includes MOVD/Q, MOVDQA/U, MOVAPS/UPS/APD/UPD, bitwise AND/OR/XOR, PADDQ, PSUBQ, PUNPCKLQDQ/HQDQ and SHUFPD. Aligned memory forms check alignment. Selected VEX moves, logic, VPADDD/Q, VPSUBD/Q, VPMULLD and VZEROUPPER support 128/256-bit data. Legacy PADDD, PSUBD, PMULLD, PSLLDQ, PSRLDQ, PSHUFD, low and high unpack operations and selected legacy and VEX PCMPEQ and PCMPGT forms also lift.
- **Floating point** includes selected scalar SSE moves, min/max, comparisons, signed integer conversions, precision changes and ADD/SUB/MUL/DIV on single and double values. Packed SSE and AVX arithmetic uses explicit lanes. Byte and word wrapping adds and subtracts, low word multiplies and signed-source saturating PACK operations preserve independent 128-bit halves on AVX2. SSE and VEX sign masks extract byte, single and double sign bits. Generated C disables contraction. MXCSR modes, exception flags and exact NaN payloads remain outside validation.
- **Discovery** propagates constants through a worklist and joins agreeing predecessor values. A second worklist joins finite sets across branches and loops, propagates SysV callee-saved registers and widens growing sets at loop headers while preserving invariant registers. It uses masks, unsigned range checks, conditional alternatives and read-only tables with up to 512 values per set. ELF RELA and packed RELR evidence identifies address-taken code and relocated callback tables. For ELF, discovery also propagates addresses of known functions through the six SysV integer argument registers, direct calls and tail jumps. The analysis starts from RIP-relative LEA references, limits each input slot to 64 candidates and saves guarded callback edges in SQLite. Stack-passed callbacks and arbitrary heap-loaded pointers remain unresolved. Direct code generation checks up to 64 candidate call targets at each site and traps on a missing target. Candidates can be spurious. A trace records concrete visited addresses and call targets in SQLite. Discover merges observed calls by instruction address and refreshes older indirect analysis on demand. **Explore** or `explore DIR HEX [ARGS : WORDS]` varies scalar inputs or buffer contents for up to 128 probes, records new paths, merges observed indirect calls and jumps and repeats discovery. Set saturation in project.toml to 1–64 consecutive probes without new edges (default 12). When an enum lacks a nearby range check, discovery recognizes a sign-extended relative table lookup in SSA. It scans up to 512 entries, stopping at a non-code destination, data boundary or next RIP-relative LEA reference. Missing or spurious references can distort the estimate. Generated indirect transfers still guard targets. Run Discover again to refresh older projects. Saturation cannot prove all dynamic targets were found.
- **Tracing** runs a Python Unicorn helper on a verified copy of an x86-64 ELF. Load segments are read-only, limited to 64 MiB. Each case gets a fresh 64 KiB stack and buffer, a return sentinel and a 50,000-instruction limit. No dynamic loader, imports, system calls or OS emulation. Only use trusted projects and fixtures in a controlled environment.
- **Static export** translates the reachable SSA blocks to C procedures with direct branches and calls, checked return addresses and a depth limit of 1,024. GCC allocates registers and uses LTO at -O3. Function export retains a bounded dispatcher for fallback and comparison. Inspect the automatic and dispatcher sources with `ssa-c` and `ssa-reference`. Limits are 128 functions, 4,096 input instructions, 1 MiB of ELF .rodata and 50,000 dispatched blocks per run. Unsupported instructions and missing direct successors stop generation. Unknown transfers and unmapped accesses fail at runtime. This produces a function runner with an argument adapter. For process inputs and libc see Hosted above.
- **Differential validation** checks RAX and all 256 buffer bytes from the dispatcher and eligible direct builds against Unicorn on the seed and 96 generated cases before publishing. Buffer mode keeps argument values including lengths fixed and varies the words. Scalar mode varies registers. Use bounded workloads. Passing cases give evidence for tested inputs only. Registers other than RAX, external side effects and resource usage are outside this comparison.
- **Profiles** can be selected with `omskap-core profile DIR meteor`, `generic` or `host`, or by cycling **Target**. The host option passes `-march=native`. These executables may fail on a different CPU. The default Meteor Lake setting uses a scheduling approximation. GPU and graphics fields remain descriptive.

### Measure lift coverage

Choose **Coverage** or run `target/debug/omskap-core coverage DIR`. The report counts candidates that lift, how many of these have incomplete discovery, and the first unsupported operation for each failed lift. The report also counts indirect sites with discovered code targets, observed call sites and values removed by trial simplification. Counts include candidates in partial functions. GPUI checks controls between results and may finish a pending batch first.

Local Linux samples with default discovery limits gave the following results. Hash prefixes identify the input builds. The counts can change with compiler, binary version and discovery settings.

| Program | SHA-256 prefix | Candidates | Lifted | Partial among lifted |
| --- | --- | ---: | ---: | ---: |
| paste | 8c77451c5122 | 167 | 166 | 125 |
| uniq | 97ff5eaefce9 | 188 | 187 | 136 |
| tee | c56e1654da83 | 189 | 188 | 135 |
| tr | 38ae5272952e | 185 | 184 | 140 |
| ls | 833d6f9cf3ed | 443 | 441 | 299 |
| cat | 8a5c20c3400a | 175 | 174 | 130 |
| sort | 4bf4f14424fa | 383 | 380 | 255 |
| tail | ca27a636110b | 270 | 269 | 186 |
| tsort | 5df9dff9e48e | 174 | 173 | 128 |

These counts describe the instructions reached by discovery. Even a complete lift can depend on unavailable imports, TLS, process startup or other runtime state. GNU cat now passes the hosted tests. The tested ls and sort builds still rely on binary rewriting.

### Analysis scaling

CLI coverage reads one SQLite snapshot in batches of 64 encoded function bodies. Workers deserialize, lift and simplify independently, then merge counts and lowest blocker addresses deterministically. GPUI uses parallel lifting on its in-memory project. Set RAYON_NUM_THREADS to control the worker pool.

A local debug-build comparison on the same 4,096-candidate /usr/bin/python3 snapshot (SHA-256 prefix 889c603f0d17) produced byte-identical reports before and after batching. Median wall time across three alternating runs fell from 6.45 to 3.91 seconds and median peak RSS from 79.7 to 23.0 MiB. Concurrent builds and shared CPU load introduce timing noise. The subsequent atomic and exchange implementation raised lifting on that snapshot from 3,932 to 4,070 candidates, including 624 partial lifts. This sample hit the discovery cap. It measures analysis only.

### Reproduce the vertical slice

From the checkout, use a fresh project path each time.

```sh
cc -nostdlib -static -s fixtures/tiny.S -o /tmp/tiny
target/debug/omskap-core new /tmp/demo /tmp/tiny
target/debug/omskap-core list /tmp/demo
target/debug/omskap-core buildable /tmp/demo
target/debug/omskap-core scan /tmp/demo
target/debug/omskap-core rebuild /tmp/demo
/tmp/demo/program-401000-hybrid-O3 || test "$?" -eq 34
target/debug/omskap-core cfg /tmp/demo 401013 > /tmp/branch.dot
target/debug/omskap-core source /tmp/demo 401013 > /tmp/recovered.c
target/debug/omskap-core show /tmp/demo 401020
target/debug/omskap-core validate /tmp/demo 401020
target/debug/omskap-core export /tmp/demo 401013
/tmp/demo/graph-401013-hybrid-O3 0   # prints 0
target/debug/omskap-core export /tmp/demo 401020
/tmp/demo/leaf-401020-hybrid-O3 9    # prints 34
target/debug/omskap /tmp/demo
```

Adjust addresses to match list if your linker chooses a different base. The three stripped functions are the entry point, a branch with two returns and an arithmetic leaf computing 3x + 7 modulo 2³². Both the branch and leaf support function export. The PE test links the same bytes into a Windows container exclusively for static parsing.

The test suite also builds a stripped C function using the host compiler. To inspect its generated instructions, run

```sh
cc -O2 -nostdlib -static -s -fcf-protection=none -Wl,-e,score fixtures/score.c -o /tmp/score
target/debug/omskap-core new /tmp/score-project /tmp/score
```

### Rebuild a freestanding exit-only program

Select the ELF entry and choose **SSA program**, or use the following commands with Unicorn installed.

```sh
cc -nostdlib -static -s fixtures/process.S -o /tmp/loop-entry
target/debug/omskap-core new /tmp/entry-project /tmp/loop-entry
target/debug/omskap-core ssa-rebuild /tmp/entry-project
/tmp/entry-project/process-*-hybrid-O3 || test "$?" -eq 60
```

This path starts at a fixed-address ELF entry, links its supported SSA blocks and calls, and translates Linux exit or exit_group into a return from the generated main. Each system transfer must have a statically known exit service number. The program can compute its status at runtime. Unicorn intercepts the exit without forwarding any system calls. Publication requires the same eight-bit status and empty stdout and stderr. Only use programs independent of initial register contents and process inputs. The guest starts with zeroed general registers except for a 16-byte-aligned stack pointer above a zeroed stack. There is no argc, argv, environment, auxiliary vector, writable image data, TLS, dynamic loading or general I/O. Function mode continues to reject system transfers.

### Rebuild the fixture as a program

Select the entry address and click **Rebuild program**. For tiny.S the output takes no input, prints nothing and exits with code 34. **Export** on a supported function instead produces a decimal command-line adapter.

The rebuild path in core/src/process.rs accepts only static x86-64 Linux ET_EXEC files with one nonwritable executable segment starting at entry. Startup must load an immediate into EDI, call the function at entry + 19, move EAX into EDI, load syscall 60 and execute syscall. The verified function graph must cover the remaining segment contiguously. Dynamic loading, TLS, general I/O and other startup sequences are unsupported.

The rebuilt graph undergoes 65,536 input comparisons. A separate process test compares exit code, stdout and stderr with a freshly linked reference containing only the checked startup and graph bytes. The application never launches the imported file. The integration suite additionally runs the repository's own trusted fixture directly. Publication requires both checks to pass.

### Export one supported function

Use **Buildable only** or the CLI buildable command to list supported functions, including callers. The CLI leaves command restricts the list to arithmetic leaves. Selection is a preflight check. Validation also verifies the bytes against the project input. The footer shows the latest recorded comparison for the selected address, CPU, target and optimization level. Earlier project snapshots retain their text reports but need a new validation to populate this view.

**Export** rebuilds and compares the selected function and its reachable callees, then statically links the exact passing object with a small decimal command-line adapter. The host needs static libc development files (libc6-dev on Debian). The executable is saved alongside project.toml. Its filename contains the address, tuning profile and optimization level. Repeating export with the same settings replaces that file on success. Move it to another Linux x86-64 machine without the input, project or Rust runtime.

The scalar adapter accepts one unsigned decimal integer from 0 through 4294967295 and prints the unsigned return value. Invalid input exits with code 2. This interface runs the selected function and its dependencies. It does not reproduce the original executable's startup or I/O.

### Validate memory updates

![GPUI showing the four-word ABI and successful static export](docs/buffer.png)

For straight-line functions that start by loading a 32-bit word from RDI, the lifter can infer a four-word mutable buffer. This is a supported calling convention for testing, not a recovered C type guarantee. Only fixed, aligned offsets 0, 4, 8 and 12 are allowed. The pointer cannot be reassigned. Supported memory forms use MOV, ADD, SUB and XOR with register operands. Indexed access, wider loads, pointer arithmetic, nested calls and conditional paths are excluded for this ABI.

```sh
gcc -O2 -fcf-protection=none -nostdlib -static -s -Wl,-e,update fixtures/scalars.c -o /tmp/update
target/debug/omskap-core new /tmp/update-project /tmp/update
# Substitute the entry address reported by new if the compiler layout differs.
target/debug/omskap-core export /tmp/update-project 4010a0
/tmp/update-project/buffer-4010a0-hybrid-O3 1 2 3 4
```

The adapter prints `3 1 2 0 16`. The first value is the return, followed by all four words after execution. The validation harness passes separate identical buffers to both functions and compares all 16 bytes and the return for 65,536 cases. The input fixture uses a function as its entry for analysis only. Do not run it directly.

### Follow a branch

Select the middle function in the fixture. **Taken** follows the zero case to XOR and RET. **Fallthrough** shows the call and return. **All** restores both panes to the full function. Pseudocode, reconstruction and validation always apply to the entire selected function.

![Branch navigation in GPUI](docs/branches.png)

The CLI cfg command writes Graphviz DOT to standard output. Render the example with `dot -Tsvg /tmp/branch.dot -o /tmp/branch.svg` if Graphviz is installed. Dashed nodes indicate known targets outside the decoded instructions.

## How it works

- **src/main.rs** owns the GPUI workbench. A worker thread handles dialogs, persistence, discovery, inference and compilation. A channel posts events to the UI. One operation runs at a time. Pause and cancel are cooperative at function boundaries. The function list refreshes after completion or cancellation.
- **core/src/lib.rs** uses object for executable text sections and symbols, then iced-x86 for recursive traversal. Breadth-first queues deduplicate addresses, starting from entry, defined text symbols, ELF .eh_frame records (via gimli) and PE .pdata runtime function records. Direct near calls enqueue new functions. Conditional jumps explore both paths. Machine IR records instruction addresses, original bytes, opcode IDs, formatted assembly and intraprocedural successors. Calls are separate function edges. Partial indicates a decoding or traversal limit, indirect transfer or unsupported flow such as syscall. Decoded does not guarantee correct boundaries. Branches to separate entry, symbol or unwind starts become cross-function dependencies. Other tail jumps can merge functions and thunks can count as functions.
- **Project storage** uses input.bin, project.toml and analysis.sqlite3. SHA-256 binds the input to the project. Opening a legacy project imports analysis.json once and retains the original. SQLite stores one row per function, indexed call edges, trace records and a serialized history of reports and drafts. Discovery checkpoints dirty rows every 128 changed functions and at normal stop. A crash may lose the current batch. The default limits are 4,096 functions and 2,048 instructions per function. Raising max_instructions and scanning again revisits marked truncations. A revision check rejects stale saves and artifact publication. Use one writer and edit TOML with the app closed. Configuration, executable renames and database commits do not share a crash-atomic transaction. CLI show, cfg and ssa stream the input hash and fetch one indexed function without loading history. Full project open still loads all function bodies.
- **core/src/leaf.rs** lifts exact encodings to a small unsigned arithmetic IR. The initial instruction can be mov eax,edi (89 f8), imul eax,edi,imm8 (6b c7), or lea eax,[rdi + disp8] (8d 47) with optional scaled RDI index (8d 44 plus SIB with both registers RDI), followed by zero or more imul eax,eax,imm8 (6b c0), add/sub/xor eax,imm8 (83 c0/e8/f0), then ret (c3), at most 64 instructions total. Linux SysV uint32_t input and return only. The same deterministic lift produces pseudocode and C. The generic profile uses -mtune=generic. The Meteor Lake profile approximates hybrid CPU scheduling with -mtune=alderlake. Xe-LPG and Vulkan are metadata.
- **core/src/scalar.rs** handles additional straight-line compiler output using immutable 32-bit values. Only EDI is defined at entry. Supported forms include register moves, constants, LEA arithmetic, wrapping add/subtract/multiply, logical shifts by constants, bitwise operations, negation, unsigned CMP with conditional moves and sign selection after NEG. Outside the four-word mode, memory accesses, undefined register reads and callee-saved register writes fail preflight. Direct input comparisons add the threshold and both neighbors to the validation cases.
- **core/src/program.rs** reconstructs a pure u32 function from contiguous code. An optional test edi,edi or cmp edi,imm8/imm32 followed by a short or near forward comparison branch splits two disjoint return paths. Equality, unsigned and signed ordering are supported. Up to 64 skipped alignment bytes between the first return and branch target are replaced with traps in the validation harness. Program rebuild still requires contiguous coverage. Each path is an arithmetic leaf, a constant return (xor eax,eax or mov eax,imm32) or a direct relative call forwarding the input, immediately followed by ret. At most 32 functions may occupy a span of 1 MiB. Recursion, overlaps, unknown callees and mismatched edges fail preflight. The source command emits compilable C for this subset.
- **Validation** in core/src/native.rs checks the whitelisted bytes against the input text, embeds those bytes at their original relative distances in a temporary native harness, and compares GCC output on 65,536 deterministic values including boundary cases. On a return mismatch the report records the first failing input and both values. Previously published artifacts remain in place. Only passing objects are published as leaf-*.o or graph-*.o with symbol recovered. Timings are single CPU-time samples over a million calls including loop overhead. They can vary widely. Import never starts the original program. Use trusted projects and a controlled development machine. This is not an execution sandbox.

## Optional OpenAI drafts

Set OPENAI_API_KEY securely in the launching process. Use Model to set the model and reasoning effort (blank omits reasoning). Reconstruct or `target/debug/omskap-core ai /tmp/demo 401020` explicitly sends a request to the official Responses API. Allow HTTPS to api.openai.com. Only use inputs you have permission to share.

**core/src/ai.rs** sends up to 128 instructions including their bytes, platform, available lift, and up to eight adjacent function names, addresses and short prior summaries. curl reads the authorization header from stdin. Streaming updates the byte count. Cancellation is checked on incoming lines with a 120-second request timeout. Completed structured drafts and usage are cached by request hash in SQLite. Small functions may also include up to 6,000 characters of simplified SSA and a bounded indirect target list. The UI shows the latest draft. Free-form drafts remain review-only.

**Propose** or `propose DIR HEX ATTEMPTS` requests a separate typed candidate for supported pure u32 functions. Choose 1–3 attempts. Rust renders a restricted sequence of operations into C. Raw model source is never compiled. An isolated GCC harness compares 65,536 inputs and can send a failing counterexample back for correction. Inspect **Versions** or `proposals DIR HEX`. **Accept** or `accept DIR HEX ID` rechecks a passing version and selects it for basic `export`, which validates again. **Revert** or `revert DIR HEX` restores deterministic selection and keeps previous artifacts. Offline provider tests cover wrong answers, correction, selection and rollback. Live requests were unverified.

Preview dependency order offline with `omskap-core ai-plan DIR HEX LIMIT`. **AI graph** or `omskap-core ai-graph DIR HEX LIMIT` requests drafts in callee-first order, using earlier summaries and checkpointing each result. The limit must be 1–32 functions. Oversized plans and missing dependencies stop before any requests. Cycles visit each function once. Repeat after cancellation to reuse identical cached requests. No trace buffers are included.

Set output_tokens in project.toml. To enable estimated spending checks, append a pricing table and substitute current rates for these illustrative values.

```toml
[pricing]
model = "gpt-5-mini"
input_per_million = 1.0
output_per_million = 4.0
budget_usd = 0.50
```

The guard sums priced drafts and reserves an estimate based on request bytes plus overhead and the output cap. It excludes failed, canceled, unpriced and external requests. It cannot enforce a provider billing limit. Update rates when changing model. Without pricing there is no spending check.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
# Full local suite also requires the Debian 13 utilities listed above,
# Unicorn, BOLT, Bubblewrap and AVX2 for the hardware comparison
OMSKAP_PYTHON="$PWD/.venv/bin/python" cargo test --workspace --locked -- --include-ignored
```

See [implementation checklist](CHECKLIST.md). The fixture and implementation are distributed under the repository's Apache 2.0 license.
