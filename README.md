# Omskap

An experimental Linux x86-64 workbench for inspecting PE and ELF files and recompiling bounded integer call graphs and a narrow class of freestanding programs. The GPUI app and CLI use the same Rust analysis library. No API key is needed for discovery, compilation or tests.
![GPUI inspecting the stripped arithmetic fixture](docs/workbench.png)

## Run

Use current stable Rust with rustfmt and Clippy, GNU binutils with the i386pep linker emulation, GCC 12+, an X11 session (or XWayland), and a Vulkan driver. Debian 13 packages include:

```sh
sudo apt install build-essential binutils pkg-config libssl-dev libfontconfig-dev libxcb1-dev libxkbcommon-x11-dev mesa-vulkan-drivers zenity curl
cargo build --locked --workspace
cargo run --locked -p omskap
```

**New project** opens a Zenity file picker. Select an executable, then name a **new directory** in an existing parent. Discovery starts automatically. Open restores the whole directory. Discover resumes a checkpoint. Search filters names, hexadecimal addresses or discovery sources such as `unwind` and `direct call`. Click a caller or callee to navigate. Target toggles generic and Intel profiles. Optimize switches between -O0 and -O3. When enabled, Omskap combines adjacent arithmetic into a wrapping multiply and add, preserving XOR boundaries. The pseudocode pane previews changed steps before validation. Validate builds, compares and times the selected supported function.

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
- **core/src/lib.rs** uses object for executable text sections and symbols, then iced-x86 for recursive traversal. Breadth-first queues deduplicate addresses, starting from entry, defined text symbols, ELF .eh_frame records (via gimli) and PE .pdata runtime function records. Direct near calls enqueue new functions. Conditional jumps explore both paths. Machine IR records instruction addresses, original bytes, opcode IDs, formatted assembly and intraprocedural successors. Calls are separate function edges. Partial indicates a decoding or traversal limit, indirect transfer or unsupported flow such as syscall. Decoded does not guarantee correct boundaries. Tail jumps can merge functions and thunks can count as functions.
- **Project storage** consists of a portable input.bin copy, project.toml and an analysis.json snapshot keyed by virtual address. SHA-256 is checked on open and before analysis. Individual files are atomically replaced. Discovery checkpoints every 128 new functions and on normal stop. Resume reconstructs queues from existing edges. A crash can lose the latest batch. Use one writer. Large projects incur full snapshot rewrites. Edit TOML with the app closed. max_functions and max_instructions default to 4096 and 2048. Raising the latter requires a new project to revisit truncated bodies.
- **core/src/leaf.rs** lifts exact encodings to a small unsigned arithmetic IR. The initial instruction can be mov eax,edi (89 f8), imul eax,edi,imm8 (6b c7), or lea eax,[rdi + disp8] (8d 47) with optional scaled RDI index (8d 44 plus SIB with both registers RDI), followed by zero or more imul eax,eax,imm8 (6b c0), add/sub/xor eax,imm8 (83 c0/e8/f0), then ret (c3), at most 64 instructions total. Linux SysV uint32_t input and return only. The same deterministic lift produces pseudocode and C. The generic profile uses -mtune=generic. The Meteor Lake profile approximates hybrid CPU scheduling with -mtune=alderlake. Xe-LPG and Vulkan are metadata.
- **core/src/scalar.rs** handles additional straight-line compiler output using immutable 32-bit values. Only EDI is defined at entry. Supported forms include register moves, constants, LEA arithmetic, wrapping add/subtract/multiply, logical shifts by constants, bitwise operations, negation, unsigned CMP with conditional moves and sign selection after NEG. Outside the four-word mode, memory accesses, undefined register reads and callee-saved register writes fail preflight. Direct input comparisons add the threshold and both neighbors to the validation cases.
- **core/src/program.rs** reconstructs a pure u32 function from contiguous code. An optional test edi,edi or cmp edi,imm8/imm32 followed by a short or near forward comparison branch splits two disjoint return paths. Equality, unsigned and signed ordering are supported. Up to 64 skipped alignment bytes between the first return and branch target are replaced with traps in the validation harness. Program rebuild still requires contiguous coverage. Each path is an arithmetic leaf, a constant return (xor eax,eax or mov eax,imm32) or a direct relative call forwarding the input, immediately followed by ret. At most 32 functions may occupy a span of 1 MiB. Recursion, overlaps, unknown callees and mismatched edges fail preflight. The source command emits compilable C for this subset.
- **Validation** in core/src/native.rs checks the whitelisted bytes against the input text, embeds those bytes at their original relative distances in a temporary native harness, and compares GCC output on 65,536 deterministic values including boundary cases. On a return mismatch the report records the first failing input and both values. Previously published artifacts remain in place. Only passing objects are published as leaf-*.o or graph-*.o with symbol recovered. Timings are single CPU-time samples over a million calls including loop overhead. They can vary widely. Import never starts the original program. Use trusted projects and a controlled development machine. This is not an execution sandbox.

## Optional OpenAI drafts

Set OPENAI_API_KEY securely in the launching process. Use Model to set the model and reasoning effort (blank omits reasoning). Reconstruct or `target/debug/omskap-core ai /tmp/demo 401020` explicitly sends a request to the official Responses API. Allow HTTPS to api.openai.com. Only use inputs you have permission to share.

**core/src/ai.rs** sends up to 128 instructions including their bytes, platform, available lift, and up to eight adjacent function names, addresses and short prior summaries. curl reads the authorization header from stdin. Streaming updates the byte count. Cancellation is checked on incoming lines with a 120-second request timeout. Completed structured drafts and usage are cached by request hash in analysis.json. The UI shows the latest draft. No generated text is executed or accepted.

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
```

See [implementation checklist](CHECKLIST.md). The fixture and implementation are distributed under the repository's Apache 2.0 license.
