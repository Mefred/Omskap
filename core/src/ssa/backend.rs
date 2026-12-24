//! Translate SSA, never disassembly text or model responses, into freestanding
//! function bodies with bounded dispatch and explicit virtual memory.
use super::*;
use crate::{
    Project, native,
    probe::{self, Case},
};
use anyhow::{Context, bail};
use std::{collections::BTreeSet, fs, process::Command};

fn expression(op: Op) -> String {
    match op {
        Op::Divide {
            low,
            high,
            rhs,
            width,
            signed,
            remainder,
        } => format!(
            "divide(v{high},v{low},v{rhs},{width},{},{})",
            signed as u8, remainder as u8
        ),
        Op::MulHigh {
            a,
            b,
            width,
            signed,
        } => format!("mul_high(v{a},v{b},{width},{})", signed as u8),
        Op::BitIndex(a, reverse) => {
            if reverse {
                format!("v{a} ? 63-__builtin_clzll(v{a}) : 0")
            } else {
                format!("v{a} ? __builtin_ctzll(v{a}) : 0")
            }
        }
        Op::Copy {
            src,
            dst,
            count,
            stride,
            bytes,
            ..
        } => format!("copy_elements(v{dst},v{src},v{count},v{stride},{bytes})"),
        Op::RequireAligned(a, n) => format!("aligned(v{a},{n})"),
        Op::Param(n) => format!("s[{n}]"),
        Op::Const(n) => format!("{n}ULL"),
        Op::Bin(op, a, b) => {
            let symbol = match op {
                Binary::Add => "+",
                Binary::Sub => "-",
                Binary::Mul => "*",
                Binary::And => "&",
                Binary::Or => "|",
                Binary::Xor => "^",
                Binary::Eq => "==",
                Binary::Lt => "<",
                Binary::Shl => return format!("v{a} << (v{b} & 63)"),
                Binary::Shr => return format!("v{a} >> (v{b} & 63)"),
                Binary::Sar => return format!("(U)((int64_t)v{a} >> (v{b} & 63))"),
            };
            format!("v{a} {symbol} v{b}")
        }
        Op::Select(c, t, f) => format!("v{c} ? v{t} : v{f}"),
        Op::SignedMulOverflow(a, b, w) => format!("mul_overflow(v{a},v{b},{w})"),
        Op::SignExtend(a, w) => format!("sext(v{a},{w})"),
        Op::Load { address, bytes, .. } => format!("load(v{address},{bytes})"),
        Op::Store {
            address,
            value,
            bytes,
            ..
        } => format!("store(v{address},v{value},{bytes})"),
    }
}
fn emit(text: &mut String, b: &Block) -> Result<()> {
    writeln!(text, "case {}ULL: {{", b.address)?;
    for (id, v) in b.values.iter().enumerate() {
        ensure!(
            !matches!(v.op, Op::Param(22 | 23)),
            "Thread segment base required at {:x}",
            v.ip
        );
        writeln!(text, "  U v{id} = {};", expression(v.op))?;
    }
    // Transfer parameters in parallel using the immutable values above.
    for (slot, id) in &b.outputs {
        writeln!(text, "  s[{slot}] = v{id};")?;
    }
    match b.exit {
        Exit::Jump(t) => writeln!(text, "  pc = {t}ULL;")?,
        Exit::Branch {
            condition,
            taken,
            otherwise,
        } => writeln!(text, "  pc = v{condition} ? {taken}ULL : {otherwise}ULL;")?,
        Exit::Indirect(id) | Exit::Call { target: id, .. } => writeln!(text, "  pc = v{id};")?,
        Exit::Return(id) => writeln!(
            text,
            "  pc = v{id}; if(pc==STOP && s[5]==STACK+65536) return s[1];"
        )?,
    }
    writeln!(text, "  break;\n}}")?;
    Ok(())
}

pub fn source(p: &Project, root: u64) -> Result<String> {
    use object::{Object, ObjectSection};
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Requires Linux ELF"
    );
    let input = p.input()?;
    let file = object::File::parse(&*input)?;
    let mut text = String::from(include_str!("runtime.c"));
    let tables = tables::tables(&file)?;
    ensure!(
        tables.values().map(|bytes| bytes.len()).sum::<usize>() <= 1024 * 1024,
        "Read-only data exceeds 1 MiB"
    );
    text.push_str("static const unsigned char *readonly(U a,U n){\n");
    for (base, bytes) in &tables {
        if bytes.is_empty() {
            continue;
        }
        writeln!(text, "static const unsigned char data{base}[]={{")?;
        for chunk in bytes.chunks(32) {
            for byte in chunk {
                write!(text, "{byte},")?;
            }
            text.push('\n');
        }
        writeln!(
            text,
            "}}; if(n<=sizeof data{base} && a-{base}ULL <= sizeof data{base}-n) return data{base}+(a-{base}ULL);"
        )?;
    }
    text.push_str("return NULL;}\n");
    writeln!(
        text,
        "static U recovered(const U a[6]) {{ U s[57]={{0}},pc={root}ULL;
    s[8]=a[0];s[7]=a[1];s[3]=a[2];s[2]=a[3];s[9]=a[4];s[10]=a[5];s[5]=STACK+65528;
    for(unsigned fuel=50000;fuel;--fuel) switch(pc) {{"
    )?;
    let mut todo = vec![root];
    let mut seen = BTreeSet::new();
    let mut labels = BTreeSet::new();
    let mut required = BTreeSet::new();
    let mut instructions = 0;
    while let Some(ip) = todo.pop() {
        if !seen.insert(ip) {
            continue;
        }
        let f = p
            .data
            .functions
            .get(&ip)
            .with_context(|| format!("Unresolved function {ip:x}"))?;
        instructions += f.code.len();
        ensure!(
            instructions <= 4096 && seen.len() <= 128,
            "Compilation budget exceeded"
        );
        for i in &f.code {
            ensure!(
                file.sections()
                    .any(|s| s.kind() == object::SectionKind::Text
                        && s.data_range(i.ip, i.bytes.len() as u64).ok().flatten()
                            == Some(&i.bytes)),
                "Instruction differs from image at {:x}",
                i.ip
            );
        }
        let mut g = Graph::lift(f)?;
        if p.config.optimize {
            g.simplify();
        }
        todo.extend(f.calls.iter().copied());
        todo.extend(g.call_targets().values().copied());
        for b in g.blocks.values() {
            ensure!(
                labels.insert(b.address),
                "Overlapping code at {:x}",
                b.address
            );
            match b.exit {
                Exit::Jump(t) => {
                    required.insert(t);
                }
                Exit::Branch {
                    taken, otherwise, ..
                } => {
                    required.extend([taken, otherwise]);
                }
                Exit::Call { resume, .. } => {
                    required.insert(resume);
                }
                _ => (),
            }
            emit(&mut text, b)?;
        }
    }
    if let Some(target) = required.difference(&labels).next() {
        bail!("Unresolved successor {target:x}")
    }
    text.push_str("default: fprintf(stderr,\"unresolved transfer\\n\"); exit(4); } exit(5); }\n");
    Ok(text)
}

fn cases(seed: &Case) -> Vec<Case> {
    let mut state = 0x1248_abcd_u32;
    let mut next = || {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        state
    };
    let mut cases = vec![seed.clone()];
    for j in 0..96 {
        let mut c = seed.clone();
        if seed.args.contains(&probe::DATA) {
            // Caller-selected lengths and offsets remain fixed.
            for word in &mut c.words {
                *word = match j {
                    0 => 0,
                    1 => u32::MAX,
                    _ => next(),
                };
            }
        } else {
            for (index, arg) in c.args.iter_mut().enumerate() {
                let n = next() as u64;
                *arg = match j {
                    0 => 0,
                    1 => 1,
                    2 => u32::MAX as u64,
                    3 => u64::MAX,
                    4 => 1 << 31,
                    5 => 1 << 63,
                    _ if index == 0 => n,
                    _ => n & 63,
                };
            }
        }
        cases.push(c);
    }
    cases
}

pub fn export(p: &mut Project, root: u64, seed: &Case) -> Result<String> {
    let code = source(p, root)?;
    let dir = tempfile::tempdir()?;
    let outcome = compare(p, root, seed, code, dir.path());
    let (artifact, report) = match outcome {
        Ok((name, report)) => (Some(name), report),
        Err(e) => (
            None,
            format!("SSA export rejected at {root:x} for {:?}: {e:#}", seed.args),
        ),
    };
    native::record_run(p, root, dir.path(), artifact, report)
}

fn compare(
    p: &Project,
    root: u64,
    seed: &Case,
    code: String,
    cwd: &std::path::Path,
) -> Result<(String, String)> {
    let cases = cases(seed);
    let reference = probe::run(p, root, &cases, false)?;

    fs::write(cwd.join("unit.c"), code)?;
    let (tune, profile) = native::tuning(&p.config.cpu)?;
    let level = if p.config.optimize { "-O3" } else { "-O0" };
    let out = Command::new("timeout")
        .args(["60", "cc", "-static", level, tune, "unit.c", "-o", "runner"])
        .current_dir(cwd)
        .output()?;
    ensure!(
        out.status.success(),
        "Build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut batch = String::new();
    for c in &cases {
        for v in &c.args {
            write!(batch, "{v} ")?;
        }
        for v in &c.words {
            write!(batch, "{v} ")?;
        }
        batch.push('\n');
    }
    fs::write(cwd.join("cases"), batch)?;
    let out = Command::new("timeout")
        .args(["15", "./runner", "--batch"])
        .stdin(fs::File::open(cwd.join("cases"))?)
        .current_dir(cwd)
        .output()?;
    ensure!(
        out.status.success(),
        "SSA execution rejected ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    let mut lines = stdout.lines();
    for (index, expected) in reference.results.iter().enumerate() {
        let actual = lines
            .next()
            .context("Missing result")?
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()?;
        let expected: Vec<_> = std::iter::once(expected.result)
            .chain(expected.words.iter().map(|&w| u64::from(w)))
            .collect();
        ensure!(actual.len() == expected.len(), "Incomplete comparison");
        if let Some(pos) = actual.iter().zip(&expected).position(|(x, y)| x != y) {
            bail!(
                "Case {index} args {:?}, output {pos}: expected {}, got {}",
                cases[index].args,
                expected[pos],
                actual[pos]
            );
        }
    }
    ensure!(lines.next().is_none(), "Extra output");
    let name = format!("ssa-{root:x}-{profile}{level}");

    let report = format!(
        "{name} passed {} Unicorn cases • RAX + 256 bytes",
        cases.len()
    );
    Ok((name, report))
}
