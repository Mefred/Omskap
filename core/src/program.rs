//! Bounded, pure u32 -> u32 call graphs. Derive transfers from exact
//! encodings rather than trusting cached disassembly or successor metadata.
use crate::scalar::Scalar;
use crate::{Function, Instruction, Project, leaf::Leaf};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

fn indent(text: &str) -> String {
    text.lines()
        .map(|line| format!("    {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

enum Path {
    Arithmetic(Leaf),
    Scalar(Scalar),
    Constant(u32),
    Call(u64),
}
impl Path {
    fn parse(code: &[&Instruction], calls: &mut BTreeSet<u64>) -> Result<Self> {
        ensure!(
            code.len() >= 2 && code.last().unwrap().bytes == [0xc3],
            "Expected a return"
        );
        if code.len() == 2 {
            match code[0].bytes.as_slice() {
                [0x31, 0xc0] | [0x33, 0xc0] => return Ok(Self::Constant(0)),
                [0xb8, a, b, c, d] => {
                    return Ok(Self::Constant(u32::from_le_bytes([*a, *b, *c, *d])));
                }
                [0xe8, a, b, c, d] => {
                    let delta = i32::from_le_bytes([*a, *b, *c, *d]);
                    let target = code[1]
                        .ip
                        .checked_add_signed(delta.into())
                        .context("Call address overflow")?;
                    calls.insert(target);
                    return Ok(Self::Call(target));
                }
                _ => (),
            }
        }
        if let Ok(leaf) = Leaf::decode_path(code) {
            return Ok(Self::Arithmetic(leaf));
        }
        Ok(Self::Scalar(Scalar::decode(code)?))
    }
    fn emit(&self, optimize: bool) -> String {
        match self {
            Self::Scalar(s) => s.body.clone(),
            Self::Arithmetic(leaf) if optimize => leaf.folded().emit(),
            Self::Arithmetic(leaf) => leaf.emit(),
            Self::Constant(n) => format!("return {n}u;"),
            Self::Call(target) => format!("return fn_{target:x}(x);"),
        }
    }
    fn steps(&self, optimize: bool) -> usize {
        match self {
            Self::Scalar(s) => s.steps,
            Self::Arithmetic(leaf) if optimize => leaf.folded().0.len(),
            Self::Arithmetic(leaf) => leaf.0.len(),
            _ => 1,
        }
    }
}

struct Guard {
    threshold: u32,
    operator: &'static str,
    signed: bool,
    delta: i32,
}
impl Guard {
    fn parse(first: &Instruction, second: &Instruction) -> Option<Self> {
        let threshold = match first.bytes.as_slice() {
            [0x85, 0xff] => 0, // test edi,edi sets the same comparison flags as cmp edi,0
            [0x83, 0xff, n] => *n as i8 as u32,
            [0x81, 0xff, a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => return None,
        };
        let (condition, delta) = match second.bytes.as_slice() {
            [op @ 0x70..=0x7f, n] => (op & 15, *n as i8 as i32),
            [0x0f, op @ 0x80..=0x8f, a, b, c, d] => (op & 15, i32::from_le_bytes([*a, *b, *c, *d])),
            _ => return None,
        };
        let operator = match condition {
            2 | 12 => "<",
            3 | 13 => ">=",
            4 => "==",
            5 => "!=",
            6 | 14 => "<=",
            7 | 15 => ">",
            _ => return None,
        };
        Some(Self {
            threshold,
            operator,
            signed: condition >= 12,
            delta,
        })
    }

    fn expression(&self) -> String {
        // Bias both operands to preserve signed ordering without relying on
        // implementation-defined conversions from uint32_t to int32_t.
        if self.signed {
            format!(
                "(x ^ 0x80000000u) {} {}u",
                self.operator,
                self.threshold ^ 0x80000000
            )
        } else {
            format!("x {} {}u", self.operator, self.threshold)
        }
    }
}

struct Unit {
    bytes: Vec<u8>,
    gap: std::ops::Range<usize>,
    calls: BTreeSet<u64>,
    normal: Path,
    branch: Option<(Guard, Path)>,
}
impl Unit {
    fn decode(f: &Function) -> Result<Self> {
        ensure!(
            !f.incomplete && (2..=130).contains(&f.code.len()),
            "Requires complete bounded control flow"
        );
        let mut code: Vec<_> = f.code.iter().collect();
        code.sort_by_key(|i| i.ip);
        let mut calls = BTreeSet::new();
        let (normal, branch, split) = if let Some(guard) = Guard::parse(code[0], code[1]) {
            let next = code[1]
                .ip
                .checked_add(code[1].bytes.len() as u64)
                .context("Invalid branch")?;
            let target = next
                .checked_add_signed(guard.delta.into())
                .context("Branch address overflow")?;
            let split = code
                .iter()
                .position(|i| i.ip == target)
                .context("Unknown branch target")?;
            ensure!(split >= 4, "Expected two disjoint forward paths");
            let fall = Path::parse(&code[2..split], &mut calls)?;
            let taken = Path::parse(&code[split..], &mut calls)?;
            (fall, Some((guard, taken)), Some(split))
        } else {
            (Path::parse(&code, &mut calls)?, None, None)
        };
        let mut bytes = Vec::new();
        let mut gap = 0..0;
        for (index, i) in code.iter().enumerate() {
            let expected = f
                .address
                .checked_add(bytes.len() as u64)
                .context("Address overflow")?;
            if Some(index) == split && i.ip > expected {
                // Only between a verified RET and the direct branch target.
                // Never copy unknown padding into the executable reference.
                let len = i.ip - expected;
                ensure!(len <= 64, "Branch alignment exceeds 64 bytes");
                gap = bytes.len()..bytes.len() + len as usize;
                bytes.resize(gap.end, 0xcc);
            }
            ensure!(
                (1..=15).contains(&i.bytes.len())
                    && f.address.checked_add(bytes.len() as u64) == Some(i.ip),
                "Discontinuous code at {:x}",
                i.ip
            );
            bytes.extend(&i.bytes);
        }
        ensure!(calls == f.calls, "Inconsistent call edges");
        Ok(Self {
            bytes,
            gap,
            calls,
            normal,
            branch,
        })
    }
    fn body(&self, optimize: bool) -> String {
        let mut body = String::new();
        if let Some((guard, path)) = &self.branch {
            writeln!(
                body,
                "if ({}) {{\n{}\n}}",
                guard.expression(),
                indent(&path.emit(optimize))
            )
            .unwrap();
        }
        body + &self.normal.emit(optimize)
    }
    fn matches(&self, data: &[u8]) -> bool {
        data.len() == self.bytes.len()
            && data[..self.gap.start] == self.bytes[..self.gap.start]
            && data[self.gap.end..] == self.bytes[self.gap.end..]
    }
}

pub struct Program {
    root: u64,
    units: BTreeMap<u64, Unit>,
}
impl Program {
    pub fn is_buffer(&self) -> bool {
        matches!(&self.units[&self.root].normal,Path::Scalar(s) if s.buffer)
    }
    pub fn decode(project: &Project, root: u64) -> Result<Self> {
        ensure!(project.config.format == "Elf", "Requires SysV ELF");
        let mut program = Self {
            root,
            units: BTreeMap::new(),
        };
        program.visit(project, root, &mut BTreeSet::new())?;
        let mut end = *program.units.keys().next().unwrap();
        let base = end;
        for (&address, unit) in &program.units {
            for path in
                std::iter::once(&unit.normal).chain(unit.branch.as_ref().map(|(_, path)| path))
            {
                if matches!(path,Path::Scalar(s) if s.buffer) {
                    ensure!(
                        program.count() == 1 && unit.branch.is_none(),
                        "Buffer ABI requires a straight-line leaf"
                    );
                }
            }
            ensure!(address >= end, "Overlapping function bodies");
            end = address
                .checked_add(unit.bytes.len() as u64)
                .context("Address overflow")?;
        }
        ensure!(end - base <= 1024 * 1024, "Reference span exceeds 1 MiB");
        Ok(program)
    }
    fn visit(&mut self, p: &Project, address: u64, active: &mut BTreeSet<u64>) -> Result<()> {
        if self.units.contains_key(&address) {
            return Ok(());
        }
        ensure!(active.insert(address), "Recursive call at {address:x}");
        ensure!(
            active.len() + self.units.len() <= 32,
            "Call graph exceeds 32 functions"
        );
        let f = p
            .data
            .functions
            .get(&address)
            .with_context(|| format!("Missing callee {address:x}"))?;
        ensure!(f.address == address, "Inconsistent function address");
        let unit = Unit::decode(f).with_context(|| format!("Cannot lift {address:x}"))?;
        for &target in &unit.calls {
            self.visit(p, target, active)?;
        }
        active.remove(&address);
        self.units.insert(address, unit);
        Ok(())
    }
    pub fn signature(&self) -> &'static str {
        if self.is_buffer() {
            "uint32_t recovered(uint32_t words[4])"
        } else {
            "uint32_t recovered(uint32_t x)"
        }
    }

    pub fn preview(&self, optimize: bool) -> String {
        format!(
            "{} {{\n{}\n}}",
            self.signature(),
            indent(&self.body(optimize))
        )
    }

    pub fn body(&self, optimize: bool) -> String {
        self.units[&self.root].body(optimize)
    }
    pub fn boundary_inputs(&self) -> BTreeSet<u32> {
        let mut inputs = BTreeSet::new();
        for unit in self.units.values() {
            if let Some((guard, _)) = &unit.branch {
                let n = guard.threshold;
                inputs.extend([n.wrapping_sub(1), n, n.wrapping_add(1)]);
            }
            for path in std::iter::once(&unit.normal).chain(unit.branch.as_ref().map(|(_, p)| p)) {
                if let Path::Scalar(s) = path {
                    for &n in &s.boundaries {
                        inputs.extend([n.wrapping_sub(1), n, n.wrapping_add(1)]);
                    }
                }
            }
        }
        inputs
    }
    pub fn count(&self) -> usize {
        self.units.len()
    }
    pub fn steps(&self, optimize: bool) -> usize {
        self.units
            .values()
            .map(|u| {
                u.normal.steps(optimize)
                    + u.branch
                        .as_ref()
                        .map_or(0, |(_, path)| 1 + path.steps(optimize))
            })
            .sum()
    }
    pub fn source(&self, optimize: bool) -> String {
        let mut text = String::from("#include <stdint.h>\n");
        for &ip in self.units.keys().filter(|&&ip| ip != self.root) {
            writeln!(text, "static uint32_t fn_{ip:x}(uint32_t);").unwrap();
        }
        for (&ip, unit) in &self.units {
            let decl = if ip == self.root {
                self.signature().to_owned()
            } else {
                format!("static uint32_t fn_{ip:x}(uint32_t x)")
            };
            writeln!(text, "{decl} {{\n{}\n}}", indent(&unit.body(optimize))).unwrap();
        }
        text
    }
}

impl Program {
    pub(crate) fn matches_text(&self, base: u64, text: &[u8]) -> bool {
        let mut pos = 0;
        for (&ip, unit) in &self.units {
            if !unit.gap.is_empty()
                || base.checked_add(pos as u64) != Some(ip)
                || !text[pos..].starts_with(&unit.bytes)
            {
                return false;
            }
            pos += unit.bytes.len();
        }
        pos == text.len()
    }
    /// Keep relative transfers identical to the input. No omitted instructions
    /// or data from between functions are copied into the reference.
    pub(crate) fn reference(&self, input: &[u8]) -> Result<String> {
        use object::{Object, ObjectSection};
        let file = object::File::parse(input)?;
        ensure!(
            file.format() == object::BinaryFormat::Elf
                && file.architecture() == object::Architecture::X86_64,
            "Expected x86-64 ELF"
        );
        let mut asm = String::from(".text\n.globl original\n");
        let mut cursor = *self.units.keys().next().unwrap();
        for (&ip, unit) in &self.units {
            ensure!(
                file.sections()
                    .any(|s| s.kind() == object::SectionKind::Text
                        && s.data_range(ip, unit.bytes.len() as u64)
                            .ok()
                            .flatten()
                            .is_some_and(|bytes| unit.matches(bytes))),
                "IR differs from input at {ip:x}"
            );
            if ip > cursor {
                writeln!(asm, ".space {}, 0xcc", ip - cursor)?;
            }
            if ip == self.root {
                asm.push_str("original:\n");
            }
            for bytes in unit.bytes.chunks(16) {
                let list = bytes
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                writeln!(asm, ".byte {list}")?;
            }
            cursor = ip + unit.bytes.len() as u64;
        }
        asm.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        Ok(asm)
    }
}
