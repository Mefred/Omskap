//! Semantic IR for pure SysV u32 -> u32 functions. All operations wrap.
use crate::Function;
use anyhow::{Result, ensure};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Multiply(u32),
    Add(u32),
    Xor(u32),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Leaf(pub Vec<Step>);
impl Leaf {
    pub fn decode(f: &Function) -> Result<Self> {
        ensure!(
            !f.incomplete && (2..=64).contains(&f.code.len()),
            "Requires a complete arithmetic leaf"
        );
        let mut steps = vec![];
        let mut expected = f.address;
        for (index, i) in f.code.iter().enumerate() {
            ensure!(i.ip == expected, "Noncontiguous arithmetic leaf");
            expected = expected
                .checked_add(i.bytes.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("Address overflow"))?;
            let signed = |n: u8| n as i8 as u32;
            match i.bytes.as_slice() {
                [0x89, 0xf8] if index == 0 => (),
                // lea eax,[rdi + rdi * scale + disp8]. The low 32 bits
                // do not depend on the unspecified upper half of RDI.
                [0x8d, 0x44, sib, n] if index == 0 && sib & 0x3f == 0x3f => {
                    steps.push(Step::Multiply(1 + (1 << (sib >> 6))));
                    steps.push(Step::Add(signed(*n)));
                }
                [0x8d, 0x47, n] if index == 0 => steps.push(Step::Add(signed(*n))),
                [0x6b, 0xc7, n] if index == 0 => steps.push(Step::Multiply(signed(*n))),
                [0x83, 0xc0, n] if index > 0 => steps.push(Step::Add(signed(*n))),
                [0x83, 0xe8, n] if index > 0 => steps.push(Step::Add(signed(*n).wrapping_neg())),
                [0x83, 0xf0, n] if index > 0 => steps.push(Step::Xor(signed(*n))),
                [0x6b, 0xc0, n] if index > 0 => steps.push(Step::Multiply(signed(*n))),
                [0xc3] if index + 1 == f.code.len() => return Ok(Self(steps)),
                _ => anyhow::bail!("Unsupported encoding at {:x}", i.ip),
            }
        }
        anyhow::bail!("Missing ret")
    }
    pub fn emit(&self) -> String {
        let mut body = "uint32_t y = x;\n".to_owned();
        for step in &self.0 {
            let (op, n) = match step {
                Step::Multiply(n) => ("*", n),
                Step::Add(n) => ("+", n),
                Step::Xor(n) => ("^", n),
            };
            writeln!(body, "y {op}= {n}u;").unwrap();
        }
        body + "return y;"
    }
}
