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
        ensure!(f.code[0].ip == f.address, "Wrong entry address");
        Self::decode_path(&f.code.iter().collect::<Vec<_>>())
    }
    pub(crate) fn decode_path(code: &[&crate::Instruction]) -> Result<Self> {
        ensure!((2..=64).contains(&code.len()), "Requires 2–64 instructions");
        let mut steps = vec![];
        let mut expected = code[0].ip;
        for (index, i) in code.iter().enumerate() {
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
                [0xc3] if index + 1 == code.len() => return Ok(Self(steps)),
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

impl Leaf {
    /// Compose (a*x+b) in Z/2^32. XOR is a barrier to this transformation.
    pub fn folded(&self) -> Self {
        let mut output = Vec::new();
        let flush = |out: &mut Vec<Step>, a, b| {
            if a != 1 {
                out.push(Step::Multiply(a));
            }
            if b != 0 {
                out.push(Step::Add(b));
            }
        };
        let (mut a, mut b) = (1u32, 0u32);
        for &step in &self.0 {
            match step {
                Step::Add(n) => b = b.wrapping_add(n),
                Step::Multiply(n) => {
                    a = a.wrapping_mul(n);
                    b = b.wrapping_mul(n);
                }
                Step::Xor(0) => (),
                Step::Xor(_) => {
                    flush(&mut output, a, b);
                    output.push(step);
                    (a, b) = (1, 0);
                }
            }
        }
        flush(&mut output, a, b);
        Self(output)
    }
}

#[cfg(test)]
mod tests {
    use super::{Leaf, Step::*};
    #[test]
    fn folding_preserves_modular_values_across_xor() {
        let before = Leaf(vec![
            Add(u32::MAX),
            Multiply(3),
            Add(3),
            Xor(17),
            Add(1),
            Multiply(u32::MAX),
            Add(2),
        ]);
        let after = before.folded();
        assert_eq!(after.0, [Multiply(3), Xor(17), Multiply(u32::MAX), Add(1)]);
        assert_eq!(after.folded(), after);
        let eval = |leaf: &Leaf, x: u32| {
            leaf.0.iter().fold(x, |v, s| match *s {
                Add(n) => v.wrapping_add(n),
                Multiply(n) => v.wrapping_mul(n),
                Xor(n) => v ^ n,
            })
        };
        for i in 0..65536u32 {
            let x = i.wrapping_mul(0x10001);
            assert_eq!(eval(&before, x), eval(&after, x));
        }
    }
}
