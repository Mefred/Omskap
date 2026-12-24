//! Straight-line SysV u32 data flow. Each computed value is immutable so
//! later register writes cannot change operands captured by CMP.
use crate::Instruction;
use anyhow::{Context, Result, bail, ensure};
use iced_x86::{Code::*, Decoder, OpKind, Register as R};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write},
};

#[derive(Clone, Copy)]
enum Value {
    Input,
    Imm(u32),
    Local(usize),
}
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input => f.write_str("x"),
            Self::Imm(n) => write!(f, "{n}u"),
            Self::Local(n) => write!(f, "v{n}"),
        }
    }
}
#[derive(Clone, Copy)]
enum Flags {
    Compare(Value, Value),
    Sign(Value),
}
pub(crate) struct Scalar {
    pub buffer: bool,
    pub body: String,
    pub steps: usize,
    pub boundaries: BTreeSet<u32>,
}

fn register(r: R) -> Result<R> {
    ensure!(
        matches!(
            r,
            R::EAX | R::ECX | R::EDX | R::EDI | R::ESI | R::R8D | R::R9D | R::R10D | R::R11D
        ),
        "Unsupported register {r:?}"
    );
    Ok(r)
}

impl Scalar {
    pub fn decode(path: &[&Instruction]) -> Result<Self> {
        ensure!(
            (2..=64).contains(&path.len()) && path.last().unwrap().bytes == [0xc3],
            "Expected bounded arithmetic and ret"
        );
        // Infer the buffer ABI only from an initial 32-bit load. RDI is
        // reserved for the whole function and is never a scalar input.
        let buffer = matches!(path[0].bytes.as_slice(),[0x8b,modrm,..] if modrm & 0xc7 == 0x07 || modrm & 0xc7 == 0x47);
        let mut regs = BTreeMap::new();
        if !buffer {
            regs.insert(R::EDI, Value::Input);
        }
        let mut flags = None;
        let mut boundaries = BTreeSet::new();
        let mut body = String::new();
        let mut steps = 0;
        for raw in &path[..path.len() - 1] {
            let i = Decoder::with_ip(64, &raw.bytes, raw.ip, 0).decode();
            ensure!(
                !i.is_invalid() && i.len() == raw.bytes.len(),
                "Invalid instruction at {:x}",
                raw.ip
            );
            let read = |r| {
                regs.get(&register(r)?)
                    .copied()
                    .with_context(|| format!("Undefined {r:?} at {:x}", raw.ip))
            };
            let code = i.code();
            if code != Lea_r32_m && i.op_kinds().any(|kind| kind == OpKind::Memory) {
                // No prefixes, SIB, index, negative offsets or variable widths.
                let offset = match raw.bytes.as_slice() {
                    [_, m] if m & 0xc7 == 0x07 => 0,
                    [_, m, d @ (0 | 4 | 8 | 12)] if m & 0xc7 == 0x47 => *d,
                    _ => bail!("Unsupported buffer address at {:x}", raw.ip),
                };
                ensure!(
                    buffer
                        && i.memory_base() == R::RDI
                        && i.memory_index() == R::None
                        && i.memory_displacement64() == u64::from(offset),
                    "Expected a fixed RDI buffer access"
                );
                let slot = offset / 4;
                if i.op0_kind() == OpKind::Memory {
                    let op = match code {
                        Mov_rm32_r32 => "=",
                        Add_rm32_r32 => "+=",
                        Sub_rm32_r32 => "-=",
                        Xor_rm32_r32 => "^=",
                        _ => bail!("Unsupported buffer store"),
                    };
                    let value = read(i.op1_register())?;
                    writeln!(body, "words[{slot}] {op} {value};")?;
                    if code != Mov_rm32_r32 {
                        flags = None;
                    }
                } else {
                    let dst = register(i.op0_register())?;
                    ensure!(dst != R::EDI, "Cannot overwrite the buffer pointer");
                    let prefix = match code {
                        Mov_r32_rm32 => String::new(),
                        Add_r32_rm32 | Sub_r32_rm32 | Xor_r32_rm32 => {
                            flags = None;
                            let op = match code {
                                Add_r32_rm32 => "+",
                                Sub_r32_rm32 => "-",
                                _ => "^",
                            };
                            format!("{} {op} ", read(dst)?)
                        }
                        _ => bail!("Unsupported buffer load"),
                    };
                    let v = Value::Local(steps);
                    writeln!(body, "uint32_t {v} = {prefix}words[{slot}];")?;
                    regs.insert(dst, v);
                }
                steps += 1;
                continue;
            }
            ensure!(
                i.op0_kind() == OpKind::Register,
                "Expected register destination"
            );
            let operand = |n| match i.op_kind(n) {
                OpKind::Register => read(i.op_register(n)),
                OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8 => {
                    Ok(Value::Imm(i.immediate(n) as u32))
                }
                _ => bail!("Unsupported operand at {:x}", raw.ip),
            };
            let dst = register(i.op0_register())?;
            ensure!(
                !buffer || dst != R::EDI,
                "Cannot overwrite the buffer pointer"
            );
            let old_flags = flags;
            if !matches!(
                code,
                Mov_r32_rm32 | Mov_rm32_r32 | Mov_r32_imm32 | Lea_r32_m
            ) && i.rflags_modified() != 0
            {
                flags = None;
            }
            let expr = match code {
                Mov_r32_rm32 | Mov_rm32_r32 | Mov_r32_imm32 => {
                    let value = operand(1)?;
                    regs.insert(dst, value);
                    continue;
                }
                Lea_r32_m => {
                    let term = |r: R| {
                        if r == R::None {
                            Ok(Value::Imm(0))
                        } else {
                            read(r.full_register32())
                        }
                    };
                    ensure!(!i.is_ip_rel_memory_operand(), "IP-relative address");
                    let base = term(i.memory_base())?;
                    let index = term(i.memory_index())?;
                    format!(
                        "{base} + {index} * {}u + {}u",
                        i.memory_index_scale(),
                        i.memory_displacement64() as u32
                    )
                }
                Xor_rm32_r32 | Xor_r32_rm32 if i.op1_register() == dst => {
                    regs.insert(dst, Value::Imm(0));
                    continue;
                }
                Cmp_rm32_r32 | Cmp_r32_rm32 | Cmp_rm32_imm8 | Cmp_rm32_imm32 | Cmp_EAX_imm32 => {
                    let (a, b) = (operand(0)?, operand(1)?);
                    if let (Value::Input, Value::Imm(n)) | (Value::Imm(n), Value::Input) = (a, b) {
                        boundaries.insert(n);
                    }
                    flags = Some(Flags::Compare(a, b));
                    continue;
                }
                Cmove_r32_rm32 | Cmovne_r32_rm32 | Cmova_r32_rm32 | Cmovae_r32_rm32
                | Cmovb_r32_rm32 | Cmovbe_r32_rm32 => {
                    let Some(Flags::Compare(a, b)) = old_flags else {
                        bail!("Missing comparison")
                    };
                    let op = match code {
                        Cmove_r32_rm32 => "==",
                        Cmovne_r32_rm32 => "!=",
                        Cmova_r32_rm32 => ">",
                        Cmovae_r32_rm32 => ">=",
                        Cmovb_r32_rm32 => "<",
                        _ => "<=",
                    };
                    format!("{a} {op} {b} ? {} : {}", operand(1)?, operand(0)?)
                }
                Cmovs_r32_rm32 | Cmovns_r32_rm32 => {
                    let Some(Flags::Sign(v)) = old_flags else {
                        bail!("Missing sign result")
                    };
                    let op = if code == Cmovs_r32_rm32 { "!=" } else { "==" };
                    format!(
                        "({v} & 0x80000000u) {op} 0u ? {} : {}",
                        operand(1)?,
                        operand(0)?
                    )
                }
                Neg_rm32 => format!("0u - {}", operand(0)?),
                Not_rm32 => format!("~{}", operand(0)?),
                Imul_r32_rm32_imm8 | Imul_r32_rm32_imm32 => {
                    format!("{} * {}", operand(1)?, operand(2)?)
                }
                Shl_rm32_imm8 | Shr_rm32_imm8 | Shl_rm32_1 | Shr_rm32_1 => {
                    let op = if matches!(code, Shl_rm32_imm8 | Shl_rm32_1) {
                        "<<"
                    } else {
                        ">>"
                    };
                    format!(
                        "{} {op} {}u",
                        operand(0)?,
                        if matches!(code, Shl_rm32_1 | Shr_rm32_1) {
                            1
                        } else {
                            i.immediate8() & 31
                        }
                    )
                }
                _ => {
                    let op = match code {
                        Add_rm32_r32 | Add_r32_rm32 | Add_rm32_imm8 | Add_rm32_imm32
                        | Add_EAX_imm32 => "+",
                        Sub_rm32_r32 | Sub_r32_rm32 | Sub_rm32_imm8 | Sub_rm32_imm32
                        | Sub_EAX_imm32 => "-",
                        Xor_rm32_r32 | Xor_r32_rm32 | Xor_rm32_imm8 | Xor_rm32_imm32
                        | Xor_EAX_imm32 => "^",
                        Or_rm32_r32 | Or_r32_rm32 | Or_rm32_imm8 | Or_rm32_imm32 | Or_EAX_imm32 => {
                            "|"
                        }
                        And_rm32_r32 | And_r32_rm32 | And_rm32_imm8 | And_rm32_imm32
                        | And_EAX_imm32 => "&",
                        Imul_r32_rm32 => "*",
                        _ => bail!("Unsupported encoding at {:x}", raw.ip),
                    };
                    format!("{} {op} {}", operand(0)?, operand(1)?)
                }
            };
            let v = Value::Local(steps);
            writeln!(body, "uint32_t {v} = {expr};")?;
            steps += 1;
            regs.insert(dst, v);
            if code == Neg_rm32 {
                flags = Some(Flags::Sign(v));
            }
        }
        let result = regs.get(&R::EAX).context("Undefined return value")?;
        write!(body, "return {result};")?;
        Ok(Self {
            buffer,
            body,
            steps,
            boundaries,
        })
    }
}
