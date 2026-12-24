//! Block-argument SSA over unsigned bit vectors. Each edge passes a state
//! tuple: unchanged slots pass through, modified slots name local SSA values.
//! Slot zero is the memory token. Addresses and values are little endian.
use crate::Function;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

mod analysis;
pub mod backend;
mod simplify;
pub(crate) mod tables;
mod x86;

pub type Id = usize;
pub type Slot = u8;
#[derive(Clone, Copy, Debug, Serialize, Hash, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Eq,
    Lt,
}
#[derive(Clone, Copy, Debug, Serialize, Hash, PartialEq, Eq)]
pub enum Op {
    Param(Slot),
    Const(u64),
    Bin(Binary, Id, Id),
    SignExtend(Id, u8),
    SignedMulOverflow(Id, Id, u8),
    Select(Id, Id, Id),
    Load {
        memory: Id,
        address: Id,
        bytes: u8,
    },
    Store {
        memory: Id,
        address: Id,
        value: Id,
        bytes: u8,
    },
}
#[derive(Debug, Serialize)]
pub struct Value {
    pub ip: u64,
    pub op: Op,
}
#[derive(Clone, Copy, Debug, Serialize, Hash, PartialEq, Eq)]
pub enum Exit {
    Jump(u64),
    Branch {
        condition: Id,
        taken: u64,
        otherwise: u64,
    },
    Call {
        target: Id,
        resume: u64,
    },
    Indirect(Id),
    Return(Id),
}
#[derive(Debug, Serialize)]
pub struct Block {
    pub address: u64,
    pub values: Vec<Value>,
    pub outputs: BTreeMap<Slot, Id>,
    pub exit: Exit,
}
#[derive(Debug, Serialize)]
pub struct Graph {
    pub entry: u64,
    pub blocks: BTreeMap<u64, Block>,
}

impl Graph {
    pub fn lift(f: &Function) -> Result<Self> {
        let mut blocks = BTreeMap::new();
        for block in f.blocks() {
            for b in x86::lower(&block.instructions)? {
                ensure!(blocks.insert(b.address, b).is_none(), "Duplicate block");
            }
        }
        ensure!(blocks.contains_key(&f.address), "Missing entry");
        Ok(Self {
            entry: f.address,
            blocks,
        })
    }
    pub fn listing(&self) -> String {
        let mut s = String::new();
        for b in self.blocks.values() {
            writeln!(s, "bb_{:x}(state):", b.address).unwrap();
            for (id, v) in b.values.iter().enumerate() {
                let text = match v.op {
                    Op::Param(n) => format!("state[{n}]"),
                    Op::Const(n) => format!("0x{n:x}"),
                    Op::Bin(op, a, c) => format!("{op:?} %{a}, %{c}"),
                    Op::SignExtend(x, w) => format!("sext{w} %{x}"),
                    Op::SignedMulOverflow(a, b, w) => format!("smul_overflow{w} %{a}, %{b}"),
                    Op::Select(c, t, f) => format!("select %{c}, %{t}, %{f}"),
                    Op::Load {
                        memory,
                        address,
                        bytes,
                    } => format!("load{} %{memory}, [%{address}]", bytes * 8),
                    Op::Store {
                        memory,
                        address,
                        value,
                        bytes,
                    } => format!("store{} %{memory}, [%{address}], %{value}", bytes * 8),
                };
                writeln!(s, "  {:x}  %{id} = {text}", v.ip).unwrap();
            }
            for (slot, id) in &b.outputs {
                writeln!(s, "  out[{slot}] = %{id}").unwrap();
            }
            let exit = match b.exit {
                Exit::Jump(t) => format!("Jump bb_{t:x}"),
                Exit::Branch {
                    condition,
                    taken,
                    otherwise,
                } => format!("Branch %{condition}, bb_{taken:x}, bb_{otherwise:x}"),
                Exit::Call { target, resume } => format!("Call %{target}, resume bb_{resume:x}"),
                Exit::Indirect(id) => format!("Indirect %{id}"),
                Exit::Return(id) => format!("Return %{id}"),
            };
            writeln!(s, "  {exit}\n").unwrap();
        }
        s
    }
}
