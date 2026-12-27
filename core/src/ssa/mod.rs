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
mod bits;
mod direct;
pub mod host;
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
pub enum Fp {
    Add,
    Sub,
    Mul,
    Div,
    Less,
    Equal,
    Unordered,
    FromSigned,
    Truncate32,
    Truncate64,
    Convert,
}
#[derive(Clone, Copy, Debug, Serialize, Hash, PartialEq, Eq)]
#[repr(u8)]
pub enum Atomic {
    Exchange = 0,
    CompareExchange = 1,
    FetchAdd = 2,
    FetchSub = 3,
    FetchAnd = 4,
    FetchOr = 5,
    FetchXor = 6,
}
#[derive(Clone, Copy, Debug, Serialize, Hash, PartialEq, Eq)]
pub enum Op {
    /// Sequentially consistent RMW. The previous word is also the
    /// dependency token for subsequent memory effects.
    Atomic {
        kind: Atomic,
        memory: Id,
        address: Id,
        value: Id,
        expected: Id,
        bytes: u8,
    },
    Float(Fp, u8, Id, Id),
    Param(Slot),
    Const(u64),
    Bin(Binary, Id, Id),
    SignExtend(Id, u8),
    RequireAligned(Id, u8),
    BitIndex(Id, bool),
    Copy {
        fill: bool,
        memory: Id,
        src: Id,
        dst: Id,
        count: Id,
        stride: Id,
        bytes: u8,
    },
    SignedMulOverflow(Id, Id, u8),
    MulHigh {
        a: Id,
        b: Id,
        width: u8,
        signed: bool,
    },
    Divide {
        low: Id,
        high: Id,
        rhs: Id,
        width: u8,
        signed: bool,
        remainder: bool,
    },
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
    Trap(u64),
    System {
        resume: u64,
        number: Id,
        argument: Id,
    },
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
    pub call_candidates: Vec<u64>,
    pub jump_site: Option<(u64, Vec<u64>)>,
}
#[derive(Debug, Serialize)]
pub struct Graph {
    pub entry: u64,
    pub blocks: BTreeMap<u64, Block>,
}

impl Graph {
    pub fn lift(f: &Function) -> Result<Self> {
        Self::lift_checked(f, None)
    }
    fn lift_checked(f: &Function, mut guards: Option<&mut BTreeMap<u64, String>>) -> Result<Self> {
        let mut blocks = BTreeMap::new();
        for block in f.blocks() {
            for mut b in x86::lower(&block.instructions, guards.as_deref_mut())? {
                if matches!(b.exit, Exit::Call { .. })
                    && let Some(site) = b.values.last().map(|v| v.ip)
                {
                    b.call_candidates.extend(
                        f.candidate_calls
                            .get(&site)
                            .into_iter()
                            .flatten()
                            .chain(f.observed_calls.get(&site).into_iter().flatten())
                            .copied(),
                    );
                    b.call_candidates.sort_unstable();
                    b.call_candidates.dedup();
                }
                if matches!(b.exit, Exit::Indirect(_))
                    && let Some(last) = block.instructions.last()
                {
                    b.jump_site = Some((last.ip, last.successors.clone()));
                }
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
                    Op::Atomic {
                        kind,
                        memory,
                        address,
                        value,
                        expected,
                        bytes,
                    } => format!(
                        "atomic.seq_cst.{kind:?}{bytes} %{memory}, [%{address}], %{value}, expected %{expected}"
                    ),
                    Op::BitIndex(a, reverse) => {
                        format!("{} %{a}", if reverse { "msb" } else { "lsb" })
                    }
                    Op::Copy {
                        fill,
                        memory,
                        src,
                        dst,
                        count,
                        stride,
                        bytes,
                    } => format!(
                        "{}{bytes} %{memory}, %{src} to [%{dst}], count %{count}, stride %{stride}",
                        if fill { "fill" } else { "copy" }
                    ),
                    Op::RequireAligned(a, n) => format!("require_align {n}, %{a}"),
                    Op::Param(22) => "state[22] (FS.base)".into(),
                    Op::Param(23) => "state[23] (GS.base)".into(),
                    Op::Divide {
                        low,
                        high,
                        rhs,
                        width,
                        signed,
                        remainder,
                    } => format!(
                        "{}{}{width} %{high}:%{low}, %{rhs}",
                        if signed { "s" } else { "u" },
                        if remainder { "rem" } else { "div" }
                    ),
                    Op::MulHigh {
                        a,
                        b,
                        width,
                        signed,
                    } => format!("{}mulhi{width} %{a}, %{b}", if signed { "s" } else { "u" }),
                    Op::Float(op, w, a, b) => format!("f{w}.{op:?} %{a}, %{b}"),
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
                Exit::System {
                    number,
                    argument,
                    resume,
                } => {
                    format!("System %{number}, arg0 %{argument}, resume bb_{resume:x} if returning")
                }
                Exit::Jump(t) => format!("Jump bb_{t:x}"),
                Exit::Branch {
                    condition,
                    taken,
                    otherwise,
                } => format!("Branch %{condition}, bb_{taken:x}, bb_{otherwise:x}"),
                Exit::Call { target, resume } => {
                    let mut line = format!("Call %{target}, resume bb_{resume:x}");
                    if !b.call_candidates.is_empty() {
                        write!(line, " candidates {:x?}", b.call_candidates).unwrap();
                    }
                    line
                }
                Exit::Indirect(id) => format!("Indirect %{id} candidates {:x?}", b.jump_site),
                Exit::Trap(ip) => format!("Trap at {ip:x}"),
                Exit::Return(id) => format!("Return %{id}"),
            };
            writeln!(s, "  {exit}\n").unwrap();
        }
        s
    }
}

/// Measure lifting independently of linkability. Record the first blocker
/// per function so repeated failures can guide instruction coverage work.
#[derive(Default, Debug)]
pub struct Coverage {
    pub visited: usize,
    pub lifted: usize,
    pub partial: usize,
    pub blocks: usize,
    pub removed: usize,
    pub values: usize,
    pub indirect_sites: usize,
    pub with_candidates: usize,
    pub observed_sites: usize,
    pub blockers: BTreeMap<String, (usize, u64)>,
}
impl Coverage {
    pub(crate) fn measure(f: &Function) -> Self {
        let mut report = Self {
            visited: 1,
            ..Default::default()
        };
        for i in &f.code {
            let known = match i.op.as_str() {
                "Call_rm64" => {
                    let observed = f.observed_calls.contains_key(&i.ip);
                    report.observed_sites += usize::from(observed);
                    observed
                        || f.inferred_calls.contains_key(&i.ip)
                        || f.candidate_calls.contains_key(&i.ip)
                }
                "Jmp_rm64" => !i.successors.is_empty(),
                _ => continue,
            };
            report.indirect_sites += 1;
            report.with_candidates += usize::from(known);
        }
        match Graph::lift(f) {
            Ok(mut graph) => {
                report.lifted = 1;
                report.partial = usize::from(f.incomplete);
                report.blocks = graph.blocks.len();
                report.values = graph.blocks.values().map(|b| b.values.len()).sum();
                report.removed = graph.simplify();
            }
            Err(e) => {
                report
                    .blockers
                    .insert(e.root_cause().to_string(), (1, f.address));
            }
        }
        report
    }
    pub(crate) fn merge(&mut self, part: Self) {
        self.indirect_sites += part.indirect_sites;
        self.with_candidates += part.with_candidates;
        self.observed_sites += part.observed_sites;
        self.visited += part.visited;
        self.lifted += part.lifted;
        self.partial += part.partial;
        self.blocks += part.blocks;
        self.values += part.values;
        self.removed += part.removed;
        for (reason, (count, address)) in part.blockers {
            let (n, ip) = self.blockers.entry(reason).or_insert((0, address));
            *n += count;
            *ip = (*ip).min(address);
        }
    }
    pub fn scan(p: &crate::Project, mut progress: impl FnMut(usize, usize) -> bool) -> Self {
        use rayon::prelude::*;
        let mut report = Self::default();
        let mut functions = p.data.functions.values();
        let total = functions.len();
        loop {
            let batch: Vec<_> = functions.by_ref().take(64).collect();
            if batch.is_empty() {
                break;
            }
            let summaries: Vec<_> = batch.par_iter().map(|f| Self::measure(f)).collect();
            for summary in summaries {
                if !progress(report.visited, total) {
                    return report;
                }
                report.merge(summary);
            }
        }
        report
    }
    pub fn listing(&self) -> String {
        let mut out = format!(
            "Lifted {} / {} functions ({} partial)\n{} blocks • {} / {} values removed\nIndirect sites with code targets {} / {} • {} observed call sites\n\nFirst blocker • count • example function\n",
            self.lifted,
            self.visited,
            self.partial,
            self.blocks,
            self.removed,
            self.values,
            self.with_candidates,
            self.indirect_sites,
            self.observed_sites
        );
        let mut items = self.blockers.iter().collect::<Vec<_>>();
        items.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
        for (reason, (count, ip)) in items {
            writeln!(out, "{reason} • {count} • {ip:x}").unwrap();
        }
        out
    }
}
