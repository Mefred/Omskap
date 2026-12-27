//! Forward constant propagation. Missing bindings are unknown. Joins only
//! retain constants on which every incoming edge agrees.
use super::*;
use std::collections::{VecDeque, btree_map::Entry};
type State = BTreeMap<Slot, u64>;

impl Binary {
    pub(super) fn eval(self, x: u64, y: u64) -> u64 {
        match self {
            Self::Add => x.wrapping_add(y),
            Self::Sub => x.wrapping_sub(y),
            Self::Mul => x.wrapping_mul(y),
            Self::And => x & y,
            Self::Or => x | y,
            Self::Xor => x ^ y,
            Self::Shl => x.wrapping_shl(y as u32),
            Self::Shr => x.wrapping_shr(y as u32),
            Self::Sar => (x as i64).wrapping_shr(y as u32) as u64,
            Self::Eq => (x == y).into(),
            Self::Lt => (x < y).into(),
        }
    }
}
impl Op {
    pub(super) fn eval(self, params: &State, v: &[Option<u64>]) -> Option<u64> {
        match self {
            Self::Param(s) => params.get(&s).copied(),
            Self::Const(n) => Some(n),
            Self::Bin(Binary::Xor | Binary::Sub, a, b) if a == b => Some(0),
            Self::Bin(op, a, b) => Some(op.eval(v[a]?, v[b]?)),
            Self::SignedMulOverflow(a, b, w) => {
                let signed = |v: u64| (((v << (64 - w)) as i64) >> (64 - w)) as i128;
                let product = signed(v[a]?) * signed(v[b]?);
                let bound = 1_i128 << (w - 1);
                Some((!(-bound..bound).contains(&product)).into())
            }
            Self::SignExtend(a, w) => Some((((v[a]? << (64 - w)) as i64) >> (64 - w)) as u64),
            Self::Select(c, t, f) => {
                if v[c]? != 0 {
                    v[t]
                } else {
                    v[f]
                }
            }
            _ => None,
        }
    }
}
impl Graph {
    pub fn constants(&self) -> BTreeMap<u64, Vec<Option<u64>>> {
        let mut entries = BTreeMap::from([(self.entry, State::new())]);
        let mut todo = VecDeque::from([self.entry]);
        let mut result = BTreeMap::new();
        while let Some(ip) = todo.pop_front() {
            let Some(b) = self.blocks.get(&ip) else {
                continue;
            };
            let mut state = entries[&ip].clone();
            let mut vals = Vec::new();
            for v in &b.values {
                vals.push(v.op.eval(&state, &vals));
            }
            for (&s, &id) in &b.outputs {
                if let Some(k) = vals[id] {
                    state.insert(s, k);
                } else {
                    state.remove(&s);
                }
            }
            let edges = match b.exit {
                Exit::Jump(t) => vec![t],
                Exit::Branch {
                    condition,
                    taken,
                    otherwise,
                } => match vals[condition] {
                    Some(0) => vec![otherwise],
                    Some(_) => vec![taken],
                    None => vec![taken, otherwise],
                },
                Exit::Call { resume, .. } => {
                    state.clear();
                    vec![resume]
                }
                Exit::Indirect(_) => b
                    .jump_site
                    .as_ref()
                    .map(|(_, targets)| targets.clone())
                    .unwrap_or_default(),
                Exit::System { number, resume, .. } if !matches!(vals[number], Some(60 | 231)) => {
                    // Linux x86-64 SYSCALL overwrites RAX, RCX and R11.
                    for reg in [1, 2, 12] {
                        state.remove(&reg);
                    }
                    vec![resume]
                }
                Exit::Trap(_) | Exit::System { .. } | Exit::Return(_) => vec![],
            };
            result.insert(ip, vals);
            for next in edges {
                let changed = match entries.entry(next) {
                    Entry::Vacant(e) => {
                        e.insert(state.clone());
                        true
                    }
                    Entry::Occupied(mut e) => {
                        let old = e.get().len();
                        e.get_mut().retain(|k, v| state.get(k) == Some(v));
                        old != e.get().len()
                    }
                };
                if changed {
                    todo.push_back(next);
                }
            }
        }
        result
    }
    pub(crate) fn system_sites(&self) -> BTreeMap<u64, (u64, Option<u64>)> {
        let constants = std::cell::OnceCell::new();
        self.blocks
            .values()
            .filter_map(|b| {
                if let Exit::System { number, resume, .. } = b.exit {
                    let value = constants
                        .get_or_init(|| self.constants())
                        .get(&b.address)
                        .and_then(|v| v[number]);
                    Some((b.address, (resume, value)))
                } else {
                    None
                }
            })
            .collect()
    }
    pub fn call_targets(&self) -> BTreeMap<u64, u64> {
        let constants = self.constants();
        self.blocks
            .iter()
            .filter_map(|(ip, b)| {
                if let Exit::Call { target, .. } = b.exit {
                    Some((b.values.last()?.ip, constants.get(ip)?[target]?))
                } else {
                    None
                }
            })
            .collect()
    }
}
