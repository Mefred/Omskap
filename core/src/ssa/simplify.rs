//! Local value numbering, constant folding and liveness. Do not assume a
//! particular predecessor. Indirect transfers can enter any emitted block.
use super::*;
use std::collections::HashMap;

impl Op {
    fn operands(&mut self, mut visit: impl FnMut(&mut Id)) {
        match self {
            Self::Param(_) | Self::Const(_) => (),
            Self::Atomic {
                memory,
                address,
                value,
                expected,
                ..
            } => {
                for id in [memory, address, value, expected] {
                    visit(id);
                }
            }
            Self::Copy {
                memory,
                src,
                dst,
                count,
                stride,
                ..
            } => {
                for id in [memory, src, dst, count, stride] {
                    visit(id);
                }
            }
            Self::BitIndex(a, _) | Self::RequireAligned(a, _) | Self::SignExtend(a, _) => visit(a),
            Self::Float(_, _, a, b)
            | Self::Bin(_, a, b)
            | Self::MulHigh { a, b, .. }
            | Self::SignedMulOverflow(a, b, _)
            | Self::Load {
                memory: a,
                address: b,
                ..
            } => {
                visit(a);
                visit(b);
            }
            Self::Select(a, b, c)
            | Self::Divide {
                low: a,
                high: b,
                rhs: c,
                ..
            }
            | Self::Store {
                memory: a,
                address: b,
                value: c,
                ..
            } => {
                visit(a);
                visit(b);
                visit(c);
            }
        }
    }
    fn may_fault(self) -> bool {
        matches!(
            self,
            Self::Atomic { .. }
                | Self::Copy { .. }
                | Self::Load { .. }
                | Self::Store { .. }
                | Self::RequireAligned(..)
                | Self::Divide { .. }
        )
    }
}

impl Block {
    fn roots(&mut self, mut visit: impl FnMut(&mut Id)) {
        self.outputs.values_mut().for_each(&mut visit);
        match &mut self.exit {
            Exit::System {
                number, argument, ..
            } => {
                visit(number);
                visit(argument);
            }
            Exit::Trap(_) | Exit::Jump(_) => (),
            Exit::Branch { condition: id, .. }
            | Exit::Call { target: id, .. }
            | Exit::Return(id)
            | Exit::Indirect(id) => visit(id),
        }
    }

    fn simplify(&mut self) {
        let mut numbers = HashMap::new();
        let mut mapping = Vec::new();
        let mut constants = Vec::new();
        let mut bits = Vec::new();
        let unknown = BTreeMap::new();
        for mut value in std::mem::take(&mut self.values) {
            value.op.operands(|id| *id = mapping[*id]);
            if let Some(id) = bits::Bits::alias(value.op, &bits) {
                mapping.push(id);
                continue;
            }
            let folded = value
                .op
                .eval(&unknown, &constants)
                .map_or(value.op, Op::Const);
            let facts = bits::Bits::analyze(folded, &bits);
            let constant = facts.constant();
            if let Some(k) = constant {
                value.op = Op::Const(k);
            }
            let index = self.values.len();
            let canonical = if value.op.may_fault() {
                index
            } else {
                *numbers.entry(value.op).or_insert(index)
            };
            mapping.push(canonical);
            if canonical == index {
                constants.push(constant);
                bits.push(facts);
                self.values.push(value);
            }
        }
        self.roots(|id| *id = mapping[*id]);
        let mut live = vec![false; self.values.len()];
        self.roots(|id| live[*id] = true);
        for (i, v) in self.values.iter_mut().enumerate().rev() {
            // Even unused reads may fault. Keep all effects in original order.
            live[i] |= v.op.may_fault();
            if live[i] {
                v.op.operands(|id| live[*id] = true);
            }
        }
        for (index, mut value) in std::mem::take(&mut self.values).into_iter().enumerate() {
            if live[index] {
                mapping[index] = self.values.len();
                value.op.operands(|id| *id = mapping[*id]);
                self.values.push(value);
            }
        }
        self.roots(|id| *id = mapping[*id]);
    }
}

// Every block implicitly forwards unchanged slots. Express each output as
// a mask of input slots so liveness can flow around loops without retaining
// every intermediate flag calculation. Faulting operations always run.
type Mask = u128;
struct Transfer {
    required: Mask,
    defined: Mask,
    outputs: Vec<(Mask, Mask)>,
    successors: Vec<u64>,
    live_in: Mask,
    live_out: Mask,
}
fn bit(slot: Slot) -> Mask {
    1 << slot
}
impl Transfer {
    fn new(b: &Block) -> Self {
        let mut required = bit(0);
        let mut dependencies = Vec::<Mask>::with_capacity(b.values.len());
        for value in &b.values {
            let mut op = value.op;
            let mut inputs = match op {
                Op::Param(slot) => bit(slot),
                _ => 0,
            };
            op.operands(|id| inputs |= dependencies[*id]);
            dependencies.push(inputs);
            if op.may_fault() {
                required |= inputs;
            }
        }
        // Calls and transfers outside this graph are ABI boundaries.
        // Keep the whole outgoing machine state visible there.
        let successors = match b.exit {
            Exit::Jump(t) => vec![t],
            Exit::Branch {
                condition,
                taken,
                otherwise,
            } => {
                required |= dependencies[condition];
                vec![taken, otherwise]
            }
            _ => {
                match b.exit {
                    Exit::System {
                        number, argument, ..
                    } => required |= dependencies[number] | dependencies[argument],
                    Exit::Call { target: id, .. } | Exit::Return(id) | Exit::Indirect(id) => {
                        required |= dependencies[id]
                    }
                    Exit::Trap(_) => (),
                    _ => unreachable!(),
                }
                vec![]
            }
        };
        let mut defined = 0;
        let outputs = b
            .outputs
            .iter()
            .map(|(&slot, &id)| {
                defined |= bit(slot);
                (bit(slot), dependencies[id])
            })
            .collect();
        Self {
            required,
            defined,
            outputs,
            successors,
            live_in: 0,
            live_out: 0,
        }
    }
    fn inputs(&self, out: Mask) -> Mask {
        let mut live = self.required | (out & !self.defined);
        for &(slot, inputs) in &self.outputs {
            if slot & out != 0 {
                live |= inputs;
            }
        }
        live
    }
}

impl Graph {
    fn prune_outputs(&mut self) {
        use std::collections::{BTreeSet, VecDeque};
        let mut states = BTreeMap::new();
        let mut parents = BTreeMap::<u64, Vec<u64>>::new();
        for (&pc, b) in &self.blocks {
            let state = Transfer::new(b);
            for &next in &state.successors {
                parents.entry(next).or_default().push(pc);
            }
            states.insert(pc, state);
        }
        let mut todo: VecDeque<_> = states.keys().rev().copied().collect();
        let mut queued: BTreeSet<_> = todo.iter().copied().collect();
        while let Some(pc) = todo.pop_front() {
            queued.remove(&pc);
            let b = &states[&pc];
            let out = if b.successors.is_empty() {
                Mask::MAX
            } else {
                b.successors.iter().fold(bit(0), |set, next| {
                    set | states.get(next).map_or(Mask::MAX, |s| s.live_in)
                })
            };
            let inputs = b.inputs(out);
            let b = states.get_mut(&pc).unwrap();
            b.live_out = out;
            if b.live_in != inputs {
                b.live_in = inputs;
                for &parent in parents.get(&pc).into_iter().flatten() {
                    if queued.insert(parent) {
                        todo.push_back(parent);
                    }
                }
            }
        }
        for (&pc, b) in &mut self.blocks {
            let mask = states[&pc].live_out;
            let n = b.outputs.len();
            b.outputs.retain(|slot, _| bit(*slot) & mask != 0);
            if b.outputs.len() != n {
                b.simplify();
            }
        }
    }
    pub fn simplify(&mut self) -> usize {
        let count = |g: &Graph| g.blocks.values().map(|b| b.values.len()).sum::<usize>();
        let before = count(self);
        for b in self.blocks.values_mut() {
            b.simplify();
        }
        self.prune_outputs();
        before - count(self)
    }
}
