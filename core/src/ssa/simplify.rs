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
            Exit::System { number, argument } => {
                visit(number);
                visit(argument);
            }
            Exit::Jump(_) => (),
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
        let unknown = BTreeMap::new();
        for mut value in std::mem::take(&mut self.values) {
            value.op.operands(|id| *id = mapping[*id]);
            let constant = value.op.eval(&unknown, &constants);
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

impl Graph {
    pub fn simplify(&mut self) -> usize {
        self.blocks
            .values_mut()
            .map(|b| {
                let before = b.values.len();
                b.simplify();
                before - b.values.len()
            })
            .sum()
    }
}
