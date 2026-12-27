//! Conservative per-value bit facts inside a basic block. A one in
//! "must" is always set and a zero in "may" is always clear. These
//! masks also give lower and upper bounds for unsigned comparisons.
use super::{Binary::*, Id, Op};

#[derive(Clone, Copy)]
pub(super) struct Bits {
    must: u64,
    may: u64,
}

impl Bits {
    const UNKNOWN: Self = Self {
        must: 0,
        may: u64::MAX,
    };
    fn exact(n: u64) -> Self {
        Self { must: n, may: n }
    }
    pub(super) fn constant(self) -> Option<u64> {
        (self.must == self.may).then_some(self.must)
    }

    pub(super) fn analyze(op: Op, v: &[Self]) -> Self {
        match op {
            Op::Const(n) => Self::exact(n),
            Op::Load { bytes, .. } => Self {
                must: 0,
                may: u64::MAX >> (64 - 8 * bytes),
            },
            Op::Bin(And, a, b) => Self {
                must: v[a].must & v[b].must,
                may: v[a].may & v[b].may,
            },
            Op::Bin(Or, a, b) => Self {
                must: v[a].must | v[b].must,
                may: v[a].may | v[b].may,
            },
            Op::Bin(Xor, a, b) => Self {
                must: (v[a].must & !v[b].may) | (v[b].must & !v[a].may),
                may: (v[a].may & !v[b].must) | (v[b].may & !v[a].must),
            },
            Op::Bin(kind @ (Shl | Shr | Sar), a, b) if v[b].constant().is_some() => Self {
                must: kind.eval(v[a].must, v[b].must),
                may: kind.eval(v[a].may, v[b].must),
            },
            Op::Bin(Eq, a, b) if a == b => Self::exact(1),
            Op::Bin(Eq, a, b) if v[a].must & !v[b].may != 0 || v[b].must & !v[a].may != 0 => {
                Self::exact(0)
            }
            Op::Bin(Lt, a, b) if v[a].may < v[b].must => Self::exact(1),
            Op::Bin(Lt, a, b) if a == b || v[a].must >= v[b].may => Self::exact(0),
            Op::Bin(Eq | Lt, _, _) | Op::SignedMulOverflow(..) => Self { must: 0, may: 1 },
            Op::Select(_, a, b) => Self {
                must: v[a].must & v[b].must,
                may: v[a].may | v[b].may,
            },
            Op::SignExtend(a, width) => {
                let extend = |n: u64| (((n << (64 - width)) as i64) >> (64 - width)) as u64;
                Self {
                    must: extend(v[a].must),
                    may: extend(v[a].may),
                }
            }
            Op::Bin(Mul, a, b) if v[a].may == 0 || v[b].may == 0 => Self::exact(0),
            _ => Self::UNKNOWN,
        }
    }

    // Substitution only bypasses pure operations. The existing liveness
    // pass keeps all faulting reads and side effects even if a result dies.
    pub(super) fn alias(op: Op, v: &[Self]) -> Option<Id> {
        match op {
            Op::Bin(And, a, b) if a == b || v[a].may & !v[b].must == 0 => Some(a),
            Op::Bin(And, a, b) if v[b].may & !v[a].must == 0 => Some(b),
            Op::Bin(Or, a, b) if a == b || v[b].may & !v[a].must == 0 => Some(a),
            Op::Bin(Or, a, b) if v[a].may & !v[b].must == 0 => Some(b),
            Op::Bin(Add | Sub | Xor | Shl | Shr | Sar, a, b) if v[b].may == 0 => Some(a),
            Op::Bin(Add | Xor, a, b) if v[a].may == 0 => Some(b),
            Op::Bin(Mul, a, b) if v[b].constant() == Some(1) => Some(a),
            Op::Bin(Mul, a, b) if v[a].constant() == Some(1) => Some(b),
            Op::Select(c, a, b) if a == b || v[c].must != 0 => Some(a),
            Op::Select(c, _, b) if v[c].may == 0 => Some(b),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(op: Op, facts: &[Bits], args: &[u64], result: u64) {
        let mask = Bits::analyze(op, facts);
        assert_eq!(mask.must & !result, 0, "{op:?}");
        assert_eq!(result & !mask.may, 0, "{op:?}");
        if let Some(i) = Bits::alias(op, facts) {
            assert_eq!(args[i], result, "{op:?}");
        }
    }

    #[test]
    fn bit_facts_and_substitutions_cover_concrete_results() {
        // Vary independent unknown bits and include boundary shift counts,
        // sign bits, zero/all-ones constants and wrapped arithmetic.
        let mut state = 73_u64;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state
        };
        for _ in 0..512 {
            let a = next();
            let b = next();
            let mask = next();
            let x = Bits {
                must: a & mask,
                may: a | mask,
            };
            for (value, y) in [
                (
                    b,
                    Bits {
                        must: b & !mask,
                        may: b | !mask,
                    },
                ),
                (b, Bits::exact(b)),
                (0, Bits::exact(0)),
                (1, Bits::exact(1)),
                (63, Bits::exact(63)),
                (64, Bits::exact(64)),
                (u64::MAX, Bits::exact(u64::MAX)),
            ] {
                for kind in [Add, Sub, Mul, And, Or, Xor, Shl, Shr, Sar, Eq, Lt] {
                    check(
                        Op::Bin(kind, 0, 1),
                        &[x, y],
                        &[a, value],
                        kind.eval(a, value),
                    );
                }
                check(
                    Op::Select(1, 0, 1),
                    &[x, y],
                    &[a, value],
                    if value != 0 { a } else { value },
                );
            }
            for width in [8, 16, 32, 64] {
                let n = (((a << (64 - width)) as i64) >> (64 - width)) as u64;
                check(Op::SignExtend(0, width), &[x], &[a], n);
            }
        }
    }
}
