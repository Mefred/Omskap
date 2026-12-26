//! XMM/YMM values use pairs of 64-bit slots per 128-bit half.
use super::*;

fn lane(r: R) -> Result<Slot> {
    ensure!(
        r.is_xmm() && r.number() < 16,
        "Expected legacy XMM register"
    );
    Ok(24 + 2 * r.number() as Slot)
}

impl Builder {
    fn vector_address(&mut self, i: &I) -> Result<(Id, Id)> {
        let raw = self.addr(i)?;
        let low = if matches!(i.mnemonic(), M::Movdqu | M::Movups | M::Movupd) {
            raw
        } else {
            self.node(Op::RequireAligned(raw, 16))
        };
        let high = self.imm(Add, low, 8);
        Ok((low, high))
    }
    fn lanes(&mut self, i: &I, index: u32) -> Result<[Id; 2]> {
        if i.op_kind(index) == K::Memory {
            let (low, high) = self.vector_address(i)?;
            return Ok([self.load(low, 8), self.load(high, 8)]);
        }
        let n = lane(i.op_register(index))?;
        Ok([self.get(n), self.get(n + 1)])
    }
    pub(super) fn move_scalar(&mut self, i: &I) -> Result<()> {
        let src = i.op1_register();
        let dst = i.op0_register();
        let width = if i.mnemonic() == M::Movd { 32 } else { 64 };
        let value = if src.is_xmm() {
            let v = self.get(lane(src)?);
            self.trunc(v, width)
        } else {
            self.read(i, 1)?
        };
        if dst.is_xmm() {
            let n = lane(dst)?;
            self.set(n, value);
            let zero = self.k(0);
            self.set(n + 1, zero);
            Ok(())
        } else {
            ensure!(src.is_xmm(), "Expected XMM source");
            self.write(i, value)
        }
    }
    pub(super) fn vector(&mut self, i: &I) -> Result<()> {
        let mut result = self.lanes(i, 1)?;
        if matches!(i.mnemonic(), M::Punpcklqdq | M::Punpckhqdq | M::Shufpd) {
            let a = self.lanes(i, 0)?;
            let control = match i.mnemonic() {
                M::Punpcklqdq => 0,
                M::Punpckhqdq => 3,
                _ => i.immediate8() as usize,
            };
            result = [a[control & 1], result[(control >> 1) & 1]];
        }
        let op = match i.mnemonic() {
            M::Pxor | M::Xorps | M::Xorpd => Some(Xor),
            M::Pand | M::Andps | M::Andpd => Some(And),
            M::Por | M::Orps | M::Orpd => Some(Or),
            M::Paddq => Some(Add),
            M::Psubq => Some(Sub),
            _ => None,
        };
        if let Some(op) = op {
            let a = self.lanes(i, 0)?;
            for j in 0..2 {
                result[j] = self.bin(op, a[j], result[j]);
            }
        }
        if i.op0_kind() == K::Memory {
            let (low, high) = self.vector_address(i)?;
            self.store(low, result[0], 8);
            self.store(high, result[1], 8);
        } else {
            let n = lane(i.op0_register())?;
            self.set(n, result[0]);
            self.set(n + 1, result[1]);
        }
        Ok(())
    }
}

impl Builder {
    pub(super) fn scalar_float(&mut self, i: &I) -> Result<()> {
        let m = i.mnemonic();
        let width = if matches!(
            m,
            M::Minss
                | M::Maxss
                | M::Movss
                | M::Addss
                | M::Subss
                | M::Mulss
                | M::Divss
                | M::Comiss
                | M::Ucomiss
                | M::Cvtsi2ss
                | M::Cvttss2si
                | M::Cvtss2sd
        ) {
            32
        } else {
            64
        };
        if i.op0_kind() == K::Memory {
            let v = self.get(lane(i.op1_register())?);
            return self.write(i, v);
        }
        let rhs = if i.op1_register().is_xmm() {
            self.get(lane(i.op1_register())?)
        } else {
            self.read(i, 1)?
        };
        if matches!(m, M::Cvttss2si | M::Cvttsd2si) {
            let op = if Self::width(i, 0)? == 32 {
                Fp::Truncate32
            } else {
                Fp::Truncate64
            };
            let value = self.node(Op::Float(op, width, rhs, rhs));
            return self.write(i, value);
        }
        let n = lane(i.op0_register())?;
        let old = self.get(n);
        let mut out_width = width;
        let value = match m {
            M::Movss | M::Movsd if i.op1_kind() == K::Memory => {
                let zero = self.k(0);
                self.set(n + 1, zero);
                self.set(n, rhs);
                return Ok(());
            }
            M::Movss | M::Movsd => self.trunc(rhs, width),
            M::Minss | M::Maxss | M::Minsd | M::Maxsd => {
                // Equal (including opposite signed zeros) and unordered
                // inputs both select the second operand's bits.
                let (a, b) = if matches!(m, M::Minss | M::Minsd) {
                    (old, rhs)
                } else {
                    (rhs, old)
                };
                let test = self.node(Op::Float(Fp::Less, width, a, b));
                let selected = self.node(Op::Select(test, old, rhs));
                self.trunc(selected, width)
            }
            M::Comiss | M::Comisd | M::Ucomiss | M::Ucomisd => {
                let unordered = self.node(Op::Float(Fp::Unordered, width, old, rhs));
                let less = self.node(Op::Float(Fp::Less, width, old, rhs));
                let equal = self.node(Op::Float(Fp::Equal, width, old, rhs));
                let carry = self.bin(Or, less, unordered);
                let z = self.bin(Or, equal, unordered);
                let zero = self.k(0);
                self.set(CF, carry);
                self.set(ZF, z);
                self.set(PF, unordered);
                self.set(SF, zero);
                self.set(OF, zero);
                return Ok(());
            }
            M::Cvtsi2ss | M::Cvtsi2sd => {
                let v = self.node(Op::SignExtend(rhs, Self::width(i, 1)?));
                self.node(Op::Float(Fp::FromSigned, width, v, v))
            }
            M::Cvtss2sd | M::Cvtsd2ss => {
                out_width = 96 - width;
                self.node(Op::Float(Fp::Convert, width, rhs, rhs))
            }
            _ => {
                let op = match m {
                    M::Addss | M::Addsd => Fp::Add,
                    M::Subss | M::Subsd => Fp::Sub,
                    M::Mulss | M::Mulsd => Fp::Mul,
                    M::Divss | M::Divsd => Fp::Div,
                    _ => bail!("Unsupported scalar operation"),
                };
                self.node(Op::Float(op, width, old, rhs))
            }
        };
        let result = if out_width == 32 {
            let keep = self.imm(And, old, 0xffffffff00000000);
            self.bin(Or, keep, value)
        } else {
            value
        };
        self.set(n, result);
        Ok(())
    }
    pub(super) fn half_move(&mut self, i: &I) -> Result<()> {
        let dst_hi = matches!(i.mnemonic(), M::Movhps | M::Movhpd | M::Movlhps);
        let src_hi = matches!(i.mnemonic(), M::Movhps | M::Movhpd | M::Movhlps);
        let value = if i.op1_kind() == K::Memory {
            self.read(i, 1)?
        } else {
            self.get(lane(i.op1_register())? + src_hi as u8)
        };
        if i.op0_kind() == K::Memory {
            return self.write(i, value);
        }
        self.set(lane(i.op0_register())? + dst_hi as u8, value);
        Ok(())
    }
    pub(super) fn packed(&mut self, i: &I) -> Result<()> {
        use iced_x86::EncodingKind;
        let vex = i.encoding() == EncodingKind::VEX;
        ensure!(
            vex || i.encoding() == EncodingKind::Legacy,
            "Masked or EVEX vector"
        );
        let m = i.mnemonic();
        let r = if i.op0_kind() == K::Memory {
            i.op1_register()
        } else {
            i.op0_register()
        };
        let count = if r.is_ymm() { 4 } else { 2 };
        let slot = |reg: R, j: u8| -> Result<Slot> {
            ensure!(
                reg.number() < 16
                    && (if count == 4 {
                        reg.is_ymm()
                    } else {
                        reg.is_xmm()
                    }),
                "Mismatched vector width"
            );
            Ok((if j < 2 { 24 } else { 57 }) + 2 * reg.number() as Slot + j % 2)
        };
        let address = if i.op_kinds().any(|k| k == K::Memory) {
            let a = self.addr(i)?;
            let aligned = matches!(m, M::Vmovaps | M::Vmovapd | M::Vmovdqa) || !vex;
            Some(if aligned {
                self.node(Op::RequireAligned(a, count * 8))
            } else {
                a
            })
        } else {
            None
        };
        let mov = matches!(
            m,
            M::Vmovaps | M::Vmovups | M::Vmovapd | M::Vmovupd | M::Vmovdqu | M::Vmovdqa
        );
        for j in 0..count {
            let addr = address.map(|a| self.imm(Add, a, u64::from(j) * 8));
            let last = i.op_count() - 1;
            let b = if i.op_kind(last) == K::Memory {
                self.load(addr.context("Missing vector address")?, 8)
            } else {
                self.get(slot(i.op_register(last), j)?)
            };
            let v = if mov {
                b
            } else {
                let a = self.get(slot(i.op_register(last - 1), j)?);
                match m {
                    M::Pcmpeqb
                    | M::Pcmpeqw
                    | M::Pcmpeqd
                    | M::Pcmpeqq
                    | M::Vpcmpeqb
                    | M::Vpcmpeqw
                    | M::Vpcmpeqd
                    | M::Vpcmpeqq
                    | M::Pcmpgtb
                    | M::Pcmpgtw
                    | M::Pcmpgtd
                    | M::Pcmpgtq
                    | M::Vpcmpgtb
                    | M::Vpcmpgtw
                    | M::Vpcmpgtd
                    | M::Vpcmpgtq => self.compare_lanes(m, a, b),
                    M::Vpxor => self.bin(Xor, a, b),
                    M::Vpand => self.bin(And, a, b),
                    M::Vpor => self.bin(Or, a, b),
                    M::Vpaddq => self.bin(Add, a, b),
                    M::Vpsubq => self.bin(Sub, a, b),
                    M::Addpd | M::Vaddpd => self.node(Op::Float(Fp::Add, 64, a, b)),
                    M::Subpd | M::Vsubpd => self.node(Op::Float(Fp::Sub, 64, a, b)),
                    M::Mulpd | M::Vmulpd => self.node(Op::Float(Fp::Mul, 64, a, b)),
                    M::Divpd | M::Vdivpd => self.node(Op::Float(Fp::Div, 64, a, b)),
                    _ => {
                        let lo = self.pair_part(m, a, b)?;
                        let ah = self.imm(Shr, a, 32);
                        let bh = self.imm(Shr, b, 32);
                        let hi = self.pair_part(m, ah, bh)?;
                        let high = self.imm(Shl, hi, 32);
                        self.bin(Or, lo, high)
                    }
                }
            };
            if i.op0_kind() == K::Memory {
                self.store(addr.context("Missing destination")?, v, 8)
            } else {
                self.set(slot(r, j)?, v);
            }
        }
        if vex && count == 2 && i.op0_kind() == K::Register {
            let zero = self.k(0);
            let n = 57 + 2 * r.number() as Slot;
            self.set(n, zero);
            self.set(n + 1, zero);
        }
        Ok(())
    }
    fn compare_lanes(&mut self, m: M, a: Id, b: Id) -> Id {
        let width: u8 = match m {
            M::Pcmpeqb | M::Vpcmpeqb | M::Pcmpgtb | M::Vpcmpgtb => 8,
            M::Pcmpeqw | M::Vpcmpeqw | M::Pcmpgtw | M::Vpcmpgtw => 16,
            M::Pcmpeqd | M::Vpcmpeqd | M::Pcmpgtd | M::Vpcmpgtd => 32,
            _ => 64,
        };
        let gt = matches!(
            m,
            M::Pcmpgtb
                | M::Vpcmpgtb
                | M::Pcmpgtw
                | M::Vpcmpgtw
                | M::Pcmpgtd
                | M::Vpcmpgtd
                | M::Pcmpgtq
                | M::Vpcmpgtq
        );
        let mut result = self.k(0);
        for shift in (0..64u64).step_by(width as usize) {
            let [x, y] = [a, b].map(|value| {
                let bits = self.imm(Shr, value, shift);
                let part = self.trunc(bits, width);
                if gt {
                    self.imm(Xor, part, 1u64 << (width - 1))
                } else {
                    part
                }
            });
            let test = if gt {
                self.bin(Lt, y, x)
            } else {
                self.bin(Eq, x, y)
            };
            let mask = (u64::MAX >> (64 - width)) << shift;
            let selected = self.imm(Mul, test, mask);
            result = self.bin(Or, result, selected);
        }
        result
    }
    fn pair_part(&mut self, m: M, a: Id, b: Id) -> Result<Id> {
        let value = match m {
            M::Paddd | M::Vpaddd => self.bin(Add, a, b),
            M::Psubd | M::Vpsubd => self.bin(Sub, a, b),
            M::Pmulld | M::Vpmulld => self.bin(Mul, a, b),
            M::Addps | M::Vaddps => self.node(Op::Float(Fp::Add, 32, a, b)),
            M::Subps | M::Vsubps => self.node(Op::Float(Fp::Sub, 32, a, b)),
            M::Mulps | M::Vmulps => self.node(Op::Float(Fp::Mul, 32, a, b)),
            M::Divps | M::Vdivps => self.node(Op::Float(Fp::Div, 32, a, b)),
            _ => bail!("Unhandled packed operation"),
        };
        Ok(self.trunc(value, 32))
    }
}

impl Builder {
    // Describe permutations by selecting elements from the concatenation
    // of two 128-bit operands. Out-of-range shift elements become zero.
    pub(super) fn permute(&mut self, i: &I) -> Result<()> {
        let dst = lane(i.op0_register())?;
        let a = self.lanes(i, 0)?;
        let m = i.mnemonic();
        let b = if matches!(m, M::Pslldq | M::Psrldq) {
            a
        } else {
            self.lanes(i, 1)?
        };
        let width: u8 = match m {
            M::Punpcklwd | M::Punpckhwd => 16,
            M::Punpckldq | M::Punpckhdq | M::Pshufd => 32,
            _ => 8,
        };
        let control = i.immediate8() as usize;
        let half = 64 / width as usize;
        let mut result = [self.k(0); 2];
        for j in 0..2 * half {
            let (source, index) = match m {
                M::Pslldq => (a, j.wrapping_sub(control)),
                M::Psrldq => (a, j + control),
                M::Pshufd => (b, (control >> (2 * j)) & 3),
                _ => {
                    let high = matches!(m, M::Punpckhbw | M::Punpckhwd | M::Punpckhdq);
                    (
                        if j % 2 == 0 { a } else { b },
                        j / 2 + if high { half } else { 0 },
                    )
                }
            };
            if index < 2 * half {
                let bits = self.imm(
                    Shr,
                    source[index / half],
                    (index % half) as u64 * width as u64,
                );
                let part = self.trunc(bits, width);
                let placed = self.imm(Shl, part, (j % half) as u64 * width as u64);
                result[j / half] = self.bin(Or, result[j / half], placed);
            }
        }
        self.set(dst, result[0]);
        self.set(dst + 1, result[1]);
        Ok(())
    }
}
