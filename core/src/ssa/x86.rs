use super::*;
use crate::Instruction;
use Binary::*;
use anyhow::{Context, bail};
use iced_x86::{
    ConditionCode as C, Decoder, Instruction as I, Mnemonic as M, OpKind as K, Register as R,
};

mod vector;
const MEM: Slot = 0;
const CF: Slot = 17;
const ZF: Slot = 18;
const SF: Slot = 19;
const OF: Slot = 20;
const PF: Slot = 21;
const DF: Slot = 56;
fn slot(r: R) -> Result<Slot> {
    ensure!(r.is_gpr(), "Unsupported register {r:?}");
    Ok(1 + r.full_register().number() as u8)
}
fn high(r: R) -> bool {
    matches!(r, R::AH | R::BH | R::CH | R::DH)
}
struct Builder {
    b: Block,
    ip: u64,
    current: BTreeMap<Slot, Id>,
}
impl Builder {
    fn new(address: u64) -> Self {
        Self {
            ip: address,
            current: BTreeMap::new(),
            b: Block {
                address,
                values: vec![],
                outputs: BTreeMap::new(),
                exit: Exit::Jump(address),
                call_candidates: Vec::new(),
                jump_site: None,
            },
        }
    }
    fn node(&mut self, op: Op) -> Id {
        let id = self.b.values.len();
        self.b.values.push(Value { ip: self.ip, op });
        id
    }
    fn get(&mut self, n: Slot) -> Id {
        if let Some(&v) = self.current.get(&n) {
            return v;
        }
        let v = self.node(Op::Param(n));
        self.current.insert(n, v);
        v
    }
    fn set(&mut self, n: Slot, v: Id) {
        self.current.insert(n, v);
        self.b.outputs.insert(n, v);
    }
    fn k(&mut self, n: u64) -> Id {
        self.node(Op::Const(n))
    }
    fn bin(&mut self, op: Binary, a: Id, b: Id) -> Id {
        self.node(Op::Bin(op, a, b))
    }
    fn imm(&mut self, op: Binary, v: Id, n: u64) -> Id {
        let rhs = self.k(n);
        self.bin(op, v, rhs)
    }
    fn trunc(&mut self, v: Id, w: u8) -> Id {
        if w == 64 {
            v
        } else {
            self.imm(And, v, (1u64 << w) - 1)
        }
    }
    fn bit(&mut self, v: Id, n: u8) -> Id {
        let t = self.imm(Shr, v, n.into());
        self.imm(And, t, 1)
    }
    fn reg(&mut self, r: R) -> Result<Id> {
        let mut v = self.get(slot(r)?);
        if high(r) {
            v = self.imm(Shr, v, 8);
        }
        Ok(self.trunc(v, r.size() as u8 * 8))
    }
    fn put(&mut self, r: R, v: Id) -> Result<()> {
        let n = slot(r)?;
        let w = r.size() as u8 * 8;
        let mut v = self.trunc(v, w);
        if w < 32 {
            let shift = if high(r) { 8 } else { 0 };
            let old = self.get(n);
            let keep = self.imm(And, old, !(((1u64 << w) - 1) << shift));
            if shift != 0 {
                v = self.imm(Shl, v, shift)
            }
            v = self.bin(Or, v, keep);
        }
        self.set(n, v);
        Ok(())
    }
    fn addr(&mut self, i: &I) -> Result<Id> {
        let offset = self.offset(i)?;
        if i.mnemonic() != M::Lea && matches!(i.memory_segment(), R::FS | R::GS) {
            let base = self.get(if i.memory_segment() == R::FS { 22 } else { 23 });
            return Ok(self.bin(Add, base, offset));
        }
        Ok(offset)
    }
    fn offset(&mut self, i: &I) -> Result<Id> {
        let mut a = self.k(i.memory_displacement64());
        if i.is_ip_rel_memory_operand() {
            return Ok(a);
        }
        let base = i.memory_base();
        let index = i.memory_index();
        if base != R::None {
            let v = self.reg(base)?;
            a = self.bin(Add, a, v);
        }
        if index != R::None {
            let v = self.reg(index)?;
            let scaled = self.imm(Mul, v, i.memory_index_scale().into());
            a = self.bin(Add, a, scaled);
        }
        if base.is_gpr32() || index.is_gpr32() {
            a = self.trunc(a, 32);
        }
        Ok(a)
    }
    fn load(&mut self, address: Id, bytes: u8) -> Id {
        let memory = self.get(MEM);
        self.node(Op::Load {
            memory,
            address,
            bytes,
        })
    }
    fn store(&mut self, address: Id, value: Id, bytes: u8) {
        let memory = self.get(MEM);
        let v = self.node(Op::Store {
            memory,
            address,
            value,
            bytes,
        });
        self.set(MEM, v);
    }
    fn width(i: &I, n: u32) -> Result<u8> {
        let w = match i.op_kind(n) {
            K::Register => i.op_register(n).size(),
            K::Memory => i.memory_size().size(),
            _ => 0,
        };
        ensure!(matches!(w, 1 | 2 | 4 | 8), "Unsupported width");
        Ok(w as u8 * 8)
    }
    fn read(&mut self, i: &I, n: u32) -> Result<Id> {
        Ok(match i.op_kind(n) {
            K::Register => self.reg(i.op_register(n))?,
            K::Memory => {
                let a = self.addr(i)?;
                self.load(a, Self::width(i, n)? / 8)
            }
            K::Immediate8
            | K::Immediate8to16
            | K::Immediate8to32
            | K::Immediate8to64
            | K::Immediate16
            | K::Immediate32
            | K::Immediate32to64
            | K::Immediate64 => self.k(i.immediate(n)),
            K::NearBranch64 => self.k(i.near_branch_target()),
            _ => bail!("Unsupported operand"),
        })
    }
    fn write(&mut self, i: &I, v: Id) -> Result<()> {
        match i.op0_kind() {
            K::Register => self.put(i.op0_register(), v)?,
            K::Memory => {
                let a = self.addr(i)?;
                self.store(a, v, Self::width(i, 0)? / 8)
            }
            _ => bail!("Invalid destination"),
        }
        Ok(())
    }
    fn condition(&mut self, c: C) -> Result<Id> {
        let v = match c {
            C::e | C::ne => self.get(ZF),
            C::b | C::ae => self.get(CF),
            C::s | C::ns => self.get(SF),
            C::o | C::no => self.get(OF),
            C::p | C::np => self.get(PF),
            C::a | C::be => {
                let a = self.get(CF);
                let b = self.get(ZF);
                self.bin(Or, a, b)
            }
            C::l | C::ge | C::le | C::g => {
                let a = self.get(SF);
                let b = self.get(OF);
                let less = self.bin(Xor, a, b);
                if matches!(c, C::le | C::g) {
                    let z = self.get(ZF);
                    self.bin(Or, less, z)
                } else {
                    less
                }
            }
            _ => bail!("Unsupported condition"),
        };
        Ok(
            if matches!(
                c,
                C::ne | C::ae | C::ns | C::no | C::np | C::a | C::ge | C::g
            ) {
                self.imm(Xor, v, 1)
            } else {
                v
            },
        )
    }
    fn common_flags(&mut self, result: Id, w: u8) {
        let z = self.imm(Eq, result, 0);
        self.set(ZF, z);
        let sign = self.bit(result, w - 1);
        self.set(SF, sign);
        let mut parity = result;
        for shift in [4, 2, 1] {
            let v = self.imm(Shr, parity, shift);
            parity = self.bin(Xor, parity, v);
        }
        let lo = self.imm(And, parity, 1);
        let even = self.imm(Xor, lo, 1);
        self.set(PF, even);
    }
    fn arithmetic(&mut self, i: &I) -> Result<()> {
        let m = i.mnemonic();
        let w = Self::width(i, 0)?;
        let x = self.read(i, 0)?;
        let (a, b) = match m {
            M::Inc | M::Dec => (x, self.k(1)),
            M::Neg => (self.k(0), x),
            _ if i.op0_kind() == K::Register && i.op0_register() == i.op1_register() => (x, x),
            _ => {
                let y = self.read(i, 1)?;
                (x, self.trunc(y, w))
            }
        };
        let result = self.arithmetic_flags(m, w, a, b);
        if !matches!(m, M::Cmp | M::Test) {
            self.write(i, result)?;
        }
        Ok(())
    }
    fn arithmetic_flags(&mut self, m: M, w: u8, a: Id, b: Id) -> Id {
        let op = match m {
            M::Add | M::Adc | M::Inc => Add,
            M::Sub | M::Sbb | M::Cmp | M::Dec | M::Neg => Sub,
            M::And | M::Test => And,
            M::Or => Or,
            _ => Xor,
        };
        let full = self.bin(op, a, b);
        let first = self.trunc(full, w);
        let carry_in = matches!(m, M::Adc | M::Sbb);
        let result = if carry_in {
            let cf = self.get(CF);
            let adjusted = self.bin(op, first, cf);
            self.trunc(adjusted, w)
        } else {
            first
        };
        self.common_flags(result, w);
        if matches!(op, Add | Sub) {
            if !matches!(m, M::Inc | M::Dec) {
                let carry = if matches!(op, Add) {
                    self.bin(Lt, first, a)
                } else {
                    self.bin(Lt, a, b)
                };
                let carry = if carry_in {
                    let second = if op == Add {
                        self.bin(Lt, result, first)
                    } else {
                        self.bin(Lt, first, result)
                    };
                    self.bin(Or, carry, second)
                } else {
                    carry
                };
                self.set(CF, carry);
            }
            let ar = self.bin(Xor, a, result);
            let other = if matches!(op, Add) {
                self.bin(Xor, b, result)
            } else {
                self.bin(Xor, a, b)
            };
            let bits = self.bin(And, ar, other);
            let overflow = self.bit(bits, w - 1);
            self.set(OF, overflow);
        } else {
            let zero = self.k(0);
            self.set(CF, zero);
            self.set(OF, zero);
        }
        result
    }
    fn atomic(&mut self, i: &I) -> Result<()> {
        ensure!(
            i.op0_kind() == K::Memory,
            "Expected atomic memory destination"
        );
        let m = i.mnemonic();
        let w = Self::width(i, 0)?;
        let kind = match m {
            M::Xchg => Atomic::Exchange,
            M::Cmpxchg => Atomic::CompareExchange,
            M::Add | M::Xadd | M::Inc => Atomic::FetchAdd,
            M::Sub | M::Dec => Atomic::FetchSub,
            M::Or => Atomic::FetchOr,
            M::And => Atomic::FetchAnd,
            M::Xor => Atomic::FetchXor,
            _ => bail!("Unsupported locked operation {m:?}"),
        };
        let memory = self.get(MEM);
        let address = self.addr(i)?;
        let value = if matches!(m, M::Inc | M::Dec) {
            self.k(1)
        } else {
            let rhs = self.read(i, 1)?;
            self.trunc(rhs, w)
        };
        let acc = match w {
            8 => R::AL,
            16 => R::AX,
            32 => R::EAX,
            _ => R::RAX,
        };
        let expected = if m == M::Cmpxchg {
            self.reg(acc)?
        } else {
            self.k(0)
        };
        let old = self.node(Op::Atomic {
            kind,
            memory,
            address,
            value,
            expected,
            bytes: w / 8,
        });
        self.set(MEM, old);
        match m {
            M::Cmpxchg => {
                self.arithmetic_flags(M::Cmp, w, expected, old);
                // On success the old word equals the accumulator.
                self.put(acc, old)?;
            }
            M::Xchg => self.put(i.op1_register(), old)?,
            M::Xadd => {
                self.arithmetic_flags(M::Add, w, old, value);
                self.put(i.op1_register(), old)?;
            }
            _ => {
                self.arithmetic_flags(m, w, old, value);
            }
        }
        Ok(())
    }
    fn shift(&mut self, i: &I) -> Result<()> {
        let w = Self::width(i, 0)?;
        let a = self.read(i, 0)?;
        let count = self.read(i, 1)?;
        let count = self.imm(And, count, if w == 64 { 63 } else { 31 });
        let old = [CF, OF, ZF, SF, PF].map(|slot| (slot, self.get(slot)));
        let left = i.mnemonic() == M::Shl;
        let raw = match i.mnemonic() {
            M::Shl => self.bin(Shl, a, count),
            M::Shr => self.bin(Shr, a, count),
            _ => {
                let v = self.node(Op::SignExtend(a, w));
                self.bin(Sar, v, count)
            }
        };
        let result = self.trunc(raw, w);
        self.common_flags(result, w);
        let pos = if left {
            let width = self.k(w.into());
            self.bin(Sub, width, count)
        } else {
            self.imm(Sub, count, 1)
        };
        let shifted = if i.mnemonic() == M::Sar {
            let signed = self.node(Op::SignExtend(a, w));
            self.bin(Sar, signed, pos)
        } else {
            self.bin(Shr, a, pos)
        };
        let carry = self.imm(And, shifted, 1);
        self.set(CF, carry);
        let of = match i.mnemonic() {
            M::Shl => {
                let s = self.get(SF);
                self.bin(Xor, s, carry)
            }
            M::Shr => self.bit(a, w - 1),
            _ => self.k(0),
        };
        self.set(OF, of);
        for (slot, prev) in old {
            let new = self.get(slot);
            let v = self.node(Op::Select(count, new, prev));
            self.set(slot, v);
        }
        self.write(i, result)
    }
    fn push(&mut self, v: Id) -> Result<()> {
        let sp = self.reg(R::RSP)?;
        let sp = self.imm(Sub, sp, 8);
        self.store(sp, v, 8);
        self.put(R::RSP, sp)
    }
    fn pop(&mut self) -> Result<Id> {
        let sp = self.reg(R::RSP)?;
        let v = self.load(sp, 8);
        let next = self.imm(Add, sp, 8);
        self.put(R::RSP, next)?;
        Ok(v)
    }
    fn instruction(&mut self, i: &I) -> Result<Option<Exit>> {
        if i.has_lock_prefix() || (i.mnemonic() == M::Xchg && i.op0_kind() == K::Memory) {
            self.atomic(i)?;
            return Ok(None);
        }
        match i.mnemonic() {
            M::Nop | M::Endbr64 => (),
            M::Xchg if i.op0_kind() == K::Register && i.op1_kind() == K::Register => {
                let a = self.read(i, 0)?;
                let b = self.read(i, 1)?;
                self.put(i.op0_register(), b)?;
                self.put(i.op1_register(), a)?;
            }
            M::Movq | M::Movd if i.op0_register().is_xmm() || i.op1_register().is_xmm() => {
                self.move_scalar(i)?
            }
            M::Clc | M::Stc | M::Cmc => {
                let cf = if i.mnemonic() == M::Cmc {
                    let old = self.get(CF);
                    self.imm(Xor, old, 1)
                } else {
                    self.k(u64::from(i.mnemonic() == M::Stc))
                };
                self.set(CF, cf);
            }
            M::Rol | M::Ror => {
                let w = Self::width(i, 0)?;
                let a = self.read(i, 0)?;
                let n = self.read(i, 1)?;
                let masked = self.imm(And, n, if w == 64 { 63 } else { 31 });
                let count = self.imm(And, masked, (w - 1).into());
                let width = self.k(w.into());
                let inverse = self.bin(Sub, width, count);
                let left = i.mnemonic() == M::Rol;
                let lo = self.bin(Shl, a, if left { count } else { inverse });
                let hi = self.bin(Shr, a, if left { inverse } else { count });
                let combined = self.bin(Or, lo, hi);
                let result = self.trunc(combined, w);
                let cf = self.bit(result, if left { 0 } else { w - 1 });
                let msb = self.bit(result, w - 1);
                let next = if left { cf } else { self.bit(result, w - 2) };
                let of = self.bin(Xor, msb, next);
                for (slot, new) in [(CF, cf), (OF, of)] {
                    let old = self.get(slot);
                    let value = self.node(Op::Select(masked, new, old));
                    self.set(slot, value);
                }
                self.write(i, result)?;
            }
            M::Bswap => {
                let w = Self::width(i, 0)?;
                ensure!(matches!(w, 32 | 64), "Invalid BSWAP width");
                let a = self.read(i, 0)?;
                let mut result = self.k(0);
                for offset in (0..w).step_by(8) {
                    let shifted = self.imm(Shr, a, offset.into());
                    let byte = self.trunc(shifted, 8);
                    let placed = self.imm(Shl, byte, (w - 8 - offset).into());
                    result = self.bin(Or, result, placed);
                }
                self.write(i, result)?;
            }
            M::Movmskps
            | M::Vmovmskps
            | M::Movmskpd
            | M::Vmovmskpd
            | M::Pmovmskb
            | M::Vpmovmskb => self.sign_mask(i)?,
            M::Pslldq
            | M::Psrldq
            | M::Punpcklbw
            | M::Punpckhbw
            | M::Punpcklwd
            | M::Punpckhwd
            | M::Punpckldq
            | M::Punpckhdq
            | M::Pshufd => self.permute(i)?,
            M::Bsf | M::Bsr => {
                let src = self.read(i, 1)?;
                let prev = self.read(i, 0)?;
                let zero = self.imm(Eq, src, 0);
                self.set(ZF, zero);
                let index = self.node(Op::BitIndex(src, i.mnemonic() == M::Bsr));
                // Destination is unspecified on zero. Preserve its prior value.
                let result = self.node(Op::Select(zero, prev, index));
                self.write(i, result)?;
            }
            M::Cld | M::Std => {
                let direction = self.k(u64::from(i.mnemonic() == M::Std));
                self.set(DF, direction);
            }
            M::Movsb
            | M::Movsw
            | M::Movsd
            | M::Movsq
            | M::Stosb
            | M::Stosw
            | M::Stosd
            | M::Stosq
                if i.op0_kind() == K::MemoryESRDI
                    && matches!(i.op1_kind(), K::MemorySegRSI | K::Register) =>
            {
                ensure!(
                    !matches!(i.memory_segment(), R::FS | R::GS),
                    "Segmented string copy"
                );
                let fill = i.op1_kind() == K::Register;
                let bytes = match i.mnemonic() {
                    M::Movsb | M::Stosb => 1,
                    M::Movsw | M::Stosw => 2,
                    M::Movsd | M::Stosd => 4,
                    _ => 8,
                };
                let repeated = i.has_rep_prefix() || i.has_repne_prefix();
                let count = if repeated {
                    self.reg(R::RCX)?
                } else {
                    self.k(1)
                };
                let src = self.reg(if fill { R::RAX } else { R::RSI })?;
                let dst = self.reg(R::RDI)?;
                let backwards = self.get(DF);
                let up = self.k(bytes as u64);
                let down = self.k(0u64.wrapping_sub(bytes as u64));
                let stride = self.node(Op::Select(backwards, down, up));
                let memory = self.get(MEM);
                let effect = self.node(Op::Copy {
                    fill,
                    memory,
                    src,
                    dst,
                    count,
                    stride,
                    bytes,
                });
                self.set(MEM, effect);
                let delta = self.bin(Mul, count, stride);

                let next_dst = self.bin(Add, dst, delta);
                if !fill {
                    let next_src = self.bin(Add, src, delta);
                    self.put(R::RSI, next_src)?;
                }
                self.put(R::RDI, next_dst)?;
                if repeated {
                    let zero = self.k(0);
                    self.put(R::RCX, zero)?;
                }
            }
            M::Minss
            | M::Maxss
            | M::Minsd
            | M::Maxsd
            | M::Movss
            | M::Movsd
            | M::Addss
            | M::Addsd
            | M::Subss
            | M::Subsd
            | M::Mulss
            | M::Mulsd
            | M::Divss
            | M::Divsd
            | M::Comiss
            | M::Ucomiss
            | M::Comisd
            | M::Ucomisd
            | M::Cvtsi2ss
            | M::Cvtsi2sd
            | M::Cvttss2si
            | M::Cvttsd2si
            | M::Cvtss2sd
            | M::Cvtsd2ss => self.scalar_float(i)?,
            M::Vzeroupper => {
                let zero = self.k(0);
                for n in 57..89 {
                    self.set(n, zero);
                }
            }
            M::Movhps | M::Movlps | M::Movhlps | M::Movlhps | M::Movhpd | M::Movlpd => {
                self.half_move(i)?
            }
            M::Packsswb
            | M::Packuswb
            | M::Packssdw
            | M::Packusdw
            | M::Vpacksswb
            | M::Vpackuswb
            | M::Vpackssdw
            | M::Vpackusdw
            | M::Paddb
            | M::Paddw
            | M::Psubb
            | M::Psubw
            | M::Pmullw
            | M::Vpaddb
            | M::Vpaddw
            | M::Vpsubb
            | M::Vpsubw
            | M::Vpmullw
            | M::Pcmpeqb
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
            | M::Vpcmpgtq
            | M::Paddd
            | M::Psubd
            | M::Pmulld
            | M::Addps
            | M::Subps
            | M::Mulps
            | M::Divps
            | M::Addpd
            | M::Subpd
            | M::Mulpd
            | M::Divpd
            | M::Vmovaps
            | M::Vmovups
            | M::Vmovapd
            | M::Vmovupd
            | M::Vmovdqu
            | M::Vmovdqa
            | M::Vpxor
            | M::Vpand
            | M::Vpor
            | M::Vpaddq
            | M::Vpsubq
            | M::Vpaddd
            | M::Vpsubd
            | M::Vpmulld
            | M::Vaddps
            | M::Vsubps
            | M::Vmulps
            | M::Vdivps
            | M::Vaddpd
            | M::Vsubpd
            | M::Vmulpd
            | M::Vdivpd => self.packed(i)?,
            M::Punpcklqdq
            | M::Punpckhqdq
            | M::Shufpd
            | M::Movdqa
            | M::Movdqu
            | M::Movaps
            | M::Movups
            | M::Movapd
            | M::Movupd
            | M::Pxor
            | M::Xorps
            | M::Xorpd
            | M::Pand
            | M::Andps
            | M::Andpd
            | M::Por
            | M::Orps
            | M::Orpd
            | M::Paddq
            | M::Psubq => self.vector(i)?,
            M::Bt | M::Btc | M::Bts | M::Btr => {
                let w = Self::width(i, 0)?;
                let b = self.read(i, 1)?;
                // A register offset into memory indexes a signed bit string.
                // Immediate forms only select within the addressed word.
                let mut address = None;
                let a = if i.op0_kind() == K::Memory {
                    let mut base = self.addr(i)?;
                    if i.op1_kind() == K::Register {
                        ensure!(
                            !i.memory_base().is_gpr32() && !i.memory_index().is_gpr32(),
                            "32-bit bit-string address"
                        );
                        let signed = self.node(Op::SignExtend(b, w));
                        let words = self.imm(Sar, signed, w.trailing_zeros().into());
                        let delta = self.imm(Mul, words, (w / 8).into());
                        base = self.bin(Add, base, delta);
                    }
                    address = Some(base);
                    self.load(base, w / 8)
                } else {
                    self.read(i, 0)?
                };
                let pos = self.imm(And, b, (Self::width(i, 0)? - 1).into());
                let v = self.bin(Shr, a, pos);
                let bit = self.imm(And, v, 1);
                self.set(CF, bit);
                if i.mnemonic() != M::Bt {
                    let one = self.k(1);
                    let mask = self.bin(Shl, one, pos);
                    let value = match i.mnemonic() {
                        M::Bts => self.bin(Or, a, mask),
                        M::Btc => self.bin(Xor, a, mask),
                        _ => {
                            let keep = self.imm(Xor, mask, u64::MAX);
                            self.bin(And, a, keep)
                        }
                    };
                    if let Some(addr) = address {
                        self.store(addr, value, w / 8);
                    } else {
                        self.write(i, value)?;
                    }
                }
            }
            M::Mov | M::Movzx | M::Movsx | M::Movsxd | M::Lea => {
                let v = match i.mnemonic() {
                    M::Lea => self.addr(i)?,
                    M::Movsx | M::Movsxd => {
                        let v = self.read(i, 1)?;
                        self.node(Op::SignExtend(v, Self::width(i, 1)?))
                    }
                    _ => self.read(i, 1)?,
                };
                self.write(i, v)?;
            }
            M::Add
            | M::Adc
            | M::Sbb
            | M::Sub
            | M::And
            | M::Or
            | M::Xor
            | M::Inc
            | M::Dec
            | M::Neg
            | M::Cmp
            | M::Test => self.arithmetic(i)?,
            M::Not => {
                let a = self.read(i, 0)?;
                let v = self.imm(Xor, a, u64::MAX);
                self.write(i, v)?;
            }
            M::Cqo | M::Cdq | M::Cwd => {
                let (lo, hi) = match i.mnemonic() {
                    M::Cqo => (R::RAX, R::RDX),
                    M::Cdq => (R::EAX, R::EDX),
                    _ => (R::AX, R::DX),
                };
                let a = self.reg(lo)?;
                let sign = self.bit(a, lo.size() as u8 * 8 - 1);
                let zero = self.k(0);
                let high = self.bin(Sub, zero, sign);
                self.put(hi, high)?;
            }
            M::Div | M::Idiv | M::Mul | M::Imul if i.op_count() == 1 => {
                let width = Self::width(i, 0)?;
                let (lo, hi) = match width {
                    8 => (R::AL, R::AH),
                    16 => (R::AX, R::DX),
                    32 => (R::EAX, R::EDX),
                    _ => (R::RAX, R::RDX),
                };
                let low = self.reg(lo)?;
                let rhs = self.read(i, 0)?;
                let signed = matches!(i.mnemonic(), M::Idiv | M::Imul);
                let (l, h) = if matches!(i.mnemonic(), M::Div | M::Idiv) {
                    let high = self.reg(hi)?;
                    let mut part = |remainder| {
                        self.node(Op::Divide {
                            low,
                            high,
                            rhs,
                            width,
                            signed,
                            remainder,
                        })
                    };
                    (part(false), part(true))
                } else {
                    let product = self.bin(Mul, low, rhs);
                    let top = self.node(Op::MulHigh {
                        a: low,
                        b: rhs,
                        width,
                        signed,
                    });
                    let overflow = if signed {
                        self.node(Op::SignedMulOverflow(low, rhs, width))
                    } else {
                        let zero = self.k(0);
                        self.bin(Lt, zero, top)
                    };
                    self.set(CF, overflow);
                    self.set(OF, overflow);
                    (product, top)
                };
                self.put(lo, l)?;
                self.put(hi, h)?;
            }
            M::Imul if i.op_count() >= 2 => {
                let a = self.read(i, i.op_count() - 2)?;
                let b = self.read(i, i.op_count() - 1)?;
                let overflow = self.node(Op::SignedMulOverflow(a, b, Self::width(i, 0)?));
                self.set(CF, overflow);
                self.set(OF, overflow);
                let result = self.bin(Mul, a, b);
                self.write(i, result)?;
            }
            M::Shl | M::Shr | M::Sar => self.shift(i)?,
            M::Cdqe => {
                let x = self.reg(R::EAX)?;
                let v = self.node(Op::SignExtend(x, 32));
                self.put(R::RAX, v)?;
            }
            M::Push if i.stack_pointer_increment() == -8 => {
                let v = self.read(i, 0)?;
                self.push(v)?;
            }
            M::Pop if i.op0_kind() == K::Register && i.op0_register().is_gpr64() => {
                let v = self.pop()?;
                self.write(i, v)?;
            }
            M::Leave => {
                let bp = self.reg(R::RBP)?;
                self.put(R::RSP, bp)?;
                let v = self.pop()?;
                self.put(R::RBP, v)?;
            }
            M::Call if i.is_call_near() || i.is_call_near_indirect() => {
                let target = self.read(i, 0)?;
                let resume = i.next_ip();
                let ret = self.k(resume);
                self.push(ret)?;
                return Ok(Some(Exit::Call { target, resume }));
            }
            M::Syscall => {
                return Ok(Some(Exit::System {
                    resume: i.next_ip(),
                    number: self.reg(R::RAX)?,
                    argument: self.reg(R::RDI)?,
                }));
            }
            M::Ret if i.op_count() == 0 => return Ok(Some(Exit::Return(self.pop()?))),
            M::Jmp if i.is_jmp_short_or_near() => {
                return Ok(Some(Exit::Jump(i.near_branch_target())));
            }
            M::Jmp if i.is_jmp_near_indirect() => {
                return Ok(Some(Exit::Indirect(self.read(i, 0)?)));
            }
            _ if i.is_jcc_short_or_near() => {
                return Ok(Some(Exit::Branch {
                    condition: self.condition(i.condition_code())?,
                    taken: i.near_branch_target(),
                    otherwise: i.next_ip(),
                }));
            }
            _ if i.condition_code() != C::None
                && i.op_count() == 2
                && i.op0_kind() == K::Register =>
            {
                let c = self.condition(i.condition_code())?;
                let a = self.read(i, 1)?;
                let b = self.read(i, 0)?;
                let v = self.node(Op::Select(c, a, b));
                self.write(i, v)?;
            }
            _ if i.condition_code() != C::None
                && i.op_count() == 1
                && matches!(i.op0_kind(), K::Register | K::Memory) =>
            {
                let v = self.condition(i.condition_code())?;
                self.write(i, v)?;
            }
            _ => bail!("Unsupported {:?}", i.code()),
        }
        Ok(None)
    }
}

pub(super) fn lower(
    code: &[&Instruction],
    mut guards: Option<&mut BTreeMap<u64, String>>,
) -> Result<Vec<Block>> {
    let mut blocks = Vec::new();
    let mut builder = None;
    for raw in code {
        let i = Decoder::with_ip(64, &raw.bytes, raw.ip, 0).decode();
        ensure!(
            !i.is_invalid() && i.len() == raw.bytes.len(),
            "Invalid bytes at {:x}",
            raw.ip
        );
        let b = builder.get_or_insert_with(|| Builder::new(raw.ip));
        ensure!(
            b.b.exit == Exit::Jump(raw.ip),
            "Non-contiguous instruction at {:x}",
            raw.ip
        );
        b.ip = raw.ip;
        // A guarded build can stop at an unsupported instruction. Never
        // emit operations partially constructed while trying to lift it.
        if let Some(reasons) = guards.as_mut()
            && reasons.contains_key(&raw.ip)
        {
            b.b.exit = Exit::Trap(raw.ip);
            break;
        }
        let exit = match b.instruction(&i) {
            Ok(exit) => exit,
            Err(error) => {
                let Some(reasons) = guards.as_mut() else {
                    return Err(error).with_context(|| format!("At {:x}", raw.ip));
                };
                reasons.insert(raw.ip, format!("{error:#}"));
                // Re-lift the valid prefix from scratch to preserve prior
                // effects without any partial work from the failing op.
                let prefix = code.iter().position(|ins| ins.ip == raw.ip).unwrap();
                blocks = lower(&code[..prefix], None)?;
                let mut trap = Builder::new(raw.ip);
                trap.b.exit = Exit::Trap(raw.ip);
                builder = Some(trap);
                break;
            }
        };
        b.b.exit = exit.unwrap_or(Exit::Jump(i.next_ip()));
        if exit.is_some() {
            blocks.push(builder.take().unwrap().b);
        }
    }
    if let Some(b) = builder {
        blocks.push(b.b);
    }
    Ok(blocks)
}
