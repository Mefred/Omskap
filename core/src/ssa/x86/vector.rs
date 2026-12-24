//! Legacy XMM values are pairs of little-endian 64-bit lanes.
//! No assumptions about AVX upper lanes or floating-point behavior.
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
