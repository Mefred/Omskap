//! Bounded, block-local sets of possible addresses. Unknown values remain
//! unknown unless an operation such as a mask bounds the result.
use super::*;
use object::{Object, ObjectSection, SectionFlags, elf};

pub(crate) type Tables<'a> = BTreeMap<u64, &'a [u8]>;
pub(crate) fn tables<'a>(file: &object::File<'a>) -> Result<Tables<'a>> {
    let mut data = Tables::new();
    for section in file.sections() {
        let SectionFlags::Elf { sh_flags } = section.flags() else {
            continue;
        };
        if sh_flags & u64::from(elf::SHF_ALLOC | elf::SHF_WRITE | elf::SHF_EXECINSTR)
            != u64::from(elf::SHF_ALLOC)
        {
            continue;
        }
        let name = section.name().unwrap_or("");
        if (name == ".rodata" || name.starts_with(".rodata.")) && section.size() > 0 {
            data.insert(section.address(), section.data()?);
        }
    }
    Ok(data)
}
fn read(data: &Tables<'_>, address: u64, width: u8) -> Option<u64> {
    let (&start, bytes) = data.range(..=address).next_back()?;
    let mut word = [0; 8];
    let n = width as usize;
    word[..n].copy_from_slice(bytes.get((address - start) as usize..)?.get(..n)?);
    Some(u64::from_le_bytes(word))
}

const LIMIT: usize = 64;
type Set = Option<Vec<u64>>;
fn bounded(mut set: Vec<u64>) -> Set {
    set.sort_unstable();
    set.dedup();
    (set.len() <= LIMIT).then_some(set)
}
fn eval(op: Op, v: &[Set], data: &Tables<'_>) -> Set {
    let get = |id: Id| v[id].as_ref();
    match op {
        Op::Const(n) => Some(vec![n]),
        Op::Bin(Binary::And, a, b)
            if get(a).is_none() && get(b)?.len() == 1 && get(b)?[0] < LIMIT as u64 =>
        {
            let mask = get(b)?[0];
            Some((0..=mask).filter(|i| i & !mask == 0).collect())
        }
        Op::Bin(op, a, b) => {
            let (xs, ys) = (get(a)?, get(b)?);
            if xs.len() * ys.len() > LIMIT * 2 {
                return None;
            }
            bounded(
                xs.iter()
                    .flat_map(|&x| ys.iter().map(move |&y| op.eval(x, y)))
                    .collect(),
            )
        }
        Op::Select(_, a, b) => bounded(get(a)?.iter().chain(get(b)?).copied().collect()),
        Op::SignExtend(a, w) => bounded(
            get(a)?
                .iter()
                .map(|&x| (((x << (64 - w)) as i64) >> (64 - w)) as u64)
                .collect(),
        ),
        Op::Load { address, bytes, .. } => {
            let words = get(address)?
                .iter()
                .map(|&a| read(data, a, bytes))
                .collect::<Option<Vec<_>>>()?;
            bounded(words)
        }
        _ => None,
    }
}
impl Graph {
    pub(crate) fn possible_calls(&self, data: &Tables<'_>) -> BTreeMap<u64, Vec<u64>> {
        let mut sites = BTreeMap::new();
        for b in self.blocks.values() {
            let Exit::Call { target, .. } = b.exit else {
                continue;
            };
            let mut values = Vec::new();
            for value in &b.values {
                values.push(eval(value.op, &values, data));
            }
            if let Some(targets) = values[target].take() {
                sites.insert(b.values.last().unwrap().ip, targets);
            }
        }
        sites
    }
}
