//! Bounded, inter-block sets of possible addresses. Unknown values remain
//! unknown unless an operation such as a mask bounds the result.
use super::*;
use object::{Object, ObjectSection, SectionFlags, elf};
use std::{
    borrow::Cow,
    collections::{BTreeSet, VecDeque, btree_map::Entry},
};

pub(crate) type Tables<'a> = BTreeMap<u64, Cow<'a, [u8]>>;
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
            data.insert(section.address(), Cow::Borrowed(section.data()?));
        }
    }
    Ok(data)
}
// Apply local relocations only for discovery. The bare function runner
// has no dynamic loader and must not assume this image exists.
pub(crate) fn discovery<'a>(
    file: &object::File<'a>,
    links: &crate::link::Links,
) -> Result<Tables<'a>> {
    let mut data = tables(file)?;
    if let Some(section) = file.section_by_name(".data.rel.ro") {
        let base = section.address();
        let end = base
            .checked_add(section.size())
            .ok_or_else(|| anyhow::anyhow!("Invalid RELRO extent"))?;
        if section.size() <= 16 * 1024 * 1024 {
            let mut bytes = Cow::Borrowed(section.data()?);
            for (&slot, &value) in links.relative.range(base..end) {
                let off = (slot - base) as usize;
                ensure!(off + 8 <= bytes.len(), "Invalid RELRO relocation");
                bytes.to_mut()[off..off + 8].copy_from_slice(&value.to_le_bytes());
            }
            data.insert(base, bytes);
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

const LIMIT: usize = 512;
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
type State = BTreeMap<Slot, Vec<u64>>;

impl Graph {
    // A missing slot is unknown. Join by union and widen unstable loop
    // headers to unknown. These are hypotheses for guarded transfers only.
    fn transfers(
        &self,
        f: &Function,
        data: &Tables<'_>,
        calls: bool,
        scan: impl Fn(u64) -> Set,
        initial: State,
        mut observe: impl FnMut(&Block, &State, &[Set]),
    ) -> BTreeMap<u64, Vec<u64>> {
        let limits = bounds(f);
        let mut entries = BTreeMap::from([(self.entry, initial)]);
        let mut queue = VecDeque::from([self.entry]);
        let mut visits = BTreeMap::<u64, usize>::new();
        let mut sites = BTreeMap::new();
        while let Some(ip) = queue.pop_front() {
            let Some(b) = self.blocks.get(&ip) else {
                continue;
            };
            let count = visits.entry(ip).or_default();
            *count += 1;
            let mut state = entries[&ip].clone();

            if let Some(&(slot, max)) = limits.get(&ip) {
                state.insert(slot, (0..=max).collect());
            }
            let mut v = Vec::with_capacity(b.values.len());
            for val in &b.values {
                v.push(match val.op {
                    Op::Param(slot) => state.get(&slot).cloned(),
                    Op::Bin(Binary::Xor | Binary::Sub, a, b) if a == b => Some(vec![0]),
                    op => eval(op, &v, data),
                });
            }
            for (&slot, &id) in &b.outputs {
                if let Some(xs) = &v[id] {
                    state.insert(slot, xs.clone());
                } else {
                    state.remove(&slot);
                }
            }
            observe(b, &state, &v);
            let mut record = |site, id: Id| {
                if let Some(xs) = &v[id] {
                    sites.insert(site, xs.clone());
                } else {
                    // A later join with unknown input does not invalidate earlier guarded jump evidence.
                    if !calls {
                        return;
                    }
                    sites.remove(&site);
                }
            };
            let edges = match b.exit {
                Exit::Call { target, resume } => {
                    if calls && let Some(last) = b.values.last() {
                        record(last.ip, target);
                    }
                    // RBX, RBP and R12-R15 survive a conforming SysV call.
                    state.retain(|slot, _| matches!(*slot, 4 | 6 | 13..=16));
                    vec![resume]
                }
                Exit::Indirect(target) => {
                    let Some((site, targets)) = &b.jump_site else {
                        continue;
                    };
                    if !calls {
                        record(*site, target);
                        if !sites.contains_key(site)
                            && let Some(base) = relative_base(b, target, &v)
                            && let Some(found) = scan(base)
                        {
                            sites.insert(*site, found);
                        }
                    }
                    targets.clone()
                }
                Exit::System { resume, .. } => {
                    for reg in [1, 2, 12] {
                        state.remove(&reg);
                    }
                    vec![resume]
                }
                Exit::Jump(t) => vec![t],
                Exit::Branch {
                    taken, otherwise, ..
                } => vec![taken, otherwise],
                _ => vec![],
            };
            for next in edges {
                let changed = match entries.entry(next) {
                    Entry::Vacant(e) => {
                        e.insert(state.clone());
                        true
                    }
                    Entry::Occupied(mut e) => {
                        let mut changed = false;
                        let widen = visits.get(&next).copied().unwrap_or(0) >= 8;
                        e.get_mut().retain(|slot, old| {
                            if let Some(incoming) = state.get(slot)
                                && let Some(join) =
                                    bounded(old.iter().chain(incoming).copied().collect())
                            {
                                // Drop only growing sets at loop headers. Invariant
                                // table bases must survive unrelated induction variables.
                                if widen && *old != join {
                                    changed = true;
                                    return false;
                                }
                                changed |= *old != join;
                                *old = join;
                                true
                            } else {
                                changed = true;
                                false
                            }
                        });
                        changed
                    }
                };
                if changed && !queue.contains(&next) {
                    queue.push_back(next);
                }
            }
        }
        sites
    }
    pub(crate) fn possible_calls(
        &self,
        f: &Function,
        data: &Tables<'_>,
    ) -> BTreeMap<u64, Vec<u64>> {
        self.transfers(f, data, true, |_| None, State::new(), |_, _, _| {})
    }
    pub(crate) fn jumps(
        &self,
        f: &Function,
        data: &Tables<'_>,
        executable: impl Fn(u64) -> bool,
        referenced: impl Fn(u64) -> bool,
    ) -> BTreeMap<u64, Vec<u64>> {
        self.transfers(
            f,
            data,
            false,
            |base| {
                // An enum loaded from memory may have no adjacent range check.
                // Only propose a contiguous prefix of executable destinations.
                let mut targets = BTreeSet::new();
                for index in 0..LIMIT {
                    let address = base.checked_add(index as u64 * 4)?;
                    if index > 0 && referenced(address) {
                        break;
                    }
                    let Some(offset) = read(data, address, 4) else {
                        break;
                    };
                    let target = base.wrapping_add_signed(offset as i32 as i64);
                    if !executable(target) {
                        break;
                    }
                    targets.insert(target);
                }
                (targets.len() >= 2).then(|| targets.into_iter().collect())
            },
            State::new(),
            |_, _, _| {},
        )
    }
}

// Recognize base + sign_extend(load32(base + index * 4)) on SSA values.
// Require the same constant base on both sides of the load.
fn relative_base(b: &Block, target: Id, values: &[Set]) -> Option<u64> {
    let op = |id: Id| b.values[id].op;
    let Op::Bin(Binary::Add, x, y) = op(target) else {
        return None;
    };
    for (offset, start) in [(x, y), (y, x)] {
        if let Some(&[base]) = values[start].as_deref()
            && let Op::SignExtend(word, 32) = op(offset)
            && let Op::Load {
                address, bytes: 4, ..
            } = op(word)
            && let Op::Bin(Binary::Add, a, c) = op(address)
        {
            for (table, index) in [(a, c), (c, a)] {
                if values[table].as_deref() == Some(&[base])
                    && let Op::Bin(Binary::Mul, u, v) = op(index)
                    && (op(u) == Op::Const(4) || op(v) == Op::Const(4))
                {
                    return Some(base);
                }
            }
        }
    }
    None
}

// Recover candidate bounds on the fallthrough of an unsigned range check.
// This is discovery evidence only. Generated transfers still check the
// computed address and reject values outside the recovered destination set.
fn bounds(f: &Function) -> BTreeMap<u64, (Slot, u64)> {
    use iced_x86::{Decoder, Mnemonic as M, OpKind as K};
    let mut result = BTreeMap::new();
    for block in f.blocks() {
        let [.., cmp, jump] = block.instructions.as_slice() else {
            continue;
        };
        let a = Decoder::with_ip(64, &cmp.bytes, cmp.ip, 0).decode();
        let b = Decoder::with_ip(64, &jump.bytes, jump.ip, 0).decode();
        if a.mnemonic() != M::Cmp
            || !a.op0_register().is_gpr()
            || !matches!(
                a.op1_kind(),
                K::Immediate8
                    | K::Immediate8to32
                    | K::Immediate8to64
                    | K::Immediate32
                    | K::Immediate32to64
            )
            || !matches!(b.mnemonic(), M::Ja | M::Jae)
        {
            continue;
        }
        let max = a
            .immediate(1)
            .saturating_sub(u64::from(b.mnemonic() == M::Jae));
        if max < LIMIT as u64 {
            result.insert(
                b.next_ip(),
                (1 + a.op0_register().full_register().number() as u8, max),
            );
        }
    }
    result
}

// Collect executable addresses passed through SysV integer arguments.
// Evidence is additive: another call site may supply a different callback.
// Never use these sets to fold a branch or eliminate the runtime target guard.
pub(crate) fn callbacks(
    functions: &mut BTreeMap<u64, Function>,
    data: &Tables<'_>,
    dirty: &mut BTreeSet<u64>,
    mut progress: impl FnMut(usize, usize) -> bool,
) {
    use iced_x86::{Decoder, Mnemonic};
    let mut queue = BTreeSet::new();
    let mut inputs = BTreeMap::<u64, State>::new();
    for (&address, f) in functions.iter() {
        if !f.calls.is_empty()
            && f.code.iter().any(|raw| {
                if !raw.op.starts_with("Lea_") {
                    return false;
                }
                let i = Decoder::with_ip(64, &raw.bytes, raw.ip, 0).decode();
                i.mnemonic() == Mnemonic::Lea
                    && i.is_ip_rel_memory_operand()
                    && functions.contains_key(&i.ip_rel_memory_address())
            })
        {
            queue.insert(address);
        }
    }
    while let Some(ip) = queue.pop_first() {
        if !progress(functions.len(), queue.len() + 1) {
            break;
        }
        let f = &functions[&ip];
        let Ok(graph) = Graph::lift(f) else { continue };
        let mut sites = BTreeMap::<u64, BTreeSet<u64>>::new();
        let initial = inputs.get(&ip).cloned().unwrap_or_default();
        graph.transfers(
            f,
            data,
            false,
            |_| None,
            initial,
            |block, state, v| {
                let (site, targets) = match &block.exit {
                    Exit::Call { target, .. } => {
                        (block.values.last().map(|v| v.ip), v[*target].as_deref())
                    }
                    Exit::Indirect(target) => {
                        (block.jump_site.as_ref().map(|x| x.0), v[*target].as_deref())
                    }
                    Exit::Jump(t) if f.tail_targets.contains(t) => {
                        (None, Some(std::slice::from_ref(t)))
                    }
                    _ => return,
                };
                let Some(targets) = targets else { return };
                if targets.len() > 64 {
                    return;
                }
                for &callee in targets {
                    if !functions.contains_key(&callee) {
                        continue;
                    }
                    if let Some(site) = site {
                        sites.entry(site).or_default().insert(callee);
                    }
                    for slot in [8, 7, 3, 2, 9, 10] {
                        let Some(values) = state.get(&slot) else {
                            continue;
                        };
                        for &arg in values.iter().filter(|a| functions.contains_key(a)) {
                            let known = inputs.entry(callee).or_default().entry(slot).or_default();
                            if known.len() < 64 && !known.contains(&arg) {
                                known.push(arg);
                                queue.insert(callee);
                            }
                        }
                    }
                }
            },
        );
        let f = functions.get_mut(&ip).unwrap();
        for raw in &mut f.code {
            let Some(found) = sites.get(&raw.ip) else {
                continue;
            };
            for &target in found {
                let changed = match raw.op.as_str() {
                    "Call_rm64" => f.candidate_calls.entry(raw.ip).or_default().insert(target),
                    "Jmp_rm64" if target != ip && !raw.successors.contains(&target) => {
                        raw.successors.push(target);
                        f.tail_targets.insert(target);
                        true
                    }
                    _ => false,
                };
                if changed {
                    f.calls.insert(target);
                    dirty.insert(ip);
                }
            }
        }
    }
}
