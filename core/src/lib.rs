use anyhow::{Context, Result, ensure};
use iced_x86::{Decoder, FlowControl as Flow};
use object::{Object, ObjectSection, ObjectSymbol};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};
pub mod ai;
pub mod application;
pub mod cfg;
pub mod leaf;
pub mod link;
pub mod native;
pub mod probe;
mod process;
pub mod program;
mod scalar;
pub mod ssa;
mod storage;
mod unwind;

// Increment when indirect discovery evidence must be recomputed. Old
// snapshots lack this field and are refreshed on their next scan.
const INDIRECT_VERSION: u32 = 4;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(default = "default_saturation")]
    pub saturation: u64,
    pub original: PathBuf,
    pub sha256: String,
    pub format: String,
    pub source: String,
    pub entry: u64,
    pub bytes: usize,
    pub target: String,
    pub cpu: String,
    pub gpu: String,
    pub graphics: String,
    pub optimize: bool,
    pub max_instructions: usize,
    pub max_functions: usize,
    pub model: String,
    pub effort: String,
    pub output_tokens: u32,
    #[serde(default)]
    pub pricing: Option<ai::Pricing>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Instruction {
    pub ip: u64,
    pub bytes: Vec<u8>,
    pub asm: String,
    pub op: String,
    pub successors: Vec<u64>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Function {
    pub address: u64,
    pub name: String,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub additional_evidence: BTreeSet<String>,
    pub calls: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tail_targets: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inferred_calls: BTreeMap<u64, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub candidate_calls: BTreeMap<u64, BTreeSet<u64>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observed_calls: BTreeMap<u64, BTreeSet<u64>>,
    #[serde(default)]
    pub indirect_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_at: Option<usize>,
    pub code: Vec<Instruction>,
    pub incomplete: bool,
}
impl Function {
    pub fn sources(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.evidence.as_str())
            .chain(self.additional_evidence.iter().map(String::as_str))
    }
    pub fn provenance(&self) -> String {
        self.sources().collect::<Vec<_>>().join(" + ")
    }
    pub fn size(&self) -> usize {
        self.code.iter().map(|i| i.bytes.len()).sum()
    }
}
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Analysis {
    pub functions: BTreeMap<u64, Function>,
    pub reports: Vec<String>,
    #[serde(default)]
    pub runs: Vec<native::Run>,
    pub drafts: Vec<ai::Draft>,
}
#[derive(Clone)]
pub struct Project {
    revision: i64,
    pub dir: PathBuf,
    pub config: Config,
    pub data: Analysis,
}
fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    std::io::Write::write_all(&mut temp, data)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
impl Project {
    pub fn set_profile(&mut self, profile: &str) -> Result<()> {
        let (cpu, gpu, api) = match profile {
            "meteor" => ("Intel Meteor Lake", "Xe-LPG", "Vulkan"),
            "generic" => ("Generic x86-64", "None", "None"),
            "host" => ("Host CPU", "None", "None"),
            _ => anyhow::bail!("Expected meteor, generic or host"),
        };
        self.config.cpu = cpu.into();
        self.config.gpu = gpu.into();
        self.config.graphics = api.into();
        self.save_history()
    }
    pub fn create(dir: PathBuf, input: &Path) -> Result<Self> {
        let bytes = fs::read(input)?;
        let file = object::File::parse(&*bytes)?;
        ensure!(
            file.architecture() == object::Architecture::X86_64
                && matches!(
                    file.format(),
                    object::BinaryFormat::Elf | object::BinaryFormat::Pe
                ),
            "Expected x86-64 ELF or PE"
        );
        ensure!(file.entry() != 0, "Missing executable entry");
        let pe = file.format() == object::BinaryFormat::Pe;
        let config = Config {
            saturation: default_saturation(),
            original: input.canonicalize()?,
            sha256: hash(&bytes),
            format: format!("{:?}", file.format()),
            source: if pe {
                "Windows x86-64"
            } else {
                "ELF x86-64 (Linux assumed)"
            }
            .into(),
            entry: file.entry(),
            bytes: bytes.len(),
            target: "Linux x86-64".into(),
            cpu: "Intel Meteor Lake".into(),
            gpu: "Xe-LPG".into(),
            graphics: "Vulkan".into(),
            optimize: true,
            max_instructions: 4096,
            max_functions: 4096,
            model: "gpt-5-mini".into(),
            effort: "low".into(),
            output_tokens: 2048,
            pricing: None,
        };
        fs::create_dir(&dir)?;
        let mut p = Self {
            revision: 0,
            dir,
            config,
            data: Analysis::default(),
        };
        atomic(&p.dir.join("input.bin"), &bytes)?;
        p.save()?;
        Ok(p)
    }
    pub fn open(dir: PathBuf) -> Result<Self> {
        Self::restore(dir)
    }
    pub fn input(&self) -> Result<Vec<u8>> {
        let b = fs::read(self.dir.join("input.bin"))?;
        ensure!(hash(&b) == self.config.sha256, "Input hash mismatch");
        Ok(b)
    }
    pub fn discover(&mut self, mut progress: impl FnMut(usize, usize) -> bool) -> Result<()> {
        let bytes = self.input()?;
        let file = object::File::parse(&*bytes)?;
        let mut sections = BTreeMap::new();
        for s in file
            .sections()
            .filter(|s| s.kind() == object::SectionKind::Text)
        {
            sections.insert(s.address(), s.data()?);
        }
        let at = |ip: u64| {
            let (&base, s) = sections.range(..=ip).next_back()?;
            s.get((ip - base) as usize..).filter(|v| !v.is_empty())
        };
        at(file.entry()).context("Entry outside text")?;
        let mut names = BTreeMap::new();
        for s in file
            .symbols()
            .chain(file.dynamic_symbols())
            .filter(|s| s.is_definition() && s.kind() == object::SymbolKind::Text)
        {
            names.insert(s.address(), s.name()?.to_string());
        }
        let mut queue = VecDeque::from([(file.entry(), "entry")]);
        queue.extend(names.keys().map(|&a| (a, "symbol")));
        queue.extend(unwind::candidates(&file));
        // Freeze independent boundaries so traversal order cannot change
        // a function body. Calls inferred during this scan remain hypotheses.
        let boundaries: BTreeSet<_> = queue
            .iter()
            .map(|&(ip, _)| ip)
            .filter(|&ip| at(ip).is_some())
            .collect();
        let links = link::Links::parse(&file)?;
        // Decode reference boundaries lazily, only for switches without
        // a proven bound. Adjacent tables can both contain valid offsets.
        let references = std::cell::OnceCell::new();
        let referenced = |address| {
            references
                .get_or_init(|| {
                    let mut starts = BTreeSet::new();
                    for (&ip, raw) in &sections {
                        for i in Decoder::with_ip(64, raw, ip, 0) {
                            if i.mnemonic() == iced_x86::Mnemonic::Lea
                                && i.is_ip_rel_memory_operand()
                            {
                                starts.insert(i.ip_rel_memory_address());
                            }
                        }
                    }
                    starts
                })
                .contains(&address)
        };
        let tables = ssa::tables::discovery(&file, &links)?;
        // Address-taken code is a candidate, not a proven boundary. A
        // relocation can also name an interior label or a landing pad.
        for &ip in links.relative.values().filter(|&&ip| at(ip).is_some()) {
            queue.push_back((ip, "ELF relocation"));
        }
        for (&ip, name) in &links.stubs {
            names.entry(ip).or_insert_with(|| format!("{name}@plt"));
        }
        let observed = probe::observed(self)?;
        let jumps = probe::observed_jumps(self)?;
        queue.extend(observed.values().flatten().map(|&a| (a, "emulated call")));
        let mut dirty = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut stopped = false;
        while let Some((address, evidence)) = queue.pop_front() {
            // Record corroborating evidence even for visited or restored targets.
            if let Some(f) = self.data.functions.get_mut(&address)
                && evidence != f.evidence
                && f.additional_evidence.insert(evidence.into())
            {
                dirty.insert(address);
            }
            if !seen.insert(address) || at(address).is_none() {
                continue;
            }
            let count = self.data.functions.len();
            if !progress(count, queue.len() + 1) {
                stopped = true;
                break;
            }
            let previous = self.data.functions.get(&address);
            let refresh = previous.is_some_and(|f| {
                f.truncated_at
                    .is_some_and(|limit| limit < self.config.max_instructions)
                    || f.code.iter().any(|i| {
                        (f.indirect_version < INDIRECT_VERSION
                            && matches!(i.op.as_str(), "Call_rm64" | "Jmp_rm64" | "Syscall"))
                            || (i.ip != address && boundaries.contains(&i.ip))
                            || jumps
                                .get(&i.ip)
                                .is_some_and(|set| set.iter().any(|t| !i.successors.contains(t)))
                            || (i.op == "Hlt" && !i.successors.is_empty())
                    })
            });
            if previous.is_none() || refresh {
                if previous.is_none() && count >= self.config.max_functions {
                    continue;
                }
                let mut f = Function {
                    address,
                    evidence: previous.map_or_else(|| evidence.into(), |f| f.evidence.clone()),
                    additional_evidence: previous
                        .map(|f| f.additional_evidence.clone())
                        .unwrap_or_default(),
                    name: names
                        .get(&address)
                        .cloned()
                        .unwrap_or_else(|| format!("sub_{address:x}")),
                    code: vec![],
                    calls: BTreeSet::new(),
                    tail_targets: BTreeSet::new(),
                    inferred_calls: BTreeMap::new(),
                    candidate_calls: BTreeMap::new(),
                    observed_calls: BTreeMap::new(),
                    indirect_version: 0,
                    truncated_at: None,
                    incomplete: false,
                };
                let mut todo = VecDeque::from([address]);
                let mut visited = BTreeSet::new();
                let mut jump_rounds = 0;
                loop {
                    while let Some(ip) = todo.pop_front() {
                        if !visited.insert(ip) {
                            continue;
                        }
                        if f.code.len() >= self.config.max_instructions {
                            f.truncated_at = Some(self.config.max_instructions);
                            f.incomplete = true;
                            break;
                        }
                        let Some(raw) = at(ip) else {
                            f.incomplete = true;
                            continue;
                        };
                        let i = Decoder::with_ip(64, raw, ip, 0).decode();
                        if i.is_invalid() {
                            f.incomplete = true;
                            continue;
                        }
                        let next = i.next_ip();
                        let dest = i.near_branch_target();
                        let successors = match i.flow_control() {
                            Flow::Next if i.mnemonic() == iced_x86::Mnemonic::Hlt => {
                                f.incomplete = true;
                                vec![]
                            }
                            Flow::Next => vec![next],
                            Flow::Call if i.is_call_near() => {
                                f.calls.insert(dest);
                                vec![next]
                            }
                            Flow::ConditionalBranch => vec![dest, next],
                            Flow::UnconditionalBranch if i.is_jmp_short_or_near() => vec![dest],
                            Flow::Return => vec![],
                            Flow::IndirectBranch => {
                                f.incomplete = true;
                                jumps
                                    .get(&ip)
                                    .into_iter()
                                    .flatten()
                                    .filter(|&&target| at(target).is_some())
                                    .copied()
                                    .collect()
                            }
                            Flow::IndirectCall => {
                                f.incomplete = true;
                                vec![next]
                            }
                            _ => {
                                f.incomplete = true;
                                vec![]
                            }
                        };
                        for &target in &successors {
                            if target == address || !boundaries.contains(&target) {
                                todo.push_back(target);
                            } else if i.flow_control() == Flow::IndirectBranch
                                || target == dest
                                    && matches!(
                                        i.flow_control(),
                                        Flow::ConditionalBranch | Flow::UnconditionalBranch
                                    )
                            {
                                f.tail_targets.insert(target);
                                f.calls.insert(target);
                            } else {
                                // Fallthrough into a new entry may indicate an
                                // unrecognized no-return call. Don't guess an edge.
                                f.incomplete = true;
                            }
                        }
                        f.code.push(Instruction {
                            ip,
                            bytes: raw[..i.len()].to_vec(),
                            asm: i.to_string(),
                            op: format!("{:?}", i.code()),
                            successors,
                        });
                    }
                    if f.truncated_at.is_some()
                        || jump_rounds >= 16
                        || !f
                            .code
                            .iter()
                            .any(|i| matches!(i.op.as_str(), "Jmp_rm64" | "Syscall"))
                    {
                        break;
                    }
                    let Ok(graph) = ssa::Graph::lift(&f) else {
                        break;
                    };
                    let mut targets = graph.jumps(&f, &tables, |ip| at(ip).is_some(), referenced);
                    if file.format() == object::BinaryFormat::Elf {
                        let returning = graph
                            .system_sites()
                            .into_values()
                            .filter_map(|(resume, n)| {
                                (!matches!(n, Some(60 | 231))).then_some(resume)
                            })
                            .collect::<BTreeSet<_>>();
                        for ins in &f.code {
                            let next = ins.ip + ins.bytes.len() as u64;
                            if ins.op == "Syscall"
                                && returning.contains(&next)
                                && !boundaries.contains(&next)
                            {
                                targets.insert(ins.ip, vec![next]);
                            }
                        }
                    }
                    for ins in &mut f.code {
                        if let Some(set) = targets.get(&ins.ip) {
                            for &t in set {
                                if at(t).is_none() || ins.successors.contains(&t) {
                                    continue;
                                }
                                ins.successors.push(t);
                                if t != address && boundaries.contains(&t) {
                                    f.calls.insert(t);
                                    f.tail_targets.insert(t);
                                } else if !visited.contains(&t) {
                                    todo.push_back(t);
                                }
                            }
                        }
                    }
                    if todo.is_empty() {
                        break;
                    }
                    jump_rounds += 1;
                }
                self.data.functions.insert(address, f);
                dirty.insert(address);
            }
            if address == file.entry()
                && let Ok(main) = links.main(self)
                && at(main).is_some()
            {
                names.entry(main).or_insert_with(|| "main".into());
                queue.push_front((main, "libc startup"));
            }
            let f = self.data.functions.get_mut(&address).unwrap();
            if f.incomplete
                && f.indirect_version < INDIRECT_VERSION
                && f.code.iter().any(|i| i.op == "Call_rm64")
                && let Ok(graph) = ssa::Graph::lift(f)
            {
                for (site, targets) in graph.possible_calls(f, &tables) {
                    if !f.code.iter().any(|i| i.ip == site && i.op == "Call_rm64") {
                        continue;
                    }
                    for target in targets.into_iter().filter(|&a| at(a).is_some()) {
                        f.candidate_calls.entry(site).or_default().insert(target);
                        f.calls.insert(target);
                        dirty.insert(address);
                    }
                }
                for (site, target) in graph.call_targets() {
                    if at(target).is_some()
                        && f.code.iter().any(|i| i.ip == site && i.op == "Call_rm64")
                    {
                        f.inferred_calls.insert(site, target);
                        f.calls.insert(target);
                        dirty.insert(address);
                    }
                }
            }
            if f.indirect_version < INDIRECT_VERSION && dirty.contains(&address) {
                f.indirect_version = INDIRECT_VERSION;
            }
            let mut dynamic = BTreeSet::new();
            if !observed.is_empty() {
                for i in &f.code {
                    if let Some(targets) = observed.get(&i.ip) {
                        for &target in targets {
                            if at(target).is_some() {
                                dynamic.insert(target);
                                if i.op == "Call_rm64"
                                    && f.observed_calls.entry(i.ip).or_default().insert(target)
                                {
                                    dirty.insert(address);
                                }
                                if f.calls.insert(target) {
                                    dirty.insert(address);
                                }
                            }
                        }
                    }
                }
            }
            let inferred: BTreeSet<_> = f
                .inferred_calls
                .values()
                .chain(f.candidate_calls.values().flatten())
                .copied()
                .collect();
            queue.extend(f.calls.iter().map(|&a| {
                (
                    a,
                    if f.tail_targets.contains(&a) {
                        "cross-function jump"
                    } else if dynamic.contains(&a) {
                        "emulated call"
                    } else if inferred.contains(&a) {
                        "SSA indirect call"
                    } else {
                        "direct call"
                    },
                )
            }));
            if dirty.len() >= 128 {
                self.checkpoint(Some(&dirty))?;
                dirty.clear();
            }
        }
        if !stopped && file.format() == object::BinaryFormat::Elf {
            ssa::tables::callbacks(&mut self.data.functions, &tables, &mut dirty, progress);
        }
        self.checkpoint(Some(&dirty))
    }
}

fn default_saturation() -> u64 {
    12
}
