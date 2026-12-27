//! Resolve ELF dynamic relocations in guest virtual address space. No host
//! addresses or symbol names from the input are interpolated into C code.
use super::*;
use iced_x86::Mnemonic;
use object::{ObjectSymbolTable, RelocationFlags, RelocationTarget, elf};
#[derive(Default)]
pub(crate) struct Links {
    pub slots: BTreeMap<u64, String>,
    pub stubs: BTreeMap<u64, String>,
    pub relative: BTreeMap<u64, u64>,
    pub copies: BTreeMap<u64, String>,
    pub other: BTreeMap<u64, u32>,
}
impl Links {
    pub fn parse(file: &object::File<'_>) -> Result<Self> {
        let mut links = Self::default();
        if let Some(relocations) = file.dynamic_relocations() {
            for (address, r) in relocations {
                let RelocationFlags::Elf { r_type } = r.flags() else {
                    continue;
                };
                match r_type {
                    elf::R_X86_64_COPY => {
                        if let RelocationTarget::Symbol(index) = r.target() {
                            let sym = file
                                .dynamic_symbol_table()
                                .context("Missing copy symbol")?
                                .symbol_by_index(index)?;
                            if matches!(
                                (sym.size(), sym.name()?),
                                (
                                    8,
                                    "stdin"
                                        | "stdout"
                                        | "stderr"
                                        | "__progname"
                                        | "__progname_full"
                                        | "program_invocation_name"
                                        | "program_invocation_short_name"
                                        | "__environ"
                                        | "environ"
                                        | "re_syntax_options"
                                        | "optarg"
                                ) | (4, "optind" | "opterr" | "optopt")
                            ) {
                                links.copies.insert(address, sym.name()?.into());
                                continue;
                            }
                        }
                        links.other.insert(address, r_type);
                    }
                    elf::R_X86_64_RELATIVE => {
                        links.relative.insert(address, r.addend() as u64);
                    }
                    elf::R_X86_64_GLOB_DAT | elf::R_X86_64_JUMP_SLOT | elf::R_X86_64_64 => {
                        let RelocationTarget::Symbol(index) = r.target() else {
                            continue;
                        };
                        let sym = file
                            .dynamic_symbol_table()
                            .context("Missing dynamic symbols")?
                            .symbol_by_index(index)?;
                        if sym.is_undefined() {
                            links.slots.insert(address, sym.name()?.to_owned());
                        } else {
                            links
                                .relative
                                .insert(address, sym.address().wrapping_add_signed(r.addend()));
                        }
                    }
                    _ => {
                        links.other.insert(address, r_type);
                    }
                }
            }
        }
        // Packed relative relocations keep their addends in the image.
        // Our guest load bias is zero, so the stored word is the target.
        if let object::File::Elf64(image) = file {
            use object::ObjectSegment;
            use object::read::elf::SectionHeader;
            for header in image.elf_section_table().iter() {
                if let Some(slots) = header.relr(image.endian(), image.data())? {
                    for slot in slots {
                        let bytes = file
                            .segments()
                            .find_map(|s| s.data_range(slot, 8).ok().flatten())
                            .with_context(|| format!("Unmapped RELR slot {slot:x}"))?;
                        links
                            .relative
                            .insert(slot, u64::from_le_bytes(bytes.try_into()?));
                    }
                }
            }
        }
        for section in file
            .sections()
            .filter(|s| matches!(s.name(), Ok(".plt" | ".plt.sec" | ".plt.got")))
        {
            let mut start = None;
            for ins in Decoder::with_ip(64, section.data()?, section.address(), 0) {
                if ins.is_jmp_near_indirect()
                    && ins.is_ip_rel_memory_operand()
                    && let Some(name) = links.slots.get(&ins.ip_rel_memory_address())
                {
                    links.stubs.insert(start.unwrap_or(ins.ip()), name.clone());
                }
                start = (ins.mnemonic() == Mnemonic::Endbr64).then_some(ins.ip());
            }
        }
        Ok(links)
    }
    pub fn target(&self, i: &iced_x86::Instruction) -> Option<(u64, &str)> {
        let (map, key) = if i.is_ip_rel_memory_operand() {
            (&self.slots, i.ip_rel_memory_address())
        } else {
            (&self.stubs, i.near_branch_target())
        };
        Some((key, map.get(&key)?))
    }
    pub fn main(&self, p: &Project) -> Result<u64> {
        let mut f = p
            .data
            .functions
            .get(&p.config.entry)
            .context("Scan entry first")?
            .clone();
        // The first SysV argument at the libc startup call names main.
        let end = f
            .code
            .iter()
            .position(|raw| {
                let i = Decoder::with_ip(64, &raw.bytes, raw.ip, 0).decode();
                (i.is_call_near() || i.is_call_near_indirect())
                    && self
                        .target(&i)
                        .is_some_and(|(_, n)| n == "__libc_start_main")
            })
            .context("No resolved libc startup call")?;
        let site = f.code[end].ip;
        f.code.truncate(end + 1);
        let g = ssa::Graph::lift(&f)?;
        let constants = g.constants();
        for (&ip, b) in &g.blocks {
            if b.values.last().is_some_and(|v| v.ip == site)
                && let Some(&id) = b.outputs.get(&8)
                && let Some(value) = constants.get(&ip).and_then(|v| v[id])
            {
                return Ok(value);
            }
        }
        anyhow::bail!("Cannot recover main argument at {site:x}")
    }
}

pub fn report(p: &Project) -> Result<String> {
    let bytes = p.input()?;
    let file = object::File::parse(&*bytes)?;
    if file.format() == object::BinaryFormat::Pe {
        let mut lines = BTreeSet::new();
        for import in file.imports()? {
            lines.insert(format!(
                "{} ! {}",
                String::from_utf8_lossy(import.library()),
                String::from_utf8_lossy(import.name())
            ));
        }
        return Ok(format!(
            "PE • {} imports • inspection only\n{}",
            lines.len(),
            lines.into_iter().collect::<Vec<_>>().join("\n")
        ));
    }
    let links = Links::parse(&file)?;
    let startup = if ssa::host::raw_entry(&file) {
        format!("process entry {:x}", file.entry())
    } else {
        links
            .main(p)
            .map(|v| format!("main {v:x}"))
            .unwrap_or_else(|e| format!("{e}"))
    };
    let mut report = format!(
        "ELF • {startup}\n{} dynamic slots • {} PLT stubs • {} local relocations • {} other\n",
        links.slots.len(),
        links.stubs.len(),
        links.relative.len(),
        links.other.len()
    );
    for f in p
        .data
        .functions
        .values()
        .filter(|f| f.code.iter().any(|i| i.op == "Syscall"))
    {
        let Ok(g) = ssa::Graph::lift(f) else {
            report += &format!(
                "{:x}  syscall analysis unavailable (incomplete lift)\n",
                f.address
            );
            continue;
        };
        for (block, (resume, number)) in g.system_sites() {
            let detail = match number {
                Some(id) => match ssa::host::kernel_service(id) {
                    Some(name) if matches!(id, 60 | 231) => format!("{id} {name} • terminal"),
                    Some(name) if g.blocks.contains_key(&resume) => {
                        format!("{id} {name} • resume {resume:x}")
                    }
                    Some(name) => format!("{id} {name} • missing continuation"),
                    None => format!("{id} • unsupported"),
                },
                None => "unknown number • unsupported".into(),
            };
            report += &format!("block {block:x}  syscall {detail}\n");
        }
    }
    for (&addr, name) in &links.slots {
        let support = if name == "__libc_start_main" {
            "entry"
        } else if ssa::host::adapter(name).is_some() {
            "adapter"
        } else {
            "unbound"
        };
        report += &format!("{addr:x}  {name}  {support}\n");
    }
    for (addr, name) in links.copies {
        report += &format!("{addr:x}  {name}  runtime copy\n");
    }
    for (addr, kind) in links.other {
        report += &format!("{addr:x}  relocation {kind}  unbound\n");
    }
    Ok(report)
}
