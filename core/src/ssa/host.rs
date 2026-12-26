//! Reconstruct a hosted program from reachable SSA and a finite set of
//! typed libc adapters. Input bytes are never linked as executable code.
use super::*;
use crate::{Instruction, Project, application, link::Links, native};
use anyhow::{Context, bail};
use iced_x86::{Decoder, FlowControl as Flow};
use object::{Object, ObjectSection};
use std::collections::BTreeSet;

pub(crate) fn terminates(name: &str) -> bool {
    matches!(name, "__stack_chk_fail" | "abort" | "exit")
}
pub(crate) fn adapter(name: &str) -> Option<u8> {
    Some(match name {
        "read" => 1,
        "write" => 2,
        "open" | "open64" => 3,
        "close" => 4,
        "__errno_location" => 5,
        "perror" => 6,
        "strlen" => 7,
        "strcmp" => 8,
        "getenv" => 9,
        "puts" => 10,
        "putchar" => 11,
        "getchar" => 12,
        "__stack_chk_fail" | "abort" => 13,
        "exit" => 14,
        "memcpy" => 15,
        "memmove" => 16,
        "memset" => 17,
        "memcmp" => 18,
        "strncmp" => 19,
        "malloc" => 20,
        "calloc" => 21,
        "realloc" => 22,
        "free" => 23,
        "strdup" => 24,
        "reallocarray" => 25,
        "printf" => 26,
        "__printf_chk" => 27,
        "fprintf" => 28,
        "__fprintf_chk" => 29,
        "fwrite" => 30,
        "fread" => 31,
        "fputs" => 32,
        "fgets" => 33,
        "feof" => 34,
        "ferror" => 35,
        "fflush" => 36,
        "fopen" | "fopen64" => 37,
        "fclose" => 38,
        "fileno" => 39,
        "fputc" | "putc" => 40,
        "fgetc" | "getc" => 41,
        "access" => 42,
        "readlink" => 43,
        "strchr" | "index" => 44,
        "strrchr" | "rindex" => 45,
        "strcpy" => 46,
        "strtol" => 47,
        "strtoul" => 48,
        "__ctype_b_loc" => 49,
        _ => return None,
    })
}

fn memory(text: &mut String, file: &object::File<'_>, links: &Links) -> Result<()> {
    text.push_str("static void bind_streams(void){\n");
    for (&addr, name) in &links.streams {
        let id = match name.as_str() {
            "stdin" => 0,
            "stdout" => 1,
            "stderr" => 2,
            _ => bail!("Unknown stream"),
        };
        writeln!(text, "store({addr},STREAM_BASE+{id},8);")?;
    }
    text.push_str("}\n");
    let mut total = 0;
    let mut rw = String::from("static unsigned char *host_region(U a,U n){\n");
    let mut ro = String::from("static const unsigned char *readonly(U a,U n){\n");
    for section in file.sections() {
        let name = section.name().unwrap_or("");
        if section.size() == 0 || !matches!(name, ".rodata" | ".data" | ".bss" | ".data.rel.ro") {
            continue;
        }
        let base = section.address();
        let size = section.size();
        ensure!(
            size <= 16 * 1024 * 1024 && total + size <= 16 * 1024 * 1024,
            "Image data exceeds 16 MiB"
        );
        ensure!(
            base >= 4096 && base.checked_add(size).is_some_and(|end| end < 0x10000000),
            "Unexpected image layout"
        );
        total += size;
        let readonly = matches!(name, ".rodata" | ".data.rel.ro");
        let mut bytes = section.data()?.to_vec();
        if name != ".bss" {
            ensure!(bytes.len() == size as usize, "Short section {name}");
        }
        for (&slot, &value) in links.relative.range(base..base + size) {
            let pos = (slot - base) as usize;
            bytes
                .get_mut(pos..pos + 8)
                .context("Relocation crosses section")?
                .copy_from_slice(&value.to_le_bytes());
        }
        ensure!(
            links.other.range(base..base + size).next().is_none()
                && links.slots.range(base..base + size).next().is_none(),
            "Unsupported relocation in {name}"
        );
        let qualifier = if readonly { "const " } else { "" };
        writeln!(
            text,
            "static {qualifier}unsigned char image{base}[{size}]={{"
        )?;
        if bytes.is_empty() {
            text.push('0');
        }
        for chunk in bytes.chunks(64) {
            for byte in chunk {
                write!(text, "{byte},")?;
            }
            text.push('\n');
        }
        text.push_str("};\n");
        let target = if readonly { &mut ro } else { &mut rw };
        writeln!(
            target,
            "if(n<={size} && a-{base}ULL<={size}-n)return image{base}+(a-{base}ULL);"
        )?;
    }
    text.push_str(&ro);
    text.push_str("return NULL;}\n");
    text.push_str(&rw);
    text.push_str(
        "if(n<=sizeof args_area && a-ARGS<=sizeof args_area-n)return args_area+(a-ARGS);
        if(n<=sizeof tls_area && a-TLS<=sizeof tls_area-n)return tls_area+(a-TLS);
        return heap_region(a,n);}\n",
    );
    Ok(())
}

// Follow local branches across cold fragments. An unwind boundary alone
// does not imply a native call frame. Calls become separate procedures.
fn lift(
    p: &Project,
    file: &object::File<'_>,
    links: &Links,
    ip: u64,
    imports: &mut BTreeMap<u64, String>,
) -> Result<Graph> {
    let mut f = p
        .data
        .functions
        .get(&ip)
        .with_context(|| format!("Undiscovered function {ip:x}. Scan the project"))?
        .clone();
    let destinations = f
        .code
        .iter()
        .filter(|i| i.op == "Jmp_rm64" && !i.successors.is_empty())
        .map(|i| (i.ip, i.successors.clone()))
        .collect::<BTreeMap<_, _>>();
    f.code.clear();
    let mut pending = vec![ip];
    let mut visited = BTreeSet::new();
    let mut bindings = BTreeMap::new();
    let section = file.section_by_name(".text").context("Missing .text")?;
    let bytes = section.data()?;
    while let Some(pc) = pending.pop() {
        if !visited.insert(pc) {
            continue;
        }
        ensure!(
            visited.len() <= p.config.max_instructions,
            "Instruction limit in {ip:x}"
        );
        let raw = pc
            .checked_sub(section.address())
            .and_then(|off| bytes.get(off as usize..))
            .with_context(|| format!("Address {pc:x} outside .text"))?;
        let i = Decoder::with_ip(64, raw, pc, 0).decode();
        ensure!(!i.is_invalid(), "Undecodable at {pc:x}");
        let next = i.next_ip();
        let flow = i.flow_control();
        let mut successors = match flow {
            Flow::Next | Flow::Call | Flow::IndirectCall => vec![next],
            Flow::UnconditionalBranch => vec![i.near_branch_target()],
            Flow::ConditionalBranch => vec![i.near_branch_target(), next],
            Flow::Return => vec![],
            Flow::IndirectBranch if links.target(&i).is_some() => vec![],
            Flow::IndirectBranch if destinations.contains_key(&pc) => destinations[&pc].clone(),
            _ => bail!("Unsupported {flow:?} at {pc:x}"),
        };
        if matches!(
            flow,
            Flow::Call | Flow::IndirectCall | Flow::UnconditionalBranch | Flow::IndirectBranch
        ) && let Some((t, name)) = links.target(&i)
        {
            ensure!(adapter(name).is_some(), "Unbound import {name} at {pc:x}");
            imports.insert(t, name.into());
            if i.is_ip_rel_memory_operand() {
                bindings.insert(pc, t);
            }
            if terminates(name) || matches!(flow, Flow::UnconditionalBranch | Flow::IndirectBranch)
            {
                successors.clear();
            }
        }
        pending.extend(&successors);
        f.code.push(Instruction {
            ip: pc,
            bytes: raw[..i.len()].to_vec(),
            asm: i.to_string(),
            op: format!("{:?}", i.code()),
            successors,
        });
    }
    let mut g = Graph::lift(&f)?;
    for block in g.blocks.values_mut() {
        if let Some(&key) = block.values.last().and_then(|v| bindings.get(&v.ip)) {
            let id = match block.exit {
                Exit::Call { target, .. } => target,
                Exit::Indirect(id) => {
                    block.exit = Exit::Jump(key);
                    id
                }
                _ => bail!("Invalid import site"),
            };
            ensure!(
                matches!(block.values[id].op, Op::Load { bytes: 8, .. }),
                "Expected GOT load"
            );
            block.values[id].op = Op::Const(key);
        }
        ensure!(
            !matches!(block.exit, Exit::System { .. }),
            "Raw system transfer in hosted program"
        );
    }
    if p.config.optimize {
        g.simplify();
    }
    Ok(g)
}

pub fn source(p: &Project) -> Result<String> {
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Requires Linux ELF"
    );
    let input = p.input()?;
    let file = object::File::parse(&*input)?;
    let links = Links::parse(&file)?;
    let root = links.main(p)?;
    ensure!(
        !file
            .sections()
            .any(|s| matches!(s.name(), Ok(".tdata" | ".tbss"))
                || (matches!(s.name(), Ok(".init_array" | ".fini_array")) && s.size() > 8)),
        "Custom initialization or executable TLS requires a loader"
    );
    let mut pending = vec![root];
    let mut graphs = BTreeMap::new();
    let mut imports = BTreeMap::new();
    while let Some(ip) = pending.pop() {
        if graphs.contains_key(&ip) || imports.contains_key(&ip) {
            continue;
        }
        ensure!(graphs.len() < 256, "Hosted procedure limit");
        let graph = lift(p, &file, &links, ip, &mut imports)?;
        pending.extend(graph.call_targets().into_values());
        pending.extend(
            graph
                .blocks
                .values()
                .flat_map(|b| b.call_candidates.iter().copied()),
        );
        graphs.insert(ip, graph);
    }
    let mut text = format!(
        "#define HOSTED 1\n#define PROCESS 0\n{}\n{}\n{}\n",
        include_str!("runtime.c"),
        include_str!("stdio.c"),
        include_str!("host.c")
    );
    memory(&mut text, &file, &links)?;
    for (&addr, name) in &imports {
        ensure!(!graphs.contains_key(&addr), "Duplicate import address");
        writeln!(
            text,
            "static U f{addr}(U *s,unsigned depth){{return invoke(s,{});}}",
            adapter(name).context("Unresolved adapter")?
        )?;
    }
    ensure!(
        direct::emit(&mut text, &graphs, root, Some(&imports))?,
        "Unresolved indirect transfer in hosted program"
    );
    Ok(text)
}

pub fn rebuild(p: &mut Project, mut update: impl FnMut(String) -> bool) -> Result<String> {
    ensure!(
        update("Lifting main and binding ELF imports".into()),
        "Canceled"
    );
    let code = source(p)?;
    publish(p, code, update)
}
pub(crate) fn publish(
    p: &mut Project,
    code: String,
    mut update: impl FnMut(String) -> bool,
) -> Result<String> {
    let dir = tempfile::tempdir()?;
    application::snapshot(p, dir.path())?;
    ensure!(
        update("Statically linking reconstructed program".into()),
        "Canceled"
    );
    let suffix = backend::compile(p, dir.path(), code)?;
    let name = format!("hosted-{suffix}");
    let (artifact, report) = match application::compare(p, dir.path(), &mut update) {
        Ok(report) => (Some(name.clone()), format!("{name} • {report}")),
        Err(e) => (None, format!("Hosted SSA rejected • {e:#}")),
    };
    native::record_run(p, p.config.entry, dir.path(), artifact, report)
}
