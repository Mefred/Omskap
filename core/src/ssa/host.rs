//! Reconstruct a hosted program from reachable SSA and a finite set of
//! typed libc adapters. Input bytes are never linked as executable code.
use super::*;
use crate::{Instruction, Project, application, link::Links, native};
use anyhow::{Context, bail};
use iced_x86::{Decoder, FlowControl as Flow};
use object::{Object, ObjectSection};
use std::collections::BTreeSet;

pub(crate) fn terminates(name: &str) -> bool {
    matches!(
        name,
        "__stack_chk_fail" | "abort" | "exit" | "_exit" | "__assert_fail"
    )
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
        "fwrite_unlocked" | "fwrite" => 30,
        "fread_unlocked" | "fread" => 31,
        "fputs_unlocked" | "fputs" => 32,
        "fgets" => 33,
        "feof_unlocked" | "feof" => 34,
        "ferror_unlocked" | "ferror" => 35,
        "fflush_unlocked" | "fflush" => 36,
        "fopen" | "fopen64" => 37,
        "fclose" => 38,
        "fileno" => 39,
        "fputc_unlocked" | "fputc" | "putc" => 40,
        "fgetc" | "getc" => 41,
        "access" => 42,
        "readlink" => 43,
        "strchr" | "index" => 44,
        "strrchr" | "rindex" => 45,
        "strcpy" => 46,
        "strtol" => 47,
        "strtoul" => 48,
        "__ctype_b_loc" => 49,
        "setlocale" => 50,
        "bindtextdomain" => 51,
        "textdomain" => 52,
        "dcgettext" => 53,
        "nl_langinfo" => 54,
        "__ctype_get_mb_cur_max" => 55,
        "mbrtoc32" => 56,
        "mbsinit" => 57,
        "iswprint" => 58,
        "__cxa_atexit" => 59,
        "_exit" => 60,
        "getopt_long" => 61,
        "fstat" => 62,
        "fcntl" => 63,
        "posix_fadvise" => 64,
        "ioctl" => 65,
        "getpagesize" => 66,
        "aligned_alloc" => 67,
        "lseek" => 68,
        "copy_file_range" => 69,
        "uname" => 70,
        "__fpending" => 71,
        "__freading" => 72,
        "__fpurge" => 73,
        "clearerr_unlocked" => 74,
        "fseeko" => 75,
        "__overflow" => 76,
        "stpcpy" => 77,
        "strerror_r" => 78,
        "__vfprintf_chk" => 79,
        "getopt" => 80,
        "__assert_fail" => 81,
        "__uflow" => 82,
        "ungetc" => 83,
        "fdopen" => 84,
        "__memcpy_chk" => 85,
        "strspn" => 86,
        "strcoll" => 87,
        "memchr" => 88,
        "memrchr" => 89,
        "rawmemchr" => 90,
        "__isoc23_strtoumax" | "__isoc23_strtoul" | "__isoc23_strtoull" => 91,
        "__isoc23_strtoimax" | "__isoc23_strtol" | "__isoc23_strtoll" => 92,
        "qsort" => 93,
        "link" => 94,
        "unlink" => 95,
        "dup2" => 96,
        "iswblank" => 97,
        "freopen" => 98,
        "__ctype_toupper_loc" => 99,
        "signal" => 100,
        "setvbuf" => 101,
        "poll" => 102,
        "__ctype_tolower_loc" => 103,
        "__sprintf_chk" => 104,
        "__snprintf_chk" => 105,
        "snprintf" => 106,
        "sprintf" => 107,
        "raise" => 108,
        "isatty" => 109,
        "strtod" => 110,
        "strtod_l" => 111,
        "newlocale" => 112,
        "nanosleep" => 113,
        "lstat" => 114,
        "stat" => 115,
        "kill" => 116,
        "inotify_init" => 117,
        "pause" => 118,
        "inotify_add_watch" => 119,
        "fstatfs" => 120,
        "inotify_rm_watch" => 121,
        "ftruncate" => 122,
        "mkostemp" => 123,
        "mkstemp" => 124,
        "secure_getenv" => 125,
        "freelocale" => 126,
        "re_compile_pattern" => 127,
        "re_search" => 128,
        "regfree" => 129,
        "__memmove_chk" => 130,
        "mempcpy" => 131,
        "getcwd" => 132,
        "faccessat" => 133,
        "strnlen" => 134,
        "wcwidth" => 135,
        "iswcntrl" => 136,
        "opendir" => 137,
        "readdir" => 138,
        "closedir" => 139,
        "dirfd" => 140,
        "fnmatch" => 141,
        "statx" => 142,
        "gethostname" => 143,
        "tcgetpgrp" => 144,
        "listxattr" => 145,
        "llistxattr" => 146,
        "flistxattr" => 147,
        "getxattr" => 148,
        "lgetxattr" => 149,
        "fgetxattr" => 150,
        "clock_gettime" => 151,
        "sigemptyset" => 152,
        "sigaddset" => 153,
        "sigismember" => 154,
        "sigprocmask" => 155,
        "sigaction" => 156,
        "localeconv" => 157,
        "sysconf" => 158,
        "getrlimit" => 159,
        "getrandom" => 160,
        "strxfrm" => 161,
        "_setjmp" => 162,
        "sysinfo" => 163,
        "__sched_cpualloc" => 164,
        "__sched_cpufree" => 165,
        "sched_getaffinity" => 166,
        "__sched_cpucount" => 167,
        "pthread_sigmask" => 168,
        "__stpcpy_chk" => 169,
        "__explicit_bzero_chk" => 170,
        "dcngettext" => 171,
        "euidaccess" => 172,
        "pthread_mutex_init" => 173,
        "pthread_mutex_destroy" => 174,
        "pthread_mutex_lock" => 175,
        "pthread_mutex_unlock" => 176,
        "pthread_cond_init" => 177,
        "pthread_cond_destroy" => 178,
        "pthread_cond_signal" => 179,
        "localtime_r" => 180,
        "gmtime_r" => 181,
        "strftime" => 182,
        "timegm" => 183,
        "mktime" => 184,
        _ => return None,
    })
}

fn memory(text: &mut String, file: &object::File<'_>, links: &Links) -> Result<()> {
    text.push_str("static void bind_streams(void){\n");
    for (&addr, name) in &links.copies {
        let value = match name.as_str() {
            "__environ" | "environ" => "saved_env",
            "stdin" => "STREAM_BASE",
            "stdout" => "STREAM_BASE+STREAM_STEP",
            "stderr" => "STREAM_BASE+2*STREAM_STEP",
            "__progname" | "program_invocation_short_name" => "short_name",
            "__progname_full" | "program_invocation_name" => "load(ARGS,8)",
            "re_syntax_options" => {
                writeln!(
                    text,
                    "slot_syntax={addr};store(slot_syntax,re_syntax_options,8);"
                )?;
                continue;
            }
            "optind" | "opterr" | "optarg" | "optopt" => {
                writeln!(text, "slot_{name}={addr};")?;
                continue;
            }
            _ => bail!("Unknown runtime copy"),
        };
        writeln!(text, "store({addr},{value},8);")?;
    }
    text.push_str("}\n");
    let mut total = 0;
    let mut rw = String::from("static unsigned char *host_region(U a,U n){\n");
    let mut ro = String::from("static const unsigned char *readonly(U a,U n){\n");
    for (&slot, name) in &links.slots {
        if adapter(name).is_some() {
            writeln!(
                ro,
                "if(a=={slot}ULL && n==8){{static const U token={slot}ULL;return (const unsigned char*)&token;}}"
            )?;
        }
    }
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
    text.push_str("if(a>=DIRENT_BASE)return dirent_fields(a,n);return stream_fields(a,n);}\n");
    text.push_str(&rw);
    text.push_str(
        "if(n<=sizeof args_area && a-ARGS<=sizeof args_area-n)return args_area+(a-ARGS);
        if(n<=sizeof tls_area && a-TLS<=sizeof tls_area-n)return tls_area+(a-TLS);
        return heap_region(a,n);}\n",
    );
    Ok(())
}

// Compute may-return over decoded instructions, including loops. A branch
// needs one returning arm. A direct call needs both a returning callee and
// a returning continuation. Unknown addresses may return conservatively.
fn terminal_sites(p: &Project, links: &Links) -> BTreeSet<u64> {
    use std::collections::VecDeque;
    let mut dependents = BTreeMap::<u64, Vec<(u64, Option<u64>)>>::new();
    let mut sites = BTreeSet::new();
    let mut work = VecDeque::new();
    for raw in p.data.functions.values().flat_map(|f| &f.code) {
        if !sites.insert(raw.ip) {
            continue;
        }
        let i = Decoder::with_ip(64, &raw.bytes, raw.ip, 0).decode();
        let ip = i.ip();
        let next = i.next_ip();
        let to = i.near_branch_target();
        let flow = i.flow_control();
        if matches!(
            flow,
            Flow::Call | Flow::IndirectCall | Flow::UnconditionalBranch | Flow::IndirectBranch
        ) && links.target(&i).is_some_and(|(_, name)| terminates(name))
        {
            continue;
        }
        let mut edge = |t, other| dependents.entry(t).or_default().push((ip, other));
        match flow {
            Flow::Call => {
                edge(to, Some(next));
                edge(next, Some(to));
            }
            Flow::Next | Flow::IndirectCall => edge(next, None),
            Flow::UnconditionalBranch => edge(to, None),
            Flow::ConditionalBranch => {
                edge(to, None);
                edge(next, None);
            }
            _ => work.push_back(ip),
        }
    }
    work.extend(dependents.keys().filter(|ip| !sites.contains(ip)).copied());
    let mut returning = BTreeSet::new();
    while let Some(ip) = work.pop_front() {
        if !returning.insert(ip) {
            continue;
        }
        for &(pred, other) in dependents.get(&ip).into_iter().flatten() {
            if other.is_none_or(|addr| returning.contains(&addr)) {
                work.push_back(pred);
            }
        }
    }
    sites.retain(|ip| !returning.contains(ip));
    sites
}

// Follow local branches across cold fragments. An unwind boundary alone
// does not imply a native call frame. Calls become separate procedures.
fn lift(
    p: &Project,
    file: &object::File<'_>,
    links: &Links,
    (ip, end): (u64, Option<u64>),
    (imports, mut guards): (
        &mut BTreeMap<u64, String>,
        Option<&mut BTreeMap<u64, String>>,
    ),
    callbacks: &mut BTreeSet<u64>,
    terminal: &BTreeSet<u64>,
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
        .filter(|i| matches!(i.op.as_str(), "Jmp_rm64" | "Syscall") && !i.successors.is_empty())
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
        // Import pointers used as data (for example a deallocator passed
        // to a container) use their GOT slot address as a guest token.
        if i.is_ip_rel_memory_operand()
            && i.flow_control() == Flow::Next
            && let Some((key, name)) = links.target(&i)
            && adapter(name).is_some()
        {
            imports.insert(key, name.into());
            callbacks.insert(key);
        }
        if i.mnemonic() == iced_x86::Mnemonic::Lea && i.is_ip_rel_memory_operand() {
            let t = i.ip_rel_memory_address();
            // A RIP-relative LEA can name a relocated array of function
            // pointers indexed by non-constant runtime options.
            if links.relative.contains_key(&t) {
                let table = file
                    .sections()
                    .find(|section| section.data_range(t, 8).ok().flatten().is_some());
                let mut holes = 0;
                for offset in (0..256 * 8).step_by(8) {
                    let Some(addr) = t.checked_add(offset) else {
                        break;
                    };
                    let Some(&target) = links.relative.get(&addr) else {
                        // Some multidimensional dispatch arrays leave entire
                        // rows empty. Only cross verified null entries.
                        holes += 1;
                        if holes <= 8
                            && table
                                .as_ref()
                                .and_then(|section| section.data_range(addr, 8).ok().flatten())
                                == Some(&[0; 8][..])
                        {
                            continue;
                        }
                        break;
                    };
                    holes = 0;
                    if !p.data.functions.contains_key(&target) {
                        break;
                    }
                    callbacks.insert(target);
                }
            }
            if t >= section.address()
                && t - section.address() < section.size()
                && p.data.functions.contains_key(&t)
            {
                callbacks.insert(t);
            }
        }
        let next = i.next_ip();
        let flow = i.flow_control();
        let mut successors = match flow {
            Flow::Call if i.mnemonic() == iced_x86::Mnemonic::Syscall => {
                if destinations
                    .get(&pc)
                    .is_some_and(|targets| targets.contains(&next))
                {
                    vec![next]
                } else {
                    vec![]
                }
            }
            Flow::Next | Flow::Call | Flow::IndirectCall => vec![next],
            Flow::UnconditionalBranch => vec![i.near_branch_target()],
            Flow::ConditionalBranch => vec![i.near_branch_target(), next],
            Flow::Return => vec![],
            Flow::IndirectBranch if links.target(&i).is_some() => vec![],
            Flow::IndirectBranch if destinations.contains_key(&pc) => destinations[&pc].clone(),
            Flow::IndirectBranch
                if i.op0_kind() == iced_x86::OpKind::Register && end == Some(next) =>
            {
                vec![]
            }
            _ if guards.is_some() => {
                guards
                    .as_mut()
                    .unwrap()
                    .insert(pc, format!("Unsupported {flow:?}"));
                vec![]
            }
            _ => bail!("Unsupported {flow:?} at {pc:x}"),
        };
        if matches!(
            flow,
            Flow::Call | Flow::IndirectCall | Flow::UnconditionalBranch | Flow::IndirectBranch
        ) && let Some((t, name)) = links.target(&i)
        {
            if adapter(name).is_none() {
                let Some(reasons) = guards.as_mut() else {
                    bail!("Unbound import {name} at {pc:x}")
                };
                reasons.insert(pc, format!("Unbound import {name}"));
                successors.clear();
            } else {
                imports.insert(t, name.into());
                if i.is_ip_rel_memory_operand() {
                    bindings.insert(pc, t);
                }
                if terminates(name)
                    || matches!(flow, Flow::UnconditionalBranch | Flow::IndirectBranch)
                {
                    successors.clear();
                }
            }
        }
        // A returning call needs its continuation inside the same frame.
        // A call ending exactly at the FDE boundary often enters a fatal
        // diagnostic. Direct emission traps if it unexpectedly returns.
        if (matches!(flow, Flow::Call | Flow::IndirectCall) && end == Some(next))
            || (flow == Flow::Call && terminal.contains(&i.near_branch_target()))
        {
            successors.clear();
        }
        // Tail callbacks transfer to a separate procedure without pushing
        // another guest return address. Keep local switch arms in this graph.
        pending.extend(successors.iter().filter(|t| {
            !matches!(flow, Flow::IndirectBranch | Flow::UnconditionalBranch)
                || !f.tail_targets.contains(t)
        }));
        f.code.push(Instruction {
            ip: pc,
            bytes: raw[..i.len()].to_vec(),
            asm: i.to_string(),
            op: format!("{:?}", i.code()),
            successors,
        });
    }
    let mut g = Graph::lift_checked(&f, guards)?;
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
    }
    for (block, (resume, n)) in g.system_sites() {
        match n {
            Some(60 | 231) => (),
            Some(id) if kernel_service(id).is_some() => ensure!(
                g.blocks.contains_key(&resume),
                "Missing syscall continuation at {resume:x}. Run discovery"
            ),
            _ => bail!("Unsupported Linux syscall {n:?} in block {block:x}"),
        }
    }
    if p.config.optimize {
        g.simplify();
    }
    Ok(g)
}

pub(crate) fn raw_entry(file: &object::File<'_>) -> bool {
    file.kind() == object::ObjectKind::Executable
        && file.section_by_name(".interp").is_none()
        && file.section_by_name(".dynamic").is_none()
}

// Linux x86-64 numbers only. Each entry has a typed translation in host.c.
pub(crate) fn kernel_service(number: u64) -> Option<&'static str> {
    Some(match number {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        8 => "lseek",
        17 => "pread64",
        18 => "pwrite64",
        60 => "exit",
        231 => "exit_group",
        257 => "openat",
        _ => return None,
    })
}

pub fn source(p: &Project) -> Result<String> {
    translate(p, None)
}
fn translate(p: &Project, mut guards: Option<&mut BTreeMap<u64, String>>) -> Result<String> {
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Requires Linux ELF"
    );
    let input = p.input()?;
    let file = object::File::parse(&*input)?;
    let links = Links::parse(&file)?;
    let raw = raw_entry(&file);
    let root = if raw { file.entry() } else { links.main(p)? };
    ensure!(
        !file
            .sections()
            .any(|s| matches!(s.name(), Ok(".tdata" | ".tbss"))
                || (matches!(s.name(), Ok(".init_array" | ".fini_array")) && s.size() > 8)),
        "Custom initialization or executable TLS requires a loader"
    );
    let terminal = terminal_sites(p, &links);
    let ranges = crate::unwind::elf_ranges(&file);
    let mut pending = vec![root];
    let mut graphs = BTreeMap::new();
    let mut imports = BTreeMap::new();
    let mut callbacks = BTreeSet::new();
    while let Some(ip) = pending.pop() {
        if graphs.contains_key(&ip) || imports.contains_key(&ip) {
            continue;
        }
        ensure!(graphs.len() < 256, "Hosted procedure limit");
        let mut taken = BTreeSet::new();
        let graph = lift(
            p,
            &file,
            &links,
            (ip, ranges.get(&ip).copied()),
            (&mut imports, guards.as_deref_mut()),
            &mut taken,
            &terminal,
        )
        .with_context(|| format!("Procedure {ip:x}"))?;
        pending.extend(taken.difference(&callbacks).copied());
        callbacks.extend(taken);
        pending.extend(graph.call_targets().into_values());
        pending.extend(graph.blocks.values().filter_map(|b| match b.exit {
            Exit::Jump(t) if !graph.blocks.contains_key(&t) => Some(t),
            _ => None,
        }));
        pending.extend(
            graph
                .blocks
                .values()
                .filter_map(|b| b.jump_site.as_ref())
                .flat_map(|(_, targets)| targets.iter().copied())
                .filter(|ip| !graph.blocks.contains_key(ip)),
        );
        pending.extend(
            graph
                .blocks
                .values()
                .flat_map(|b| b.call_candidates.iter().copied()),
        );
        graphs.insert(ip, graph);
    }
    // Restrict previously unknown callback calls to address-taken code.
    // The generated switch traps if runtime evidence falls outside this set.
    for g in graphs.values_mut() {
        let constants = g.constants();
        for b in g.blocks.values_mut() {
            if let Some((_, targets)) = &mut b.jump_site
                && targets.is_empty()
                && matches!(b.exit, Exit::Indirect(_))
            {
                targets.extend(callbacks.iter().copied());
            }
            if let Exit::Call { target, .. } = b.exit
                && b.call_candidates.is_empty()
                && constants.get(&b.address).and_then(|v| v[target]).is_none()
            {
                b.call_candidates.extend(callbacks.iter().copied());
            }
        }
    }
    if raw {
        ensure!(
            graphs.values().any(|g| g
                .system_sites()
                .into_values()
                .any(|(_, n)| matches!(n, Some(60 | 231)))),
            "No proven process exit"
        );
    }
    let raw_entry = u8::from(raw);
    let mut text = format!(
        "#define RAW_ENTRY {raw_entry}\n#define _GNU_SOURCE\n#define HOSTED 1\n#define PROCESS 0\n{}\n{}\n{}\n{}\n",
        include_str!("runtime.c"),
        include_str!("stdio.c"),
        include_str!("host.c"),
        concat!(
            include_str!("posix.c"),
            "\n",
            include_str!("regex.c"),
            "\n",
            include_str!("libc.c")
        )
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
    if callbacks.is_empty() {
        // Some programs link no address-taken code. Fail closed if a
        // library ever requests a guest callback in that situation.
        text.push_str("static U guest_callback(U pc,U a,U b,U sp){abort();}\n");
        return Ok(text);
    }
    text.push_str(
        "static U guest_callback(U pc,U first,U second,U sp){
    static unsigned depth;
    if(++depth>16)abort();
    U s[89]={0};
    s[8]=first;s[7]=second;s[22]=TLS;s[5]=sp;
    store(sp,STOP,8);
    U ret;
    switch(pc){\n",
    );
    for addr in callbacks {
        writeln!(text, "case {addr}:ret=f{addr}(s,0);break;")?;
    }
    text.push_str("default:abort();} if(ret!=STOP||s[5]!=sp+8)abort();--depth;return s[1];}\n");
    Ok(text)
}

pub fn rebuild(p: &mut Project, mut update: impl FnMut(String) -> bool) -> Result<String> {
    ensure!(
        update("Lifting application and binding ELF dependencies".into()),
        "Canceled"
    );
    let code = source(p)?;
    publish(p, code, update)
}
pub(crate) fn publish(
    p: &mut Project,
    code: String,
    update: impl FnMut(String) -> bool,
) -> Result<String> {
    validate(p, code, update, None)
}

pub fn guarded_source(p: &Project) -> Result<(String, String)> {
    let mut guards = BTreeMap::new();
    let code = translate(p, Some(&mut guards))?;
    let mut summary = format!("{} unsupported sites", guards.len());
    for (pc, reason) in guards {
        write!(summary, "\n{pc:x} • {reason}")?;
    }
    Ok((code, summary))
}
pub fn guarded(p: &mut Project, mut update: impl FnMut(String) -> bool) -> Result<String> {
    ensure!(
        update("Lifting partial application with runtime guards".into()),
        "Canceled"
    );
    let (code, summary) = guarded_source(p)?;
    ensure!(update(summary.lines().next().unwrap().into()), "Canceled");
    validate(p, code, update, Some(summary))
}
fn validate(
    p: &mut Project,
    code: String,
    mut update: impl FnMut(String) -> bool,
    guards: Option<String>,
) -> Result<String> {
    let dir = tempfile::tempdir()?;
    application::snapshot(p, dir.path())?;
    ensure!(
        update("Statically linking reconstructed program".into()),
        "Canceled"
    );
    let suffix = backend::compile(p, dir.path(), code)?;
    let name = if guards.is_some() {
        format!("hosted-guarded-{suffix}")
    } else {
        format!("hosted-{suffix}")
    };
    let (artifact, report) = match application::compare(p, dir.path(), &mut update) {
        Ok(report) => (Some(name.clone()), format!("{name} • {report}")),
        Err(e) => (None, format!("Hosted SSA rejected • {e:#}")),
    };
    let report = if let Some(summary) = guards {
        let (count, details) = summary.split_once('\n').unwrap_or((&summary, ""));
        format!("Partial SSA • {count} • {report}\n{details}")
    } else {
        report
    };
    native::record_run(p, p.config.entry, dir.path(), artifact, report)
}
