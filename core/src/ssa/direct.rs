//! Emit one compiler-visible control flow graph per guest function. Guest
//! addresses stay data, including the return slot visible to stack reads.
use super::*;
use anyhow::Context;

fn transfer(g: &Graph, target: u64) -> String {
    if g.blocks.contains_key(&target) {
        format!("goto b{target};")
    } else {
        format!("return f{target}(s,depth+1);")
    }
}

pub(super) fn emit(
    text: &mut String,
    graphs: &BTreeMap<u64, Graph>,
    root: u64,
    imports: Option<&BTreeMap<u64, String>>,
) -> Result<bool> {
    let bound = |t: &u64| graphs.contains_key(t) || imports.is_some_and(|m| m.contains_key(t));
    let mut targets = BTreeMap::new();
    let mut services = BTreeMap::new();
    for g in graphs.values() {
        let constants = g.constants();
        for b in g.blocks.values() {
            match b.exit {
                Exit::System { number, .. } if imports.is_some() => {
                    let id = constants
                        .get(&b.address)
                        .and_then(|v| v[number])
                        .context("Unknown syscall after optimization")?;
                    ensure!(
                        host::kernel_service(id).is_some(),
                        "Unsupported syscall {id}"
                    );
                    services.insert((g.entry, b.address), id);
                }
                Exit::Call { target, .. } => {
                    let choices = constants
                        .get(&b.address)
                        .and_then(|v| v[target])
                        .map(|t| vec![t])
                        .unwrap_or_else(|| b.call_candidates.clone());
                    if choices.is_empty()
                        || choices.len() > if imports.is_some() { 256 } else { 64 }
                        || !choices.iter().all(bound)
                    {
                        return Ok(false);
                    }
                    targets.insert((g.entry, b.address), choices);
                }
                Exit::Indirect(_)
                    if !b.jump_site.as_ref().is_some_and(|(_, targets)| {
                        !targets.is_empty()
                            && targets.iter().all(|t| g.blocks.contains_key(t) || bound(t))
                    }) =>
                {
                    return Ok(false);
                }
                Exit::Jump(t) if !g.blocks.contains_key(&t) && !bound(&t) => {
                    return Ok(false);
                }
                Exit::Branch {
                    taken, otherwise, ..
                } if [taken, otherwise]
                    .iter()
                    .any(|t| !g.blocks.contains_key(t) && !bound(t)) =>
                {
                    return Ok(false);
                }
                _ => (),
            }
        }
    }
    text.push_str("#define DIRECT_CFG 1\nstatic unsigned fuel;\n");
    for ip in graphs.keys() {
        writeln!(text, "static U f{ip}(U *restrict,unsigned);")?;
    }
    for (&ip, g) in graphs {
        writeln!(
            text,
            "static U f{ip}(U *restrict s,unsigned depth){{ if(depth>1024) abort(); goto b{ip};"
        )?;
        for b in g.blocks.values() {
            writeln!(text, "b{}: {{ if(!fuel--) abort();", b.address)?;
            backend::values(text, b, imports.is_some())?;
            match b.exit {
                Exit::Jump(t) => writeln!(text, "{}", transfer(g, t))?,
                Exit::Branch {
                    condition,
                    taken,
                    otherwise,
                } => writeln!(
                    text,
                    "if(v{condition}) {{ {} }} {}",
                    transfer(g, taken),
                    transfer(g, otherwise)
                )?,
                Exit::Call { target, resume } => {
                    let choices = targets.get(&(g.entry, b.address)).context("Unbound call")?;
                    if let [t] = choices.as_slice() {
                        writeln!(
                            text,
                            "if(v{target}!={t}ULL) abort(); U ret=f{t}(s,depth+1);"
                        )?;
                    } else {
                        writeln!(text, "U ret; switch(v{target}){{")?;
                        for t in choices {
                            writeln!(text, "case {t}ULL: ret=f{t}(s,depth+1); break;")?;
                        }
                        text.push_str("default: abort();}\n");
                    }
                    writeln!(
                        text,
                        "
                        if(PROCESS && ret==STOP) return STOP;
                        if(ret!={resume}ULL) abort(); {}",
                        if (imports.is_some() && !g.blocks.contains_key(&resume))
                            || choices.iter().all(|t| imports
                                .and_then(|map| map.get(t))
                                .is_some_and(|name| host::terminates(name)))
                        {
                            "abort();".into()
                        } else {
                            transfer(g, resume)
                        }
                    )?;
                }
                Exit::Trap(pc) => writeln!(
                    text,
                    "fprintf(stderr,\"Omskap: unsupported path at {pc:x}\\n\"); _Exit(125);"
                )?,
                Exit::Return(id) => writeln!(text, "return v{id};")?,
                Exit::System { number, resume, .. } if imports.is_some() => {
                    let id = services[&(g.entry, b.address)];
                    writeln!(
                        text,
                        "if(v{number}!={id}ULL)abort(); linux_io(s,{id}ULL,{resume}ULL);"
                    )?;
                    if g.blocks.contains_key(&resume) {
                        writeln!(text, "goto b{resume};")?;
                    } else {
                        text.push_str("abort();\n");
                    }
                }
                Exit::System {
                    number, argument, ..
                } => writeln!(
                    text,
                    "if(v{number}!=60 && v{number}!=231) abort(); s[1]=v{argument}&255; return STOP;"
                )?,
                Exit::Indirect(id) => {
                    writeln!(text, "switch(v{id}){{")?;
                    for &t in &b.jump_site.as_ref().context("Missing indirect targets")?.1 {
                        writeln!(text, "case {t}ULL: {}", transfer(g, t))?;
                    }
                    text.push_str("default: abort();}\n");
                }
            }
            text.push_str("}\n");
        }
        text.push_str("}\n");
    }
    writeln!(
        text,
        "static U recovered(const U a[6]) {{
        U s[89]={{0}}; fuel=HOSTED?50000000:50000; init_state(s,a);
        if(f{root}(s,0)!=STOP || (!PROCESS && s[5]!=STACK+65536)) abort();
        return s[1];
    }}"
    )?;
    Ok(true)
}
