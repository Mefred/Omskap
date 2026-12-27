use anyhow::{Context, Result};
use omskap_core::*;
use std::io::{self, Write};

// Source and analysis reports can exceed the pipe buffer. A reader such
// as head may close early, while other output errors must still surface.
fn emit(text: &str) -> Result<()> {
    match io::stdout().lock().write_all(text.as_bytes()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().context(
        "cases DIR [FILE] | benchmark DIR [REPETITIONS] | propose DIR HEX ATTEMPTS | proposals/revert DIR HEX | accept DIR HEX ID | auto/links/host-c/hosted/guarded/guarded-c DIR | bolt DIR | ssa-rebuild DIR | coverage DIR | profile DIR meteor/generic/host | ai-plan/ai-graph DIR HEX LIMIT | new DIR FILE | scan DIR | list DIR | leaves DIR | buildable DIR | rebuild DIR | explore/trace/ssa-export/ssa-reference/ssa-c DIR HEX [ARGS : WORDS] | show/ssa/cfg/source/validate/export/ai DIR HEX",
    )?;
    let dir: std::path::PathBuf = args.next().context("Missing project directory")?.into();
    if matches!(cmd.as_str(), "cfg" | "show" | "ssa") {
        let address = u64::from_str_radix(
            args.next()
                .context("Expected hex address")?
                .trim_start_matches("0x"),
            16,
        )?;
        let (config, f) = Project::inspect_function(&dir, address)?;
        match cmd.as_str() {
            "show" => println!("{config:?}\n{f:#?}"),
            "cfg" => emit(&f.dot())?,
            _ => {
                let mut g = ssa::Graph::lift(&f)?;
                if config.optimize {
                    g.simplify();
                }
                emit(&format!(
                    "{}Call sites: {:x?}\n",
                    g.listing(),
                    g.call_targets()
                ))?;
            }
        }
        return Ok(());
    }
    if cmd == "coverage" {
        emit(&Project::coverage(&dir)?.listing())?;
        return Ok(());
    }
    let mut p = if cmd == "new" {
        Project::create(
            dir,
            std::path::Path::new(&args.next().context("Expected executable")?),
        )?
    } else {
        Project::open(dir)?
    };
    if cmd == "cases" {
        let file = args.next().map(std::path::PathBuf::from);
        emit(&application::cases(&mut p, file.as_deref())?)?;
        return Ok(());
    }
    if cmd == "benchmark" {
        let n = args.next().map(|v| v.parse()).transpose()?.unwrap_or(3);
        println!(
            "{}",
            application::benchmark(&mut p, n, |s| {
                eprintln!("{s}");
                true
            })?
        );
        return Ok(());
    }
    if cmd == "auto" {
        println!(
            "{}",
            application::automatic(&mut p, |s| {
                eprintln!("{s}");
                true
            })?
        );
        return Ok(());
    }
    if cmd == "links" {
        emit(&link::report(&p)?)?;
        return Ok(());
    }
    if cmd == "host-c" {
        emit(&ssa::host::source(&p)?)?;
        return Ok(());
    }
    if cmd == "guarded-c" {
        let (code, report) = ssa::host::guarded_source(&p)?;
        eprintln!("{report}");
        return emit(&code);
    }
    if cmd == "guarded" {
        emit(&ssa::host::guarded(&mut p, |s| {
            eprintln!("{s}");
            true
        })?)?;
        return Ok(());
    }
    if cmd == "hosted" {
        println!(
            "{}",
            ssa::host::rebuild(&mut p, |s| {
                eprintln!("{s}");
                true
            })?
        );
        return Ok(());
    }
    if cmd == "bolt" {
        println!(
            "{}",
            application::optimize(&mut p, |line| {
                eprintln!("{line}");
                true
            })?
        );
        return Ok(());
    }
    if cmd == "ssa-rebuild" {
        println!("{}", ssa::backend::rebuild(&mut p)?);
        return Ok(());
    }
    if cmd == "profile" {
        p.set_profile(&args.next().context("Expected meteor, generic or host")?)?;
        println!("{}", p.config.cpu);
        return Ok(());
    }
    if matches!(cmd.as_str(), "propose" | "proposals" | "accept" | "revert") {
        let addr = u64::from_str_radix(
            args.next()
                .context("Expected hex address")?
                .trim_start_matches("0x"),
            16,
        )?;
        let output = match cmd.as_str() {
            "propose" => ai::candidate::propose(
                &mut p,
                addr,
                args.next().context("Expected attempt limit")?.parse()?,
                &ai::OpenAi,
                &mut |attempt, bytes| {
                    if bytes == 0 {
                        eprintln!("Pass {attempt}");
                    }
                    true
                },
            )?,
            "accept" => ai::candidate::select(
                &mut p,
                addr,
                Some(args.next().context("Expected proposal ID")?.parse()?),
            )?,
            "revert" => ai::candidate::select(&mut p, addr, None)?,
            _ => ai::candidate::history(&p, addr),
        };
        println!("{output}");
        return Ok(());
    }
    if matches!(cmd.as_str(), "ai-plan" | "ai-graph") {
        let root = u64::from_str_radix(
            args.next()
                .context("Expected hex address")?
                .trim_start_matches("0x"),
            16,
        )?;
        let limit = args
            .next()
            .context("Expected maximum function count")?
            .parse()?;
        if cmd == "ai-plan" {
            println!("{:x?}", ai::plan(&p, root, limit)?);
        } else {
            let count = ai::reconstruct_graph(
                &mut p,
                root,
                limit,
                &ai::OpenAi,
                &mut |ip, i, total, bytes| {
                    if bytes == 0 {
                        eprintln!("[{i}/{total}] {ip:x}");
                    }
                    true
                },
            )?;
            println!("{count} new review drafts");
        }
        return Ok(());
    }
    if matches!(
        cmd.as_str(),
        "explore" | "trace" | "ssa-export" | "ssa-reference" | "ssa-c"
    ) {
        let address = u64::from_str_radix(
            args.next()
                .context("Expected hex address")?
                .trim_start_matches("0x"),
            16,
        )?;
        let case = probe::Case::parse(&args.collect::<Vec<_>>().join(" "))?;
        match cmd.as_str() {
            "explore" => println!(
                "{}",
                probe::explore(&mut p, address, &case, |line| {
                    eprintln!("{line}");
                    true
                })?
            ),
            "ssa-export" => println!("{}", ssa::backend::export(&mut p, address, &case)?),
            "ssa-reference" => emit(&ssa::backend::reference_source(&p, address)?)?,
            "ssa-c" => emit(&ssa::backend::source(&p, address)?)?,
            _ => emit(&probe::trace(&p, address, &case)?)?,
        }
        return Ok(());
    }
    if cmd == "source" {
        let address = u64::from_str_radix(
            args.next()
                .context("Expected hex address")?
                .trim_start_matches("0x"),
            16,
        )?;
        anyhow::ensure!(p.config.format == "Elf", "SysV ELF only");
        emit(&program::Program::decode(&p, address)?.source(p.config.optimize))?;
        return Ok(());
    }
    println!("{:?}", p.config);
    match cmd.as_str() {
        "rebuild" => println!("{}", native::rebuild(&mut p)?),
        "new" | "scan" => p.discover(|_, _| true)?,
        "list" | "leaves" | "buildable" => (),
        "validate" | "export" | "ai" => {
            let addr = u64::from_str_radix(
                args.next()
                    .context("Expected hex address")?
                    .trim_start_matches("0x"),
                16,
            )?;
            match cmd.as_str() {
                "export" => println!("{}", native::export(&mut p, addr)?),
                "validate" => println!("{}", native::validate(&mut p, addr)?),
                _ => {
                    ai::reconstruct(&mut p, addr, &ai::OpenAi, &mut |_| true)?;
                    println!("{}", serde_json::to_string_pretty(&p.data.drafts)?);
                }
            }
        }
        _ => anyhow::bail!("Unknown command"),
    }
    for f in p.data.functions.values() {
        if cmd == "buildable" && f.address == p.config.entry && native::startup_preview(&p).is_ok()
        {
            println!("{:x} {} program entry (rebuild)", f.address, f.name);
            continue;
        }
        if cmd == "buildable" {
            if let Ok(graph) = native::preflight(&p, f.address) {
                println!(
                    "{:x} {} {} | functions {}",
                    f.address,
                    f.name,
                    graph.signature(),
                    graph.count()
                );
            }
            continue;
        }
        if cmd == "leaves" && !native::eligible(&p.config, f) {
            continue;
        }
        println!(
            "{:x} {} {} B {} calls {:x?}",
            f.address,
            f.name,
            f.size(),
            f.provenance(),
            f.calls
        )
    }
    Ok(())
}
