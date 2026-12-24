// Only emit constants and operators selected by the byte-level recognizer.
use super::*;
use crate::leaf::Leaf;
use std::process::Command;

#[derive(Clone, Serialize, Deserialize)]
pub struct Run {
    pub address: u64,
    pub cpu: String,
    pub target: String,
    pub optimized: bool,
    pub artifact: Option<String>,
    pub report_index: usize,
}

pub fn last_report(p: &Project, address: u64) -> Option<&str> {
    let run = p.data.runs.iter().rev().find(|r| {
        r.address == address
            && r.cpu == p.config.cpu
            && r.target == p.config.target
            && r.optimized == p.config.optimize
    })?;
    p.data.reports.get(run.report_index).map(String::as_str)
}

fn tuning(cpu: &str) -> Result<(&'static str, &'static str)> {
    match cpu {
        "Intel Meteor Lake" => Ok(("-mtune=alderlake", "hybrid")),
        "Generic x86-64" => Ok(("-mtune=generic", "generic")),
        _ => anyhow::bail!("Unsupported CPU profile"),
    }
}

/// Shape and ABI eligibility only. Validation still checks the input bytes.
pub fn eligible(config: &Config, f: &Function) -> bool {
    config.format == "Elf"
        && config.target == "Linux x86-64"
        && tuning(&config.cpu).is_ok()
        && Leaf::decode(f).is_ok()
}

pub fn lift(f: &Function) -> Result<String> {
    Ok(Leaf::decode(f)?.emit())
}

pub fn validate(p: &mut Project, address: u64) -> Result<String> {
    compile(p, address, false)
}

pub fn export(p: &mut Project, address: u64) -> Result<String> {
    compile(p, address, true)
}

fn compile(p: &mut Project, address: u64, standalone: bool) -> Result<String> {
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Linux ELF only"
    );
    let f = p.data.functions.get(&address).context("Unknown address")?;
    let original = Leaf::decode(f)?;
    let candidate = if p.config.optimize {
        original.folded()
    } else {
        Leaf(original.0.clone())
    };
    let body = candidate.emit();
    let steps = format!("{} → {} steps", original.0.len(), candidate.0.len());
    let input = p.input()?;
    let file = object::File::parse(&*input)?;
    let bytes: Vec<_> = f
        .code
        .iter()
        .flat_map(|i| i.bytes.iter().copied())
        .collect();
    ensure!(
        file.sections()
            .any(|s| s.kind() == object::SectionKind::Text
                && s.data_range(address, bytes.len() as u64).ok().flatten() == Some(&bytes)),
        "IR differs from input"
    );
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let raw = bytes
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    fs::write(
        dir.join("leaf.c"),
        format!("#include <stdint.h>\nuint32_t recovered(uint32_t x){{{body}}}"),
    )?;
    fs::write(
        dir.join("check.c"),
        format!(
            r#"#include <stdint.h>
#include <stdio.h>
#include <time.h>
extern uint32_t recovered(uint32_t), original(uint32_t);
__asm__(".text\n.global original\noriginal:\n.byte {raw}\n");
int main(void){{
 uint32_t x=0;
 for(unsigned i=0;i<65536;i++){{
 if(original(x)!=recovered(x)) return 1;
 x=i==0?UINT32_MAX:i==1?0x80000000:x*1664525u+1013904223u;
 }}
 volatile uint32_t sum=0;
 clock_t a=clock();
 for(unsigned i=0;i<1000000;i++)sum+=original(i);
 clock_t b=clock();
 for(unsigned i=0;i<1000000;i++)sum+=recovered(i);
 clock_t c=clock();
 printf("original %.2f ms / rebuilt %.2f ms",1000.0*(b-a)/CLOCKS_PER_SEC,1000.0*(c-b)/CLOCKS_PER_SEC);
}}"#
        ),
    )?;
    let level = if p.config.optimize { "-O3" } else { "-O0" };
    let (tune, profile) = tuning(&p.config.cpu)?;
    for args in [
        vec![level, tune, "-c", "leaf.c", "-o", "leaf.o"],
        vec!["-O2", "check.c", "leaf.o", "-o", "check"],
    ] {
        let out = Command::new("cc").args(args).current_dir(dir).output()?;
        ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = Command::new(dir.join("check")).output()?;
    let stem = format!("leaf-{address:x}-{profile}{level}");
    let mut artifact = None;
    let report = if out.status.success() {
        let name = if standalone {
            link_runner(dir, &p.dir.join(&stem))?;
            stem
        } else {
            let name = format!("{stem}.o");
            atomic(&p.dir.join(&name), &fs::read(dir.join("leaf.o"))?)?;
            name
        };
        artifact = Some(name.clone());
        format!(
            "{name} passed 65536 inputs | {steps} | {}",
            String::from_utf8_lossy(&out.stdout)
        )
    } else {
        format!("{address:x} rejected")
    };
    p.data.runs.push(Run {
        address,
        cpu: p.config.cpu.clone(),
        target: p.config.target.clone(),
        optimized: p.config.optimize,
        artifact,
        report_index: p.data.reports.len(),
    });
    p.data.reports.push(report.clone());
    p.save()?;
    ensure!(out.status.success(), "{report}");
    Ok(report)
}

// Link only the object that passed the harness in this private build directory.
// Never load a previously published object from a project.
fn link_runner(build: &std::path::Path, destination: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(build.join("runner.c"), include_str!("runner.c"))?;
    let out = Command::new("cc")
        .args(["-O2", "-static", "runner.c", "leaf.o", "-o", "runner"])
        .current_dir(build)
        .output()?;
    ensure!(
        out.status.success(),
        "Static link failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut artifact =
        tempfile::NamedTempFile::new_in(destination.parent().context("Missing output directory")?)?;
    std::io::copy(&mut fs::File::open(build.join("runner"))?, &mut artifact)?;
    artifact
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o700))?;
    artifact.as_file().sync_all()?;
    artifact.persist(destination)?;
    Ok(())
}
