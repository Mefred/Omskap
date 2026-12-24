// Only emit constants and operators selected by the byte-level recognizer.
use super::*;
use std::process::Command;

pub fn lift(f: &Function) -> Result<String> {
    ensure!(
        !f.incomplete && (2..=64).contains(&f.code.len()),
        "Requires a complete arithmetic leaf"
    );
    let mut body = "uint32_t y = x;\n".to_owned();
    for (index, i) in f.code.iter().enumerate() {
        match i.bytes.as_slice() {
            [0x89, 0xf8] if index == 0 => (),
            [0xc3] if index + 1 == f.code.len() => return Ok(body + "return y;"),
            [0x83, 0xc0, n] | [0x83, 0xe8, n] | [0x83, 0xf0, n] | [0x6b, 0xc0, n] if index > 0 => {
                let op = match (i.bytes[0], i.bytes[1]) {
                    (0x6b, _) => "*",
                    (_, 0xc0) => "+",
                    (_, 0xe8) => "-",
                    _ => "^",
                };
                body += &format!("y {op}= {}u;\n", *n as i8 as u32);
            }
            _ => anyhow::bail!("Unsupported encoding at {:x}", i.ip),
        }
    }
    anyhow::bail!("Missing ret")
}

pub fn validate(p: &mut Project, address: u64) -> Result<String> {
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Linux ELF only"
    );
    let f = p.data.functions.get(&address).context("Unknown address")?;
    let body = lift(f)?;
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
    let (tune, profile) = match p.config.cpu.as_str() {
        "Intel Meteor Lake" => ("-mtune=alderlake", "hybrid"),
        "Generic x86-64" => ("-mtune=generic", "generic"),
        _ => anyhow::bail!("Unsupported CPU profile"),
    };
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
    let name = format!("leaf-{address:x}-{profile}{level}.o");
    let report = if out.status.success() {
        atomic(&p.dir.join(&name), &fs::read(dir.join("leaf.o"))?)?;
        format!(
            "{name} passed 65536 inputs | {}",
            String::from_utf8_lossy(&out.stdout)
        )
    } else {
        format!("{address:x} rejected")
    };
    p.data.reports.push(report.clone());
    p.save()?;
    ensure!(out.status.success(), "{report}");
    Ok(report)
}
