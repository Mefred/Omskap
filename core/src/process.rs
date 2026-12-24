//! Narrow freestanding Linux entry contract. No dynamic loader, arguments,
//! global data, I/O, or system calls other than exit(status).
use crate::Project;
use anyhow::{Context, Result, ensure};
use object::{
    Object, ObjectKind, elf,
    read::elf::{ElfFile64, ProgramHeader},
};
use std::{fs, path::Path, process::Command};

pub(crate) struct Startup {
    pub root: u64,
    pub argument: u32,
    entry: [u8; 19],
}

impl Startup {
    pub fn inspect(p: &Project, input: &[u8]) -> Result<Self> {
        let file = ElfFile64::<object::LittleEndian>::parse(input)?;
        ensure!(
            file.kind() == ObjectKind::Executable
                && file.architecture() == object::Architecture::X86_64
                && file.entry() == p.config.entry,
            "Expected static x86-64 ELF with matching entry"
        );
        let endian = object::LittleEndian;
        let mut executable = None;
        for ph in file.elf_program_headers() {
            match ph.p_type(endian) {
                elf::PT_INTERP | elf::PT_DYNAMIC | elf::PT_TLS => {
                    anyhow::bail!("Dynamic loading and TLS are unsupported")
                }
                elf::PT_LOAD if ph.p_flags(endian) & elf::PF_X != 0 => {
                    ensure!(
                        executable.is_none()
                            && ph.p_flags(endian) & elf::PF_W == 0
                            && ph.p_vaddr(endian) == file.entry(),
                        "Expected a single read-only code segment starting at entry"
                    );
                    executable = Some(
                        ph.data(endian, input)
                            .ok()
                            .context("Invalid code segment")?,
                    );
                }
                _ => (),
            }
        }
        let text = executable.context("Missing executable segment")?;
        let entry: [u8; 19] = text.get(..19).context("Truncated startup")?.try_into()?;
        // mov edi,imm32; call next_function; mov edi,eax; mov eax,60; syscall
        ensure!(
            entry[0] == 0xbf
                && entry[5..] == [0xe8, 9, 0, 0, 0, 0x89, 0xc7, 0xb8, 60, 0, 0, 0, 0x0f, 0x05],
            "Unsupported startup: expected constant argument, direct call and Linux exit"
        );
        let argument = u32::from_le_bytes(entry[1..5].try_into()?);
        let root = file.entry().checked_add(19).context("Invalid entry")?;
        let program = crate::native::preflight(p, root)?;
        ensure!(
            !program.is_buffer() && program.matches_text(root, &text[19..]),
            "Expected complete contiguous coverage of the executable segment"
        );
        Ok(Self {
            root,
            argument,
            entry,
        })
    }

    pub fn link_and_compare(&self, dir: &Path) -> Result<i32> {
        // Both executables are built in a fresh directory. Only the checked
        // startup and the verified graph enter the reference, never the file.
        let bytes = self
            .entry
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let reference = fs::read_to_string(dir.join("reference.s"))?;
        fs::write(
            dir.join("original.s"),
            format!(".text\n.global _start\n_start:\n.byte {bytes}\n{reference}"),
        )?;
        fs::write(
            dir.join("startup.s"),
            format!(
                r#".text
.global _start
_start:
 mov ${}, %edi
 call recovered
 mov %eax, %edi
 mov $60, %eax
 syscall
.section .note.GNU-stack,"",@progbits
"#,
                self.argument
            ),
        )?;
        for (out, inputs) in [
            ("baseline", &["original.s"][..]),
            ("runner", &["startup.s", "leaf.o"][..]),
        ] {
            let result = Command::new("cc")
                .args(["-static", "-nostdlib", "-Wl,-e,_start", "-o", out])
                .args(inputs)
                .current_dir(dir)
                .output()?;
            ensure!(
                result.status.success(),
                "Freestanding link failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let baseline = Command::new(dir.join("baseline")).output()?;
        let candidate = Command::new(dir.join("runner")).output()?;
        let status = baseline
            .status
            .code()
            .context("Reference terminated by signal")?;
        ensure!(
            candidate.status.code() == Some(status)
                && candidate.stdout == baseline.stdout
                && candidate.stderr == baseline.stderr,
            "Rebuilt process diverged"
        );
        Ok(status)
    }
}
