// Only emit constants and operators selected by the byte-level recognizer.
use super::*;
use crate::{leaf::Leaf, program::Program};
use std::process::Command;

#[derive(Debug)]
pub struct Rejected(pub(crate) String);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Rejected {}

#[derive(Clone, Serialize, Deserialize)]
pub struct Run {
    pub address: u64,
    pub cpu: String,
    pub target: String,
    pub optimized: bool,
    pub artifact: Option<String>,
    pub report_index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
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

pub(crate) fn tuning(cpu: &str) -> Result<(&'static str, &'static str)> {
    match cpu {
        "Intel Meteor Lake" => Ok(("-mtune=alderlake", "hybrid")),
        "Host CPU" => Ok(("-march=native", "host")),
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

pub fn preflight(p: &Project, address: u64) -> Result<Program> {
    ensure!(
        p.config.target == "Linux x86-64",
        "Requires Linux x86-64 target"
    );
    tuning(&p.config.cpu)?;
    Program::decode(p, address)
}

pub fn lift(f: &Function) -> Result<String> {
    Ok(Leaf::decode(f)?.emit())
}

pub fn validate(p: &mut Project, address: u64) -> Result<String> {
    compile(p, address, Output::Object)
}

pub fn export(p: &mut Project, address: u64) -> Result<String> {
    if let Some(id) = ai::candidate::active(p, address) {
        let source = ai::candidate::source(p, address, id)?;
        return compile_with(p, address, Output::Approved(id), |_, _| source);
    }
    compile(p, address, Output::Adapter)
}

pub fn startup_preview(p: &Project) -> Result<String> {
    let startup = crate::process::Startup::inspect(p, &p.input()?)?;
    Ok(format!(
        "uint32_t status = fn_{:x}({}u);\nexit(status & 255u);",
        startup.root, startup.argument
    ))
}

pub fn rebuild(p: &mut Project) -> Result<String> {
    compile(p, p.config.entry, Output::Process)
}
enum Output {
    Object,
    Review,
    Approved(usize),
    Adapter,
    Process,
}

fn compile(p: &mut Project, address: u64, output: Output) -> Result<String> {
    compile_with(p, address, output, Program::source)
}

pub(super) fn review(p: &mut Project, address: u64, source: String) -> Result<String> {
    compile_with(p, address, Output::Review, |_, _| source)
}

fn private_command(dir: &Path, command: &str) -> Command {
    let mut cmd = Command::new("timeout");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-k",
            "1",
            "20",
            "prlimit",
            "--cpu=10",
            "--as=536870912",
            "--fsize=16777216",
            "--core=0",
            "--",
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
        ])
        .arg(dir)
        .args(["/build", "--chdir", "/build", "--", command]);
    cmd
}

fn compile_with(
    p: &mut Project,
    address: u64,
    output: Output,
    emit: impl FnOnce(&Program, bool) -> String,
) -> Result<String> {
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Linux ELF only"
    );
    let input = p.input()?;
    let startup = if matches!(output, Output::Process) {
        Some(crate::process::Startup::inspect(p, &input)?)
    } else {
        None
    };
    let program = preflight(p, startup.as_ref().map_or(address, |s| s.root))?;
    let steps = format!(
        "{} {} | {} → {} steps",
        program.count(),
        if program.count() == 1 {
            "function"
        } else {
            "functions"
        },
        program.steps(false),
        program.steps(p.config.optimize)
    );
    let isolate = matches!(output, Output::Review | Output::Approved(_));
    ensure!(
        !isolate || !program.is_buffer(),
        "Candidate requires a pure scalar graph"
    );
    let reference = program.reference(&input)?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    fs::write(dir.join("reference.s"), reference)?;
    fs::write(dir.join("leaf.c"), emit(&program, p.config.optimize))?;
    let boundaries = program.boundary_inputs();
    let cases = boundaries
        .iter()
        .map(|n| format!("{n}u,"))
        .collect::<String>();
    fs::write(dir.join("cases.inc"), cases)?;
    let check = if program.is_buffer() {
        include_str!("check_buffer.c")
    } else {
        include_str!("check.c")
    };
    fs::write(dir.join("check.c"), check)?;
    let level = if p.config.optimize { "-O3" } else { "-O0" };
    let (tune, profile) = tuning(&p.config.cpu)?;
    for args in [
        vec![level, tune, "-c", "leaf.c", "-o", "leaf.o"],
        vec!["-O2", "check.c", "reference.s", "leaf.o", "-o", "check"],
    ] {
        let mut cc = if isolate {
            private_command(dir, "gcc")
        } else {
            Command::new("cc")
        };
        let out = cc.args(args).current_dir(dir).output()?;
        ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = if isolate {
        private_command(dir, "./check").output()?
    } else {
        Command::new(dir.join("check")).output()?
    };
    if isolate && !out.status.success() && !out.stdout.starts_with(b"input ") {
        anyhow::bail!(
            "Isolated validation failed: {} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    }
    if matches!(output, Output::Review) {
        let details = String::from_utf8(out.stdout)?;
        if !out.status.success() {
            return Err(Rejected(details).into());
        }
        return Ok(format!("65536 inputs passed • {details}"));
    }
    let kind = if startup.is_some() {
        "program"
    } else if program.is_buffer() {
        "buffer"
    } else if program.count() == 1 {
        "leaf"
    } else {
        "graph"
    };
    let stem = if let Output::Approved(id) = output {
        format!("accepted-{id}-{address:x}-{profile}{level}")
    } else {
        format!("{kind}-{address:x}-{profile}{level}")
    };
    let mut artifact = None;
    let report = if out.status.success() {
        let mut process_result = String::new();
        let name = if let Some(start) = startup {
            let status = start.link_and_compare(dir)?;
            process_result = format!("exit {status} | ");

            stem
        } else if matches!(output, Output::Adapter | Output::Approved(_)) {
            link_runner(dir, program.is_buffer())?;
            stem
        } else {
            format!("{stem}.o")
        };
        artifact = Some(name.clone());
        format!(
            "{name} passed 65536 inputs | {steps} | {process_result}{}",
            String::from_utf8_lossy(&out.stdout)
        )
    } else {
        let detail = if out.stdout.is_empty() {
            out.status.to_string()
        } else {
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        format!("{address:x} rejected | {detail}")
    };
    record_run(p, address, dir, artifact, report)
}

pub(crate) fn record_run(
    p: &mut Project,
    address: u64,
    dir: &Path,
    artifact: Option<String>,
    report: String,
) -> Result<String> {
    let destination = artifact.as_ref().map(|name| p.dir.join(name));
    let artifact_hash = if let Some(name) = &artifact
        && (name.starts_with("hosted-") || name == "bolt-native")
    {
        Some(hash(&fs::read(dir.join("runner"))?))
    } else {
        None
    };
    let revision = p.revision();
    p.data.runs.push(Run {
        artifact_hash,
        address,
        cpu: p.config.cpu.clone(),
        target: p.config.target.clone(),
        optimized: p.config.optimize,
        artifact,
        report_index: p.data.reports.len(),
    });
    p.data.reports.push(report.clone());
    let result = p.commit_with(Some(&BTreeSet::new()), || {
        if let Some(path) = &destination {
            if path.extension().is_some_and(|ext| ext == "o") {
                atomic(path, &fs::read(dir.join("leaf.o"))?)?;
            } else {
                publish_runner(dir, path)?;
            }
        }
        Ok(())
    });
    if result.is_err() && revision == p.revision() {
        p.data.reports.pop();
        p.data.runs.pop();
    }
    result?;
    if destination.is_none() {
        return Err(Rejected(report).into());
    }
    Ok(report)
}

// Link only the object that passed the harness in this private build directory.
// Never load a previously published object from a project.
fn link_runner(build: &Path, buffer: bool) -> Result<()> {
    let mode = if buffer { "#define BUFFER_ABI 1\n" } else { "" };
    fs::write(
        build.join("runner.c"),
        format!("{mode}{}", include_str!("runner.c")),
    )?;
    let out = Command::new("cc")
        .args(["-O2", "-static", "runner.c", "leaf.o", "-o", "runner"])
        .current_dir(build)
        .output()?;
    ensure!(
        out.status.success(),
        "Static link failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}
fn publish_runner(build: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_code_records_counterexample_and_preserves_artifact() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("tiny");
        ensure!(
            Command::new("cc")
                .args([
                    "-nostdlib",
                    "-static",
                    "-s",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/tiny.S"),
                    "-o"
                ])
                .arg(&input)
                .status()?
                .success(),
            "fixture compilation failed"
        );
        let mut p = Project::create(dir.path().join("project"), &input)?;
        p.discover(|_, _| true)?;
        let addr = *p.data.functions[&p.config.entry].calls.first().unwrap();
        export(&mut p, addr)?;
        let path = p.dir.join(p.data.runs[0].artifact.as_ref().unwrap());
        let passing = fs::read(&path)?;
        let error = compile_with(&mut p, addr, Output::Adapter, |graph, optimize| {
            graph.source(optimize).replace("return 0u;", "return 1u;")
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("input 0 | original 0 | rebuilt 1")
        );
        let reopened = Project::open(p.dir)?;
        assert_eq!(
            last_report(&reopened, addr),
            Some(error.to_string().as_str())
        );
        assert!(reopened.data.runs.last().unwrap().artifact.is_none());
        assert_eq!(fs::read(path)?, passing);
        Ok(())
    }

    fn compiler_project(entry: &str) -> Result<(tempfile::TempDir, Project)> {
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("update");
        ensure!(
            Command::new("gcc")
                .args([
                    "-O2",
                    "-fcf-protection=none",
                    "-nostdlib",
                    "-static",
                    "-s",
                    &format!("-Wl,-e,{entry}"),
                    concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/scalars.c"),
                    "-o"
                ])
                .arg(&input)
                .status()?
                .success(),
            "fixture compilation failed"
        );
        let mut p = Project::create(dir.path().join("project"), &input)?;
        p.discover(|_, _| true)?;
        Ok((dir, p))
    }

    #[test]
    fn rare_equality_is_exercised_before_random_inputs() -> Result<()> {
        let (_dir, mut p) = compiler_project("select_score")?;
        let entry = p.config.entry;
        let error = compile_with(&mut p, entry, Output::Object, |graph, optimize| {
            graph
                .source(optimize)
                .replacen("{", "{\n    if (x == 123456789u) return 0u;", 1)
        })
        .unwrap_err();
        assert!(error.is::<Rejected>(), "{error:#}");
        assert!(
            error
                .to_string()
                .contains("input 123456789 | original 31 | rebuilt 0")
        );
        Ok(())
    }

    #[test]
    fn equal_returns_do_not_hide_a_wrong_store() -> Result<()> {
        let (_dir, mut p) = compiler_project("update")?;
        let entry = p.config.entry;
        let error = compile_with(&mut p, entry, Output::Adapter, |graph, optimize| {
            graph
                .source(optimize)
                .replace("return ", "words[3] ^= 1u; return ")
        })
        .unwrap_err();
        assert!(error.is::<Rejected>(), "{error:#}");
        assert!(error.to_string().contains("word 3 original 7 rebuilt 6"));
        assert!(p.data.runs.last().unwrap().artifact.is_none());
        Ok(())
    }
}
