//! Linux application-level differential testing. Never run the original or
//! candidate outside a fresh namespace. Compiler processes are trusted tools.
use super::*;
use object::ObjectSection;
use std::{os::unix::fs::PermissionsExt, process::Command, time::Instant};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Trial {
    name: String,
    args: Vec<String>,
    stdin: String,
    pipe: bool,
    stdin_file: Option<String>,
    env: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    status: Option<i32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    case: Vec<Trial>,
}

#[derive(PartialEq, Debug)]
struct Observation {
    status: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
}
fn workload(p: &Project) -> Result<Vec<Trial>> {
    let path = p.dir.join("cases.toml");
    let mut cases = vec![];
    for (label, args, stdin) in [
        ("empty input", vec![], ""),
        ("standard input", vec![], "one\ntwo\n\nlast"),
        ("single file", vec!["first"], ""),
        ("multiple files", vec!["first", "second"], ""),
        ("file and stdin", vec!["first", "-", "second"], "middle\n"),
        ("missing file", vec!["absent"], ""),
        ("recovery after error", vec!["absent", "first"], ""),
        ("binary data", vec!["binary"], ""),
    ] {
        cases.push(Trial {
            name: label.into(),
            args: args.into_iter().map(String::from).collect(),
            stdin: stdin.into(),
            ..Default::default()
        });
    }
    if path.exists() {
        let suite: Suite = toml::from_str(&fs::read_to_string(path)?)?;
        ensure!(suite.case.len() <= 128, "Too many additional cases");
        cases.extend(suite.case);
    }
    Ok(cases)
}

fn isolated(executable: &Path, trial: &Trial) -> Result<(Observation, u128)> {
    let dir = tempfile::tempdir()?;
    let work = dir.path().join("work");
    fs::create_dir(&work)?;
    fs::write(work.join("first"), b"hello\nworld\n")?;
    fs::write(work.join("second"), b"second\tfile\n")?;
    fs::write(
        work.join("binary"),
        (0..=255_u8).collect::<Vec<_>>().repeat(1024),
    )?;
    for (name, body) in &trial.files {
        ensure!(
            !name.contains('/') && !matches!(name.as_str(), "" | "." | ".."),
            "Expected plain filename"
        );
        fs::write(work.join(name), body)?;
    }
    let input = dir.path().join("in");
    let output = dir.path().join("out");
    let error = dir.path().join("err");
    let bytes = if let Some(name) = &trial.stdin_file {
        ensure!(
            trial.stdin.is_empty()
                && !name.contains('/')
                && !matches!(name.as_str(), "" | "." | ".."),
            "Expected a single input filename"
        );
        fs::read(work.join(name))?
    } else {
        trial.stdin.as_bytes().to_vec()
    };
    ensure!(bytes.len() <= 8 * 1024 * 1024, "Input exceeds 8 MiB");
    let mut cmd = Command::new("timeout");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-k",
            "1",
            "8",
            "prlimit",
            "--cpu=4",
            "--as=536870912",
            "--fsize=8388608",
            "--nofile=64",
            "--core=0",
            "--",
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind",
            "/usr/lib64",
            "/usr/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--ro-bind",
        ])
        .arg(executable)
        .args(["/app", "--bind"])
        .arg(&work)
        .args(["/work", "--chdir", "/work", "--setenv", "LC_ALL", "C"]);
    for (key, value) in &trial.env {
        ensure!(
            !key.is_empty() && key.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'_'),
            "Invalid environment variable"
        );
        cmd.args(["--setenv", key, value]);
    }
    cmd.args(["--", "/app"])
        .args(&trial.args)
        .stderr(fs::File::create(&error)?);
    if trial.pipe {
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
    } else {
        fs::write(&input, &bytes)?;
        cmd.stdin(fs::File::open(input)?)
            .stdout(fs::File::create(&output)?);
    }
    let start = Instant::now();
    let (status, stdout) = if trial.pipe {
        use std::io::{ErrorKind, Read, Write};
        let mut child = cmd.spawn().context("Start isolated pipe trial")?;
        let mut reader = child.stdout.take().context("Missing output pipe")?;
        let mut writer = child.stdin.take().context("Missing input pipe")?;
        // Drain concurrently so payloads larger than both pipe buffers
        // cannot deadlock. RLIMIT_FSIZE only limits regular files.
        let (read, written) = std::thread::scope(|scope| {
            let send = scope.spawn(move || writer.write_all(&bytes));
            let mut out = Vec::new();
            let result = reader
                .by_ref()
                .take(8388609)
                .read_to_end(&mut out)
                .map(|_| out);
            drop(reader);
            (result, send.join())
        });
        let status = child.wait()?;
        if let Err(e) = written.map_err(|_| anyhow::anyhow!("Pipe writer failed"))?
            && e.kind() != ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
        let out = read?;
        ensure!(out.len() <= 8388608, "Output exceeds 8 MiB");
        (status, Some(out))
    } else {
        (
            cmd.status()
                .context("Install GNU timeout, prlimit and bubblewrap")?,
            None,
        )
    };
    let elapsed = start.elapsed().as_micros();
    let stderr = fs::read(error)?;
    let status = status.code().context("Process terminated by signal")?;
    ensure!(
        !matches!(status, 124..=159)
            && !stderr.starts_with(b"bwrap:")
            && !stderr.starts_with(b"prlimit:"),
        "Process or isolation error ({status}): {}",
        String::from_utf8_lossy(&stderr[..stderr.len().min(256)])
    );
    let mut files = BTreeMap::new();
    let mut size = 0;
    for entry in fs::read_dir(&work)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "Only regular output files supported"
        );
        size += entry.metadata()?.len();
        ensure!(
            size <= 16 * 1024 * 1024 && files.len() < 128,
            "Too much file output"
        );
        files.insert(
            entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("Invalid filename"))?,
            fs::read(entry.path())?,
        );
    }
    Ok((
        Observation {
            status,
            stdout: match stdout {
                Some(out) => out,
                None => fs::read(output)?,
            },
            stderr,
            files,
        },
        elapsed,
    ))
}

pub(crate) fn snapshot(p: &Project, dir: &Path) -> Result<PathBuf> {
    let path = dir.join("original");
    fs::write(&path, p.input()?)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}
pub(crate) fn compare(
    p: &Project,
    dir: &Path,
    update: &mut dyn FnMut(String) -> bool,
) -> Result<String> {
    let cases = workload(p)?;
    let mut report = String::new();
    let mut success = false;
    let mut timings = [vec![], vec![]];
    let paths = [dir.join("original"), dir.join("runner")];
    for (i, trial) in cases.iter().enumerate() {
        ensure!(
            update(format!("Case {}/{} • {}", i + 1, cases.len(), trial.name)),
            "Canceled"
        );
        let mut results = [None, None];
        for index in [i % 2, 1 - i % 2] {
            let (result, time) =
                isolated(&paths[index], trial).with_context(|| trial.name.clone())?;
            timings[index].push(time);
            results[index] = Some(result);
        }
        let [Some(a), Some(b)] = results else {
            unreachable!()
        };
        ensure!(
            trial.status.is_none_or(|n| n == a.status),
            "{}: expected {:?}, original exited {}",
            trial.name,
            trial.status,
            a.status
        );
        ensure!(
            a.status == b.status,
            "{}: exit {} vs {}",
            trial.name,
            a.status,
            b.status
        );
        for (stream, left, right) in [
            ("stdout", &a.stdout, &b.stdout),
            ("stderr", &a.stderr, &b.stderr),
        ] {
            if left != right {
                let offset = left
                    .iter()
                    .zip(right)
                    .position(|(x, y)| x != y)
                    .unwrap_or(left.len().min(right.len()));
                anyhow::bail!(
                    "{}: {stream} mismatch at byte {offset} ({} vs {} bytes)",
                    trial.name,
                    left.len(),
                    right.len()
                );
            }
        }
        ensure!(
            a.files == b.files,
            "{}: different filesystem results",
            trial.name
        );
        success |= a.status == 0;
        report += &format!(
            "{} • exit {} • {} out / {} err bytes\n",
            trial.name,
            a.status,
            a.stdout.len(),
            a.stderr.len()
        );
    }
    ensure!(success, "No successful original executions");
    let [old, new] = timings.map(|mut samples| {
        samples.sort_unstable();
        samples[samples.len() / 2]
    });
    Ok(format!(
        "{} isolated cases passed • median wall µs incl. sandbox {old} → {new}\n{report}",
        cases.len()
    ))
}

/// LLVM BOLT rewrites eligible machine functions in place, preserving the
/// ELF loader contract. Require evidence of actual machine code changes.
pub fn optimize(p: &mut Project, progress: impl FnMut(String) -> bool) -> Result<String> {
    rewrite(p, progress, "")
}

/// Only fall back during translation. A failed comparison or cancellation
/// must never publish a different implementation behind the user's back.
pub fn automatic(p: &mut Project, mut progress: impl FnMut(String) -> bool) -> Result<String> {
    ensure!(
        progress("Resolving hosted main and dependencies".into()),
        "Canceled"
    );
    match ssa::host::source(p) {
        Ok(code) => ssa::host::publish(p, code, progress),
        Err(e) => {
            let reason = format!("Hosted translation unavailable • {e:#}");
            ensure!(progress(reason.clone()), "Canceled");
            rewrite(p, progress, &format!("\n{reason}"))
        }
    }
}
fn rewrite(
    p: &mut Project,
    mut progress: impl FnMut(String) -> bool,
    reason: &str,
) -> Result<String> {
    ensure!(
        p.config.format == "Elf" && p.config.target == "Linux x86-64",
        "Requires Linux ELF"
    );
    let dir = tempfile::tempdir()?;
    let input = snapshot(p, dir.path())?;
    let root = p.config.entry;
    ensure!(progress("Optimizing ELF with LLVM BOLT".into()), "Canceled");
    let bolt = std::env::var_os("OMSKAP_BOLT").unwrap_or_else(|| "llvm-bolt-19".into());
    let profile = p.dir.join("profile.fdata");
    let mut cmd = Command::new("timeout");
    cmd.env_remove("OPENAI_API_KEY")
        .arg("120")
        .arg(bolt)
        .arg(&input)
        .args(["-o", "runner", "--allow-stripped", "--peepholes=all"])
        .current_dir(dir.path());
    let profiled = profile.is_file();
    if profiled {
        cmd.arg("--data")
            .arg(profile.canonicalize()?)
            .arg("--reorder-blocks=ext-tsp");
    } else {
        cmd.arg("--reorder-blocks=none");
    }
    let out = cmd.output()?;
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(
        out.status.success(),
        "LLVM BOLT failed: {}",
        log.chars().take(1024).collect::<String>()
    );
    let text = |path: &Path| -> Result<Vec<u8>> {
        let data = fs::read(path)?;
        let file = object::File::parse(&*data)?;
        Ok(file
            .section_by_name(".text")
            .context("No .text")?
            .data()?
            .to_vec())
    };
    ensure!(
        text(&input)? != text(&dir.path().join("runner"))?,
        "BOLT did not change .text"
    );
    let summary = log
        .lines()
        .filter(|line| {
            line.contains("functions were overwritten")
                || line.contains("instructions were shortened")
                || line.contains("BOLT-WARNING")
        })
        .take(8)
        .collect::<Vec<_>>()
        .join("\n");
    let name = if profiled { "bolt-pgo" } else { "bolt-native" };
    let (artifact, report) = match compare(p, dir.path(), &mut progress) {
        Ok(results) => (
            Some(name.into()),
            format!("{name} • {results}{summary}{reason}"),
        ),
        Err(e) => (None, format!("BOLT rejected • {e:#}{reason}")),
    };
    native::record_run(p, root, dir.path(), artifact, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires bubblewrap and LLVM BOLT"]
    fn rewritten_cat_matches_and_rejection_preserves_publication() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut p = Project::create(dir.path().join("project"), Path::new("/bin/cat"))?;
        let config = p.dir.join("cases.toml");
        fs::write(&config, include_str!("../../fixtures/workloads/cat.toml"))?;
        let report = optimize(&mut p, |_| true)?;
        assert!(report.contains("22 isolated cases passed"));
        let path = p.dir.join("bolt-native");
        let before = fs::read(&path)?;
        fs::write(config, "[[case]]\nname='invalid expectation'\nstatus=77\n")?;
        let err = optimize(&mut p, |_| true).unwrap_err();
        assert!(err.to_string().contains("invalid expectation"));
        assert_eq!(before, fs::read(path)?);
        Ok(())
    }
}
