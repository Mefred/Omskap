//! Linux application-level differential testing. Never run the original or
//! candidate outside a fresh namespace. Compiler processes are trusted tools.
use super::*;
use object::ObjectSection;
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    process::Command,
    time::Instant,
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Trial {
    name: String,
    args: Vec<String>,
    stdin: String,
    pipe: bool,
    stdin_file: Option<String>,
    env: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    symlinks: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    mtimes: BTreeMap<String, u64>,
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
    files: BTreeMap<String, FileState>,
}
#[derive(PartialEq, Debug)]
enum FileState {
    Regular(Vec<u8>),
    Symlink(PathBuf),
    Hardlink(String),
}
fn workload(p: &Project) -> Result<Vec<Trial>> {
    let path = p.dir.join("cases.toml");
    if path.try_exists()? {
        parse_cases(Some(&read_suite(&path)?))
    } else {
        parse_cases(None)
    }
}
fn read_suite(path: &Path) -> Result<String> {
    let info = fs::metadata(path)?;
    ensure!(
        info.is_file() && info.len() <= 8 * 1024 * 1024,
        "Expected a suite up to 8 MiB"
    );
    Ok(fs::read_to_string(path)?)
}
fn plain(name: &str) -> bool {
    !name.contains('/') && !matches!(name, "" | "." | "..") && !name.contains('\0')
}
fn parse_cases(input: Option<&str>) -> Result<Vec<Trial>> {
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
    if let Some(input) = input {
        let suite: Suite = toml::from_str(input)?;
        ensure!(suite.case.len() <= 128, "Too many additional cases");
        for t in &suite.case {
            ensure!(
                !t.name.trim().is_empty() && !t.name.contains(['\n', '\r']),
                "Invalid case name"
            );
            ensure!(
                t.files.keys().all(|name| plain(name)),
                "Expected plain filename"
            );
            ensure!(
                t.symlinks.iter().all(|(name, target)| plain(name)
                    && plain(target)
                    && !matches!(name.as_str(), "first" | "second" | "binary")
                    && !t.files.contains_key(name)),
                "Expected new symlink name and plain relative target"
            );
            ensure!(
                t.mtimes.iter().all(|(name, seconds)| {
                    *seconds <= i32::MAX as u64
                        && plain(name)
                        && (t.files.contains_key(name)
                            || matches!(name.as_str(), "binary" | "first" | "second"))
                }),
                "Expected regular input filename and mtime in 0..=2147483647"
            );
            if let Some(name) = &t.stdin_file {
                ensure!(
                    t.stdin.is_empty()
                        && plain(name)
                        && (t.files.contains_key(name)
                            || matches!(name.as_str(), "binary" | "first" | "second")),
                    "Invalid stdin_file"
                );
            }
            ensure!(
                t.env.keys().all(|name| !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')),
                "Invalid environment variable"
            );
            ensure!(
                !t.args
                    .iter()
                    .chain(t.env.values())
                    .any(|v| v.contains('\0')),
                "NUL in process parameter"
            );
        }
        cases.extend(suite.case);
    }
    Ok(cases)
}

/// Validate an external suite before atomically installing its original TOML.
pub fn cases(p: &mut Project, source: Option<&Path>) -> Result<String> {
    let cases = if let Some(path) = source {
        let text = read_suite(path)?;
        let cases = parse_cases(Some(&text))?;
        let dest = p.dir.join("cases.toml");
        p.commit_with(Some(&BTreeSet::new()), || atomic(&dest, text.as_bytes()))?;
        cases
    } else {
        workload(p)?
    };
    let mut out = format!("{} validation cases\n", cases.len());
    for trial in cases {
        out += &format!(
            "{} • {} • {} arguments\n",
            trial.name,
            if trial.pipe { "pipes" } else { "files" },
            trial.args.len()
        );
    }
    Ok(out)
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
    for (name, seconds) in &trial.mtimes {
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(*seconds);
        fs::File::open(work.join(name))?.set_modified(time)?;
    }
    // Only create links after every regular input file has been written.
    for (name, target) in &trial.symlinks {
        symlink(target, work.join(name))?;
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
    let files = observe_files(&work)?;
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

// Inodes differ between namespaces. Canonicalize each hard-link group
// by its lexicographically first name and never dereference symlinks.
fn observe_files(work: &Path) -> Result<BTreeMap<String, FileState>> {
    let mut files = BTreeMap::new();
    let mut inodes = BTreeMap::<_, String>::new();
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(work)? {
        ensure!(names.len() < 128, "Too many output files");
        names.insert(
            entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("Invalid filename"))?,
        );
    }
    let mut size = 0u64;
    for name in names {
        let path = work.join(&name);
        let info = fs::symlink_metadata(&path)?;
        let state = if info.is_symlink() {
            FileState::Symlink(fs::read_link(path)?)
        } else {
            ensure!(info.is_file(), "Unsupported output file type");
            match inodes.entry((info.dev(), info.ino())) {
                std::collections::btree_map::Entry::Occupied(e) => {
                    FileState::Hardlink(e.get().clone())
                }
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(name.clone());
                    size = size.saturating_add(info.len());
                    ensure!(size <= 16 * 1024 * 1024, "Too much file output");
                    FileState::Regular(fs::read(path)?)
                }
            }
        };
        files.insert(name, state);
    }
    Ok(files)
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
    compare_trials(&workload(p)?, dir, 1, update)
}
fn compare_trials(
    cases: &[Trial],
    dir: &Path,
    rounds: usize,
    update: &mut dyn FnMut(String) -> bool,
) -> Result<String> {
    let mut report = String::new();
    let mut success = false;
    let mut timings = [vec![], vec![]];
    let paths = [dir.join("original"), dir.join("runner")];
    for (i, trial) in cases.iter().enumerate() {
        let mut pair = [Vec::new(), Vec::new()];
        for round in 0..rounds {
            ensure!(
                update(format!(
                    "Case {}/{} • {} • {}/{}",
                    i + 1,
                    cases.len(),
                    trial.name,
                    round + 1,
                    rounds
                )),
                "Canceled"
            );
            let mut results = [None, None];
            let first = (i + round) % 2;
            for index in [first, 1 - first] {
                let (result, time) =
                    isolated(&paths[index], trial).with_context(|| trial.name.clone())?;
                pair[index].push(time);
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
            if round + 1 == rounds {
                report += &format!(
                    "{} • exit {} • {} out / {} err bytes",
                    trial.name,
                    a.status,
                    a.stdout.len(),
                    a.stderr.len()
                );
            }
        }
        let [a, b] = pair.map(median);
        timings[0].push(a);
        timings[1].push(b);
        if rounds > 1 {
            report += &format!(" • {a} → {b} µs");
        }
        report.push('\n');
    }
    ensure!(success, "No successful original executions");
    let [old, new] = timings.map(median);
    Ok(format!(
        "{} isolated cases passed • median wall µs incl. sandbox {old} → {new}\n{report}",
        cases.len()
    ))
}

fn median(mut values: Vec<u128>) -> u128 {
    values.sort_unstable();
    let mid = values.len() / 2;
    (values[mid] + values[(values.len() - 1) / 2]) / 2
}

/// Recheck the last published application for this profile without rebuilding.
pub fn benchmark(
    p: &mut Project,
    rounds: usize,
    mut update: impl FnMut(String) -> bool,
) -> Result<String> {
    ensure!((1..=15).contains(&rounds), "Choose 1 to 15 repetitions");
    let (name, digest) = p
        .data
        .runs
        .iter()
        .rev()
        .filter(|run| {
            run.address == p.config.entry
                && run.cpu == p.config.cpu
                && run.target == p.config.target
                && run.optimized == p.config.optimize
        })
        .find_map(|r| Some((r.artifact.clone()?, r.artifact_hash.clone()?)))
        .context("Build a hosted or BOLT application with this profile first")?;
    ensure!(
        plain(&name) && (name.starts_with("hosted-") || name == "bolt-native"),
        "Invalid application name"
    );
    let bytes = fs::read(p.dir.join(&name))?;
    ensure!(
        hash(&bytes) == digest,
        "Published application changed. Rebuild before benchmarking"
    );
    let temp = tempfile::tempdir()?;
    snapshot(p, temp.path())?;
    let path = temp.path().join("runner");
    fs::write(&path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    let trials = workload(p)?;
    let suite = hash(&serde_json::to_vec(&trials)?);
    let result = compare_trials(&trials, temp.path(), rounds, &mut update);
    let details = match &result {
        Ok(out) => out.clone(),
        Err(err) => format!("Comparison failed • {err:#}"),
    };
    let report = format!(
        "{name} • {rounds} runs per case • {details}\nArtifact SHA-256 {digest}\nSuite SHA-256 {suite}"
    );
    p.data.runs.push(native::Run {
        address: p.config.entry,
        cpu: p.config.cpu.clone(),
        target: p.config.target.clone(),
        optimized: p.config.optimize,
        artifact: None,
        artifact_hash: None,
        report_index: p.data.reports.len(),
    });
    p.data.reports.push(report.clone());
    if let Err(err) = p.save_history() {
        p.data.runs.pop();
        p.data.reports.pop();
        return Err(err);
    }
    if result.is_err() {
        return Err(native::Rejected(report).into());
    }
    Ok(report)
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
        progress("Resolving ELF startup and dependencies".into()),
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
    fn compare_link_identity_without_following_targets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, b"same")?;
        fs::write(&b, b"same")?;
        let regular = observe_files(dir.path())?;
        fs::remove_file(&a)?;
        fs::hard_link(&b, &a)?;
        let linked = observe_files(dir.path())?;
        assert_ne!(regular, linked);
        assert_eq!(linked["b"], FileState::Hardlink("a".into()));
        fs::remove_file(&a)?;
        symlink("b", &a)?;
        let symbolic = observe_files(dir.path())?;
        assert_ne!(regular, symbolic);
        assert_ne!(linked, symbolic);
        fs::remove_file(&a)?;
        symlink("../missing", &a)?;
        assert_eq!(
            observe_files(dir.path())?["a"],
            FileState::Symlink("../missing".into())
        );
        Ok(())
    }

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
