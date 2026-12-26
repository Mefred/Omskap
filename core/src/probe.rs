//! Deterministic machine-state probes against a user-provided ELF image.
use super::*;
use rusqlite::{Connection, params};
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub const DATA: u64 = 0x10000000;
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Case {
    pub args: [u64; 6],
    pub words: Vec<u32>,
}
impl Default for Case {
    fn default() -> Self {
        Self {
            args: [0; 6],
            words: vec![0; 64],
        }
    }
}
impl Case {
    pub fn parse(text: &str) -> Result<Self> {
        let mut c = Self::default();
        let (args, words) = text.split_once(':').unwrap_or((text, ""));
        let parse = |v: &str| -> Result<u64> {
            Ok(if let Some(hex) = v.strip_prefix("0x") {
                u64::from_str_radix(hex, 16)?
            } else {
                v.parse()?
            })
        };
        for (i, v) in args.split_whitespace().enumerate() {
            *c.args.get_mut(i).context("At most six arguments")? =
                if v == "@" { DATA } else { parse(v)? };
        }
        for (i, v) in words.split_whitespace().enumerate() {
            *c.words.get_mut(i).context("At most 64 words")? = parse(v)?.try_into()?;
        }
        Ok(c)
    }
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Outcome {
    pub result: u64,
    pub words: Vec<u32>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Trace {
    pub path: Vec<u64>,
    pub results: Vec<Outcome>,
}
pub fn run(p: &Project, entry: u64, cases: &[Case], trace: bool) -> Result<Trace> {
    execute(p, entry, cases, trace, false)
}
pub(crate) fn process_exit(p: &Project) -> Result<u8> {
    let result = execute(p, p.config.entry, &[Case::default()], false, true)?;
    Ok(result.results[0].result.try_into()?)
}
fn execute(p: &Project, entry: u64, cases: &[Case], trace: bool, process: bool) -> Result<Trace> {
    ensure!(
        p.config.format == "Elf" && p.data.functions.contains_key(&entry),
        "Expected discovered ELF function"
    );
    ensure!(
        !cases.is_empty() && cases.len() <= 256 && (!trace || cases.len() == 1),
        "Invalid probe batch"
    );
    let temp = tempfile::tempdir()?;
    fs::write(temp.path().join("input.bin"), p.input()?)?;
    let py = std::env::var_os("OMSKAP_PYTHON").unwrap_or_else(|| "python3".into());
    let mut child = Command::new("timeout")
        .arg("45")
        .arg(py)
        .args(["-I", "-c", include_str!("oracle.py")])
        .env_remove("OPENAI_API_KEY")
        .current_dir(temp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let data = serde_json::to_vec(
        &serde_json::json!({"entry":entry,"trace":trace,"cases":cases,"process":process}),
    )?;
    let sent = child.stdin.take().unwrap().write_all(&data);
    let out = child.wait_with_output()?;
    let err = String::from_utf8_lossy(&out.stderr);
    ensure!(
        out.status.success(),
        "Unicorn probe failed: {}",
        err.lines().last().unwrap_or("timeout")
    );
    sent?;
    let result: Trace = serde_json::from_slice(&out.stdout)?;
    ensure!(result.results.len() == cases.len(), "Missing oracle cases");
    Ok(result)
}

pub fn trace(p: &Project, entry: u64, case: &Case) -> Result<String> {
    let result = run(p, entry, std::slice::from_ref(case), true)?;
    save_trace(p, entry, case, &result)
}
fn save_trace(p: &Project, entry: u64, case: &Case, result: &Trace) -> Result<String> {
    let mut visits = BTreeMap::new();
    for ip in &result.path {
        *visits.entry(*ip).or_insert(0usize) += 1;
    }
    let mut edges = BTreeSet::new();
    let mut jumps = BTreeSet::new();
    let bytes = p.input()?;
    let file = object::File::parse(&*bytes)?;
    let mut sites = BTreeMap::new();
    for section in file
        .sections()
        .filter(|s| s.kind() == object::SectionKind::Text)
    {
        let data = section.data()?;
        let base = section.address();
        for &ip in visits
            .keys()
            .filter(|&&ip| ip >= base && ip - base < data.len() as u64)
        {
            sites.insert(
                ip,
                Decoder::with_ip(64, &data[(ip - base) as usize..], ip, 0)
                    .decode()
                    .flow_control(),
            );
        }
    }
    for pair in result.path.windows(2) {
        match sites.get(&pair[0]) {
            Some(Flow::Call | Flow::IndirectCall) => {
                edges.insert((pair[0], pair[1]));
            }
            Some(Flow::IndirectBranch) => {
                jumps.insert((pair[0], pair[1]));
            }
            _ => (),
        }
    }
    let output = &result.results[0];
    let mut report = format!(
        "{} instructions • {} addresses • RAX = {}\n",
        result.path.len(),
        visits.len(),
        output.result
    );
    for (site, target) in &edges {
        report += &format!("call {site:x} → {target:x}\n");
    }
    for (site, target) in &jumps {
        report += &format!("jump {site:x} → {target:x}\n");
    }
    for (j, (from, to)) in case.words.iter().zip(&output.words).enumerate() {
        if from != to {
            report += &format!("word[{j}] {from} → {to}\n");
        }
    }
    for (ip, n) in visits {
        report += &format!("{ip:08x}  × {n}\n");
    }
    let mut db = Connection::open(p.dir.join("analysis.sqlite3"))?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS traces(id INTEGER PRIMARY KEY,entry INTEGER,probe BLOB,observation BLOB);
    CREATE TABLE IF NOT EXISTS observed_jumps(site INTEGER,target INTEGER,PRIMARY KEY(site,target)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS observed_calls(site INTEGER,target INTEGER,PRIMARY KEY(site,target)) WITHOUT ROWID;")?;
    tx.execute(
        "INSERT INTO traces(entry,probe,observation) VALUES(?,?,?)",
        params![
            entry as i64,
            serde_json::to_vec(case)?,
            serde_json::to_vec(&result)?
        ],
    )?;
    for (site, target) in edges {
        tx.execute(
            "INSERT OR IGNORE INTO observed_calls VALUES(?,?)",
            params![site as i64, target as i64],
        )?;
    }
    for (site, target) in jumps {
        tx.execute(
            "INSERT OR IGNORE INTO observed_jumps VALUES(?,?)",
            params![site as i64, target as i64],
        )?;
    }
    tx.commit()?;
    Ok(report)
}

pub(crate) fn observed(p: &Project) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    observed_edges(p, "observed_calls")
}
pub(crate) fn observed_jumps(p: &Project) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    observed_edges(p, "observed_jumps")
}
fn observed_edges(p: &Project, table: &str) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    let db = Connection::open(p.dir.join("analysis.sqlite3"))?;
    let mut result = BTreeMap::<u64, BTreeSet<u64>>::new();
    if db.table_exists(None, table)? {
        let mut stmt = db.prepare(&format!("SELECT site,target FROM {table}"))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            result
                .entry(row.get::<_, i64>(0)? as u64)
                .or_default()
                .insert(row.get::<_, i64>(1)? as u64);
        }
    }
    Ok(result)
}

/// The seed defines the calling convention. Keep buffer pointers and length
/// arguments fixed. Saturation concerns only the observed edge set.
pub fn explore(
    p: &mut Project,
    entry: u64,
    seed: &Case,
    mut progress: impl FnMut(String) -> bool,
) -> Result<String> {
    let patience = p.config.saturation;
    ensure!((1..=64).contains(&patience), "Expected saturation in 1..64");
    let mut edges = BTreeSet::new();
    let mut quiet = 0;
    let mut attempts = 0;
    let mut rejected = 0;
    let mut why = "budget";
    let mut first_error = None;
    let before = p.data.functions.len();
    let mut state = 0x913fe257u32;
    for round in 0..128 {
        if !progress(format!(
            "Probe {} • {} edges • quiet {quiet}/{patience}",
            round + 1,
            edges.len()
        )) {
            why = "canceled";
            break;
        }
        let mut case = seed.clone();
        if round != 0 {
            if case.args.contains(&DATA) {
                for word in &mut case.words {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    *word = match round {
                        1 => 0,
                        2 => u32::MAX,
                        _ => state,
                    };
                }
            } else {
                case.args[0] = match round {
                    1 => 0,
                    2 => 1,
                    3 => u64::MAX,
                    4 => 1 << 63,
                    _ => round - 3,
                };
                if round > 18 {
                    case.args[1] = round / 2;
                }
            }
        }
        attempts += 1;
        let result = match run(p, entry, std::slice::from_ref(&case), true) {
            Ok(trace) => trace,
            Err(e) => {
                first_error.get_or_insert(e);
                rejected += 1;
                if rejected >= 4 {
                    why = "probe errors";
                    break;
                }
                continue;
            }
        };
        let old = edges.len();
        edges.extend(result.path.windows(2).map(|v| (v[0], v[1])));
        if old != edges.len() || round == 0 {
            save_trace(p, entry, &case, &result)?;
            p.discover(|_, _| true)?;
            quiet = 0;
        } else {
            quiet += 1;
            if quiet >= patience {
                why = "saturation";
                break;
            }
        }
    }
    let error = first_error
        .map(|e| format!("\nFirst probe error: {e:#}"))
        .unwrap_or_default();
    Ok(format!(
        "Hybrid • {why} • {attempts} probes • {rejected} failed\n{} observed edges • {} new functions{error}",
        edges.len(),
        p.data.functions.len().saturating_sub(before)
    ))
}
