//! One SQLite row per decoded function. Incremental scans commit only touched
//! rows. Generation checks protect an open workbench from stale CLI writes.
use super::*;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const DB: &str = "analysis.sqlite3";

impl Project {
    fn verified_config(dir: &Path) -> Result<Config> {
        let config: Config = toml::from_str(&fs::read_to_string(dir.join("project.toml"))?)?;
        let mut digest = Sha256::new();
        std::io::copy(&mut fs::File::open(dir.join("input.bin"))?, &mut digest)?;
        ensure!(
            format!("{:x}", digest.finalize()) == config.sha256,
            "Input hash mismatch"
        );
        Ok(config)
    }

    /// Read one indexed body without loading the call graph or project history.
    pub fn inspect_function(dir: &Path, address: u64) -> Result<(Config, Function)> {
        if !dir.join(DB).try_exists()? {
            let mut p = Self::open(dir.to_owned())?;
            return Ok((
                p.config,
                p.data
                    .functions
                    .remove(&address)
                    .context("Unknown function")?,
            ));
        }
        let config = Self::verified_config(dir)?;
        let db =
            Connection::open_with_flags(dir.join(DB), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let body: Vec<u8> = db
            .query_row(
                "SELECT body FROM functions JOIN state ON state.id=1
             WHERE version=1 AND digest=?1 AND address=?2",
                params![config.sha256, address as i64],
                |r| r.get(0),
            )
            .optional()?
            .context("Unknown function or mismatched analysis database")?;
        let f: Function = serde_json::from_slice(&body)?;
        ensure!(f.address == address, "Inconsistent function key");
        Ok((config, f))
    }

    /// Stream a consistent SQLite snapshot. Only a batch of encoded
    /// functions and one decoded body per running worker are resident.
    pub fn coverage(dir: &Path) -> Result<ssa::Coverage> {
        use rayon::prelude::*;
        if !dir.join(DB).try_exists()? {
            return Ok(ssa::Coverage::scan(&Self::open(dir.to_owned())?, |_, _| {
                true
            }));
        }
        let config = Self::verified_config(dir)?;
        let mut db =
            Connection::open_with_flags(dir.join(DB), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let tx = db.transaction()?;
        let digest: String = tx.query_row(
            "SELECT digest FROM state WHERE id=1 AND version=1",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            config.sha256 == digest,
            "Database belongs to another executable"
        );
        let mut stmt = tx.prepare("SELECT address,body FROM functions ORDER BY address")?;
        let mut rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut report = ssa::Coverage::default();
        loop {
            let batch = rows
                .by_ref()
                .take(64)
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if batch.is_empty() {
                break;
            }
            let summaries = batch
                .into_par_iter()
                .map(|(address, body)| -> Result<_> {
                    let f: Function = serde_json::from_slice(&body)?;
                    ensure!(address == f.address, "Inconsistent function key");
                    Ok(ssa::Coverage::measure(&f))
                })
                .collect::<Vec<_>>();
            for summary in summaries {
                report.merge(summary?);
            }
        }
        Ok(report)
    }

    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub(crate) fn restore(dir: PathBuf) -> Result<Self> {
        let config = Self::verified_config(&dir)?;
        let mut p = Self {
            dir,
            config,
            revision: 0,
            data: Analysis::default(),
        };
        let path = p.dir.join(DB);
        if path.exists() {
            let mut db = Connection::open(path)?;
            let tx = db.transaction()?;
            let (rev, digest, payload): (i64, String, Vec<u8>) = tx.query_row(
                "SELECT revision,digest,history FROM state WHERE id=1 AND version=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            ensure!(
                digest == p.config.sha256,
                "Database belongs to another executable"
            );
            p.revision = rev;
            (p.data.reports, p.data.runs, p.data.drafts) = serde_json::from_slice(&payload)?;
            let mut stmt = tx.prepare("SELECT address,body FROM functions")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let f: Function = serde_json::from_slice(row.get_ref(1)?.as_blob()?)?;
                ensure!(
                    f.address == row.get::<_, i64>(0)? as u64,
                    "Inconsistent function key"
                );
                p.data.functions.insert(f.address, f);
            }
        } else {
            // Keep the legacy snapshot untouched until migration commits.
            p.data = serde_json::from_slice(&fs::read(p.dir.join("analysis.json"))?)?;
            p.save()?;
        }
        Ok(p)
    }
    pub(crate) fn checkpoint(&mut self, dirty: Option<&BTreeSet<u64>>) -> Result<()> {
        self.commit_with(dirty, || Ok(()))
    }

    pub(crate) fn commit_with(
        &mut self,
        dirty: Option<&BTreeSet<u64>>,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let dest = self.dir.join(DB);
        let temp = if self.revision == 0 {
            Some(tempfile::NamedTempFile::new_in(&self.dir)?)
        } else {
            None
        };
        let mut db = Connection::open(temp.as_ref().map_or(dest.as_path(), |t| t.path()))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if temp.is_some() {
            tx.execute_batch("CREATE TABLE state(id INTEGER PRIMARY KEY,version INTEGER,revision INTEGER,digest TEXT,history BLOB);
            CREATE TABLE functions(address INTEGER PRIMARY KEY,name TEXT,size INTEGER,partial INTEGER,body BLOB);
            CREATE INDEX by_name ON functions(name);
            CREATE TABLE calls(caller INTEGER,callee INTEGER,PRIMARY KEY(caller,callee)) WITHOUT ROWID;
            CREATE INDEX by_callee ON calls(callee);")?;
        }
        let current: Option<i64> = tx
            .query_row("SELECT revision FROM state WHERE id=1", [], |r| r.get(0))
            .optional()?;
        ensure!(
            current.unwrap_or(0) == self.revision,
            "Project changed on disk. Reopen before saving"
        );
        let next = self.revision + 1;
        let history =
            serde_json::to_vec(&(&self.data.reports, &self.data.runs, &self.data.drafts))?;
        tx.execute(
            "INSERT OR REPLACE INTO state VALUES(1,1,?1,?2,?3)",
            params![next, self.config.sha256, history],
        )?;
        if dirty.is_none() {
            let mut ids = tx.prepare("SELECT address FROM functions")?;
            for id in ids
                .query_map([], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            {
                if !self.data.functions.contains_key(&(id as u64)) {
                    tx.execute("DELETE FROM calls WHERE caller=?1", [id])?;
                    tx.execute("DELETE FROM functions WHERE address=?1", [id])?;
                }
            }
        }
        {
            let mut put=tx.prepare("INSERT INTO functions VALUES(?1,?2,?3,?4,?5) ON CONFLICT(address) DO UPDATE SET name=excluded.name,size=excluded.size,partial=excluded.partial,body=excluded.body WHERE functions.body<>excluded.body")?;
            let mut clear = tx.prepare("DELETE FROM calls WHERE caller=?1")?;
            let mut edge = tx.prepare("INSERT INTO calls VALUES(?1,?2)")?;
            let mut save = |f: &Function| -> Result<()> {
                let id = f.address as i64;
                if put.execute(params![
                    id,
                    f.name,
                    f.size(),
                    f.incomplete,
                    serde_json::to_vec(f)?
                ])? != 0
                {
                    clear.execute([id])?;
                    for &callee in &f.calls {
                        edge.execute([id, callee as i64])?;
                    }
                }
                Ok(())
            };
            if let Some(keys) = dirty {
                for key in keys {
                    save(&self.data.functions[key])?;
                }
            } else {
                for f in self.data.functions.values() {
                    save(f)?;
                }
            }
        }
        // SQLite's immediate transaction excludes stale publishers. An
        // interrupted rename/commit still needs filesystem-level recovery.
        publish()?;
        tx.commit()?;
        drop(db);
        if let Some(temp) = temp {
            temp.persist_noclobber(dest)?;
        }
        self.revision = next;
        let path = self.dir.join("project.toml");
        let config = toml::to_string_pretty(&self.config)?;
        if fs::read_to_string(&path).ok().as_ref() != Some(&config) {
            atomic(&path, config.as_bytes())?;
        }
        Ok(())
    }
    pub fn save(&mut self) -> Result<()> {
        self.checkpoint(None)
    }
    pub fn save_history(&mut self) -> Result<()> {
        self.checkpoint(Some(&BTreeSet::new()))
    }
}
