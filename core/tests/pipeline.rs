use anyhow::Result;
use omskap_core::{Project, ai, native};
use serde_json::{Value, json};
use std::{fs, process::Command};
fn fixture(pe: bool) -> (tempfile::TempDir, Project) {
    build_fixture(pe, "tiny.S")
}
fn build_fixture(pe: bool, name: &str) -> (tempfile::TempDir, Project) {
    let dir = tempfile::tempdir().unwrap();
    let source = format!("{}/../fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let compile = |name: &str, args: &[&str]| {
        assert!(
            Command::new(name)
                .current_dir(dir.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    compile(
        "cc",
        &[
            "-c",
            if pe { "-DPE" } else { "-UPE" },
            &source,
            "-o",
            "input.o",
        ],
    );
    compile(
        "ld",
        &[
            if pe { "-mi386pep" } else { "-melf_x86_64" },
            "-s",
            "-e",
            "_start",
            "input.o",
            "-o",
            "input",
        ],
    );
    let p = Project::create(dir.path().join("project"), &dir.path().join("input")).unwrap();
    (dir, p)
}
#[test]
fn resume_branch_and_validate() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|n, _| n < 1)?;
    assert_eq!(p.data.functions.len(), 1);
    let mut p = Project::open(p.dir)?;
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    let mid = *p.data.functions[&entry].calls.first().unwrap();
    let leaf = *p.data.functions[&mid].calls.first().unwrap();
    assert_eq!(p.data.functions.len(), 3);
    assert_eq!(p.data.functions[&mid].code[1].successors.len(), 2);
    assert!(native::validate(&mut p, entry).is_err());
    assert!(native::validate(&mut p, leaf)?.contains("passed"));
    let mut p = Project::open(p.dir)?;
    assert_eq!(p.data.reports.len(), 1);
    p.data.functions.get_mut(&leaf).unwrap().code[1].bytes[2] = 4;
    assert!(native::validate(&mut p, leaf).is_err());
    fs::write(p.dir.join("input.bin"), "changed")?;
    assert!(Project::open(p.dir).is_err());
    Ok(())
}
#[test]
fn pe_read_only() -> Result<()> {
    let (_dir, mut p) = fixture(true);
    p.discover(|_, _| true)?;
    assert_eq!(p.config.format, "Pe");
    assert_eq!(p.data.functions.len(), 3);
    let leaf = *p.data.functions.keys().last().unwrap();
    assert!(native::validate(&mut p, leaf).is_err());
    Ok(())
}
struct Offline;
impl ai::Provider for Offline {
    fn generate(&self, req: &Value, _: &mut dyn FnMut(usize) -> bool) -> Result<(String, Value)> {
        let input: Value = serde_json::from_str(req["input"].as_str().unwrap())?;
        assert_eq!(input["neighbors"].as_array().unwrap().len(), 1);
        assert_eq!(input["instructions"][0]["asm"], "mov eax,edi");
        assert!(input.get("original").is_none());
        Ok((
            json!({"summary":"test","source":"draft"}).to_string(),
            json!({"total_tokens":10}),
        ))
    }
}
#[test]
fn draft_cache_survives_reopen() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let addr = *p.data.functions.keys().last().unwrap();
    ai::reconstruct(&mut p, addr, &Offline, &mut |_| true)?;
    let mut p = Project::open(p.dir)?;
    ai::reconstruct(&mut p, addr, &Offline, &mut |_| true)?;
    assert_eq!(p.data.drafts.len(), 1);
    Ok(())
}

#[test]
fn spending_guard_precedes_request() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let addr = *p.data.functions.keys().last().unwrap();
    p.config.pricing = Some(ai::Pricing {
        model: p.config.model.clone(),
        input_per_million: 1.,
        output_per_million: 1.,
        budget_usd: 0.,
    });
    let err = ai::reconstruct(&mut p, addr, &Offline, &mut |_| true).unwrap_err();
    assert!(err.to_string().contains("budget"));
    assert!(p.data.drafts.is_empty());
    Ok(())
}

#[test]
fn branch_blocks_are_independent_of_discovery_order() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let mid = *p.data.functions[&p.config.entry].calls.first().unwrap();
    let f = p.data.functions.get_mut(&mid).unwrap();
    let graph = f.dot();
    f.code.reverse();
    assert_eq!(graph, f.dot());
    let blocks = f.blocks();
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].edges, &[blocks[2].start, blocks[1].start]);
    assert!(blocks.iter().all(|b| b.instructions.len() == 2));
    assert!(graph.contains("fallthrough"));
    assert!(graph.contains("taken"));
    Ok(())
}

#[test]
fn unwind_reaches_uncalled_stripped_functions() -> Result<()> {
    for pe in [false, true] {
        let (_dir, mut p) = build_fixture(pe, "unwind.S");
        p.discover(|_, _| true)?;
        let mut p = Project::open(p.dir)?;
        p.discover(|_, _| true)?;
        assert_eq!(p.data.functions.len(), 2);
        let entry = p.config.entry;
        assert!(p.data.functions[&entry].calls.is_empty());
        let hidden = &p.data.functions[&(entry + 1)];
        assert_eq!(hidden.evidence, if pe { "PE unwind" } else { "ELF unwind" });
        assert_eq!(hidden.size(), 6);
        assert!(native::lift(hidden)?.contains("5u"));
    }
    Ok(())
}

#[test]
fn corroborating_sources_survive_rescan_and_legacy_snapshots() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "unwind.S");
    let entry = p.config.entry;
    p.discover(|_, _| true)?;
    assert_eq!(p.data.functions[&entry].provenance(), "entry + ELF unwind");
    let mut reopened = Project::open(p.dir)?;
    assert_eq!(reopened.data.functions[&entry].sources().count(), 2);
    // Earlier snapshots contain only the first source.
    reopened
        .data
        .functions
        .get_mut(&entry)
        .unwrap()
        .additional_evidence
        .clear();
    reopened.save()?;
    let mut restored = Project::open(reopened.dir)?;
    assert_eq!(restored.data.functions[&entry].provenance(), "entry");
    for _ in 0..2 {
        restored.discover(|_, _| true)?;
    }
    assert_eq!(
        restored.data.functions[&entry].provenance(),
        "entry + ELF unwind"
    );
    Ok(())
}

#[test]
fn optimized_c_leaf_round_trips() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("score");
    let status = Command::new("cc")
        .args([
            "-O2",
            "-nostdlib",
            "-static",
            "-s",
            "-fcf-protection=none",
            "-Wl,-e,score",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/score.c"),
            "-o",
        ])
        .arg(&input)
        .status()?;
    assert!(status.success());
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    assert!(native::validate(&mut p, entry)?.contains("passed"));
    Ok(())
}

#[test]
fn lea_requires_the_supported_registers_and_contiguous_bytes() -> Result<()> {
    use omskap_core::leaf::{Leaf, Step};
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let mut f = p.data.functions.last_key_value().unwrap().1.clone();
    f.code.truncate(2);
    f.code[0].bytes = vec![0x8d, 0x44, 0xbf, 0xff];
    f.code[1].ip = f.address + 4;
    f.code[1].bytes = vec![0xc3];
    assert_eq!(
        Leaf::decode(&f)?.0,
        [Step::Multiply(5), Step::Add(u32::MAX)]
    );
    f.code[1].ip += 1;
    assert!(Leaf::decode(&f).is_err());
    f.code[1].ip -= 1;
    f.code[0].bytes[2] = 0xbe;
    assert!(Leaf::decode(&f).is_err());
    Ok(())
}

#[test]
fn optimization_switch_controls_the_validated_leaf() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "fold.S");
    let entry = p.config.entry;
    p.config.optimize = false;
    p.discover(|_, _| true)?;
    assert!(native::validate(&mut p, entry)?.contains("7 → 7 steps"));
    p.config.optimize = true;
    assert!(native::validate(&mut p, entry)?.contains("7 → 4 steps"));
    assert_eq!(Project::open(p.dir)?.data.reports.len(), 2);
    Ok(())
}

#[test]
fn standalone_elf_has_no_interpreter_and_runs_without_project() -> Result<()> {
    use object::{Object, ObjectSegment};
    let (dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let addr = *p.data.functions.keys().last().unwrap();
    let report = native::export(&mut p, addr)?;
    let file = p.dir.join(report.split_whitespace().next().unwrap());
    let bytes = fs::read(&file)?;
    let elf = object::File::parse(&*bytes)?;
    assert!(elf.section_by_name(".interp").is_none());
    assert!(elf.section_by_name(".dynamic").is_none());
    assert!(elf.segments().any(|segment| segment.size() > 0));
    let standalone = dir.path().join("detached");
    fs::rename(&file, &standalone)?;
    drop(p);
    for x in [0u32, 1, 9, 1 << 31, u32::MAX] {
        let output = Command::new(&standalone)
            .env_clear()
            .arg(x.to_string())
            .output()?;
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout)?.trim(),
            x.wrapping_mul(3).wrapping_add(7).to_string()
        );
    }
    for input in ["", "-1", "1.5", "4294967296", "7x"] {
        assert_eq!(
            Command::new(&standalone).arg(input).output()?.status.code(),
            Some(2)
        );
    }
    Ok(())
}

#[test]
fn build_history_is_scoped_to_leaf_and_profile() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let leaves: Vec<_> = p
        .data
        .functions
        .values()
        .filter(|f| native::eligible(&p.config, f))
        .map(|f| f.address)
        .collect();
    assert_eq!(leaves.len(), 1);
    let addr = leaves[0];
    let report = native::validate(&mut p, addr)?;
    let mut p = Project::open(p.dir)?;
    assert_eq!(native::last_report(&p, addr), Some(report.as_str()));
    assert!(native::last_report(&p, p.config.entry).is_none());
    p.config.optimize = false;
    assert!(native::last_report(&p, addr).is_none());
    p.config.optimize = true;
    p.config.cpu = "Generic x86-64".into();
    assert!(native::last_report(&p, addr).is_none());
    assert!(
        p.dir
            .join(p.data.runs[0].artifact.as_ref().unwrap())
            .exists()
    );
    Ok(())
}

#[test]
fn lift_guarded_call_and_reject_broken_closures() -> Result<()> {
    use omskap_core::program::Program;
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let root = *p.data.functions[&p.config.entry].calls.first().unwrap();
    let helper = *p.data.functions[&root].calls.first().unwrap();
    let program = Program::decode(&p, root)?;
    assert_eq!(program.count(), 2);
    assert!(program.body(false).contains("if (x == 0u)"));
    assert!(
        program
            .source(false)
            .contains(&format!("return fn_{helper:x}(x);"))
    );
    let mut broken = p.clone();
    broken.data.functions.remove(&helper);
    assert!(Program::decode(&broken, root).is_err());
    let f = broken.data.functions.get_mut(&root).unwrap();
    let call = f.code.iter_mut().find(|i| i.bytes[0] == 0xe8).unwrap();
    let rel = (root as i64 - call.ip as i64 - 5) as i32;
    call.bytes[1..].copy_from_slice(&rel.to_le_bytes());
    f.calls = std::collections::BTreeSet::from([root]);
    assert!(
        Program::decode(&broken, root)
            .err()
            .unwrap()
            .to_string()
            .contains("Recursive")
    );
    p.data.functions.get_mut(&root).unwrap().calls.clear();
    assert!(Program::decode(&p, root).is_err());
    Ok(())
}

#[test]
fn export_forward_and_backward_call_graphs() -> Result<()> {
    for (name, count, zero, mul, add) in [("tiny.S", 2, 0, 3, 7), ("backward.S", 3, 77, 1, 5)] {
        let (_dir, mut p) = build_fixture(false, name);
        p.discover(|_, _| true)?;
        let entry = p.config.entry;
        let root = if count == 2 {
            *p.data.functions[&entry].calls.first().unwrap()
        } else {
            entry
        };
        let report = native::export(&mut p, root)?;
        assert!(report.contains(&format!("{count} functions")));
        let path = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        for x in [0u32, 1, 9, u32::MAX] {
            let out = Command::new(&path).arg(x.to_string()).output()?;
            assert!(out.status.success());
            let expected = if x == 0 {
                zero
            } else {
                x.wrapping_mul(mul).wrapping_add(add)
            };
            assert_eq!(String::from_utf8(out.stdout)?.trim(), expected.to_string());
        }
        let helper = if count == 2 {
            *p.data.functions.keys().last().unwrap()
        } else {
            *p.data.functions.keys().next().unwrap()
        };
        p.data.functions.get_mut(&helper).unwrap().code[1].bytes[2] ^= 1;
        let before = fs::read(&path)?;
        assert!(
            native::export(&mut p, root)
                .unwrap_err()
                .to_string()
                .contains("IR differs")
        );
        assert_eq!(fs::read(&path)?, before);
    }
    Ok(())
}

#[test]
fn rebuild_stripped_process_matches_trusted_fixture() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    let expected = Command::new(&p.config.original).output()?;
    assert_eq!(expected.status.code(), Some(34));
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    for optimize in [false, true] {
        p.config.optimize = optimize;
        let report = native::rebuild(&mut p)?;
        assert!(report.contains("exit 34"));
        let path = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        let actual = Command::new(path).env_clear().output()?;
        assert_eq!(actual.status, expected.status);
        assert_eq!(actual.stdout, expected.stdout);
        assert_eq!(actual.stderr, expected.stderr);
        assert_eq!(native::last_report(&p, entry), Some(report.as_str()));
    }
    Ok(())
}

#[test]
fn rebuild_refuses_unknown_startup_or_missing_helper() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    p.data.functions.pop_last();
    assert!(native::rebuild(&mut p).is_err());
    assert!(p.data.runs.is_empty());
    let (_dir, mut p) = build_fixture(false, "fold.S");
    p.discover(|_, _| true)?;
    assert!(
        native::rebuild(&mut p)
            .unwrap_err()
            .to_string()
            .contains("Unsupported startup")
    );
    assert!(p.data.runs.is_empty());
    Ok(())
}

fn compiler_fixture(name: &str) -> Result<(tempfile::TempDir, Project)> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("scalars");
    let status = Command::new("gcc")
        .args([
            "-O2",
            "-nostdlib",
            "-static",
            "-s",
            "-fcf-protection=none",
            &format!("-Wl,-e,{name}"),
            concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/scalars.c"),
            "-o",
        ])
        .arg(&input)
        .status()?;
    assert!(status.success());
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    Ok((dir, p))
}

#[test]
fn compiler_register_paths_match_original_and_known_outputs() -> Result<()> {
    for (name, x, expected) in [
        ("clamp", 4000u32, 1000u32),
        ("blend", 129, ((129 << 6) ^ (129 >> 7)) + 129 * 31),
        ("magnitude", u32::MAX, 1),
        ("select_score", 123456789, 31),
    ] {
        let (_dir, mut p) = compiler_fixture(name)?;
        let entry = p.config.entry;
        let program = native::preflight(&p, entry)?;
        if name == "select_score" {
            assert!(
                [x - 1, x, x + 1]
                    .iter()
                    .all(|n| program.boundary_inputs().contains(n))
            );
        }
        native::export(&mut p, entry)?;
        let path = p.dir.join(p.data.runs[0].artifact.as_ref().unwrap());
        let out = Command::new(path).arg(x.to_string()).output()?;
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8(out.stdout)?.trim(),
            expected.to_string(),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn scalar_preflight_rejects_memory_undefined_registers_and_extra_bytes() -> Result<()> {
    let (_dir, mut p) = compiler_fixture("blend")?;
    let entry = p.config.entry;
    for bytes in [
        vec![0x8b, 0x07],
        vec![0x89, 0x07],
        vec![0x89, 0xf0],
        vec![0x89, 0xfb],
        vec![0x90, 0x90],
    ] {
        p.data.functions.get_mut(&entry).unwrap().code[0].bytes = bytes;
        assert!(native::preflight(&p, entry).is_err());
    }
    Ok(())
}

#[test]
fn compiler_thresholds_preserve_signed_and_unsigned_order() -> Result<()> {
    for name in ["price", "signed_price"] {
        let (_dir, mut p) = compiler_fixture(name)?;
        let entry = p.config.entry;
        let program = native::preflight(&p, entry)?;
        let threshold = if name == "price" {
            500u32
        } else {
            (-32i32) as u32
        };
        assert!(program.boundary_inputs().contains(&threshold));
        native::export(&mut p, entry)?;
        let path = p.dir.join(p.data.runs[0].artifact.as_ref().unwrap());
        for x in [
            0,
            threshold - 1,
            threshold,
            threshold + 1,
            1 << 31,
            u32::MAX,
        ] {
            let low = if name == "price" {
                x < 500
            } else {
                (x as i32) < -32
            };
            let expected = if low {
                x.wrapping_mul(3).wrapping_add(7)
            } else {
                x.wrapping_mul(5).wrapping_sub(24)
            };
            let out = Command::new(&path).arg(x.to_string()).output()?;
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8(out.stdout)?.trim(),
                expected.to_string(),
                "{name}({x})"
            );
        }
    }
    Ok(())
}

#[test]
fn buffer_export_checks_return_and_every_word() -> Result<()> {
    let (_dir, mut p) = compiler_fixture("update")?;
    let entry = p.config.entry;
    let program = native::preflight(&p, entry)?;
    assert!(program.is_buffer());
    assert!(program.source(false).contains("uint32_t words[4]"));
    for optimized in [false, true] {
        p.config.optimize = optimized;
        let report = native::export(&mut p, entry)?;
        assert!(report.contains("4 words + return"));
        let path = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        for (args, expected) in [
            (["1", "2", "3", "4"], "3 1 2 0 16"),
            (["4294967295", "1", "123", "4"], "0 4294967295 1 123 7"),
        ] {
            let out = Command::new(&path).args(args).output()?;
            assert!(out.status.success());
            assert_eq!(String::from_utf8(out.stdout)?.trim(), expected);
        }
        assert_eq!(
            Command::new(&path).arg("1").output()?.status.code(),
            Some(2)
        );
    }
    Ok(())
}

#[test]
fn buffer_preflight_requires_bounded_aligned_access_and_stable_pointer() -> Result<()> {
    let (_dir, mut p) = compiler_fixture("update")?;
    let entry = p.config.entry;
    let mut load = p.data.functions[&entry].code[0].clone();
    let mut ret = p.data.functions[&entry].code.last().unwrap().clone();
    for bad in [
        vec![0x8b, 0x47, 16],
        vec![0x8b, 0x47, 1],
        vec![0x8b, 0x47, 252],
        vec![0x8b, 0x04, 0x87],
        vec![0x8b, 0x3f],
        vec![0x64, 0x8b, 0x07],
    ] {
        load.bytes = bad;
        ret.ip = entry + load.bytes.len() as u64;
        p.data.functions.get_mut(&entry).unwrap().code = vec![load.clone(), ret.clone()];
        assert!(native::preflight(&p, entry).is_err());
    }
    Ok(())
}

#[test]
fn sqlite_migrates_snapshots_indexes_calls_and_rejects_stale_writes() -> Result<()> {
    let (dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let legacy = dir.path().join("legacy");
    fs::create_dir(&legacy)?;
    for name in ["input.bin", "project.toml"] {
        fs::copy(p.dir.join(name), legacy.join(name))?;
    }
    let snapshot = serde_json::to_vec(&p.data)?;
    fs::write(legacy.join("analysis.json"), &snapshot)?;
    let mut current = Project::open(legacy.clone())?;
    assert_eq!(serde_json::to_vec(&current.data)?, snapshot);
    let mut stale = current.clone();
    let db = rusqlite::Connection::open(legacy.join("analysis.sqlite3"))?;
    let count: i64 = db.query_row("SELECT count(*) FROM calls", [], |r| r.get(0))?;
    assert_eq!(count, 2);
    db.execute_batch("CREATE TRIGGER forbid_rewrite BEFORE UPDATE ON functions BEGIN SELECT RAISE(ABORT,'unexpected rewrite'); END;")?;
    current.discover(|_, _| true)?;
    stale.data.reports.push("obsolete".into());
    assert!(stale.save().is_err());
    let reopened = Project::open(legacy.clone())?;
    assert_eq!(reopened.revision(), current.revision());
    assert!(reopened.data.reports.is_empty());
    assert_eq!(fs::read(legacy.join("analysis.json"))?, snapshot);
    Ok(())
}

#[test]
fn constant_targets_cross_joins_and_resume_truncated_blocks() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "indirect.S");
    p.config.max_instructions = 2;
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    assert_eq!(p.data.functions[&entry].truncated_at, Some(2));
    let mut p = Project::open(p.dir)?;
    p.config.max_instructions = 128;
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    assert_eq!(p.data.functions.len(), 2);
    let f = &p.data.functions[&entry];
    let g = omskap_core::ssa::Graph::lift(f)?;
    assert_eq!(g.call_targets(), f.inferred_calls);
    let target = *f.calls.first().unwrap();
    assert_eq!(p.data.functions[&target].evidence, "SSA indirect call");
    assert!(g.listing().contains("Branch"));
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn observed_indirect_edges_extend_the_persistent_graph() -> Result<()> {
    use omskap_core::probe::{Case, trace};
    let (_dir, mut p) = build_fixture(false, "dispatch.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    assert!(p.data.functions[&entry].calls.is_empty());
    for i in [0, 7] {
        let result = trace(&p, entry, &Case::parse(&i.to_string())?)?;
        assert!(result.contains("call "));
    }
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    assert_eq!(p.data.functions[&entry].calls.len(), 2);
    assert_eq!(p.data.functions.len(), 3);
    let mut p = p;
    let stats = Project::coverage(&p.dir)?;
    assert_eq!(
        (
            stats.indirect_sites,
            stats.with_candidates,
            stats.observed_sites
        ),
        (1, 1, 1)
    );
    let report = omskap_core::ssa::backend::export(&mut p, entry, &Case::default())?;
    assert!(report.contains("direct CFG + dispatcher"), "{report}");
    Ok(())
}

fn loops(entry: &str, level: &str) -> Result<(tempfile::TempDir, Project)> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("input");
    assert!(
        Command::new("gcc")
            .args([
                level,
                "-fno-stack-protector",
                "-fcf-protection=none",
                "-fno-tree-vectorize",
                "-nostdlib",
                "-static",
                "-s"
            ])
            .arg(format!("-Wl,-e,{entry}"))
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/loops.c"))
            .arg("-o")
            .arg(&input)
            .status()?
            .success()
    );
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    Ok((dir, p))
}

#[test]
fn ssa_generates_complete_units_from_stripped_gcc_loops() -> Result<()> {
    for level in ["-O0", "-O2"] {
        for entry in ["accumulate", "transform"] {
            let (_dir, p) = loops(entry, level)?;
            let code = omskap_core::ssa::backend::source(&p, p.config.entry)?;
            assert!(!code.contains("switch(pc)"));
            assert!(code.contains("goto b"));
            assert!(
                omskap_core::ssa::backend::reference_source(&p, p.config.entry)?
                    .contains("switch(pc)")
            );
            assert!(code.contains("store(v"));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn ssa_static_exports_execute_calls_frames_and_indexed_updates() -> Result<()> {
    use omskap_core::{probe::Case, ssa::backend};
    for level in ["-O0", "-O2"] {
        for (name, input, expected) in [
            ("accumulate", "10 5 9", "4289532302"),
            ("wide", "10 1 3 2 5 6", "21"),
            ("quotient", "99 6 4", "15"),
            ("signed_parts", "99 5", "15"),
            ("scale", "12 4", "5"),
            (
                "sort_words",
                "@ 10 : 9 0 8 2 3 1 8 7 4 5",
                "5 0 1 2 3 4 5 7 8 8 9",
            ),
            ("transform", "@ 4 1 : 3 2 9 8", "45 2 10 5 28"),
        ] {
            let (_dir, mut p) = loops(name, level)?;
            let entry = p.config.entry;
            backend::export(&mut p, entry, &Case::parse(input)?)?;
            let p = Project::open(p.dir)?;
            let path = p
                .dir
                .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
            fs::remove_file(p.dir.join("input.bin"))?;
            let output = Command::new(path).args(input.split_whitespace()).output()?;
            assert!(output.status.success());
            assert_eq!(String::from_utf8(output.stdout)?.trim(), expected);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn failed_probe_keeps_previous_ssa_artifact_and_records_failure() -> Result<()> {
    use omskap_core::{probe::Case, ssa::backend};
    let (_dir, mut p) = loops("transform", "-O2")?;
    let entry = p.config.entry;
    backend::export(&mut p, entry, &Case::parse("@ 4 1")?)?;
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    let before = fs::read(&path)?;
    let error = backend::export(&mut p, entry, &Case::parse("0x100000fc 2 1")?).unwrap_err();
    assert!(error.is::<native::Rejected>(), "{error:#}");
    let p = Project::open(p.dir)?;
    assert!(p.data.runs.last().unwrap().artifact.is_none());
    assert!(
        native::last_report(&p, entry)
            .unwrap()
            .contains("beyond test buffer")
    );
    assert_eq!(before, fs::read(path)?);
    Ok(())
}

#[test]
fn ssa_simplification_preserves_memory_accesses_and_reaches_a_fixed_point() -> Result<()> {
    use omskap_core::ssa::{Graph, Op};
    let (_dir, p) = loops("transform", "-O0")?;
    let mut g = Graph::lift(&p.data.functions[&p.config.entry])?;
    let effects = |g: &Graph| {
        g.blocks
            .values()
            .flat_map(|b| &b.values)
            .filter_map(|v| match v.op {
                Op::Load { bytes, .. } => Some((v.ip, bytes, false)),
                Op::Store { bytes, .. } => Some((v.ip, bytes, true)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let before = effects(&g);
    assert!(!before.is_empty());
    assert!(g.simplify() > 0);
    assert_eq!(before, effects(&g));
    assert_eq!(g.simplify(), 0);
    Ok(())
}

#[test]
fn masked_indirect_table_targets_survive_reopen() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "table.S");
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    let f = &p.data.functions[&p.config.entry];
    assert_eq!(f.calls.len(), 2);
    assert_eq!(f.candidate_calls.values().next(), Some(&f.calls));
    assert_eq!(p.data.functions.len(), 3);
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn standalone_table_dispatch_compares_and_runs_all_slots() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "table.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    omskap_core::ssa::backend::export(&mut p, entry, &Default::default())?;
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    for (i, expected) in ["12", "33", "45", "48"].iter().enumerate() {
        let out = Command::new(&path).arg(i.to_string()).output()?;
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout)?.trim(), *expected);
    }
    Ok(())
}

#[test]
fn graph_reconstruction_resumes_in_dependency_order_and_reuses_context() -> Result<()> {
    use std::cell::RefCell;
    #[derive(Default)]
    struct Recorder(RefCell<Vec<Value>>);
    impl ai::Provider for Recorder {
        fn generate(
            &self,
            req: &Value,
            _: &mut dyn FnMut(usize) -> bool,
        ) -> Result<(String, Value)> {
            let context: Value = serde_json::from_str(req["input"].as_str().unwrap())?;
            let summary = format!("draft {}", context["address"]);
            self.0.borrow_mut().push(context);
            Ok((
                json!({"summary":summary,"source":"review"}).to_string(),
                json!({"total_tokens":8}),
            ))
        }
    }
    let (_dir, mut p) = loops("accumulate", "-O2")?;
    let root = p.config.entry;
    let helper = *p.data.functions[&root].calls.first().unwrap();
    let provider = Recorder::default();
    assert_eq!(ai::plan(&p, root, 2)?, vec![helper, root]);
    assert!(ai::reconstruct_graph(&mut p, root, 1, &provider, &mut |_, _, _, _| true).is_err());
    assert!(provider.0.borrow().is_empty());
    assert!(ai::reconstruct_graph(&mut p, root, 2, &provider, &mut |_, i, _, _| i < 2).is_err());
    let mut p = Project::open(p.dir)?;
    assert_eq!(p.data.drafts.len(), 1);
    assert_eq!(
        ai::reconstruct_graph(&mut p, root, 2, &provider, &mut |_, _, _, _| true)?,
        1
    );
    assert_eq!(
        ai::reconstruct_graph(&mut p, root, 2, &provider, &mut |_, _, _, _| true)?,
        0
    );
    let requests = provider.0.borrow();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1]["neighbors"][0]["summary"],
        format!("draft {helper}")
    );
    assert!(
        requests[1]["ssa_excerpt"]
            .as_str()
            .unwrap()
            .contains("Branch")
    );
    p.data
        .functions
        .get_mut(&helper)
        .unwrap()
        .calls
        .insert(root);
    assert_eq!(ai::plan(&p, root, 2)?, vec![helper, root]);
    Ok(())
}

#[test]
fn stale_builder_cannot_replace_a_published_host_artifact() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    p.set_profile("host")?;
    let mut stale = Project::open(p.dir.clone())?;
    let entry = *p.data.functions.keys().last().unwrap();
    native::export(&mut p, entry)?;
    let name = p.data.runs.last().unwrap().artifact.as_ref().unwrap();
    assert!(name.contains("host"));
    let path = p.dir.join(name);
    let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path)?);
    let err = native::export(&mut stale, entry).unwrap_err();
    assert!(err.to_string().contains("changed on disk"));
    assert!(stale.data.runs.is_empty());
    assert_eq!(
        inode,
        std::os::unix::fs::MetadataExt::ino(&fs::metadata(path)?)
    );
    Ok(())
}

#[test]
fn segment_bases_are_symbolic_and_require_a_runtime_binding() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "segments.S");
    p.discover(|_, _| true)?;
    let report = omskap_core::ssa::Coverage::scan(&p, |_, _| true);
    assert_eq!(report.lifted, 1);
    let s = omskap_core::ssa::Graph::lift(&p.data.functions[&p.config.entry])?.listing();
    assert!(s.contains("FS.base") && s.contains("GS.base"));
    assert!(
        omskap_core::ssa::backend::source(&p, p.config.entry)
            .unwrap_err()
            .to_string()
            .contains("segment base")
    );
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn xmm_lanes_and_partial_registers_match_unicorn() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "lanes.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    omskap_core::ssa::backend::export(
        &mut p,
        entry,
        &omskap_core::probe::Case::parse("@ 0 : 1 2 3 4 5")?,
    )?;
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    let out = Command::new(&path)
        .args("@ 0 : 1 2 3 4 5".split_whitespace())
        .output()?;
    assert_eq!(
        String::from_utf8(out.stdout)?.trim(),
        "21474836487 1 3 5 7 9"
    );
    assert_eq!(
        Command::new(&path)
            .arg("0x10000004")
            .output()?
            .status
            .code(),
        Some(7)
    );
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn directional_overlapping_copies_and_unpack_match_unicorn() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "copy.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    let input = "@ : 1 2 3 4 5 6 7 8 9 10 11 12";
    omskap_core::ssa::backend::export(&mut p, entry, &omskap_core::probe::Case::parse(input)?)?;
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    let out = Command::new(&path)
        .args(input.split_whitespace())
        .output()?;
    assert_eq!(
        String::from_utf8(out.stdout)?.trim(),
        "2 1 1 1 1 5 6 6 7 8 1 5 6"
    );
    Ok(())
}

#[test]
fn external_jump_edges_do_not_duplicate_unwind_bodies() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "tail.S");
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    let f = &p.data.functions[&p.config.entry];
    assert_eq!(f.code.len(), 4);
    assert_eq!(f.tail_targets.len(), 2);
    assert_eq!(f.calls, f.tail_targets);
    for dest in &f.tail_targets {
        assert!(
            p.data.functions[dest]
                .sources()
                .any(|s| s == "cross-function jump")
        );
    }
    omskap_core::ssa::backend::source(&p, p.config.entry)?;
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn tail_links_reuse_the_return_address() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "tail.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    omskap_core::ssa::backend::export(&mut p, entry, &Default::default())?;
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    for (input, want) in [("0", "17"), ("1", "10")] {
        let out = Command::new(&path).arg(input).output()?;
        assert_eq!(String::from_utf8(out.stdout)?.trim(), want);
    }
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn ssa_process_links_loops_and_matches_real_exit_without_arguments() -> Result<()> {
    for (name, expected) in [("tiny.S", 34), ("process.S", 60)] {
        let (dir, mut p) = build_fixture(false, name);
        p.discover(|_, _| true)?;
        let original = Command::new(dir.path().join("input")).output()?;
        assert_eq!(original.status.code(), Some(expected));
        for optimize in [false, true] {
            p.config.optimize = optimize;
            omskap_core::ssa::backend::rebuild(&mut p)?;
            let path = p
                .dir
                .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
            let output = Command::new(path).output()?;
            assert_eq!(output.status.code(), original.status.code());
            assert_eq!(output.stdout, original.stdout);
            assert_eq!(output.stderr, original.stderr);
        }
    }
    Ok(())
}

#[test]
fn process_compiler_refuses_non_exit_services_before_running() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "nonexit.S");
    p.discover(|_, _| true)?;
    let err = omskap_core::ssa::backend::rebuild(&mut p).unwrap_err();
    assert!(err.to_string().contains("proven Linux exit"), "{err:#}");
    assert!(p.data.runs.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn function_mode_refuses_process_exit() -> Result<()> {
    use omskap_core::{probe, ssa};
    let (_dir, mut p) = build_fixture(false, "process.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    assert!(
        ssa::backend::source(&p, entry)
            .unwrap_err()
            .to_string()
            .contains("function mode")
    );
    assert!(
        probe::trace(&p, entry, &Default::default())
            .unwrap_err()
            .to_string()
            .contains("System calls")
    );
    Ok(())
}

fn stream_project(options: &[&str]) -> Result<(tempfile::TempDir, Project)> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("stream");
    assert!(
        Command::new("gcc")
            .args(options)
            .args([
                "-s",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/stream.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
    );
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    fs::write(
        p.dir.join("cases.toml"),
        include_str!("../../fixtures/workloads/stream.toml"),
    )?;
    Ok((dir, p))
}

#[test]
fn hosted_linker_recovers_main_imports_and_global_storage() -> Result<()> {
    let (_dir, p) = stream_project(&["-O2", "-fPIE", "-pie"])?;
    let report = omskap_core::link::report(&p)?;
    assert!(report.contains("__libc_start_main  entry"));
    assert!(report.contains("open  adapter"));
    let source = omskap_core::ssa::host::source(&p)?;
    assert!(source.contains("DIRECT_CFG") && source.contains("unsigned char image"));
    assert!(!source.contains("switch(pc)"));
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn hosted_app_recompiles_stripped_stream_across_abi_variants() -> Result<()> {
    for options in [
        ["-O0", "-no-pie"],
        ["-O2", "-fno-plt"],
        ["-O2", "-fstack-protector-all"],
        ["-Os", "-pie"],
    ] {
        let (_dir, mut p) = stream_project(&options)?;
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
        assert!(report.contains("10 isolated cases passed"));
        assert!(report.contains("missing file • exit 1"));
        let artifact = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        let elf = fs::read(&artifact)?;
        use object::Object;
        assert!(
            object::File::parse(&*elf)?
                .section_by_name(".interp")
                .is_none()
        );
        fs::remove_file(p.dir.join("input.bin"))?;
        let out = Command::new(artifact)
            .env("STREAM_PREFIX", "separate")
            .output()?;
        assert_eq!(out.stdout, b"separate");
    }
    Ok(())
}

#[test]
fn adjacent_enum_tables_stop_at_the_next_reference() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "adjacent.S");
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    let f = &p.data.functions[&p.config.entry];
    let switches: Vec<_> = f.code.iter().filter(|i| i.op == "Jmp_rm64").collect();
    assert_eq!(switches.len(), 2);
    for switch in &switches {
        assert_eq!(switch.successors.len(), 2);
        for target in &switch.successors {
            assert!(
                f.code
                    .iter()
                    .any(|i| i.ip == *target && i.op == "Mov_r32_imm32")
            );
        }
    }
    assert!(
        switches[0]
            .successors
            .iter()
            .all(|ip| !switches[1].successors.contains(ip))
    );
    Ok(())
}

#[test]
fn relative_jump_table_recovers_cases_and_guarded_transfer() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "jumps.S");
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    let f = &p.data.functions[&p.config.entry];
    let jump = f.code.iter().find(|i| i.op == "Jmp_rm64").unwrap();
    assert_eq!(jump.successors.len(), 3);
    let code = omskap_core::ssa::backend::source(&p, p.config.entry)?;
    assert!(code.contains("switch(v"));
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn explore_recovers_call_targets_and_stops_at_saturation() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "dispatch.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    p.config.saturation = 4;
    let report = omskap_core::probe::explore(&mut p, entry, &Default::default(), |_| true)?;
    assert!(report.contains("saturation"), "{report}");
    let p = Project::open(p.dir)?;
    assert_eq!(p.data.functions[&entry].calls.len(), 2);
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn dynamic_and_static_jump_targets_execute_after_reopening() -> Result<()> {
    use omskap_core::{probe, ssa};
    for (name, expected) in [("jump_runtime.S", "7"), ("jumps.S", "13")] {
        let (_dir, mut p) = build_fixture(false, name);
        p.discover(|_, _| true)?;
        let entry = p.config.entry;
        if name == "jump_runtime.S" {
            p.config.saturation = 3;
            probe::explore(&mut p, entry, &Default::default(), |_| true)?;
        }
        let mut p = Project::open(p.dir)?;
        let report = ssa::backend::export(&mut p, entry, &Default::default())?;
        assert!(report.contains("direct CFG"));
        let path = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        let out = Command::new(path).arg("0").output()?;
        assert_eq!(String::from_utf8(out.stdout)?.trim(), expected);
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn isolated_candidate_corrects_revalidates_and_rolls_back() -> Result<()> {
    use ai::candidate::{active, propose, select};
    struct Repair(std::cell::Cell<usize>);
    impl ai::Provider for Repair {
        fn generate(
            &self,
            req: &Value,
            _: &mut dyn FnMut(usize) -> bool,
        ) -> Result<(String, Value)> {
            let tries = self.0.get();
            self.0.set(tries + 1);
            let input: Value = serde_json::from_str(req["input"].as_str().unwrap())?;
            let steps = if tries == 0 {
                json!([{"op":"constant","a":0,"b":0,"c":0}])
            } else {
                assert!(
                    input["correction"]["failure"]
                        .as_str()
                        .unwrap()
                        .contains("input 0 | original 7 | rebuilt 0")
                );
                json!([{"op":"constant","a":3,"b":0,"c":0},
                  {"op":"mul","a":0,"b":1,"c":0},
                  {"op":"constant","a":7,"b":0,"c":0},
                  {"op":"add","a":2,"b":3,"c":0}])
            };
            Ok((
                json!({"summary":"arithmetic","steps":steps}).to_string(),
                json!({"total_tokens":123}),
            ))
        }
    }
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let address = *p.data.functions.keys().last().unwrap();
    let provider = Repair(std::cell::Cell::new(0));
    let report = propose(&mut p, address, 2, &provider, &mut |_, _| true)?;
    assert!(
        report.contains("#0 rejected") && report.contains("#1 review"),
        "{report}"
    );
    assert!(p.data.runs.is_empty());
    assert!(select(&mut p, address, Some(0)).is_err());
    p.data.drafts[1].source = "not C and must never be compiled".into();
    select(&mut p, address, Some(1))?;
    let mut p = Project::open(p.dir)?;
    assert_eq!(active(&p, address), Some(1));
    native::export(&mut p, address)?;
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    assert_eq!(Command::new(path).arg("9").output()?.stdout, b"34\n");
    select(&mut p, address, None)?;
    let mut p = Project::open(p.dir)?;
    assert_eq!(active(&p, address), None);
    propose(&mut p, address, 2, &provider, &mut |_, _| true)?;
    assert_eq!(provider.0.get(), 2);
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces, bubblewrap and an AVX2 host"]
fn hosted_app_vector_lanes_are_validated_against_hardware() -> Result<()> {
    if !is_x86_feature_detected!("avx2") {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("vectors");
    assert!(
        Command::new("gcc")
            .args([
                "-s",
                "-O2",
                "-mavx2",
                "-fno-stack-protector",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/vectors.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
    );
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    let mut cases = String::new();
    let mut state = 179u32;
    for n in 0..12 {
        let bytes = (0..64)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                char::from(65 + ((state >> 16) % 26) as u8)
            })
            .collect::<String>();
        cases += &format!("[[case]]\nname='lanes-{n}'\nstdin='{bytes}'\nstatus=0\n");
    }
    fs::write(p.dir.join("cases.toml"), cases)?;
    let report = omskap_core::application::automatic(&mut p, |_| true)?;
    assert!(
        report.starts_with("hosted-") && report.contains("20 isolated cases passed"),
        "{report}"
    );
    Ok(())
}

#[test]
fn indexed_read_skips_unrelated_bodies_and_checks_identity() -> Result<()> {
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    let db = rusqlite::Connection::open(p.dir.join("analysis.sqlite3"))?;
    assert!(
        db.execute(
            "UPDATE functions SET body=x'ff' WHERE address<>?1",
            [entry as i64]
        )? > 0
    );
    assert!(Project::open(p.dir.clone()).is_err());
    let (_, f) = Project::inspect_function(&p.dir, entry)?;
    assert_eq!(
        serde_json::to_value(f)?,
        serde_json::to_value(&p.data.functions[&entry])?
    );
    db.execute("UPDATE state SET digest='wrong'", [])?;
    assert!(Project::inspect_function(&p.dir, entry).is_err());
    fs::write(p.dir.join("input.bin"), b"changed")?;
    assert!(
        Project::inspect_function(&p.dir, entry)
            .unwrap_err()
            .to_string()
            .contains("hash mismatch")
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn hosted_app_checked_buffer_formatting_and_descriptor_polling() -> Result<()> {
    for fortify in [false, true] {
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("format");
        let mut cc = Command::new("gcc");
        if fortify {
            cc.arg("-D_FORTIFY_SOURCE=2");
        }
        assert!(
            cc.args([
                "-O2",
                "-s",
                "-fno-builtin",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/format.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
        );
        let mut p = Project::create(dir.path().join("project"), &input)?;
        p.discover(|_, _| true)?;
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
        assert!(report.contains("8 isolated cases passed"), "{report}");
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn hosted_app_heap_growth_and_zero_initialization() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("reverse");
    assert!(
        Command::new("gcc")
            .args([
                "-s",
                "-O2",
                "-fno-builtin",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/reverse.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
    );
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    let mut cases = String::new();
    for n in [1, 7, 8, 9, 16, 127, 4096, 16385] {
        cases += &format!(
            "[[case]]\nname='growth-{n}'\nargs=['prefix']\nstdin='{}!!!'\nstatus=3\n",
            "abc".repeat(n)
        );
    }
    fs::write(p.dir.join("cases.toml"), cases)?;
    let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
    assert!(report.contains("16 isolated cases passed"), "{report}");
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn hosted_app_relocated_callbacks_in_a_loop() -> Result<()> {
    for packed in [false, true] {
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("callbacks");
        let mut cc = Command::new("gcc");
        if packed {
            cc.arg("-Wl,-z,pack-relative-relocs");
        }
        assert!(
            cc.args([
                "-s",
                "-O2",
                "-fPIE",
                "-pie",
                "-fno-asynchronous-unwind-tables",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/callbacks.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
        );
        let mut p = Project::create(dir.path().join("project"), &input)?;
        p.discover(|_, _| true)?;
        let mut p = Project::open(p.dir)?;
        let main = p
            .data
            .functions
            .values()
            .find(|f| f.name == "main")
            .unwrap();
        let (&site, targets) = main.candidate_calls.first_key_value().unwrap();
        assert_eq!(targets.len(), 4);
        for t in targets {
            assert!(p.data.functions[t].sources().any(|x| x == "ELF relocation"));
        }
        let addr = main.address;
        let selected = *targets.first().unwrap();
        fs::write(
            p.dir.join("cases.toml"),
            "[[case]]\nname='all slots'\nstdin='012301230123'\nstatus=0\n",
        )?;
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
        assert!(report.contains("9 isolated cases passed"), "{report}");
        let artifact = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        let before = fs::read(&artifact)?;
        p.data
            .functions
            .get_mut(&addr)
            .unwrap()
            .candidate_calls
            .get_mut(&site)
            .unwrap()
            .remove(&selected);
        let result = omskap_core::ssa::host::rebuild(&mut p, |_| true);
        assert!(result.is_err() || result.unwrap().contains("rejected"));
        assert_eq!(fs::read(&artifact)?, before);
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn hosted_app_stdio_writes_and_variadic_stack_slots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("stdio");
    for flags in [["-O2", "-D_FORTIFY_SOURCE=2"], ["-O0", "-fno-builtin"]] {
        assert!(
            Command::new("gcc")
                .args(flags)
                .args([
                    "-s",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/stdio.c"),
                    "-o"
                ])
                .arg(&input)
                .status()?
                .success()
        );
        let mut p = Project::create(dir.path().join(flags[0]), &input)?;
        p.discover(|_, _| true)?;
        fs::write(
            p.dir.join("cases.toml"),
            format!(
                "[[case]]\nname='precision limit'\nstdin='{}'\nstatus=0\n",
                "Z".repeat(512)
            ),
        )?;
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
        assert!(report.contains("9 isolated cases passed"), "{report}");
    }
    Ok(())
}

#[test]
#[ignore = "requires Debian 13 lessecho, texlive-binaries, xfonts-utils, bubblewrap and Linux namespaces"]
fn hosted_app_installed_stripped_utilities() -> Result<()> {
    use object::Object;
    for (name, count) in [
        ("lessecho", 13),
        ("kpseaccess", 14),
        ("kpsereadlink", 13),
        ("bdftruncate", 11),
    ] {
        let dir = tempfile::tempdir()?;
        let input = std::path::Path::new("/usr/bin").join(name);
        let mut p = Project::create(dir.path().join("app"), &input)?;
        p.discover(|_, _| true)?;
        fs::copy(
            format!(
                "{}/../fixtures/workloads/{name}.toml",
                env!("CARGO_MANIFEST_DIR")
            ),
            p.dir.join("cases.toml"),
        )?;
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
        assert!(
            report.contains(&format!("{count} isolated cases passed")),
            "{name}: {report}"
        );
        let bytes = fs::read(
            p.dir
                .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap()),
        )?;
        let file = object::File::parse(&*bytes)?;
        assert!(
            file.section_by_name(".interp").is_none() && file.section_by_name(".dynamic").is_none()
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn rotate_permute_and_directional_fill_match_unicorn() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "permutation.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    let seed = omskap_core::probe::Case::parse("@ : 256 23 0 8 9999 17 32 7")?;
    let report = omskap_core::ssa::backend::export(&mut p, entry, &seed)?;
    assert!(report.contains("direct CFG + dispatcher"), "{report}");
    Ok(())
}

#[test]
fn batched_coverage_matches_memory_and_ignores_unrelated_history() -> Result<()> {
    use omskap_core::ssa::Coverage;
    let (_dir, mut p) = fixture(false);
    p.discover(|_, _| true)?;
    let template = p.data.functions[&p.config.entry].clone();
    for n in 0..140 {
        let mut f = template.clone();
        f.address = 0x800000 + n;
        p.data.functions.insert(f.address, f);
    }
    p.save()?;
    let expected = Coverage::scan(&p, |_, _| true);
    let partial = Coverage::scan(&p, |done, _| done < 67);
    assert_eq!(partial.visited, 67);
    assert_eq!(expected.visited, 143);
    let db = rusqlite::Connection::open(p.dir.join("analysis.sqlite3"))?;
    db.execute("UPDATE state SET history=x'ff'", [])?;
    assert_eq!(Project::coverage(&p.dir)?.listing(), expected.listing());
    db.execute("UPDATE functions SET body=x'ff' WHERE address=8388747", [])?;
    assert!(Project::coverage(&p.dir).is_err());
    Ok(())
}

#[test]
#[ignore = "requires requirements-trace.txt"]
fn atomic_flags_old_values_and_buffer_match_unicorn() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "atomic.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    let seed = omskap_core::probe::Case::parse("@ : 7 4294967295 7 14 123 17 2 5")?;
    let graph = omskap_core::ssa::Graph::lift(&p.data.functions[&entry])?;
    assert!(graph.listing().contains("atomic.seq_cst.CompareExchange"));
    let report = omskap_core::ssa::backend::export(&mut p, entry, &seed)?;
    assert!(report.contains("direct CFG + dispatcher"), "{report}");
    Ok(())
}

#[test]
fn rescan_refreshes_legacy_indirect_sites_once() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "jumps.S");
    p.discover(|_, _| true)?;
    let entry = p.config.entry;
    let f = p.data.functions.get_mut(&entry).unwrap();
    f.indirect_version = 0;
    f.code
        .iter_mut()
        .find(|i| i.op == "Jmp_rm64")
        .unwrap()
        .successors
        .clear();
    p.save()?;
    let mut p = Project::open(p.dir)?;
    assert_eq!(Project::coverage(&p.dir)?.with_candidates, 0);
    p.discover(|_, _| true)?;
    assert_eq!(Project::coverage(&p.dir)?.with_candidates, 1);
    let db = rusqlite::Connection::open(p.dir.join("analysis.sqlite3"))?;
    db.execute_batch("CREATE TRIGGER forbid_version_rewrite BEFORE UPDATE ON functions BEGIN SELECT RAISE(ABORT,'unexpected rewrite'); END;")?;
    p.discover(|_, _| true)?;
    Ok(())
}

#[test]
#[ignore = "requires Debian GNU cat 9.7, Linux user namespaces and bubblewrap"]
fn hosted_app_auto_statically_rebuilds_gnu_cat() -> Result<()> {
    use object::Object;
    let dir = tempfile::tempdir()?;
    let mut p = Project::create(dir.path().join("app"), std::path::Path::new("/bin/cat"))?;
    p.discover(|_, _| true)?;
    fs::write(
        p.dir.join("cases.toml"),
        include_str!("../../fixtures/workloads/cat.toml"),
    )?;
    let report = omskap_core::application::automatic(&mut p, |_| true)?;
    assert!(
        report.starts_with("hosted-") && report.contains("22 isolated cases passed"),
        "{report}"
    );
    assert!(report.contains("binary pipe • exit 0 • 262144 out"));
    let path = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    let bytes = fs::read(&path)?;
    let file = object::File::parse(&*bytes)?;
    assert!(
        file.section_by_name(".interp").is_none() && file.section_by_name(".dynamic").is_none()
    );
    assert!(!p.dir.join("bolt-native").exists());
    Ok(())
}

#[test]
fn workload_import_validates_before_replacing_project_cases() -> Result<()> {
    use omskap_core::application::cases;
    let (dir, mut p) = fixture(false);
    let mut stale = p.clone();
    let path = dir.path().join("suite.toml");
    let valid = include_str!("../../fixtures/workloads/cat.toml");
    fs::write(&path, valid)?;
    let summary = cases(&mut p, Some(&path))?;
    assert!(summary.contains("22 validation cases") && summary.contains("binary pipe • pipes"));
    assert_eq!(summary, cases(&mut p, None)?);
    for invalid in [
        "case=[]",
        "[[case]]\nname='bad'\nstdin_file='../input.bin'",
        "[[case]]\nname='bad'\nunknown_key=1",
        "[[case]]\nname='bad'\nsymlinks={bad='../outside'}",
        "[[case]]\nname='bad'\nsymlinks={first='second'}",
        "[[case]]\nname='bad'\nsymlinks={alias='second'}\nfiles={alias='text'}",
        "[[case]]\nname='bad'\nmtimes={missing=0}",
        "[[case]]\nname='bad'\nmtimes={first=9999999999}",
        "[[case]]\nname='bad'\nsymlinks={alias='second'}\nmtimes={alias=1}",
    ] {
        fs::write(&path, invalid)?;
        if invalid == "case=[]" {
            assert!(cases(&mut stale, Some(&path)).is_err());
        } else {
            assert!(cases(&mut p, Some(&path)).is_err());
        }
        assert_eq!(fs::read_to_string(p.dir.join("cases.toml"))?, valid);
    }
    Ok(())
}

#[test]
#[ignore = "requires Debian GNU coreutils 9.7 and bubblewrap"]
fn hosted_app_coreutils_regression_matrix() -> Result<()> {
    use object::Object;
    use omskap_core::application;
    for (name, n) in [
        ("echo", 14),
        ("basename", 10),
        ("dirname", 10),
        ("true", 8),
        ("head", 12),
        ("printenv", 10),
        ("fold", 10),
        ("expand", 10),
        ("unexpand", 10),
        ("comm", 10),
        ("link", 10),
        ("unlink", 8),
        ("cut", 10),
        ("paste", 10),
        ("uniq", 11),
        ("tee", 11),
        ("tr", 11),
        ("tail", 13),
        ("sleep", 11),
        ("join", 10),
        ("base64", 11),
        ("base32", 10),
        ("tsort", 10),
        ("tac", 11),
        ("nl", 11),
        ("fmt", 10),
        ("readlink", 11),
        ("realpath", 10),
    ] {
        let dir = tempfile::tempdir()?;
        let mut p = Project::create(
            dir.path().join("app"),
            &std::path::Path::new("/usr/bin").join(name),
        )?;
        p.config.optimize = false;
        p.discover(|_, _| true)?;
        if n > 8 {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../fixtures/workloads/{name}.toml"));
            application::cases(&mut p, Some(&path))?;
        }
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)
            .map_err(|e| anyhow::anyhow!("{name}: {e:#}"))?;
        assert!(
            report.contains(&format!("{n} isolated cases passed")),
            "{name}: {report}"
        );
        let path = p
            .dir
            .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
        let bytes = fs::read(&path)?;
        let file = object::File::parse(&*bytes)?;
        assert!(
            file.section_by_name(".interp").is_none() && file.section_by_name(".dynamic").is_none()
        );
        if name == "echo" {
            let mut p = Project::open(p.dir)?;
            let report = application::benchmark(&mut p, 2, |_| true)?;
            assert!(report.contains("2 runs per case") && report.contains("Suite SHA-256"));
            let p2 = Project::open(p.dir.clone())?;
            assert_eq!(
                native::last_report(&p2, p.config.entry),
                Some(report.as_str())
            );
            fs::write(&path, b"unexpected replacement")?;
            assert!(
                application::benchmark(&mut p, 1, |_| true)
                    .unwrap_err()
                    .to_string()
                    .contains("changed")
            );
        }
    }
    Ok(())
}

#[test]
fn ssa_liveness_eliminates_overwritten_values_across_loop_backedges() -> Result<()> {
    use omskap_core::ssa::{Block, Exit, Graph, Op, Value};
    use std::collections::BTreeMap;
    let block = |address, ops: Vec<Op>, outputs: &[(u8, usize)], exit| Block {
        address,
        values: ops
            .into_iter()
            .map(|op| Value { ip: address, op })
            .collect(),
        outputs: outputs.iter().copied().collect(),
        exit,
        call_candidates: vec![],
        jump_site: None,
    };
    let mut g = Graph {
        entry: 1,
        blocks: BTreeMap::from([
            (
                1,
                block(
                    1,
                    vec![Op::Const(11), Op::Const(22), Op::Const(33)],
                    &[(1, 0), (2, 1), (3, 2)],
                    Exit::Jump(2),
                ),
            ),
            (
                2,
                block(
                    2,
                    vec![Op::Param(3), Op::Const(4)],
                    &[(1, 1)],
                    Exit::Branch {
                        condition: 0,
                        taken: 3,
                        otherwise: 4,
                    },
                ),
            ),
            (3, block(3, vec![Op::Param(2)], &[(3, 0)], Exit::Jump(2))),
            (
                4,
                block(
                    4,
                    vec![Op::Param(1), Op::Const(0)],
                    &[(2, 1), (3, 1)],
                    Exit::Return(0),
                ),
            ),
        ]),
    };
    assert!(g.simplify() > 0);
    assert_eq!(
        g.blocks[&1].outputs.keys().copied().collect::<Vec<_>>(),
        [2, 3]
    );
    assert!(g.blocks[&2].outputs.contains_key(&1));
    assert_eq!(g.simplify(), 0);
    Ok(())
}

#[test]
fn linux_syscall_edges_persist_and_unknown_services_fail_closed() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "raw_io.S");
    p.discover(|_, _| true)?;
    let p = Project::open(p.dir)?;
    let syscalls: Vec<_> = p
        .data
        .functions
        .values()
        .flat_map(|f| &f.code)
        .filter(|i| i.op == "Syscall")
        .collect();
    assert_eq!(syscalls.len(), 5);
    let links = omskap_core::link::report(&p)?;
    assert!(
        links.contains("process entry")
            && links.contains("257 openat • resume")
            && links.contains("231 exit_group • terminal"),
        "{links}"
    );
    assert_eq!(
        syscalls.iter().filter(|i| i.successors.is_empty()).count(),
        1
    );
    for i in syscalls.iter().filter(|i| !i.successors.is_empty()) {
        assert_eq!(i.successors, [i.ip + i.bytes.len() as u64]);
    }
    let (_dir, mut p) = build_fixture(false, "nonexit.S");
    p.discover(|_, _| true)?;
    let err = omskap_core::ssa::host::source(&p).unwrap_err();
    assert!(
        format!("{err:#}").contains("Unsupported Linux syscall"),
        "{err:#}"
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux user namespaces and bubblewrap"]
fn hosted_app_syscalls_across_bare_entry_and_glibc_startup() -> Result<()> {
    for bare in [false, true] {
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("sysio");
        let mut cc = Command::new("gcc");
        if bare {
            cc.args(["-DBARE", "-nostdlib", "-static"]);
        }
        assert!(
            cc.args([
                "-O2",
                "-fno-builtin",
                "-fno-stack-protector",
                "-s",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sysio.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
        );
        let mut p = Project::create(dir.path().join("project"), &input)?;
        p.discover(|_, _| true)?;
        fs::write(
            p.dir.join("cases.toml"),
            "[[case]]\nname='env'\nenv={X_SAMPLE='value'}\nstatus=0\n",
        )?;
        let report = omskap_core::application::automatic(&mut p, |_| true)?;
        assert!(
            report.starts_with("hosted-")
                && report.contains("9 isolated cases passed")
                && report.contains("14 err bytes"),
            "{report}"
        );
    }
    let (_dir, mut p) = build_fixture(false, "raw_io.S");
    p.discover(|_, _| true)?;
    fs::write(
        p.dir.join("cases.toml"),
        "[[case]]\nname='pipe'\npipe=true\nstdin_file='binary'\nstatus=0\n",
    )?;
    for optimize in [false, true] {
        p.config.optimize = optimize;
        let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
        assert!(
            report.contains("9 isolated cases passed")
                && report.contains("pipe • exit 0 • 262144 out"),
            "{report}"
        );
    }
    Ok(())
}

#[test]
fn forwarded_callbacks_reach_call_and_tail_jump_after_reopen() -> Result<()> {
    let (_dir, mut p) = build_fixture(false, "forward.S");
    p.discover(|_, _| true)?;
    let mut p = Project::open(p.dir)?;
    for _ in 0..2 {
        let apply = p
            .data
            .functions
            .values()
            .find(|f| f.code.iter().any(|i| i.op == "Call_rm64"))
            .unwrap();
        let targets = apply.candidate_calls.values().next().unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets, &apply.tail_targets);
        let jump = apply.code.iter().find(|i| i.op == "Jmp_rm64").unwrap();
        assert_eq!(jump.successors, targets.iter().copied().collect::<Vec<_>>());
        assert_eq!(apply.calls, *targets);
        p.discover(|_, _| true)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux namespaces and bubblewrap"]
fn hosted_app_guarded_rejects_reached_gaps_without_replacing_artifacts() -> Result<()> {
    use omskap_core::ssa::host;
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("guard");
    assert!(
        Command::new("gcc")
            .args([
                "-s",
                "-O2",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/guard.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
    );
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    assert!(host::source(&p).is_err());
    let out = host::guarded(&mut p, |_| true)?;
    assert!(
        out.contains("Unbound import getpid")
            && out.contains("Rdtsc")
            && out.contains("8 isolated cases passed"),
        "{out}"
    );
    let artifact = p
        .dir
        .join(p.data.runs.last().unwrap().artifact.as_ref().unwrap());
    let before = fs::read(&artifact)?;
    for arg in ["X", "Y"] {
        fs::write(
            p.dir.join("cases.toml"),
            format!("[[case]]\nname='reach gap'\nargs=['{arg}']\n"),
        )?;
        let err = host::guarded(&mut p, |_| true).unwrap_err();
        assert!(err.to_string().contains("unsupported path at"), "{err}");
        assert_eq!(fs::read(&artifact)?, before);
        assert!(p.data.runs.last().unwrap().artifact.is_none());
    }
    Ok(())
}

#[test]
#[ignore = "requires Debian GNU coreutils 9.7 and bubblewrap"]
fn hosted_app_guarded_ls_from_relocated_comparators() -> Result<()> {
    check_guarded_utility(
        "/usr/bin/ls",
        include_str!("../../fixtures/workloads/ls.toml"),
        17,
    )
}

#[test]
#[ignore = "requires Debian GNU coreutils 9.7 and bubblewrap"]
fn hosted_app_guarded_sort() -> Result<()> {
    check_guarded_utility(
        "/usr/bin/sort",
        include_str!("../../fixtures/workloads/sort.toml"),
        16,
    )
}

fn check_guarded_utility(program: &str, workload: &str, cases: usize) -> Result<()> {
    use object::Object;
    let dir = tempfile::tempdir()?;
    let mut p = Project::create(dir.path().join("project"), std::path::Path::new(program))?;
    p.config.optimize = false;
    p.discover(|_, _| true)?;
    fs::write(p.dir.join("cases.toml"), workload)?;
    let report = omskap_core::ssa::host::guarded(&mut p, |_| true)?;
    assert!(
        report.contains(&format!("{cases} isolated cases passed"))
            && report.contains("unsupported sites"),
        "{report}"
    );
    let name = p.data.runs.last().unwrap().artifact.as_ref().unwrap();
    assert!(name.starts_with("hosted-guarded-"));
    let bytes = fs::read(p.dir.join(name))?;
    let image = object::File::parse(&*bytes)?;
    assert!(
        image.section_by_name(".interp").is_none() && image.section_by_name(".dynamic").is_none()
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux namespaces and bubblewrap"]
fn hosted_app_signal_callback_and_mask() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("signals");
    assert!(
        Command::new("gcc")
            .args([
                "-s",
                "-O2",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/signals.c"),
                "-o"
            ])
            .arg(&input)
            .status()?
            .success()
    );
    let mut p = Project::create(dir.path().join("project"), &input)?;
    p.discover(|_, _| true)?;
    let report = omskap_core::ssa::host::rebuild(&mut p, |_| true)?;
    assert!(report.contains("8 isolated cases passed"), "{report}");
    Ok(())
}
