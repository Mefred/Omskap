use anyhow::{Result, ensure};
use gpui::prelude::FluentBuilder;
use gpui::*;
use omskap_core::{Project, ai, native};
use std::{
    collections::BTreeMap,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::Duration,
};

#[derive(Default)]
struct Desk {
    project: Option<Arc<Project>>,
    selected: u64,
    block: Option<u64>,
    detail: Option<(u64, SharedString)>,
    query: String,
    buildable: BTreeMap<u64, &'static str>,
    startup: Option<Result<String, String>>,
    filter_buildable: bool,
    logs: Vec<String>,
    busy: bool,
    control: Arc<AtomicU8>,
    status: String,
    page: usize,
}
enum Event {
    Progress(String),
    Done(Result<(Arc<Project>, String)>),
    Search(String),
    Detail(u64, String),
    Candidates(BTreeMap<u64, &'static str>, Result<String, String>),
}
fn dialog(args: &[&str]) -> Result<String> {
    let out = Command::new("zenity").args(args).output()?;
    ensure!(out.status.success(), "Dialog canceled or unavailable");
    Ok(String::from_utf8(out.stdout)?.trim_end().into())
}
impl Desk {
    fn run(&mut self, action: &'static str, cx: &mut Context<Self>) {
        match action {
            "Buildable only" | "Show all" => {
                self.filter_buildable = !self.filter_buildable;
                self.page = 0;
            }
            "Machine IR" => self.detail = None,
            "Pause" => self.control.store(1, Relaxed),
            "Resume" => self.control.store(0, Relaxed),
            "Cancel" => self.control.store(2, Relaxed),
            _ => {
                if self.busy {
                    return;
                }
                self.busy = true;
                self.control = Arc::default();
                let control = self.control.clone();
                let previous = self.project.clone();
                let addr = self.selected;
                self.status = action.into();
                self.logs.push(action.into());
                let (tx, rx) = mpsc::channel();
                thread::spawn(move || {
                    let perform = || -> Result<(Arc<Project>, String)> {
                        let mut project = match action {
                            "New project" => {
                                let bin = dialog(&[
                                    "--file-selection",
                                    "--title=Choose an ELF or PE executable",
                                ])?;
                                let path = dialog(&[
                                    "--file-selection",
                                    "--save",
                                    "--title=Name a new project directory",
                                ])?;
                                Arc::new(Project::create(path.into(), bin.as_ref())?)
                            }
                            "Restore" => Arc::new(Project::open(
                                std::env::args_os().nth(1).context("Missing path")?.into(),
                            )?),
                            "Open" => Arc::new(Project::open(
                                dialog(&[
                                    "--file-selection",
                                    "--directory",
                                    "--title=Open project",
                                ])?
                                .into(),
                            )?),
                            "Search" => {
                                let query = dialog(&[
                                    "--entry",
                                    "--text=Name, hex address or discovery source (blank clears)",
                                ])?;
                                let _ = tx.send(Event::Search(query));
                                previous.context("No project")?
                            }
                            _ => previous.context("Create or open a project first")?,
                        };
                        if matches!(action, "Explore" | "Trace" | "SSA export") {
                            let input = dialog(&[
                                "--entry",
                                "--text=Up to 6 integers, @ for a buffer. Add : then up to 64 words.",
                                "--entry-text",
                                "1 2 3",
                            ])?;
                            let case = omskap_core::probe::Case::parse(&input)?;
                            if action == "Explore" {
                                let report = omskap_core::probe::explore(
                                    Arc::make_mut(&mut project),
                                    addr,
                                    &case,
                                    |line| {
                                        while control.load(Relaxed) == 1 {
                                            thread::sleep(Duration::from_millis(80));
                                        }
                                        let _ = tx.send(Event::Progress(line));
                                        control.load(Relaxed) != 2
                                    },
                                )?;
                                let msg = report.lines().next().unwrap_or_default().to_string();
                                let _ = tx.send(Event::Detail(addr, report));
                                return Ok((project, msg));
                            }
                            if action == "SSA export" {
                                let _ = tx.send(Event::Progress(
                                    "Compiling SSA and comparing with Unicorn".into(),
                                ));
                                let msg = match omskap_core::ssa::backend::export(
                                    Arc::make_mut(&mut project),
                                    addr,
                                    &case,
                                ) {
                                    Ok(msg) => msg,
                                    Err(e) if e.is::<native::Rejected>() => e.to_string(),
                                    Err(e) => return Err(e),
                                };
                                return Ok((project, msg));
                            }
                            let report = omskap_core::probe::trace(&project, addr, &case)?;
                            let _ = tx.send(Event::Detail(addr, report));
                            return Ok((project, "Trace saved • Discover to merge edges".into()));
                        }
                        if action == "Coverage" {
                            let report =
                                omskap_core::ssa::Coverage::scan(&project, |done, total| {
                                    while control.load(Relaxed) == 1 {
                                        thread::sleep(Duration::from_millis(80));
                                    }
                                    if done % 32 == 0 {
                                        let _ = tx.send(Event::Progress(format!(
                                            "Lifting {done}/{total}"
                                        )));
                                    }
                                    control.load(Relaxed) != 2
                                });
                            let _ = tx.send(Event::Detail(addr, report.listing()));
                            let msg = format!(
                                "{} / {} lifted • {} partial",
                                report.lifted, report.visited, report.partial
                            );
                            return Ok((project, msg));
                        }
                        if action == "SSA" {
                            let f = project
                                .data
                                .functions
                                .get(&addr)
                                .context("Select a function")?;
                            let mut g = omskap_core::ssa::Graph::lift(f)?;
                            let removed = if project.config.optimize {
                                g.simplify()
                            } else {
                                0
                            };
                            let summary =
                                format!("{} SSA blocks • {removed} values removed", g.blocks.len());
                            let _ = tx.send(Event::Detail(addr, g.listing()));
                            return Ok((project, summary));
                        }
                        if action == "Search" {
                            return Ok((project, "Filtered".into()));
                        }
                        let p = Arc::make_mut(&mut project);
                        let mut msg = "Ready".to_string();
                        match action {
                            "Discover" | "New project" => {
                                p.discover(|count, pending| {
                                    while control.load(Relaxed) == 1 {
                                        thread::sleep(Duration::from_millis(80))
                                    }
                                    let _ = tx.send(Event::Progress(format!(
                                        "{count} functions   /   {pending} queued"
                                    )));
                                    control.load(Relaxed) != 2
                                })?;
                                msg = format!(
                                    "Checkpoint saved • {} functions",
                                    p.data.functions.len()
                                );
                            }
                            "Save" => {
                                p.save()?;
                                msg = "Saved".into()
                            }
                            "Links" => {
                                let report = omskap_core::link::report(p)?;
                                msg = report.lines().next().unwrap_or_default().to_owned();
                                let _ = tx.send(Event::Detail(addr, report));
                            }
                            "Load cases" => {
                                let file = dialog(&[
                                    "--file-selection",
                                    "--title=Replace project validation cases with a TOML suite",
                                    "--file-filter=*.toml",
                                ])?;
                                let report =
                                    omskap_core::application::cases(p, Some(file.as_ref()))?;
                                msg = report.lines().next().unwrap_or_default().to_string();
                                let _ = tx.send(Event::Detail(addr, report));
                            }
                            "Auto build" | "Hosted" | "Guarded" | "BOLT" | "Benchmark" => {
                                let mut progress = |line| {
                                    while control.load(Relaxed) == 1 {
                                        thread::sleep(Duration::from_millis(80));
                                    }
                                    let _ = tx.send(Event::Progress(line));
                                    control.load(Relaxed) != 2
                                };
                                let result = if action == "Benchmark" {
                                    omskap_core::application::benchmark(p, 3, &mut progress)
                                } else if action == "Auto build" {
                                    omskap_core::application::automatic(p, &mut progress)
                                } else if action == "Guarded" {
                                    omskap_core::ssa::host::guarded(p, &mut progress)
                                } else if action == "Hosted" {
                                    omskap_core::ssa::host::rebuild(p, &mut progress)
                                } else {
                                    omskap_core::application::optimize(p, &mut progress)
                                };
                                let report = match result {
                                    Ok(report) => report,
                                    Err(e) if e.is::<native::Rejected>() => e.to_string(),
                                    Err(e) => return Err(e),
                                };
                                msg = report.lines().next().unwrap_or_default().to_string();
                                let _ = tx.send(Event::Detail(addr, report));
                            }
                            "SSA program" | "Rebuild program" | "Export" | "Validate" => {
                                let (result, success) = match action {
                                    "SSA program" => (
                                        omskap_core::ssa::backend::rebuild(p),
                                        "SSA process rebuilt • exit and output match",
                                    ),
                                    "Rebuild program" => (
                                        native::rebuild(p),
                                        "Program rebuilt • exit and output match",
                                    ),
                                    "Export" => (
                                        native::export(p, addr),
                                        "Static executable saved in project",
                                    ),
                                    _ => (native::validate(p, addr), "Validation passed"),
                                };
                                // A rejected candidate is a completed run. Keep its saved
                                // report in the workbench, including the counterexample.
                                msg = match result {
                                    Ok(_) => success.into(),
                                    Err(e) if e.is::<native::Rejected>() => e.to_string(),
                                    Err(e) => return Err(e),
                                };
                            }
                            "Target" => {
                                let next = match p.config.cpu.as_str() {
                                    "Intel Meteor Lake" => "generic",
                                    "Generic x86-64" => "host",
                                    _ => "meteor",
                                };
                                p.set_profile(next)?;
                                if next == "host" {
                                    msg = "Host instruction set • artifacts may require this CPU"
                                        .into();
                                }
                            }
                            "Optimize" => {
                                p.config.optimize = !p.config.optimize;
                                p.save_history()?;
                            }
                            "Model" => {
                                p.config.model = dialog(&[
                                    "--entry",
                                    "--text=OpenAI model",
                                    "--entry-text",
                                    &p.config.model,
                                ])?;
                                p.config.effort = dialog(&[
                                    "--entry",
                                    "--text=Reasoning effort (blank to omit)",
                                    "--entry-text",
                                    &p.config.effort,
                                ])?;
                                p.save()?;
                            }
                            "Propose" | "Versions" | "Accept" | "Revert" => {
                                msg = match action {
                                    "Propose" => {
                                        let limit=dialog(&["--entry","--text=Send scalar context and corrections to OpenAI. Maximum paid attempts (1 to 3)","--entry-text","2"])?.parse()?;
                                        match ai::candidate::propose(
                                            p,
                                            addr,
                                            limit,
                                            &ai::OpenAi,
                                            &mut |i, n| {
                                                let _ = tx.send(Event::Progress(format!(
                                                    "Proposal {i} / {limit} • {n} bytes"
                                                )));
                                                control.load(Relaxed) != 2
                                            },
                                        ) {
                                            Ok(_) => {
                                                "Review validation results before accepting".into()
                                            }
                                            Err(e) => format!("{e:#}"),
                                        }
                                    }
                                    "Accept" => {
                                        let id=dialog(&["--entry","--text=Version number to revalidate and use for scalar export"])?.parse()?;
                                        ai::candidate::select(p, addr, Some(id))?
                                    }
                                    "Revert" => ai::candidate::select(p, addr, None)?,
                                    _ => "Proposal history".into(),
                                };
                                let _ =
                                    tx.send(Event::Detail(addr, ai::candidate::history(p, addr)));
                            }
                            "AI graph" => {
                                let order = ai::plan(p, addr, 32)?;
                                let prompt = format!(
                                    "Send focused context for up to {} functions to OpenAI ({})? Enter the maximum number of requests to allow. API charges may apply.",
                                    order.len(),
                                    p.config.model
                                );
                                let limit = dialog(&["--entry", "--text", &prompt])?.parse()?;
                                let result = ai::reconstruct_graph(
                                    p,
                                    addr,
                                    limit,
                                    &ai::OpenAi,
                                    &mut |ip, i, total, bytes| {
                                        let _ = tx.send(Event::Progress(format!(
                                            "Draft {i}/{total} • {ip:x} • {bytes} bytes"
                                        )));
                                        control.load(Relaxed) != 2
                                    },
                                );
                                msg = match result {
                                    Ok(count) => format!(
                                        "{} functions • {count} new review drafts",
                                        order.len()
                                    ),
                                    Err(e) => format!("{e:#}"),
                                };
                            }
                            "Reconstruct" => {
                                ai::reconstruct(p, addr, &ai::OpenAi, &mut |n| {
                                    let _ =
                                        tx.send(Event::Progress(format!("Streaming • {n} bytes")));
                                    control.load(Relaxed) != 2
                                })?;
                                msg = "Review draft available".into();
                            }
                            _ => (),
                        }
                        Ok((project, msg))
                    };
                    let result = perform();
                    if let Ok((p, _)) = &result
                        && matches!(
                            action,
                            "Open" | "Restore" | "New project" | "Discover" | "Explore" | "Target"
                        )
                    {
                        let mut candidates: BTreeMap<u64, &'static str> = p
                            .data
                            .functions
                            .keys()
                            .copied()
                            .filter_map(|ip| {
                                let graph = native::preflight(p, ip).ok()?;
                                let label = if graph.is_buffer() {
                                    "buffer"
                                } else if graph.count() > 1 {
                                    "graph"
                                } else {
                                    "scalar"
                                };
                                Some((ip, label))
                            })
                            .collect();
                        let startup = native::startup_preview(p).map_err(|e| format!("{e:#}"));
                        if startup.is_ok() {
                            candidates.insert(p.config.entry, "entry");
                        }
                        let _ = tx.send(Event::Candidates(candidates, startup));
                    }
                    let _ = tx.send(Event::Done(result));
                });
                cx.spawn(async move |this, cx| {
                    loop {
                        Timer::after(Duration::from_millis(70)).await;
                        let mut finished = false;
                        if this
                            .update(cx, |s, cx| {
                                for event in rx.try_iter() {
                                    match event {
                                        Event::Candidates(set, startup) => {
                                            s.startup = Some(startup);
                                            s.buildable = set;
                                            s.page = 0;
                                        }
                                        Event::Detail(ip, body) => {
                                            s.detail = Some((ip, body.into()))
                                        }
                                        Event::Search(q) => {
                                            s.query = q.to_lowercase();
                                            s.page = 0;
                                        }
                                        Event::Progress(line) => s.status = line,
                                        Event::Done(result) => {
                                            finished = true;
                                            s.busy = false;
                                            match result {
                                                Ok((p, msg)) => {
                                                    if matches!(
                                                        action,
                                                        "Open" | "Restore" | "New project"
                                                    ) {
                                                        s.query.clear();
                                                        s.filter_buildable = false;
                                                        s.block = None;
                                                        s.detail = None;
                                                        s.selected = p.config.entry;
                                                        s.page = 0;
                                                    }
                                                    if matches!(action, "Discover" | "Optimize") {
                                                        s.detail = None;
                                                    }
                                                    s.project = Some(p);
                                                    s.status = msg;
                                                }
                                                Err(e) => s.status = format!("{e:#}"),
                                            }
                                            s.logs.push(s.status.clone());
                                        }
                                    }
                                    cx.notify();
                                }
                            })
                            .is_err()
                            || finished
                        {
                            break;
                        }
                    }
                })
                .detach();
            }
        }
        cx.notify();
    }
}
use anyhow::Context as _;
fn row() -> Div {
    div().flex().items_center().gap_2()
}
fn col() -> Div {
    div().flex().flex_col().gap_2().min_h_0().min_w_0()
}
fn caption(s: impl Into<SharedString>) -> Div {
    div().text_xs().text_color(rgb(0x73dbce)).child(s.into())
}
fn button(label: &'static str, cx: &mut Context<Desk>) -> impl IntoElement {
    div()
        .id(label)
        .rounded_md()
        .px_3()
        .py_2()
        .bg(rgb(if label == "Discover" {
            0x17665f
        } else {
            0x243144
        }))
        .hover(|d| d.bg(rgb(0x39516b)))
        .cursor_pointer()
        .child(label)
        .on_click(cx.listener(move |s, _, _, cx| s.run(label, cx)))
}
fn block_link(label: String, target: Option<u64>, cx: &mut Context<Desk>) -> impl IntoElement {
    div()
        .id(SharedString::from(label.clone()))
        .px_2()
        .py_1()
        .rounded_md()
        .bg(rgb(0x243144))
        .hover(|d| d.bg(rgb(0x39516b)))
        .cursor_pointer()
        .child(label)
        .on_click(cx.listener(move |s, _, _, cx| {
            s.block = target;
            cx.notify()
        }))
}
fn pane(title: &'static str, body: String) -> impl IntoElement {
    col()
        .flex_1()
        .size_full()
        .bg(rgb(0x141d2a))
        .rounded_lg()
        .p_3()
        .child(caption(title))
        .child(
            div()
                .id(title)
                .overflow_scroll()
                .flex_1()
                .font_family("DejaVu Sans Mono")
                .text_size(px(13.))
                .line_height(px(22.))
                .child(body),
        )
}
impl Render for Desk {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = col()
            .size_full()
            .bg(rgb(0x0b111b))
            .text_color(rgb(0xdde6f1))
            .font_family("DejaVu Sans")
            .text_size(px(13.))
            .p_4()
            .gap_3();
        let mut bar = row().flex_wrap().child(
            div()
                .text_xl()
                .mr_4()
                .text_color(rgb(0x81eddb))
                .child("OMSKAP"),
        );
        for label in [
            "New project",
            "Open",
            "Save",
            "Target",
            "Discover",
            "Coverage",
            "Links",
            "Pause",
            "Resume",
            "Cancel",
        ] {
            bar = bar.child(button(label, cx));
        }
        root = root.child(bar.child(div().text_color(rgb(0xf5bd7b)).child(
            if self.busy && self.control.load(Relaxed) == 1 {
                "Paused".into()
            } else {
                self.status.clone()
            },
        )));
        let Some(p) = &self.project else {
            return root.child(
                col()
                    .flex_1()
                    .justify_center()
                    .items_center()
                    .child(caption("BINARY WORKBENCH    /    01"))
                    .child(div().text_3xl().child("Inspect an executable"))
                    .child("New project imports an x86-64 ELF or PE and starts discovery.")
                    .child("Open restores a saved project directory."),
            );
        };
        let c = &p.config;
        let entry = self.selected == c.entry;
        let process = entry && matches!(self.startup, Some(Ok(_)));
        root = root
            .child(
                row()
                    .flex_wrap()
                    .child(caption(p.dir.display().to_string()))
                    .child(format!(
                        "{}   •   {} bytes   •   entry {:x}    →    {} / {} / {} / {}",
                        c.source, c.bytes, c.entry, c.target, c.cpu, c.gpu, c.graphics
                    )),
            )
            .child(div().text_xs().text_color(rgb(0x91a6bc)).child(format!(
                "{}    SHA-256   {}   •   SQLite r{}",
                c.original.display(),
                c.sha256,
                p.revision()
            )));
        let mut list = col()
            .w(px(275.))
            .h_full()
            .bg(rgb(0x111a27))
            .rounded_lg()
            .p_3()
            .child(
                row()
                    .child(caption(format!("FUNCTIONS   {}", p.data.functions.len())))
                    .child(button("Search", cx)),
            )
            .child(button(
                if self.filter_buildable {
                    "Show all"
                } else {
                    "Buildable only"
                },
                cx,
            ))
            .child(self.query.clone());
        let mut items = col().id("functions").overflow_y_scroll().flex_1();
        let matches: Vec<_> = p
            .data
            .functions
            .values()
            .filter(|f| !self.filter_buildable || self.buildable.contains_key(&f.address))
            .filter(|f| {
                self.query.is_empty()
                    || f.sources()
                        .any(|source| source.to_lowercase().contains(&self.query))
                    || f.name.to_lowercase().contains(&self.query)
                    || format!("{:x}", f.address).contains(&self.query)
            })
            .collect();
        if matches.is_empty() {
            items = items.child("No matching functions");
        }
        for f in matches.iter().skip(self.page * 100).take(100) {
            let id = f.address;
            items = items.child(
                col()
                    .id(("fn", id))
                    .flex_none()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(if id == self.selected {
                        0x204747
                    } else {
                        0x1b2636
                    }))
                    .hover(|d| d.bg(rgb(0x334559)))
                    .cursor_pointer()
                    .child(f.name.clone())
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(0x9eb3cd))
                            .child(f.provenance()),
                    )
                    .child(caption(format!(
                        "{id:x}   {} B   calls {}   {}",
                        f.size(),
                        f.calls.len(),
                        if let Some(label) = self.buildable.get(&f.address) {
                            *label
                        } else if f.incomplete {
                            "partial"
                        } else {
                            "decoded"
                        }
                    )))
                    .on_click(cx.listener(move |s, _, _, cx| {
                        s.block = None;
                        s.selected = id;
                        cx.notify()
                    })),
            );
        }
        list = list.child(items);
        if matches.len() > 100 {
            let last = (matches.len() - 1) / 100;
            list =
                list.child(
                    row()
                        .child(div().id("prev").cursor_pointer().child("‹ Prev").on_click(
                            cx.listener(|s, _, _, cx| {
                                s.page = s.page.saturating_sub(1);
                                cx.notify()
                            }),
                        ))
                        .child(format!("{} / {}", self.page + 1, last + 1))
                        .child(div().id("next").cursor_pointer().child("Next ›").on_click(
                            cx.listener(move |s, _, _, cx| {
                                s.page = (s.page + 1).min(last);
                                cx.notify()
                            }),
                        )),
                );
        }
        let mut main = col().flex_1().h_full();
        if let Some(f) = p.data.functions.get(&self.selected) {
            let mut graph = row()
                .flex_wrap()
                .child(caption("CALL GRAPH"))
                .child(format!("{}  /  {}", f.name, f.provenance()));
            for n in p
                .data
                .functions
                .values()
                .filter(|n| n.calls.contains(&f.address) || f.calls.contains(&n.address))
                .take(12)
            {
                let id = n.address;
                graph = graph.child(
                    div()
                        .id(("edge", id))
                        .cursor_pointer()
                        .text_color(rgb(0x91baff))
                        .child(format!(
                            "{} {}",
                            if f.calls.contains(&id) { "→" } else { "←" },
                            n.name
                        ))
                        .on_click(cx.listener(move |s, _, _, cx| {
                            s.block = None;
                            s.selected = id;
                            cx.notify()
                        })),
                );
            }
            let mut asm = String::new();
            let mut ir = String::new();
            let blocks = f.blocks();
            let detail = self.detail.as_ref().filter(|(ip, _)| *ip == f.address);
            let mut flow = row()
                .child(button(
                    if detail.is_some() {
                        "Machine IR"
                    } else {
                        "SSA"
                    },
                    cx,
                ))
                .flex_wrap()
                .when(c.format == "Elf", |r| {
                    r.child(button("Trace", cx)).child(button("Explore", cx))
                })
                .when(c.format == "Elf", |r| r.child(button("SSA export", cx)))
                .when(entry && c.format == "Elf", |r| {
                    r.child(button("SSA program", cx))
                        .child(button("Auto build", cx))
                        .child(button("Hosted", cx))
                        .child(button("Guarded", cx))
                        .child(button("BOLT", cx))
                        .child(button("Load cases", cx))
                        .child(button("Benchmark", cx))
                })
                .child(caption(format!("BLOCKS   {}", blocks.len())))
                .child(block_link("All".into(), None, cx));
            if let Some(block) = blocks
                .iter()
                .find(|b| b.start == self.block.unwrap_or(f.address))
            {
                flow = flow.child(block_link(
                    format!("Focus {:x}", block.start),
                    Some(block.start),
                    cx,
                ));
                for (index, &target) in block.edges.iter().enumerate() {
                    let edge = match (block.edges.len(), index) {
                        (2, 0) => "Taken",
                        (2, 1) => "Fallthrough",
                        _ => "Next",
                    };
                    if blocks.iter().any(|b| b.start == target) {
                        flow = flow.child(block_link(
                            format!("{edge} → {target:x}"),
                            Some(target),
                            cx,
                        ));
                    } else {
                        flow = flow.child(format!("{edge} → {target:x} unresolved"));
                    }
                }
                if block.edges.is_empty() {
                    flow = flow.child("No known successors");
                }
            }
            for block in blocks
                .iter()
                .filter(|b| self.block.is_none_or(|ip| ip == b.start))
            {
                if blocks.len() > 1 {
                    let heading = format!("── {:08x} ──\n", block.start);
                    asm += &heading;
                    ir += &heading;
                }
                for i in &block.instructions {
                    asm += &format!("{:08x}   {}\n", i.ip, i.asm);
                    ir += &format!("{:x}  {} → {:x?}\n", i.ip, i.op, i.successors);
                }
            }
            let draft = p
                .data
                .drafts
                .iter()
                .rev()
                .find(|d| d.address == f.address)
                .map(|d| {
                    format!(
                        "{}\n{}\n{}\n{}",
                        d.model,
                        d.summary,
                        d.source,
                        format_args!("{}  Cost (USD): {:?}", d.usage, d.estimated_usd)
                    )
                })
                .unwrap_or_else(|| {
                    "No draft. Reconstruct sends selected context to OpenAI.".into()
                });
            main = main
                .child(graph)
                .child(flow)
                .child(
                    row()
                        .flex_1()
                        .min_h_0()
                        .child(pane("ASSEMBLY", asm))
                        .child(if let Some((_,text))=detail{pane("ANALYSIS   /   RESULTS", text.to_string())}else{pane("MACHINE IR   /   CFG", ir)}),
                )
                .child(
                    row()
                        .flex_1()
                        .min_h_0()
                        .child(pane(
                            "PSEUDOCODE",
                            match native::preflight(p, f.address) {
                                Ok(graph) => {
                                    let mut body = graph.preview(false);
                                    if c.optimize && graph.preview(true) != body {
                                        body += &format!(
                                            "\n\nProposed after folding • validate to publish\n{}",
                                            graph.preview(true)
                                        );
                                    }
                                    if graph.count() > 1 {
                                        body += &format!(
                                            "\n\nBuild includes {} functions",
                                            graph.count()
                                        );
                                    }
                                    body
                                }
                                Err(e) => match (&self.startup,entry){
                                    (Some(Ok(code)),true)=>code.clone(),
                                    (Some(Err(reason)),true)=>format!("Basic startup unavailable • {reason}\n\nBasic export unavailable • {e:#}"),
                                    _=>format!("Unavailable • {e:#}"),
                                },
                            },
                        ))
                        .child(pane("OPENAI   /   REVIEW", draft)),
                );
        }
        root.child(row().flex_1().min_h_0().child(list).child(main))
            .child(
                row()
                    .flex_wrap()
                    .child(button("Model", cx))
                    .child(format!("{} / {}", c.model, c.effort))
                    .child(button("Reconstruct", cx))
                    .child(button("AI graph", cx))
                    .when(
                        self.buildable
                            .get(&self.selected)
                            .is_some_and(|t| matches!(*t, "scalar" | "graph")),
                        |r| {
                            r.child(button("Propose", cx))
                                .child(button("Versions", cx))
                                .child(button("Accept", cx))
                                .child(button("Revert", cx))
                        },
                    )
                    .child(button("Optimize", cx))
                    .child(if c.optimize { "-O3" } else { "-O0" })
                    .child(if process {
                        row()
                            .child(button("Rebuild program", cx))
                            .child("Preserve entry and exit status")
                    } else if p
                        .data
                        .functions
                        .get(&self.selected)
                        .is_some_and(|f| self.buildable.contains_key(&f.address))
                    {
                        row()
                            .child(button("Validate", cx))
                            .child(button("Export", cx))
                            .child(if self.buildable.get(&self.selected) == Some(&"buffer") {
                                "4 inputs • compare return + 16 bytes"
                            } else {
                                "1 input • compare return"
                            })
                    } else {
                        row().child(
                            "Basic export unavailable • SSA export checks ELF support separately",
                        )
                    }),
            )
            .child(caption(
                native::last_report(p, self.selected)
                    .and_then(|s| s.lines().next())
                    .unwrap_or("No recorded validation for this function and profile")
                    .to_owned(),
            ))
            .child(
                div().text_xs().child(
                    self.logs
                        .iter()
                        .rev()
                        .take(4)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("   /   "),
                ),
            )
    }
}
fn main() {
    Application::new().run(|cx| {
        let bounds = Bounds::centered(None, size(px(1280.), px(820.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |window, cx| {
                window.set_window_title("Omskap");
                cx.new(|cx| {
                    let mut desk = Desk::default();
                    if std::env::args_os().nth(1).is_some() {
                        desk.run("Restore", cx);
                    }
                    cx.notify();
                    desk
                })
            },
        )
        .unwrap();
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        cx.activate(true);
    });
}
