//! Derive blocks from the persisted instruction graph, independent of traversal order.
use crate::{Function, Instruction};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub struct Block<'a> {
    pub start: u64,
    pub instructions: Vec<&'a Instruction>,
    pub edges: &'a [u64],
}

impl Function {
    pub fn blocks(&self) -> Vec<Block<'_>> {
        let mut remaining: BTreeMap<_, _> = self.code.iter().map(|i| (i.ip, i)).collect();
        let mut leaders = BTreeSet::from([self.address]);
        let mut reached = BTreeSet::new();
        for i in &self.code {
            for &target in &i.successors {
                let repeated = !reached.insert(target);
                if repeated
                    || i.successors.len() != 1
                    || i.ip.checked_add(i.bytes.len() as u64) != Some(target)
                    || i.op.starts_with("Jmp")
                {
                    leaders.insert(target);
                }
            }
        }
        let mut blocks = vec![];
        while let Some((start, mut current)) = remaining.pop_first() {
            let mut instructions = vec![current];
            while let [next] = current.successors.as_slice() {
                if leaders.contains(next) {
                    break;
                }
                let Some(i) = remaining.remove(next) else {
                    break;
                };
                instructions.push(i);
                current = i;
            }
            blocks.push(Block {
                start,
                instructions,
                edges: &current.successors,
            });
        }
        blocks
    }
    pub fn dot(&self) -> String {
        let blocks = self.blocks();
        let mut out = String::from("digraph cfg {\n  node [shape=box];\n");
        let known: BTreeSet<_> = blocks.iter().map(|b| b.start).collect();
        for b in blocks {
            writeln!(
                out,
                "  b{:x} [label=\"0x{:x} ({} instructions)\"];",
                b.start,
                b.start,
                b.instructions.len()
            )
            .unwrap();
            for (index, target) in b.edges.iter().enumerate() {
                if !known.contains(target) {
                    writeln!(
                        out,
                        "  b{target:x} [label=\"0x{target:x} unresolved\",style=dashed];"
                    )
                    .unwrap();
                }
                let label = match (b.edges.len(), index) {
                    (2, 0) => "taken",
                    (2, 1) => "fallthrough",
                    _ => "",
                };
                writeln!(out, "  b{:x} -> b{target:x} [label=\"{label}\"];", b.start).unwrap();
            }
        }
        out + "}\n"
    }
}
