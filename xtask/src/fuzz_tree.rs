use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::fuzz_allowances::{FuzzSource, FuzzTree, fuzz_allowance_findings, is_fuzz_source};
use crate::fuzz_roots::{WorkspaceMember, fuzz_roots};
use crate::lint_tables::LintTableFinding;

const MANIFEST: &str = "fuzz/Cargo.toml";
const BUILD_DIRECTORY: &str = "fuzz/target";

pub struct FuzzTreeReading {
    pub findings: Vec<LintTableFinding>,
    pub manifest: Option<String>,
}

fn finding(path: &str, relaxation: &str) -> LintTableFinding {
    LintTableFinding::FuzzSourceRelaxesALint {
        path: path.to_owned(),
        relaxation: relaxation.to_owned(),
    }
}

#[must_use]
pub fn is_in_the_fuzz_tree(path: &str) -> bool {
    path.starts_with("fuzz/") || is_fuzz_source(path) || path.contains("/fuzz_targets/")
}

#[must_use]
pub fn fuzz_tree_symlinks(
    tracked: &[String],
    is_symlinked: &dyn Fn(&str) -> bool,
) -> Vec<LintTableFinding> {
    tracked
        .iter()
        .filter(|path| is_in_the_fuzz_tree(path) && is_symlinked(path))
        .map(|path| finding(path, "is, or lies under, a symlink in the fuzz tree"))
        .collect()
}

#[must_use]
pub fn files_on_disk(tree: &FuzzTree<'_>) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec!["fuzz".to_owned()];
    for entry in (tree.list)("crates") {
        if let Some(name) = entry.strip_suffix('/') {
            pending.push(format!("crates/{name}/fuzz_targets"));
        }
    }
    while let Some(directory) = pending.pop() {
        for entry in (tree.list)(&directory) {
            if let Some(name) = entry.strip_suffix('/') {
                let child = format!("{directory}/{name}");
                if child != BUILD_DIRECTORY {
                    pending.push(child);
                }
            } else {
                found.push(format!("{directory}/{entry}"));
            }
        }
    }
    found
}

#[must_use]
pub fn read_the_fuzz_tree(
    tracked: &[String],
    members: &[WorkspaceMember],
    tree: &FuzzTree<'_>,
) -> FuzzTreeReading {
    let mut present: Vec<String> = tracked.to_vec();
    present.extend(files_on_disk(tree));
    present.sort();
    present.dedup();
    let refused = |findings: Vec<LintTableFinding>| FuzzTreeReading {
        findings,
        manifest: None,
    };
    let linked = fuzz_tree_symlinks(&present, tree.is_symlinked);
    if !linked.is_empty() {
        return refused(linked);
    }
    if (tree.is_symlinked)(MANIFEST) {
        return refused(vec![finding(
            MANIFEST,
            "is, or lies under, a symlink in the fuzz tree",
        )]);
    }
    let snapshot: RefCell<BTreeMap<String, String>> = RefCell::new(BTreeMap::new());
    let stable = |path: &str| {
        let text = (tree.read)(path)?;
        snapshot.borrow_mut().insert(path.to_owned(), text.clone());
        Some(text)
    };
    let Some(manifest) = stable(MANIFEST) else {
        return refused(vec![finding(MANIFEST, UNREADABLE)]);
    };
    let (roots, mut findings) = fuzz_roots(&manifest, &present, members);
    let linked_roots: Vec<LintTableFinding> = roots
        .iter()
        .filter(|root| (tree.is_symlinked)(root))
        .map(|root| finding(root, "is, or lies under, a symlink in the fuzz tree"))
        .collect();
    if !linked_roots.is_empty() {
        return refused(linked_roots);
    }
    let mut paths: Vec<String> = present
        .iter()
        .filter(|path| is_fuzz_source(path))
        .cloned()
        .chain(roots)
        .collect();
    paths.sort();
    paths.dedup();
    let mut sources = Vec::new();
    for path in paths {
        match stable(&path) {
            Some(text) => sources.push(FuzzSource { path, text }),
            None => findings.push(finding(&path, UNREADABLE)),
        }
    }
    findings.extend(fuzz_allowance_findings(
        &sources,
        &FuzzTree {
            read: &stable,
            is_symlinked: tree.is_symlinked,
            list: tree.list,
        },
    ));
    for (path, text) in snapshot.into_inner() {
        if (tree.read)(&path).as_deref() != Some(text.as_str()) {
            findings.push(finding(&path, "changed while the check ran"));
        }
    }
    FuzzTreeReading {
        findings,
        manifest: Some(manifest),
    }
}

const UNREADABLE: &str = "cannot be read";
