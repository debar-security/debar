use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use crate::fuzz_allowances::{FuzzSource, FuzzTree, fuzz_allowance_findings, is_fuzz_source};
use crate::fuzz_roots::{WorkspaceMember, fuzz_roots};
use crate::lint_tables::LintTableFinding;

const MANIFEST: &str = "fuzz/Cargo.toml";
const BUILD_DIRECTORY: &str = "fuzz/target";

pub struct FuzzTreeReading {
    pub findings: Vec<LintTableFinding>,
    pub manifest: Option<String>,
    pub checked: BTreeMap<String, String>,
}

impl FuzzTreeReading {
    #[must_use]
    pub fn refused(findings: Vec<LintTableFinding>) -> Self {
        Self {
            findings,
            manifest: None,
            checked: BTreeMap::new(),
        }
    }
}

#[must_use]
pub fn paths_changed_between(
    checked: &BTreeMap<String, String>,
    now: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut paths: Vec<String> = checked
        .keys()
        .chain(now.keys())
        .filter(|path| checked.get(*path) != now.get(*path))
        .cloned()
        .collect();
    paths.sort();
    paths.dedup();
    paths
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
pub fn the_fuzz_tree_screen(
    tracked: &[String],
    is_symlinked: &dyn Fn(&str) -> bool,
) -> Vec<LintTableFinding> {
    let mut findings = fuzz_tree_symlinks(tracked, is_symlinked);
    if !tracked.iter().any(|path| path == MANIFEST) && is_symlinked(MANIFEST) {
        findings.push(finding(
            MANIFEST,
            "is, or lies under, a symlink in the fuzz tree",
        ));
    }
    findings
}

pub fn files_on_disk(tree: &FuzzTree<'_>) -> Result<Vec<String>, Vec<LintTableFinding>> {
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    let mut pending = vec!["fuzz".to_owned()];
    let mut list = |directory: &str| {
        if (tree.is_symlinked)(directory) {
            unreadable.push(finding(
                directory,
                "is, or lies under, a symlink in the fuzz tree, so it is not listed",
            ));
            return Vec::new();
        }
        match (tree.list)(directory) {
            Ok(entries) => entries,
            Err(reason) => {
                unreadable.push(finding(
                    directory,
                    &format!("cannot be inspected: {reason}"),
                ));
                Vec::new()
            }
        }
    };
    for entry in list("crates") {
        if let Some(name) = entry.strip_suffix('/') {
            pending.push(format!("crates/{name}/fuzz_targets"));
        }
    }
    while let Some(directory) = pending.pop() {
        for entry in list(&directory) {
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
    if unreadable.is_empty() {
        Ok(found)
    } else {
        Err(unreadable)
    }
}

#[must_use]
pub fn read_the_fuzz_tree(
    tracked: &[String],
    members: &[WorkspaceMember],
    tree: &FuzzTree<'_>,
) -> FuzzTreeReading {
    let mut present: Vec<String> = tracked.to_vec();
    match files_on_disk(tree) {
        Ok(on_disk) => present.extend(on_disk),
        Err(unreadable) => {
            return FuzzTreeReading::refused(unreadable);
        }
    }
    present.sort();
    present.dedup();
    let refused = FuzzTreeReading::refused;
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
        if let Some(first) = snapshot.borrow().get(path) {
            return Some(first.clone());
        }
        let text = (tree.read)(path)?;
        Some(
            snapshot
                .borrow_mut()
                .entry(path.to_owned())
                .or_insert(text)
                .clone(),
        )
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
            exists: tree.exists,
        },
    ));
    let checked = snapshot.into_inner();
    for (path, text) in &checked {
        if (tree.read)(path).as_deref() != Some(text.as_str()) {
            findings.push(finding(path, "changed while the check ran"));
        }
    }
    FuzzTreeReading {
        findings,
        manifest: Some(manifest),
        checked,
    }
}

const UNREADABLE: &str = "cannot be read";

pub fn list_directory(root: &Path, directory: &str) -> Result<Vec<String>, String> {
    let entries = match std::fs::read_dir(root.join(directory)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("cannot list {directory}: {error}")),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot list {directory}: {error}"))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str().map(str::to_owned) else {
            return Err(format!(
                "cannot list {directory}: {} is not a UTF-8 file name",
                file_name.as_encoded_bytes().escape_ascii()
            ));
        };
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|error| format!("cannot inspect {directory}/{name}: {error}"))?;
        names.push(if metadata.file_type().is_dir() {
            format!("{name}/")
        } else {
            name
        });
    }
    Ok(names)
}

#[must_use]
pub fn lies_under_a_symlink(root: &Path, path: &str) -> bool {
    let mut walked = root.to_path_buf();
    path.split('/').any(|step| {
        walked.push(step);
        match std::fs::symlink_metadata(&walked) {
            Ok(metadata) => metadata.file_type().is_symlink(),
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    })
}
