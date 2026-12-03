use crate::fuzz_allowances::{FuzzSource, FuzzTree, fuzz_allowance_findings, is_fuzz_source};
use crate::fuzz_roots::{WorkspaceMember, fuzz_roots};
use crate::lint_tables::LintTableFinding;

const MANIFEST: &str = "fuzz/Cargo.toml";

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
pub fn read_the_fuzz_tree(
    tracked: &[String],
    members: &[WorkspaceMember],
    tree: &FuzzTree<'_>,
) -> FuzzTreeReading {
    let linked = fuzz_tree_symlinks(tracked, tree.is_symlinked);
    if !linked.is_empty() {
        return FuzzTreeReading {
            findings: linked,
            manifest: None,
        };
    }
    let Some(manifest) = (tree.read)(MANIFEST) else {
        return FuzzTreeReading {
            findings: vec![finding(MANIFEST, "cannot be read")],
            manifest: None,
        };
    };
    let (roots, mut findings) = fuzz_roots(&manifest, tracked, members);
    let mut paths: Vec<String> = tracked
        .iter()
        .filter(|path| is_fuzz_source(path))
        .cloned()
        .chain(roots)
        .collect();
    paths.sort();
    paths.dedup();
    let mut sources = Vec::new();
    for path in paths {
        match (tree.read)(&path) {
            Some(text) => sources.push(FuzzSource { path, text }),
            None => findings.push(finding(&path, "cannot be read")),
        }
    }
    findings.extend(fuzz_allowance_findings(&sources, tree));
    FuzzTreeReading {
        findings,
        manifest: Some(manifest),
    }
}
