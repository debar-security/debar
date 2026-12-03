use toml::{Table, Value};

use crate::fuzz_allowances::resolved;
use crate::lint_tables::LintTableFinding;

const MANIFEST: &str = "fuzz/Cargo.toml";
const LIBRARY_ROOT: &str = "fuzz/src/lib.rs";
const TARGET_KINDS: [&str; 4] = ["bin", "example", "test", "bench"];
const AUTO_DISCOVERED: [&str; 6] = [
    "fuzz/src/main.rs",
    "fuzz/src/bin/",
    "fuzz/examples/",
    "fuzz/tests/",
    "fuzz/benches/",
    "fuzz/build.rs",
];

#[must_use]
pub fn is_a_recognised_fuzz_target_location(path: &str) -> bool {
    let steps: Vec<&str> = path.split('/').collect();
    let is_rust = std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs");
    is_rust
        && match steps.as_slice() {
            ["fuzz", "src", "lib.rs"] => true,
            ["fuzz", "fuzz_targets", file] | ["crates", _, "fuzz_targets", file] => {
                !file.starts_with('.')
            }
            _ => false,
        }
}

fn finding(relaxation: &str) -> LintTableFinding {
    LintTableFinding::FuzzSourceRelaxesALint {
        path: MANIFEST.to_owned(),
        relaxation: relaxation.to_owned(),
    }
}

#[must_use]
pub fn fuzz_roots(manifest: &str, tracked: &[String]) -> (Vec<String>, Vec<LintTableFinding>) {
    let mut findings = Vec::new();
    let table = match manifest.parse::<Table>() {
        Ok(table) => table,
        Err(error) => {
            findings.push(finding(&format!("is not TOML: {error}")));
            return (Vec::new(), findings);
        }
    };
    if table
        .get("package")
        .and_then(Value::as_table)
        .is_some_and(|package| package.contains_key("build"))
    {
        findings.push(finding(
            "declares a build script, which is not a fuzz target",
        ));
    }
    let mut roots = vec![LIBRARY_ROOT.to_owned()];
    if let Some(Value::Table(library)) = table.get("lib") {
        declared(library, &mut roots, &mut findings);
    }
    for kind in TARGET_KINDS {
        let Some(Value::Array(targets)) = table.get(kind) else {
            continue;
        };
        for target in targets {
            match target {
                Value::Table(target) => declared(target, &mut roots, &mut findings),
                _ => findings.push(finding(&format!("declares a `{kind}` that is not a table"))),
            }
        }
    }
    for path in tracked {
        let steps: Vec<&str> = path.split('/').collect();
        if path.starts_with("fuzz/")
            && steps.contains(&".cargo")
            && matches!(steps.last(), Some(&"config" | &"config.toml"))
        {
            findings.push(finding(&format!(
                "has {path}, a Cargo configuration that could change what the fuzz build runs"
            )));
        }
        if AUTO_DISCOVERED.iter().any(|found| {
            if found.ends_with('/') {
                path.starts_with(found)
            } else {
                path == found
            }
        }) {
            findings.push(finding(&format!(
                "has {path}, which Cargo would discover as a target outside the recognised fuzz-target locations"
            )));
        }
    }
    roots.sort();
    roots.dedup();
    (roots, findings)
}

fn declared(target: &Table, roots: &mut Vec<String>, findings: &mut Vec<LintTableFinding>) {
    let Some(path) = target.get("path").and_then(Value::as_str) else {
        findings.push(finding("declares a target without a plain `path`"));
        return;
    };
    match resolved(MANIFEST, path) {
        Some(resolved) if is_a_recognised_fuzz_target_location(&resolved) => roots.push(resolved),
        _ => findings.push(finding(&format!(
            "declares the target {path}, which is not in a recognised fuzz-target location or does not end in .rs"
        ))),
    }
}
