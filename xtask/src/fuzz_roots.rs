use toml::{Table, Value};

use crate::fuzz_allowances::resolved;
use crate::lint_tables::LintTableFinding;

const MANIFEST: &str = "fuzz/Cargo.toml";
const LIBRARY_ROOT: &str = "fuzz/src/lib.rs";
const TOP_LEVEL_KEYS: [&str; 6] = [
    "package",
    "dependencies",
    "workspace",
    "lints",
    "lib",
    "bin",
];
const PACKAGE_KEYS: [&str; 6] = [
    "name", "version", "edition", "license", "publish", "metadata",
];
const TARGET_KEYS: [&str; 5] = ["name", "path", "test", "doc", "bench"];
const DEPENDENCY_KEYS: [&str; 4] = ["version", "default-features", "features", "path"];
const AUTO_DISCOVERED: [&str; 6] = [
    "fuzz/src/main.rs",
    "fuzz/src/bin/",
    "fuzz/examples/",
    "fuzz/tests/",
    "fuzz/benches/",
    "fuzz/build.rs",
];

pub struct WorkspaceMember {
    pub name: String,
    pub directory: String,
}

#[must_use]
pub fn is_a_recognised_fuzz_target_location(path: &str) -> bool {
    path == LIBRARY_ROOT || is_a_fuzz_target_path(path)
}

fn is_a_fuzz_target_path(path: &str) -> bool {
    let steps: Vec<&str> = path.split('/').collect();
    let is_rust = std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs");
    is_rust
        && match steps.as_slice() {
            ["fuzz", "fuzz_targets", file] | ["crates", _, "fuzz_targets", file] => {
                !file.starts_with('.')
            }
            _ => false,
        }
}

#[must_use]
pub fn pinned_channel(toolchain_file: &str) -> Option<String> {
    let table = toolchain_file.parse::<Table>().ok()?;
    let channel = table
        .get("toolchain")?
        .as_table()?
        .get("channel")?
        .as_str()?;
    is_an_exact_version(&format!("={channel}")).then(|| channel.to_owned())
}

fn finding(relaxation: &str) -> LintTableFinding {
    LintTableFinding::FuzzSourceRelaxesALint {
        path: MANIFEST.to_owned(),
        relaxation: relaxation.to_owned(),
    }
}

pub const DEPENDENCY_TABLES_THE_SCHEMA_DOES_NOT_HOLD: [&str; 5] = [
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
    "target",
];

#[must_use]
pub fn is_a_rust_source_cargo_would_see(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    !name.starts_with('.')
        && std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "rs")
}

fn is_in_a_fuzz_targets_directory(path: &str) -> bool {
    let steps: Vec<&str> = path.split('/').collect();
    matches!(
        steps.as_slice(),
        ["fuzz", "fuzz_targets", _, ..] | ["crates", _, "fuzz_targets", _, ..]
    )
}

#[must_use]
pub fn fuzz_roots(
    manifest: &str,
    tracked: &[String],
    members: &[WorkspaceMember],
) -> (Vec<String>, Vec<LintTableFinding>) {
    let mut findings = Vec::new();
    let table = match manifest.parse::<Table>() {
        Ok(table) => table,
        Err(error) => {
            findings.push(finding(&format!("is not TOML: {error}")));
            return (Vec::new(), findings);
        }
    };
    let mut roots = vec![LIBRARY_ROOT.to_owned()];
    for (key, value) in &table {
        if !TOP_LEVEL_KEYS.contains(&key.as_str()) {
            findings.push(finding(&format!(
                "declares `{key}`, which the manifest schema does not hold"
            )));
            continue;
        }
        match (key.as_str(), value) {
            ("package", Value::Table(package)) => package_findings(package, &mut findings),
            ("workspace", Value::Table(workspace)) => workspace_findings(workspace, &mut findings),
            ("dependencies", Value::Table(dependencies)) => {
                dependency_findings(dependencies, members, &mut findings);
            }
            ("lib", Value::Table(library)) => declared(library, false, &mut roots, &mut findings),
            ("bin", Value::Array(targets)) => {
                for target in targets {
                    match target {
                        Value::Table(target) => declared(target, true, &mut roots, &mut findings),
                        _ => findings.push(finding("declares a `bin` that is not a table")),
                    }
                }
            }
            ("lints", Value::Table(_)) => {}
            _ => findings.push(finding(&format!(
                "declares `{key}` in a shape the manifest schema does not hold"
            ))),
        }
    }
    if !table.contains_key("package") {
        findings.push(finding(
            "declares no `package`, which names the fuzz crate and marks it for cargo-fuzz",
        ));
    }
    if !table.contains_key("workspace") {
        findings.push(finding(
            "declares no `workspace` of `members = [\".\"]`, which keeps the fuzz crate a workspace of its own",
        ));
    }
    roots.sort();
    roots.dedup();
    for path in tracked {
        tracked_file_findings(path, &roots, &mut findings);
    }
    (roots, findings)
}

fn tracked_file_findings(path: &str, roots: &[String], findings: &mut Vec<LintTableFinding>) {
    let steps: Vec<&str> = path.split('/').collect();
    if path.starts_with("fuzz/")
        && steps.contains(&".cargo")
        && matches!(steps.last(), Some(&"config" | &"config.toml"))
    {
        findings.push(finding(&format!(
            "has {path}, a Cargo configuration that could change what the fuzz build runs"
        )));
    }
    if path.starts_with("fuzz/")
        && matches!(
            steps.last(),
            Some(&"rust-toolchain" | &"rust-toolchain.toml")
        )
    {
        findings.push(finding(&format!(
            "has {path}, a toolchain file that could pick another compiler for the fuzz build"
        )));
    }
    if AUTO_DISCOVERED.iter().any(|found| {
        if found.ends_with('/') {
            path.starts_with(found) && is_a_rust_source_cargo_would_see(path)
        } else {
            path == *found
        }
    }) {
        findings.push(finding(&format!(
            "has {path}, which Cargo would discover as a target outside the recognised fuzz-target locations"
        )));
    }
    if is_in_a_fuzz_targets_directory(path)
        && is_a_rust_source_cargo_would_see(path)
        && !roots.iter().any(|root| root == path)
    {
        findings.push(finding(&format!(
            "has {path} in a fuzz_targets directory, which fuzz/Cargo.toml does not declare"
        )));
    }
}

fn package_findings(package: &Table, findings: &mut Vec<LintTableFinding>) {
    if !package.contains_key("metadata") {
        findings.push(finding(
            "declares no `package.metadata` of `cargo-fuzz = true`, which marks the crate as the fuzz crate",
        ));
    }
    for (key, value) in package {
        if !PACKAGE_KEYS.contains(&key.as_str()) {
            findings.push(finding(&format!(
                "declares `package.{key}`, which the manifest schema does not hold"
            )));
        } else if key == "metadata" {
            let only_cargo_fuzz = value.as_table().is_some_and(|metadata| {
                metadata.len() == 1 && metadata.get("cargo-fuzz") == Some(&Value::Boolean(true))
            });
            if !only_cargo_fuzz {
                findings.push(finding(
                    "declares `package.metadata` other than `cargo-fuzz = true`",
                ));
            }
        }
    }
}

fn workspace_findings(workspace: &Table, findings: &mut Vec<LintTableFinding>) {
    let only_itself = workspace.len() == 1
        && workspace
            .get("members")
            .and_then(Value::as_array)
            .is_some_and(|members| {
                members.len() == 1 && members.first().and_then(Value::as_str) == Some(".")
            });
    if !only_itself {
        findings.push(finding(
            "declares a `workspace` other than `members = [\".\"]`",
        ));
    }
}

#[must_use]
pub fn is_an_exact_version(requirement: &str) -> bool {
    requirement.strip_prefix('=').is_some_and(|version| {
        let parts: Vec<&str> = version.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|digit| digit.is_ascii_digit()))
    })
}

fn dependency_findings(
    dependencies: &Table,
    members: &[WorkspaceMember],
    findings: &mut Vec<LintTableFinding>,
) {
    for (name, value) in dependencies {
        if let Some(refusal) = dependency_refusal(name, value, members) {
            findings.push(finding(&format!(
                "declares the dependency {name}, {refusal}"
            )));
        }
    }
}

#[must_use]
pub fn dependency_refusal(
    name: &str,
    dependency: &Value,
    members: &[WorkspaceMember],
) -> Option<String> {
    match dependency {
        Value::String(requirement) if is_an_exact_version(requirement) => None,
        Value::Table(table) => refusal_of_a_dependency(name, table, members),
        _ => Some("as something other than a crates.io `=` version or a workspace path".to_owned()),
    }
}

fn refusal_of_a_dependency(
    name: &str,
    dependency: &Table,
    members: &[WorkspaceMember],
) -> Option<String> {
    if let Some(key) = dependency
        .keys()
        .find(|key| !DEPENDENCY_KEYS.contains(&key.as_str()))
    {
        return Some(format!(
            "with `{key}`, which the schema does not hold (no rename, git, registry or optional dependency)"
        ));
    }
    match (dependency.get("version"), dependency.get("path")) {
        (Some(Value::String(requirement)), None) if is_an_exact_version(requirement) => {
            let features_hold_strings = dependency.get("features").is_none_or(|features| {
                features
                    .as_array()
                    .is_some_and(|names| names.iter().all(Value::is_str))
            });
            let default_features_hold_a_boolean = dependency
                .get("default-features")
                .is_none_or(Value::is_bool);
            if !features_hold_strings {
                Some("with `features` that is not an array of strings".to_owned())
            } else if !default_features_hold_a_boolean {
                Some("with `default-features` that is not a boolean".to_owned())
            } else {
                None
            }
        }
        (None, Some(Value::String(path))) => {
            if let Some(key) = ["features", "default-features"]
                .into_iter()
                .find(|key| dependency.contains_key(*key))
            {
                return Some(format!(
                    "a path dependency with `{key}`, which changes what the member compiles"
                ));
            }
            let is_a_member = resolved(MANIFEST, path).is_some_and(|directory| {
                members
                    .iter()
                    .any(|member| member.directory == directory && member.name == name)
            });
            (!is_a_member).then(|| {
                "whose path is not the directory of a root workspace member of that name".to_owned()
            })
        }
        _ => {
            Some("which is neither an exact crates.io `=` version nor a workspace path".to_owned())
        }
    }
}

fn declared(
    target: &Table,
    is_a_bin: bool,
    roots: &mut Vec<String>,
    findings: &mut Vec<LintTableFinding>,
) {
    if is_a_bin {
        if target
            .get("name")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            findings.push(finding(
                "declares a `bin` without a non-empty string `name`",
            ));
        }
        for key in ["test", "doc", "bench"] {
            if target.get(key) != Some(&Value::Boolean(false)) {
                findings.push(finding(&format!(
                    "declares a `bin` without `{key} = false`, which each fuzz target sets explicitly"
                )));
            }
        }
    }
    if let Some(key) = target
        .keys()
        .find(|key| !TARGET_KEYS.contains(&key.as_str()))
    {
        findings.push(finding(&format!(
            "declares a target with `{key}`, which the manifest schema does not hold"
        )));
    }
    let Some(path) = target.get("path").and_then(Value::as_str) else {
        findings.push(finding("declares a target without a plain `path`"));
        return;
    };
    let holds_the_target = |resolved: &str| {
        if is_a_bin {
            is_a_fuzz_target_path(resolved)
        } else {
            resolved == LIBRARY_ROOT
        }
    };
    match resolved(MANIFEST, path) {
        Some(resolved) if holds_the_target(&resolved) => roots.push(resolved),
        _ => findings.push(finding(&format!(
            "declares the target {path}, which is not in a recognised fuzz-target location or does not end in .rs"
        ))),
    }
}
