#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use toml::Table;

const WORKFLOW: &str = ".github/workflows/continuous-fuzzing.yml";

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn read(relative: &str) -> String {
    fs::read_to_string(repository_root().join(relative)).unwrap()
}

fn manifest(relative: &str) -> Table {
    read(relative).parse::<Table>().unwrap()
}

fn crate_directory_of(path_dependency: &str) -> Option<String> {
    let after = path_dependency
        .trim_start_matches("../")
        .strip_prefix("crates/")?;
    Some(after.split('/').next()?.to_owned())
}

fn directories_the_workflow_leaves_out() -> BTreeSet<String> {
    read(WORKFLOW)
        .lines()
        .filter_map(|line| {
            let entry = line.trim().strip_prefix("- \"!crates/")?;
            Some(entry.strip_suffix("/**\"")?.to_owned())
        })
        .collect()
}

fn directory_of_workspace_dependency(root_manifest: &Table, name: &str) -> Option<String> {
    let path = root_manifest
        .get("workspace")?
        .get("dependencies")?
        .get(name)?
        .get("path")?
        .as_str()?;
    crate_directory_of(path)
}

fn crate_directories_the_fuzz_targets_compile() -> BTreeSet<String> {
    let root_manifest = manifest("Cargo.toml");
    let fuzz_manifest = manifest("fuzz/Cargo.toml");
    let mut found = BTreeSet::new();
    let mut waiting: Vec<String> = fuzz_manifest["dependencies"]
        .as_table()
        .unwrap()
        .values()
        .filter_map(|dependency| crate_directory_of(dependency.get("path")?.as_str()?))
        .collect();
    for target in fuzz_manifest["bin"].as_array().unwrap() {
        if let Some(directory) = crate_directory_of(target["path"].as_str().unwrap()) {
            waiting.push(directory);
        }
    }
    while let Some(directory) = waiting.pop() {
        if !found.insert(directory.clone()) {
            continue;
        }
        let crate_manifest = manifest(&format!("crates/{directory}/Cargo.toml"));
        for table in ["dependencies", "build-dependencies"] {
            let Some(dependencies) = crate_manifest.get(table).and_then(|value| value.as_table())
            else {
                continue;
            };
            waiting.extend(
                dependencies
                    .keys()
                    .filter_map(|name| directory_of_workspace_dependency(&root_manifest, name)),
            );
        }
    }
    found
}

#[test]
fn every_crate_the_fuzz_targets_compile_starts_the_pull_request_fuzzing() {
    let left_out = directories_the_workflow_leaves_out();
    let compiled = crate_directories_the_fuzz_targets_compile();

    assert!(!compiled.is_empty());
    let wrongly_left_out: Vec<_> = compiled.intersection(&left_out).collect();
    assert!(
        wrongly_left_out.is_empty(),
        "{WORKFLOW} leaves out {wrongly_left_out:?}, which the fuzz targets compile: a change there would not be fuzzed on its pull request"
    );
}

#[test]
fn every_crate_directory_the_pull_request_fuzzing_leaves_out_exists() {
    let left_out = directories_the_workflow_leaves_out();

    assert!(!left_out.is_empty());
    for directory in &left_out {
        assert!(
            repository_root()
                .join("crates")
                .join(directory)
                .join("Cargo.toml")
                .is_file(),
            "{WORKFLOW} leaves out crates/{directory}, which does not exist; remove the entry"
        );
    }
}

#[test]
fn every_file_the_fuzz_crate_includes_by_path_starts_the_pull_request_fuzzing() {
    let workflow = read(WORKFLOW);
    let left_out = directories_the_workflow_leaves_out();
    let mut included = 0;

    for entry in fs::read_dir(repository_root().join("fuzz/src")).unwrap() {
        let source = fs::read_to_string(entry.unwrap().path()).unwrap();
        for line in source.lines() {
            let Some(path) = line
                .trim()
                .strip_prefix("#[path = \"../../")
                .and_then(|rest| rest.strip_suffix("\"]"))
            else {
                continue;
            };
            included += 1;
            let covered = match path.strip_prefix("crates/") {
                Some(inside) => !left_out.contains(inside.split('/').next().unwrap()),
                None => workflow.contains(&format!("\"{path}\"")),
            };
            assert!(
                covered,
                "{WORKFLOW} does not start on a change to {path}, which the fuzz crate includes"
            );
        }
    }
    assert!(included > 0);
}
