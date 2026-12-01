#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use acceptance::{release_binaries, scratch_directory, write_file};

struct Listed {
    value: String,
    source: String,
}

fn debar_settings(arguments: &[&str], environment: &[(&str, &str)]) -> Output {
    let mut command = Command::new(&release_binaries().unwrap().debar);
    command.env_clear().arg("settings").args(arguments);
    for (variable, value) in environment {
        command.env(variable, value);
    }
    command.output().unwrap()
}

fn listed(arguments: &[&str], environment: &[(&str, &str)]) -> BTreeMap<String, Listed> {
    let output = debar_settings(arguments, environment);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let (name, rest) = line.split_once(" = ").unwrap();
            let (value, source) = rest.split_once(" # ").unwrap();
            (
                name.to_owned(),
                Listed {
                    value: value.to_owned(),
                    source: source.to_owned(),
                },
            )
        })
        .collect()
}

fn refusal(arguments: &[&str], environment: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let output = debar_settings(arguments, environment);
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn settings_file(test: &str, contents: &str) -> PathBuf {
    let path = scratch_directory(test).unwrap().join("settings.toml");
    write_file(&path, contents.as_bytes()).unwrap();
    path
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn described() -> Vec<BTreeMap<String, String>> {
    let output = debar_settings(&["--describe"], &[]);
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            let mut fields = BTreeMap::new();
            for line in block.lines() {
                if let Some(field) = line.strip_prefix("#   ") {
                    let (key, value) = field.split_once(": ").unwrap();
                    fields.insert(key.to_owned(), value.to_owned());
                } else if let Some(name) = line.strip_prefix("# ") {
                    fields.insert("name".to_owned(), name.to_owned());
                } else {
                    fields.insert("line".to_owned(), line.to_owned());
                }
            }
            fields
        })
        .collect()
}

fn is_scoped_name(name: &str) -> bool {
    let words = |part: &str| {
        !part.is_empty()
            && part
                .split('-')
                .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
    };
    name.split_once('.')
        .is_some_and(|(scope, setting)| words(scope) && words(setting))
}

#[test]
fn every_setting_has_a_scoped_name_a_type_a_default_a_unit_and_a_description() {
    const REQUIREMENT: &str =
        "Every Setting Has A Scoped Name, A Type, A Default, A Unit And A Description";
    let settings = described();
    assert!(settings.len() >= 17, "{REQUIREMENT}");
    let mut names: Vec<&String> = settings.iter().map(|fields| &fields["name"]).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), settings.len(), "{REQUIREMENT}");
    for fields in &settings {
        let name = &fields["name"];
        assert!(is_scoped_name(name), "{REQUIREMENT}: {name}");
        for field in ["does", "type", "unit", "default", "per-request", "applies"] {
            assert!(
                fields.get(field).is_some_and(|value| !value.is_empty()),
                "{REQUIREMENT}: {name} has no {field}"
            );
        }
        assert!(
            ["yes", "no"].contains(&fields["per-request"].as_str()),
            "{REQUIREMENT}"
        );
        assert!(
            ["live", "at restart"].contains(&fields["applies"].as_str()),
            "{REQUIREMENT}"
        );
        assert!(
            fields["line"].starts_with(&format!("{name} = {} # ", fields["default"])),
            "{REQUIREMENT}: {name}"
        );
        if fields.contains_key("bounds") || fields["type"] != "switch" {
            assert!(
                fields.get("bounds").is_some_and(|text| !text.is_empty())
                    && fields.get("sizing").is_some_and(|text| !text.is_empty()),
                "{REQUIREMENT}: {name} bounds a resource and says neither what nor how it sizes the machine"
            );
        }
    }
}

#[test]
fn a_setting_is_set_on_the_command_line_by_its_scoped_name() {
    const REQUIREMENT: &str = "A Setting Is Set On The Command Line By Its Scoped Name";
    let settings = listed(
        &["--limits.file-size=10MiB", "--matching.every-match=true"],
        &[],
    );
    assert_eq!(
        settings["limits.file-size"].value, "\"10MiB\"",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.file-size"].source, "command line",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["matching.every-match"].value, "true",
        "{REQUIREMENT}"
    );
}

#[test]
fn a_setting_is_set_in_the_settings_file_under_its_scope_s_table() {
    const REQUIREMENT: &str = "A Setting Is Set In The Settings File Under Its Scope's Table";
    let file = settings_file(
        "settings-file",
        "[limits]\nfile-size = \"10MiB\"\nfiles = 25\ndepth = \"3\"\nscan-time = \"unbounded\"\n\n[matching]\nevery-match = true\n",
    );
    let settings = listed(&["--settings-file", path_text(&file)], &[]);
    let from_file = format!("settings file {}", file.display());
    for (name, value) in [
        ("limits.file-size", "\"10MiB\""),
        ("limits.files", "25"),
        ("limits.depth", "3"),
        ("limits.scan-time", "\"unbounded\""),
        ("matching.every-match", "true"),
    ] {
        assert_eq!(settings[name].value, value, "{REQUIREMENT}: {name}");
        assert_eq!(settings[name].source, from_file, "{REQUIREMENT}: {name}");
    }
}

#[test]
fn a_setting_is_set_by_the_environment_variable_its_name_gives() {
    const REQUIREMENT: &str = "A Setting Is Set By The Environment Variable Its Name Gives";
    let settings = listed(&[], &[("DEBAR_LIMITS__FILE_SIZE", "10MiB")]);
    assert_eq!(
        settings["limits.file-size"].value, "\"10MiB\"",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.file-size"].source, "environment DEBAR_LIMITS__FILE_SIZE",
        "{REQUIREMENT}"
    );
    for fields in described() {
        let name = &fields["name"];
        let (scope, setting) = name.split_once('.').unwrap();
        let variable = format!(
            "DEBAR_{}__{}",
            scope.to_ascii_uppercase().replace('-', "_"),
            setting.to_ascii_uppercase().replace('-', "_")
        );
        assert_eq!(fields["environment"], variable, "{REQUIREMENT}");
    }
}

#[test]
fn the_command_line_wins_over_the_environment_and_the_environment_over_the_settings_file() {
    const REQUIREMENT: &str =
        "The Command Line Wins Over The Environment, And The Environment Over The Settings File";
    let file = settings_file(
        "settings-precedence",
        "[limits]\nfile-size = \"1MiB\"\nscan-size = \"1MiB\"\nfiles = 1\n",
    );
    let settings = listed(
        &[
            "--settings-file",
            path_text(&file),
            "--limits.file-size=3MiB",
        ],
        &[
            ("DEBAR_LIMITS__FILE_SIZE", "2MiB"),
            ("DEBAR_LIMITS__SCAN_SIZE", "2MiB"),
        ],
    );
    assert_eq!(
        settings["limits.file-size"].value, "\"3MiB\"",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.scan-size"].value, "\"2MiB\"",
        "{REQUIREMENT}"
    );
    assert_eq!(settings["limits.files"].value, "1", "{REQUIREMENT}");
    assert_eq!(settings["limits.depth"].value, "16", "{REQUIREMENT}");
    assert_eq!(settings["limits.depth"].source, "default", "{REQUIREMENT}");
}

#[test]
fn sizes_and_durations_take_units_and_an_unbounded_value_is_written_unbounded() {
    const REQUIREMENT: &str =
        "Sizes And Durations Take Units, And An Unbounded Value Is Written unbounded";
    let settings = listed(
        &[
            "--limits.file-size=2048KiB",
            "--limits.scan-size=unbounded",
            "--limits.scan-time=90s",
            "--limits.decoded-script-size=0B",
        ],
        &[],
    );
    assert_eq!(
        settings["limits.file-size"].value, "\"2MiB\"",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.scan-size"].value, "\"unbounded\"",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.scan-time"].value, "\"90s\"",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.decoded-script-size"].value, "\"0B\"",
        "{REQUIREMENT}"
    );
    for refused in [
        "--limits.file-size=100",
        "--limits.scan-time=120",
        "--limits.file-size=0",
        "--limits.depth=unbounded",
    ] {
        let (code, _, _) = refusal(&[refused], &[]);
        assert_eq!(code, Some(4), "{REQUIREMENT}: {refused}");
    }
}

#[test]
fn an_unknown_setting_or_a_value_it_cannot_take_is_refused_naming_it() {
    const REQUIREMENT: &str = "An Unknown Setting Or A Value It Cannot Take Is Refused, Naming It";
    let unknown_in_file = settings_file("settings-unknown", "[limits]\nfile-sise = \"1MiB\"\n");
    for (arguments, environment, named, given) in [
        (
            vec!["--limits.file-sise=1MiB"],
            vec![],
            "limits.file-sise",
            "command line",
        ),
        (
            vec!["--limits.file-size=lots"],
            vec![],
            "limits.file-size",
            "command line",
        ),
        (
            vec!["--settings-file", path_text(&unknown_in_file)],
            vec![],
            "limits.file-sise",
            "settings file",
        ),
        (
            vec![],
            vec![("DEBAR_LIMITS__FILE_SISE", "1MiB")],
            "DEBAR_LIMITS__FILE_SISE",
            "environment DEBAR_LIMITS__FILE_SISE",
        ),
        (
            vec![],
            vec![("DEBAR_MATCHING__EVERY_MATCH", "yes")],
            "matching.every-match",
            "environment DEBAR_MATCHING__EVERY_MATCH",
        ),
    ] {
        let (code, printed, error) = refusal(&arguments, &environment);
        assert_eq!(
            code,
            Some(4),
            "{REQUIREMENT}: {arguments:?} {environment:?}"
        );
        assert!(printed.is_empty(), "{REQUIREMENT}");
        assert!(error.contains(named), "{REQUIREMENT}: {error}");
        assert!(error.contains(given), "{REQUIREMENT}: {error}");
    }
}

#[test]
fn debar_settings_prints_every_setting_s_effective_value_and_where_it_came_from() {
    const REQUIREMENT: &str =
        "debar settings Prints Every Setting's Effective Value And Where It Came From";
    let output = debar_settings(&["--limits.files=7"], &[("DEBAR_LIMITS__DEPTH", "3")]);
    assert!(output.status.success(), "{REQUIREMENT}");
    let printed = String::from_utf8(output.stdout).unwrap();
    let settings = listed(&["--limits.files=7"], &[("DEBAR_LIMITS__DEPTH", "3")]);
    assert_eq!(settings.len(), described().len(), "{REQUIREMENT}");
    assert_eq!(
        settings["limits.files"].source, "command line",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.depth"].source, "environment DEBAR_LIMITS__DEPTH",
        "{REQUIREMENT}"
    );
    assert_eq!(
        settings["limits.scan-size"].source, "default",
        "{REQUIREMENT}"
    );

    let file = settings_file("settings-read-back", &printed);
    let read_back = listed(&["--settings-file", path_text(&file)], &[]);
    for (name, first) in &settings {
        assert_eq!(read_back[name].value, first.value, "{REQUIREMENT}: {name}");
    }
}
