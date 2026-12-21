#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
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

const MOMENTS_THAT_BOUND_NOTHING: [&str; 1] = ["matching.certificate-validity-time"];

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
        if fields["type"] == "moment" {
            assert!(
                MOMENTS_THAT_BOUND_NOTHING.contains(&name.as_str())
                    && !fields.contains_key("bounds"),
                "{REQUIREMENT}: {name} is a moment that is not known to bound nothing"
            );
        }
        if fields.contains_key("bounds") || !["switch", "moment"].contains(&fields["type"].as_str())
        {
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

    let other_tool = listed(&[], &[("DEBAR_LIMITS_FILE_SIZE", "not a size")]);
    assert_eq!(
        other_tool["limits.file-size"].source, "default",
        "{REQUIREMENT}"
    );

    let not_text = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .env(OsStr::from_bytes(b"DEBAR_LIMITS__\xff"), "1")
        .arg("settings")
        .output()
        .unwrap();
    assert_eq!(not_text.status.code(), Some(4), "{REQUIREMENT}");
    assert!(not_text.stdout.is_empty(), "{REQUIREMENT}");
    assert!(
        String::from_utf8_lossy(&not_text.stderr).contains("not UTF-8"),
        "{REQUIREMENT}"
    );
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
    let unknown_scope = settings_file("settings-unknown-scope", "[limit]\n");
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
            vec!["--settings-file", path_text(&unknown_scope)],
            vec![],
            "[limit]",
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

    let described = debar_settings(&["--describe", "--limits.files=7"], &[]);
    assert!(described.status.success(), "{REQUIREMENT}");
    let file = settings_file(
        "settings-read-back-described",
        &String::from_utf8(described.stdout).unwrap(),
    );
    let read_back = listed(&["--settings-file", path_text(&file)], &[]);
    assert_eq!(read_back["limits.files"].value, "7", "{REQUIREMENT}");

    let breaking = scratch_directory("settings-path-with-a-line-break")
        .unwrap()
        .join("x\n[matching]\nevery-match = true\n#");
    std::fs::create_dir_all(&breaking).unwrap();
    let file = breaking.join("settings.toml");
    write_file(&file, b"[limits]\ndepth = 3\n").unwrap();
    let output = debar_settings(&["--settings-file", path_text(&file)], &[]);
    assert!(output.status.success(), "{REQUIREMENT}");
    let printed = String::from_utf8(output.stdout).unwrap();
    assert_eq!(printed.lines().count(), settings.len(), "{REQUIREMENT}");
    let file = settings_file("settings-read-back-escaped", &printed);
    let read_back = listed(&["--settings-file", path_text(&file)], &[]);
    assert_eq!(read_back["limits.depth"].value, "3", "{REQUIREMENT}");
    assert_eq!(
        read_back["matching.every-match"].value, "false",
        "{REQUIREMENT}"
    );
}

#[test]
fn a_value_too_large_for_its_setting_is_refused_with_the_largest_it_takes() {
    const REQUIREMENT: &str =
        "A Value Too Large For Its Setting Is Refused With The Largest It Takes";
    assert_eq!(
        listed(&["--limits.depth=99"], &[])["limits.depth"].value,
        "99",
        "{REQUIREMENT}"
    );
    for (option, named) in [
        ("--limits.depth=100", "99"),
        (
            "--limits.files=99999999999999999999999",
            "18446744073709551615",
        ),
        (
            "--limits.file-size=99999999999999999999999B",
            "18446744073709551615B",
        ),
    ] {
        let (code, printed, error) = refusal(&[option], &[]);
        assert_eq!(code, Some(4), "{REQUIREMENT}: {option}");
        assert!(printed.is_empty(), "{REQUIREMENT}");
        assert!(error.contains("too large"), "{REQUIREMENT}: {error}");
        assert!(error.contains(named), "{REQUIREMENT}: {error}");
    }
    let (code, _, error) = refusal(&["--limits.depth=unbounded"], &[]);
    assert_eq!(code, Some(4), "{REQUIREMENT}");
    assert!(error.contains("limits.depth"), "{REQUIREMENT}: {error}");
}

#[test]
fn in_a_shared_folder_a_scanner_looks_for_a_newer_image_well_within_update_keep_replaced_images_for()
 {
    const REQUIREMENT: &str = "In A Shared Folder, A Scanner Looks For A Newer Image Well Within update.keep-replaced-images-for";
    const SHARED: &str = "--image.shared-folder-written-only-by-updater=true";
    let (code, printed, error) = refusal(&["--update.keep-replaced-images-for=0ms"], &[]);
    assert_eq!(code, Some(4), "{REQUIREMENT}");
    assert!(printed.is_empty(), "{REQUIREMENT}");
    assert!(
        error.contains("too small") && error.contains("15min"),
        "{REQUIREMENT}: {error}"
    );
    assert_eq!(
        listed(&["--update.keep-replaced-images-for=15min"], &[])
            ["update.keep-replaced-images-for"]
            .value,
        "\"15min\"",
        "{REQUIREMENT}"
    );

    for too_seldom in [
        vec![SHARED, "--image.check-interval=unbounded"],
        vec![
            SHARED,
            "--update.keep-replaced-images-for=20min",
            "--image.check-interval=121s",
        ],
    ] {
        let (code, printed, error) = refusal(&too_seldom, &[]);
        assert_eq!(code, Some(4), "{REQUIREMENT}: {too_seldom:?}");
        assert!(printed.is_empty(), "{REQUIREMENT}");
        assert!(
            error.contains("image.check-interval")
                && error.contains("update.keep-replaced-images-for"),
            "{REQUIREMENT}: {error}"
        );
    }
    let taken = listed(
        &[
            SHARED,
            "--update.keep-replaced-images-for=20min",
            "--image.check-interval=120s",
        ],
        &[],
    );
    assert_eq!(
        taken["image.check-interval"].value, "\"2min\"",
        "{REQUIREMENT}"
    );
    assert!(
        listed(&["--image.check-interval=unbounded"], &[]).contains_key("image.check-interval"),
        "{REQUIREMENT}: undeclared, an unbounded image.check-interval is taken"
    );
}

#[test]
fn a_settings_file_larger_than_1_mib_is_refused() {
    const REQUIREMENT: &str = "A Settings File Larger Than 1 MiB Is Refused";
    const MEBIBYTE: usize = 1024 * 1024;
    let padded = |length: usize| {
        let mut contents = "[limits]\nfiles = 7\n#".to_owned();
        let padding = length.saturating_sub(contents.len()).saturating_sub(1);
        contents.extend(std::iter::repeat_n('.', padding));
        contents.push('\n');
        contents
    };
    let largest = settings_file("settings-file-largest", &padded(MEBIBYTE));
    assert_eq!(
        listed(&["--settings-file", path_text(&largest)], &[])["limits.files"].value,
        "7",
        "{REQUIREMENT}"
    );
    let larger = settings_file("settings-file-larger", &padded(MEBIBYTE.saturating_add(1)));
    let (code, printed, error) = refusal(&["--settings-file", path_text(&larger)], &[]);
    assert_eq!(code, Some(4), "{REQUIREMENT}");
    assert!(printed.is_empty(), "{REQUIREMENT}");
    assert!(error.contains(path_text(&larger)), "{REQUIREMENT}: {error}");
    assert!(error.contains("larger than"), "{REQUIREMENT}: {error}");
}

#[test]
fn debar_settings_names_what_is_wrong_with_an_option_it_cannot_read() {
    const REQUIREMENT: &str = "debar settings Names What Is Wrong With An Option It Cannot Read";
    let file = settings_file("settings-options", "[limits]\nfiles = 7\n");
    let file = path_text(&file);
    let joined = format!("--settings-file={file}");
    for (arguments, named) in [
        (vec!["--limits.files", "7"], "--limits.files=7"),
        (
            vec!["--settings-file", file, "--settings-file", file],
            "more than once",
        ),
        (vec!["--settings-file"], "no file after it"),
        (vec![joined.as_str()], "--settings-file FILE"),
        (vec!["files"], "files is not an option"),
    ] {
        let (code, printed, error) = refusal(&arguments, &[]);
        assert_eq!(code, Some(4), "{REQUIREMENT}: {arguments:?}");
        assert!(printed.is_empty(), "{REQUIREMENT}: {arguments:?}");
        assert!(error.contains(named), "{REQUIREMENT}: {error}");
    }
    let help = debar_settings(&["--help"], &[]);
    assert_eq!(help.status.code(), Some(0), "{REQUIREMENT}");
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .starts_with("usage: debar settings"),
        "{REQUIREMENT}"
    );
}

#[test]
fn spill_mode_is_temp_file_and_memory_only_is_refused() {
    const REQUIREMENT: &str = "spill.mode Is temp-file, And memory-only Is Refused";
    let settings = listed(&[], &[]);
    assert_eq!(
        settings["spill.mode"].value, "\"temp-file\"",
        "{REQUIREMENT}"
    );
    assert_eq!(settings["spill.mode"].source, "default", "{REQUIREMENT}");

    let (code, listed_out, refused) = refusal(&["--spill.mode=memory-only"], &[]);
    assert_eq!(code, Some(4), "{REQUIREMENT}");
    assert!(listed_out.is_empty(), "{REQUIREMENT}: {listed_out}");
    assert!(refused.contains("spill.mode"), "{REQUIREMENT}: {refused}");
}

const ONE_SPILL_STEP: u64 = 16_842_752;
const LIMITS_NEEDING_SEVEN_STEPS: [&str; 5] = [
    "--limits.scan-size=64MiB",
    "--limits.file-size=16MiB",
    "--limits.depth=4",
    "--limits.solid-blocks-kept=0B",
    "--memory.produced-bytes=16MiB",
];

fn warned_by_settings(spill_space: &str, more: &[&str]) -> String {
    let space = format!("--spill.space={spill_space}");
    let mut arguments: Vec<&str> = LIMITS_NEEDING_SEVEN_STEPS.to_vec();
    arguments.extend_from_slice(more);
    arguments.push(&space);
    let output = debar_settings(&arguments, &[]);
    assert!(output.status.success());
    let listed_out = String::from_utf8(output.stdout).unwrap();
    assert!(listed_out.contains("spill.space = "));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn debar_scan_and_debar_settings_warn_when_spill_space_is_below_one_scans_worst_case() {
    const REQUIREMENT: &str =
        "debar scan And debar settings Warn When spill.space Is Below One Scan's Worst Case";
    let one_step = format!("{ONE_SPILL_STEP}B");
    let warned = warned_by_settings(&one_step, &[]);
    assert!(
        warned.contains("warning")
            && warned.contains("spill.space")
            && warned.contains("keeps 1 spill step ")
            && warned.contains("the 19 one scan"),
        "{REQUIREMENT}: {warned}"
    );

    let worst_case_steps = format!("{}B", 19 * ONE_SPILL_STEP);
    for (spill_space, more) in [
        ("auto", &[][..]),
        ("unbounded", &[][..]),
        (worst_case_steps.as_str(), &[][..]),
        (
            one_step.as_str(),
            &["--memory.produced-bytes=unbounded"][..],
        ),
    ] {
        let quiet = warned_by_settings(spill_space, more);
        assert!(
            quiet.is_empty(),
            "{REQUIREMENT}: {spill_space} {more:?}: {quiet}"
        );
    }
    for unbounded in [
        "--limits.scan-size=unbounded",
        "--limits.file-size=unbounded",
    ] {
        let warned = warned_by_settings(&worst_case_steps, &[unbounded]);
        assert!(
            warned.contains("warning") && warned.contains("unbounded"),
            "{REQUIREMENT}: {unbounded}: {warned}"
        );
    }

    let directory = scratch_directory("spill-space-warning").unwrap();
    let missing_image = directory.join("no-image");
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();
    let space = format!("--spill.space={one_step}");
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(&missing_image)
        .args(LIMITS_NEEDING_SEVEN_STEPS)
        .arg(&space)
        .arg(&scanned)
        .output()
        .unwrap();
    let warned = String::from_utf8(output.stderr).unwrap();
    assert!(
        warned.contains("warning") && warned.contains("spill.space"),
        "{REQUIREMENT}: {warned}"
    );
}

const MORE_THAN_ANY_DISK: &str = "1048576TiB";
const MORE_THAN_ANY_DISK_IN_BYTES: &str = "1152921504606846976";

fn warned_by_default_limits(arguments: &[&str]) -> String {
    let output = debar_settings(arguments, &[]);
    assert!(output.status.success());
    let listed_out = String::from_utf8(output.stdout).unwrap();
    assert!(listed_out.contains("spill.space = "));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn debar_scan_and_debar_settings_warn_when_spill_directory_has_less_free_space_than_spill_space() {
    const REQUIREMENT: &str = "debar scan And debar settings Warn When spill.directory Has Less Free Space Than spill.space";
    let space = format!("--spill.space={MORE_THAN_ANY_DISK}");
    let warned = warned_by_default_limits(&[&space]);
    assert!(
        warned.contains("warning")
            && warned.contains("spill.directory")
            && warned.contains("bytes free")
            && warned.contains(MORE_THAN_ANY_DISK_IN_BYTES),
        "{REQUIREMENT}: {warned}"
    );

    let warned = warned_by_default_limits(&[&format!("--limits.scan-size={MORE_THAN_ANY_DISK}")]);
    assert!(
        warned.contains("spill.directory") && warned.contains("auto"),
        "{REQUIREMENT}: auto: {warned}"
    );

    let directory = scratch_directory("spill-free-space-warning").unwrap();
    let missing_spill = directory.join("no-spill-directory");
    let missing_setting = format!("--spill.directory={}", missing_spill.display());
    let warned = warned_by_default_limits(&[&missing_setting]);
    assert!(
        warned.contains("spill.directory") && warned.contains(path_text(&missing_spill)),
        "{REQUIREMENT}: unreadable: {warned}"
    );

    for quiet_arguments in [
        &["--spill.space=16842752B"][..],
        &["--spill.space=unbounded"][..],
        &["--limits.scan-size=unbounded"][..],
        &[space.as_str(), "--memory.produced-bytes=unbounded"][..],
        &["--spill.space=unbounded", missing_setting.as_str()][..],
    ] {
        let quiet = warned_by_default_limits(quiet_arguments);
        assert!(
            !quiet.contains("spill.directory"),
            "{REQUIREMENT}: {quiet_arguments:?}: {quiet}"
        );
    }

    let missing_image = directory.join("no-image");
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(&missing_image)
        .arg(&space)
        .arg(&scanned)
        .output()
        .unwrap();
    let warned = String::from_utf8(output.stderr).unwrap();
    assert!(
        warned.contains("warning")
            && warned.contains("spill.directory")
            && warned.contains(MORE_THAN_ANY_DISK_IN_BYTES),
        "{REQUIREMENT}: debar scan: {warned}"
    );
}

fn one_scans_peak(command_line: &[(&str, &str)]) -> debar::PeakMemory {
    debar::EffectiveSettings::from_given(&debar::GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: command_line
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    })
    .unwrap()
    .one_scans_peak_memory()
}

fn refused_with(arguments: &[&str]) -> String {
    let output = debar_settings(arguments, &[]);
    assert!(
        !output.status.success() && output.stdout.is_empty(),
        "{arguments:?} was taken"
    );
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn debar_scan_and_debar_settings_refuse_a_memory_budget_below_one_scans_peak_and_any_while_that_peak_is_unbounded()
 {
    const REQUIREMENT: &str = "debar scan And debar settings Refuse A memory.budget Below One Scan's Peak, And Any While That Peak Is Unbounded";
    let peak = match one_scans_peak(&[]) {
        debar::PeakMemory::Bounded(peak) => Some(peak),
        debar::PeakMemory::Unbounded => None,
    }
    .unwrap();

    let below = format!("--memory.budget={}B", peak - 1);
    let refused = refused_with(&[&below]);
    assert!(
        refused.contains("memory.budget")
            && refused.contains(&format!("{} bytes", peak - 1))
            && refused.contains(&format!("{peak} bytes")),
        "{REQUIREMENT}: {refused}"
    );

    let unbounded_cap = "--memory.waiting-candidates=unbounded";
    let refused = refused_with(&["--memory.budget=1TiB", unbounded_cap]);
    assert!(
        refused.contains("memory.budget") && refused.contains("unbounded"),
        "{REQUIREMENT}: {refused}"
    );
    assert_eq!(
        one_scans_peak(&[("memory.waiting-candidates", "unbounded")]),
        debar::PeakMemory::Unbounded,
        "{REQUIREMENT}"
    );

    let exactly = format!("{peak}B");
    for budget in [exactly.as_str(), "unbounded"] {
        let taken = listed(&[&format!("--memory.budget={budget}")], &[]);
        assert_eq!(
            taken["memory.budget"].source, "command line",
            "{REQUIREMENT}"
        );
    }
    let taken = listed(&[unbounded_cap], &[]);
    assert_eq!(
        taken["memory.budget"].value, "\"unbounded\"",
        "{REQUIREMENT}"
    );

    let directory = scratch_directory("memory-budget-refused").unwrap();
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(directory.join("no-image"))
        .arg(&below)
        .arg(&scanned)
        .output()
        .unwrap();
    let refused = String::from_utf8(output.stderr).unwrap();
    assert!(
        output.stdout.is_empty() && refused.contains("memory.budget"),
        "{REQUIREMENT}: debar scan: {refused}"
    );
}

#[test]
fn debar_scan_refuses_an_image_needing_more_matching_state_than_memory_matching_state() {
    const REQUIREMENT: &str =
        "debar scan Refuses An Image Needing More Matching State Than memory.matching-state";
    const SETTINGS_REFUSED: i32 = 4;
    let directory = scratch_directory("matching-state-refused").unwrap();
    let compiled = acceptance::largest_file::expressions_to_the_end(&directory).unwrap();
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();
    let scan = |matching_state: &str| {
        Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(&compiled.image)
            .arg("--confinement.required=false")
            .arg(format!("--memory.matching-state={matching_state}"))
            .arg(&scanned)
            .output()
            .unwrap()
    };

    let refused = scan("1B");
    let said = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(
        refused.status.code(),
        Some(SETTINGS_REFUSED),
        "{REQUIREMENT}: {said}"
    );
    assert!(
        refused.stdout.is_empty(),
        "{REQUIREMENT}: something was scanned"
    );
    assert!(
        said.contains("memory.matching-state")
            && said.contains("1 bytes")
            && said.matches(" bytes").count() >= 2,
        "{REQUIREMENT}: {said}"
    );

    let taken = scan("8MiB");
    assert!(
        matches!(taken.status.code(), Some(0..=3)) && !taken.stdout.is_empty(),
        "{REQUIREMENT}: {}",
        String::from_utf8_lossy(&taken.stderr)
    );
}

const MAINTAINER_WORDS: [&str; 10] = [
    "massif",
    "valgrind",
    "callgrind",
    "in-toolchain",
    "cargo ",
    "runner",
    "Xeon",
    "Neoverse",
    "Apple M",
    "nanosecond",
];

const USER_TEXT_FIELDS: [&str; 6] = [
    "does",
    "when to change",
    "how to size",
    "bounds",
    "sizing",
    "grants",
];

#[test]
fn every_setting_says_when_to_change_it_and_how_to_size_it() {
    const REQUIREMENT: &str = "Every Setting Says When To Change It And How To Size It";
    let settings = described();
    assert!(settings.len() >= 17, "{REQUIREMENT}");
    for fields in &settings {
        let name = &fields["name"];
        for field in ["when to change", "how to size"] {
            assert!(
                fields
                    .get(field)
                    .is_some_and(|text| !text.trim().is_empty()),
                "{REQUIREMENT}: {name} has no {field}"
            );
        }
        for field in USER_TEXT_FIELDS {
            let Some(text) = fields.get(field) else {
                continue;
            };
            for word in MAINTAINER_WORDS {
                assert!(
                    !text.contains(word),
                    "{REQUIREMENT}: the {field} of {name} names {word:?}: {text}"
                );
            }
        }
    }
}

fn settings_document(arguments: &[&str]) -> Vec<serde_json::Value> {
    let output = debar_settings(arguments, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    document["settings"].as_array().unwrap().clone()
}

fn text_of_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => format!("{text:?}"),
        other => other.to_string(),
    }
}

#[test]
fn debar_settings_format_json_prints_every_setting_as_one_json_document() {
    const REQUIREMENT: &str =
        "debar settings --format json Prints Every Setting As One JSON Document";
    let as_text = listed(&["--limits.file-size=10MiB"], &[]);
    let values = settings_document(&["--format", "json", "--limits.file-size=10MiB"]);
    assert_eq!(values.len(), as_text.len(), "{REQUIREMENT}");
    for record in &values {
        let name = record["name"].as_str().unwrap();
        let listed = &as_text[name];
        assert_eq!(
            text_of_json(&record["value"]),
            listed.value,
            "{REQUIREMENT}: {name}"
        );
        assert_eq!(
            record["source"].as_str(),
            Some(listed.source.as_str()),
            "{REQUIREMENT}: {name}"
        );
        assert!(record.get("does").is_none(), "{REQUIREMENT}: {name}");
    }

    let text_order: Vec<String> = described()
        .into_iter()
        .map(|fields| fields["name"].clone())
        .collect();
    let described_text: BTreeMap<String, BTreeMap<String, String>> = described()
        .into_iter()
        .map(|fields| (fields["name"].clone(), fields))
        .collect();
    let records = settings_document(&["--describe", "--format=json"]);
    let json_order: Vec<String> = records
        .iter()
        .map(|record| record["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(json_order, text_order, "{REQUIREMENT}");
    for record in &records {
        let name = record["name"].as_str().unwrap();
        the_record_says_what_the_text_says(REQUIREMENT, record, &described_text[name]);
    }

    let (code, stdout, stderr) = refusal(&["--format", "yaml"], &[]);
    assert_eq!(code, Some(4), "{REQUIREMENT}");
    assert!(stdout.is_empty(), "{REQUIREMENT}: {stdout}");
    assert!(stderr.contains("--format"), "{REQUIREMENT}: {stderr}");
}

fn the_record_says_what_the_text_says(
    requirement: &str,
    record: &serde_json::Value,
    text: &BTreeMap<String, String>,
) {
    const DESCRIBED_FIELDS: [&str; 13] = [
        "scope",
        "setting",
        "does",
        "when_to_change",
        "how_to_size",
        "type",
        "unit",
        "takes",
        "default",
        "environment",
        "per_request",
        "applies",
        "changes_results",
    ];
    let name = record["name"].as_str().unwrap();
    for field in DESCRIBED_FIELDS {
        assert!(
            record.get(field).is_some(),
            "{requirement}: {name} has no {field}"
        );
    }
    assert_eq!(
        format!(
            "{}.{}",
            record["scope"].as_str().unwrap(),
            record["setting"].as_str().unwrap()
        ),
        name,
        "{requirement}"
    );
    for (json_field, text_field) in [
        ("does", "does"),
        ("when_to_change", "when to change"),
        ("how_to_size", "how to size"),
        ("type", "type"),
        ("unit", "unit"),
        ("takes", "takes"),
        ("environment", "environment"),
        ("bounds", "bounds"),
        ("sizing", "sizing"),
        ("grants", "grants"),
    ] {
        assert_eq!(
            record.get(json_field).and_then(serde_json::Value::as_str),
            text.get(text_field).map(String::as_str),
            "{requirement}: {name} {json_field}"
        );
    }
    assert_eq!(
        text_of_json(&record["default"]),
        text["default"],
        "{requirement}: {name} default"
    );
    let per_request = if record["per_request"].as_bool().unwrap() {
        "yes"
    } else {
        "no"
    };
    assert_eq!(per_request, text["per-request"], "{requirement}: {name}");
    assert_eq!(
        record["applies"].as_str().unwrap().replace('-', " "),
        text["applies"],
        "{requirement}: {name}"
    );
    assert!(
        record["changes_results"].is_boolean(),
        "{requirement}: {name}"
    );
}
