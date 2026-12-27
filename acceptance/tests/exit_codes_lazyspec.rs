#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeMap;
use std::process::{Command, Output};

use acceptance::release_binaries;
use serde_json::Value;

const COMMANDS: [&str; 4] = ["scan", "update", "settings", "exit-codes"];
const REFUSED: u8 = 4;
const UNWRITABLE: u8 = 5;

fn debar(arguments: &[&str]) -> Output {
    Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(arguments)
        .output()
        .unwrap()
}

fn listed_exit_codes() -> BTreeMap<String, Vec<(u8, String)>> {
    let output = debar(&["exit-codes", "--format", "json"]);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    document["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| {
            let codes = command["exit_codes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|code| {
                    (
                        u8::try_from(code["code"].as_u64().unwrap()).unwrap(),
                        code["meaning"].as_str().unwrap().to_owned(),
                    )
                })
                .collect();
            (command["command"].as_str().unwrap().to_owned(), codes)
        })
        .collect()
}

#[test]
fn debar_exit_codes_lists_what_each_exit_code_of_each_command_means() {
    const REQUIREMENT: &str = "debar exit-codes Lists What Each Exit Code Of Each Command Means";
    let listed = listed_exit_codes();
    assert_eq!(listed.len(), COMMANDS.len(), "{REQUIREMENT}: {listed:?}");
    let as_text = String::from_utf8(debar(&["exit-codes"]).stdout).unwrap();
    for command in COMMANDS {
        let codes = &listed[&format!("debar {command}")];
        assert!(!codes.is_empty(), "{REQUIREMENT}: {command}");
        let mut numbers: Vec<u8> = codes.iter().map(|(code, _)| *code).collect();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(
            numbers.len(),
            codes.len(),
            "{REQUIREMENT}: {command} lists a code twice"
        );
        assert!(numbers.contains(&0), "{REQUIREMENT}: {command}");
        assert!(numbers.contains(&REFUSED), "{REQUIREMENT}: {command}");

        let help = debar(&[command, "--help"]);
        assert!(help.status.success(), "{REQUIREMENT}: {command} --help");
        let help = String::from_utf8(help.stdout).unwrap();
        let listing = help.split_once("exit codes:\n").map_or_else(
            || panic!("{REQUIREMENT}: {command} --help lists no exit codes"),
            |(_, listing)| listing,
        );
        for (code, meaning) in codes {
            let line = format!("  {code}  {meaning}");
            assert!(
                listing.contains(&line),
                "{REQUIREMENT}: {command} --help: {line}"
            );
            assert!(
                as_text.contains(&line),
                "{REQUIREMENT}: debar exit-codes: {line}"
            );
        }
        assert!(
            listing.trim_end().ends_with(&codes.last().unwrap().1),
            "{REQUIREMENT}: {command} --help does not end with its exit codes"
        );

        assert!(numbers.contains(&UNWRITABLE), "{REQUIREMENT}: {command}");
        let unwritable = Command::new("sh")
            .env_clear()
            .args(["-c", "exec \"$0\" \"$1\" --help >/dev/full"])
            .arg(&release_binaries().unwrap().debar)
            .arg(command)
            .output()
            .unwrap();
        assert_eq!(
            unwritable.status.code(),
            Some(i32::from(UNWRITABLE)),
            "{REQUIREMENT}: {command}: {unwritable:?}"
        );

        let refused = debar(&[command, "--not-an-option-of-any-command"]);
        assert_eq!(
            refused.status.code(),
            Some(i32::from(REFUSED)),
            "{REQUIREMENT}: {command}"
        );
        let meaning = &codes.iter().find(|(code, _)| *code == REFUSED).unwrap().1;
        assert!(
            meaning.contains("refused"),
            "{REQUIREMENT}: {command}: {meaning}"
        );
    }
}
