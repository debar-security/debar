#![forbid(unsafe_code)]

use std::fs;
use std::process::{Command, Output};

use acceptance::{Outcome, release_binaries, scratch_directory, write_file};

const ESCAPE: char = '\u{1b}';
const HOSTILE_NAME: &str = "hostile\u{1b}[31m\u{202e}";

fn reaches_no_terminal(output: &Output) -> Outcome<()> {
    for written in [&output.stdout, &output.stderr] {
        let written = String::from_utf8_lossy(written);
        let acted_on = written.chars().any(|character| {
            (character.is_control() && character != '\n') || character == '\u{202e}'
        });
        if acted_on {
            return Err(format!("a character a terminal acts on was written: {output:?}").into());
        }
    }
    Ok(())
}

#[test]
fn debar_compiler_names_a_hostile_database_file_without_a_character_a_terminal_acts_on()
-> Outcome<()> {
    let directory = scratch_directory("terminal-output-compiler")?;
    let databases = directory.join("databases");
    fs::create_dir(&databases)?;
    write_file(
        &databases.join(format!("{HOSTILE_NAME}.ndb")),
        b"not a signature line\n",
    )?;

    let output = Command::new(&release_binaries()?.compiler)
        .env_clear()
        .arg("--databases")
        .arg(&databases)
        .arg("--image")
        .arg(directory.join("image"))
        .arg("--account")
        .arg(directory.join("account.json"))
        .output()?;

    assert!(!output.status.success(), "{output:?}");
    let reported = String::from_utf8_lossy(&output.stderr);
    assert!(reported.contains("hostile\\u{1b}[31m"), "{reported}");
    reaches_no_terminal(&output)
}

#[test]
fn debar_settings_lists_a_hostile_value_without_a_character_a_terminal_acts_on() -> Outcome<()> {
    let directory = scratch_directory("terminal-output-settings")?;
    let settings = directory.join(HOSTILE_NAME);
    write_file(&settings, b"[limits]\nobjects = 25\n")?;

    let output = Command::new(&release_binaries()?.debar)
        .env_clear()
        .env("DEBAR_IMAGE__PATH", format!("/images/{HOSTILE_NAME}"))
        .args(["settings", "--settings-file"])
        .arg(&settings)
        .output()?;

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let listed = String::from_utf8_lossy(&output.stdout);
    assert!(
        listed.contains("\\u{1b}[31m") && !listed.contains(ESCAPE),
        "{listed}"
    );
    reaches_no_terminal(&output)
}
