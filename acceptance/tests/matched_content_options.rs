#![forbid(unsafe_code)]

use std::io;
use std::path::Path;
use std::process::{Command, Output};

use acceptance::release_binaries;

const NO_IMAGE: &str = "no-such.image";
const NO_INPUT: &str = "no-such-input";

fn debar(binary: &Path, arguments: &[&str]) -> io::Result<Output> {
    Command::new(binary).env_clear().args(arguments).output()
}

fn first_line_of_the_refusal(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn the_produced_bytes_setting_given_alone_is_refused_with_how_to_join_its_value() {
    let binaries = release_binaries().unwrap();

    let refused = debar(
        &binaries.debar,
        &[
            "matched-content",
            "--image",
            NO_IMAGE,
            "--memory.produced-bytes",
            NO_INPUT,
        ],
    )
    .unwrap();

    assert!(!refused.status.success());
    assert_eq!(
        first_line_of_the_refusal(&refused),
        "debar: --memory.produced-bytes has no value; join the value to it with =, as in --memory.produced-bytes=VALUE"
    );
}

#[test]
fn the_produced_bytes_setting_with_its_value_apart_is_refused_as_debar_settings_refuses_it() {
    let binaries = release_binaries().unwrap();

    let refused = debar(
        &binaries.debar,
        &[
            "matched-content",
            "--image",
            NO_IMAGE,
            "--memory.produced-bytes",
            "0B",
            NO_INPUT,
        ],
    )
    .unwrap();
    let refused_by_settings = debar(
        &binaries.debar,
        &["settings", "--memory.produced-bytes", "0B"],
    )
    .unwrap();

    assert!(!refused.status.success());
    assert!(!refused_by_settings.status.success());
    assert_eq!(
        first_line_of_the_refusal(&refused),
        "debar: --memory.produced-bytes has no value; join the value to it with =, as in --memory.produced-bytes=0B"
    );
    assert_eq!(
        first_line_of_the_refusal(&refused),
        first_line_of_the_refusal(&refused_by_settings)
    );
}
