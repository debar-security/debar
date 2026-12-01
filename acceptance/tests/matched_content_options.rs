#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

use acceptance::release_binaries;

const NO_IMAGE: &str = "no-such.image";
const NO_INPUT: &str = "no-such-input";

fn debar(arguments: &[&str]) -> Output {
    Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(arguments)
        .output()
        .unwrap()
}

fn first_line_of_the_refusal(output: &Output) -> String {
    assert!(!output.status.success());
    String::from_utf8(output.stderr.clone())
        .unwrap()
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn the_produced_bytes_setting_given_alone_is_refused_with_how_to_join_its_value() {
    let refused = debar(&[
        "matched-content",
        "--image",
        NO_IMAGE,
        "--memory.produced-bytes",
        NO_INPUT,
    ]);

    assert_eq!(
        first_line_of_the_refusal(&refused),
        "debar: --memory.produced-bytes has no value; join the value to it with =, as in --memory.produced-bytes=VALUE"
    );
}

#[test]
fn the_produced_bytes_setting_with_its_value_apart_is_refused_as_debar_settings_refuses_it() {
    let refused = debar(&[
        "matched-content",
        "--image",
        NO_IMAGE,
        "--memory.produced-bytes",
        "0B",
        NO_INPUT,
    ]);
    let refused_by_settings = debar(&["settings", "--memory.produced-bytes", "0B"]);

    assert_eq!(
        first_line_of_the_refusal(&refused),
        "debar: --memory.produced-bytes has no value; join the value to it with =, as in --memory.produced-bytes=0B"
    );
    assert_eq!(
        first_line_of_the_refusal(&refused),
        first_line_of_the_refusal(&refused_by_settings)
    );
}
