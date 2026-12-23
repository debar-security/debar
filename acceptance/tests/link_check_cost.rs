#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &[u8] = b"0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL\n";
const ONE_SIGNATURE: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";
const MONITORED: &[u8] = b"H:bank.com\n";
const ALLOWED: &[u8] =
    b"M:mailer.net:www.bank.com\nX:.+\\.fine\\.com([/?].*)?:.+\\.bank\\.com([/?].*)?\n";
const TEXT_IN_A_PART: usize = 60_000;
const PARTS: usize = 4;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 14;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 56;

fn message_filled_with(before: &str, piece: &str) -> Vec<u8> {
    let pieces = TEXT_IN_A_PART.div_ceil(piece.len());
    let part = format!(
        "--B\nContent-Type: text/html\n\n{before}{}\n",
        format!("{piece}\n").repeat(pieces)
    );
    format!(
        "From: a@sender.test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n{}--B--\n",
        part.repeat(PARTS)
    )
    .into_bytes()
}

fn image_of(directory: &Path, name: &str, lists: &[(&str, &[u8])]) -> PathBuf {
    let databases = directory.join(name);
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    for (list, lines) in lists {
        write_file(&databases.join(list), lines).unwrap();
    }
    compile(&databases, directory, name).unwrap().image
}

fn measured(image: &Path, input: &Path, into: &Path) -> (u64, u64) {
    let profile = into.join("callgrind.out");
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let instructions = std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap();
    let report: Value = serde_json::from_slice(&output).unwrap();
    (instructions, report["work_units"].as_u64().unwrap())
}

#[test]
fn checking_links_is_charged_what_it_costs() {
    let directory = scratch_directory("link-check-cost").unwrap();
    let checking = image_of(
        &directory,
        "checking",
        &[("own.pdb", MONITORED), ("own.wdb", ALLOWED)],
    );
    let not_checking = image_of(&directory, "not-checking", &[]);
    let calibrated = LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK;
    let long_address = "a".repeat(900);
    let mut mischarged = Vec::new();
    let user_names = "@".repeat(1_000);
    let form_and_link =
        |address: &str| format!("<form action=\"{address}\"><a href=\"{address}\">");
    let none = String::new;
    for (what, before, piece) in [
        (
            "words",
            none(),
            "word word word word word word word".to_owned(),
        ),
        ("tags", none(), "<b>x</b><i>y</i>".to_owned()),
        (
            "links showing an address",
            none(),
            "<a href=http://a.co>www.unlisted.com</a>".to_owned(),
        ),
        (
            "links showing a monitored domain",
            none(),
            "<a href=http://a.co>www.bank.com</a>".to_owned(),
        ),
        (
            "long links showing a monitored domain",
            none(),
            format!("<a href=http://{long_address}.co>www.bank.com</a>"),
        ),
        (
            "areas checked against two addresses of many user names",
            form_and_link(&format!("http://{user_names}a.com")),
            "<area href=bank.com>".to_owned(),
        ),
        (
            "areas checked against two addresses of many labels",
            form_and_link(&format!("http://{}com", "a.".repeat(500))),
            "<area href=bank.com>".to_owned(),
        ),
        (
            "links to an address escaped many times",
            none(),
            format!(
                "<a href=\"http://%{}41.com\">bank.com</a>",
                "25".repeat(490)
            ),
        ),
        (
            "addresses written in a text",
            none(),
            "http://a.com/b".to_owned(),
        ),
    ] {
        let message = directory.join("message");
        write_file(&message, &message_filled_with(&before, &piece)).unwrap();
        let (instructions, units) = measured(&checking, &message, &directory);
        let (without, units_without) = measured(&not_checking, &message, &directory);
        let per_unit =
            instructions.saturating_sub(without) / units.saturating_sub(units_without).max(1);
        println!("{what}: {per_unit} instructions a unit of work");
        if !calibrated.contains(&per_unit) {
            mischarged.push(format!("{what}: {per_unit}"));
        }
    }
    assert!(
        mischarged.is_empty(),
        "instructions a unit of work outside {calibrated:?}: {mischarged:?}"
    );
}
