#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::process::Command;

use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, compile, instruction_counter, release_binaries, run,
    scratch_directory, write_file,
};
use serde_json::Value;

#[path = "builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;

const FILE_TYPES: &str = "\
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:303730373031:CPIO NEWC:CL_TYPE_ANY:CL_TYPE_CPIO_NEWC
";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const ARCHIVE_BYTES: usize = 512 * 1024;
const BLOCK: usize = 512;

fn image() -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("tar-and-cpio-walk-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn repeated(record: &[u8]) -> Vec<u8> {
    record.repeat(ARCHIVE_BYTES / record.len())
}

fn ended(archive: Vec<u8>) -> Vec<u8> {
    [archive, vec![0; 2 * BLOCK]].concat()
}

fn walks() -> Vec<(&'static str, Vec<u8>)> {
    let file = Entry::file("f", b"abcdefgh");
    let sized = Entry::of_type("PaxHeader", b'x', b"9 size=1\n");
    let after_a_tar = |tail: Vec<u8>| [tar_archive(std::slice::from_ref(&file)), tail].concat();
    let after_a_cpio = |tail: Vec<u8>| {
        let archive = cpio_archive::cpio_archive(
            cpio_archive::Variant::Newc,
            &[cpio_archive::Entry::file("f", b"abcdefgh")],
        );
        [archive, vec![0; BLOCK], b"x".to_vec(), tail].concat()
    };
    vec![
        (
            "headers of folders",
            ended(repeated(&Entry::of_type("d", b'5', b"").header())),
        ),
        (
            "one extended header of many records",
            tar_archive(&[
                Entry::of_type("PaxHeader", b'x', &repeated(b"5 a=\n")),
                file.clone(),
            ]),
        ),
        (
            "extended headers that state a size",
            ended(repeated(&sized.record())),
        ),
        (
            "an extended header of many ends of lines",
            tar_archive(&[
                Entry::of_type("PaxHeader", b'x', &repeated(b"\0\n\0\0")),
                file.clone(),
            ]),
        ),
        (
            "files whose sizes disagree",
            ended(repeated(
                &[
                    sized.record(),
                    file.clone().declaring(2 * BLOCK).header(),
                    vec![b'x'; BLOCK],
                ]
                .concat(),
            )),
        ),
        (
            "links that declare a size",
            ended(repeated(
                &Entry::of_type("l", b'2', b"").declaring(BLOCK).header(),
            )),
        ),
        (
            "text after the end of a tar",
            after_a_tar(repeated(b"words and more words, ")),
        ),
        (
            "headers after the end of a tar",
            after_a_tar(repeated(&Entry::of_type("d", b'5', b"").header())),
        ),
        (
            "entries the end cuts, one after another",
            after_a_tar(repeated(
                &Entry::file("cut", b"").declaring(1 << 30).header(),
            )),
        ),
        (
            "text after the end of a cpio",
            after_a_cpio(repeated(b"words and more words, ")),
        ),
        (
            "marks of headers after the end of a cpio",
            after_a_cpio(repeated(b"070701")),
        ),
        (
            "long names in a cpio",
            cpio_archive::cpio_archive(
                cpio_archive::Variant::Newc,
                &vec![cpio_archive::Entry::file(&"n".repeat(4_000), b"a"); ARCHIVE_BYTES / 4_120],
            ),
        ),
    ]
}

fn work_units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

fn instructions_to_scan(image: &Path, input: &Path, into: &Path) -> u64 {
    let profile = into.join("callgrind.out");
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--confinement.required=false", "--image"])
        .arg(image)
        .arg(input)
        .output()
        .unwrap();
    assert!(!output.stdout.is_empty(), "the scan wrote no result");
    let text = std::fs::read_to_string(&profile).unwrap();
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn walking_a_tar_or_a_cpio_never_costs_more_than_twice_what_it_is_charged() {
    let (directory, compiled) = image();
    let input = directory.join("archive");
    write_file(&input, &tar_archive(&[Entry::file("f", b"abcdefgh")])).unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let mut too_costly = Vec::new();
    for (named, archive) in walks() {
        write_file(&input, &archive).unwrap();
        let spent =
            instructions_to_scan(&compiled.image, &input, &directory).saturating_sub(started);
        let charged = work_units_to_scan(&compiled.image, &input);
        let paid_for =
            charged * INSTRUCTIONS_A_UNIT_STANDS_FOR * MOST_WORK_DONE_FOR_THE_WORK_CHARGED;
        let line = format!("{named}: {spent} instructions for {charged} units");
        println!("{line}: {}", spent / charged);
        if spent > paid_for {
            too_costly.push(line);
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}
