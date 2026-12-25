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
const CHECKSUM: std::ops::Range<usize> = 148..156;
const TYPE_END: usize = 157;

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

fn long_name_without_a_zero() -> Vec<u8> {
    let name = "a".repeat(100);
    let mut header = Entry::of_type(&name, b'L', b"").declaring(1 << 30).header();
    for byte in &mut header[TYPE_END..] {
        if *byte == 0 {
            *byte = b' ';
        }
    }
    header[CHECKSUM].fill(b' ');
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[CHECKSUM].copy_from_slice(format!("{sum:06o}  ").as_bytes());
    header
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

#[allow(clippy::indexing_slicing)]
fn folder_with_the_list(list: &[u8]) -> Vec<u8> {
    let mut record = Entry::of_type("f/", b'D', list).record();
    record[257..265].copy_from_slice(b"ustar  \0");
    record[148..156].fill(b' ');
    let sum: u32 = record[..512].iter().map(|byte| u32::from(*byte)).sum();
    record[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    record
}

fn walks_of_known_headers() -> Vec<(&'static str, Vec<u8>)> {
    let file = Entry::file("f", b"abcdefgh");
    vec![
        (
            "hard links that declare a size, one after another",
            ended(repeated(
                &Entry::of_type("l", b'1', b"").declaring(1 << 30).header(),
            )),
        ),
        (
            "one extended header of many known records",
            tar_archive(&[
                Entry::of_type(
                    "PaxHeader",
                    b'x',
                    &b"11 mtime=1\n".repeat(ARCHIVE_BYTES / 11),
                ),
                file.clone(),
            ]),
        ),
        (
            "extended headers of known records",
            ended(repeated(
                &[
                    Entry::of_type("PaxHeader", b'x', b"11 mtime=1\n").record(),
                    Entry::file("f", b"").header(),
                ]
                .concat(),
            )),
        ),
        (
            "extended headers full of records of a maker no reader knows",
            ended(repeated(
                &[
                    Entry::of_type("PaxHeader", b'x', &b"7 A.b=\n".repeat(96 * 1024 / 7)).record(),
                    Entry::file("f", b"").header(),
                ]
                .concat(),
            )),
        ),
        (
            "a long list of a folder",
            ended(folder_with_the_list(&b"Ya\0".repeat(ARCHIVE_BYTES / 3))),
        ),
        (
            "short lists of folders",
            ended(repeated(&folder_with_the_list(b"Ya\0\0"))),
        ),
        (
            "long names before files",
            ended(repeated(
                &[
                    Entry::of_type("././@LongLink", b'L', &b"a/".repeat(250)).record(),
                    Entry::file("f", b"").header(),
                ]
                .concat(),
            )),
        ),
        (
            "long names the end cuts, one after another",
            [
                tar_archive(std::slice::from_ref(&file)),
                repeated(&long_name_without_a_zero()),
            ]
            .concat(),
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
    for (named, archive) in walks().into_iter().chain(walks_of_known_headers()) {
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
