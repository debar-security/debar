#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::process::Command;

use acceptance::cabinet::{Compression, File, Folder, cabinet, cabinet_listing};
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
0:0:4d534346:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const ARCHIVE_BYTES: usize = 512 * 1024;
const BLOCK: usize = 512;
const CHECKSUM: std::ops::Range<usize> = 148..156;
const TYPE_END: usize = 157;

fn image() -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("archive-walk-cost").unwrap();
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

fn put(cabinet: &mut [u8], at: usize, value: usize, bytes: usize) {
    cabinet[at..at + bytes].copy_from_slice(&value.to_le_bytes()[..bytes]);
}

fn cabinet_whose_first_folder_is(blocks: usize, block: [u8; 8]) -> Vec<u8> {
    const CABINET_LENGTH_AT: usize = 8;
    const FIRST_FOLDER_AT: usize = 36;
    let file = |name: &str| vec![File::new(name, b"abcdefgh")];
    let folders = [
        Folder::of(Compression::Stored, file("a")),
        Folder::of(Compression::Stored, file("b")),
    ];
    let mut built = cabinet_listing(&folders, &[(1, 0)]).unwrap().bytes;
    let blocks_at = built.len();
    put(&mut built, FIRST_FOLDER_AT, blocks_at, 4);
    put(&mut built, FIRST_FOLDER_AT + 4, blocks, 2);
    built.extend(block.repeat(blocks));
    let length = built.len();
    put(&mut built, CABINET_LENGTH_AT, length, 4);
    built
}

fn walks_of_cabinets() -> Vec<(&'static str, Vec<u8>)> {
    const FIRST_FOLDER_AT: usize = 36;
    const FOLDER_BYTES: usize = 8;
    const FOLDERS: usize = 200;
    const BLOCKS_OF_EACH: usize = 400;
    let one = |name: usize| File::new(&format!("{name}"), b"a");
    let folder = |files: Vec<File>| Folder::of(Compression::Stored, files);
    let mut over_the_same_blocks = cabinet(&vec![folder(vec![one(0)]); FOLDERS]).unwrap();
    let blocks_at = over_the_same_blocks.len();
    over_the_same_blocks.extend([0, 0, 0, 0, 1, 0, 1, 0, b'a'].repeat(BLOCKS_OF_EACH));
    for number in 0..FOLDERS {
        let at = FIRST_FOLDER_AT + number * FOLDER_BYTES;
        put(&mut over_the_same_blocks, at, blocks_at, 4);
        put(&mut over_the_same_blocks, at + 4, BLOCKS_OF_EACH, 2);
    }
    let files: Vec<File> = (0..8_000).map(one).collect();
    let shuffled: Vec<(usize, usize)> = (0..files.len())
        .map(|number| (0, number * 4_001 % files.len()))
        .collect();
    vec![
        (
            "blocks of a cabinet that hold nothing",
            cabinet_whose_first_folder_is(60_000, [0; 8]),
        ),
        (
            "blocks of a cabinet that decode to something from nothing",
            cabinet_whose_first_folder_is(60_000, [0, 0, 0, 0, 0, 0, 1, 0]),
        ),
        (
            "folders of a cabinet over the same blocks",
            over_the_same_blocks,
        ),
        (
            "files of a cabinet listed out of order",
            cabinet_listing(&[folder(files)], &shuffled).unwrap().bytes,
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

fn zip_marks_whose_extra_fields_run_over_each_other(marks: usize) -> Vec<u8> {
    const EXTRA_BYTES: usize = 0xff00;
    let field = |length: usize| [[1, 0], u16::try_from(length).unwrap().to_le_bytes()].concat();
    let mut header = b"PK\x03\x04\x2d\0\0\0\x08\0\0\0\x21\0\x01\x02\x03\x04".to_vec();
    header.extend_from_slice(&[0xff; 8]);
    header.extend_from_slice(&[1, 0]);
    header.extend_from_slice(&u16::try_from(EXTRA_BYTES).unwrap().to_le_bytes());
    header.push(b'n');
    let over_the_next = [&[0x77, 0x77][..], &field(header.len())[2..]].concat();
    [
        b"bytes of a program ".to_vec(),
        [header, field(0).repeat(90), over_the_next]
            .concat()
            .repeat(marks),
        field(0).repeat(EXTRA_BYTES / 4),
    ]
    .concat()
}

fn zip_marks_with_many_fields(of: &[u8], marks: usize) -> Vec<u8> {
    const EXTRA_BYTES: usize = 0xfffc;
    let extra_length = u16::try_from(EXTRA_BYTES).unwrap().to_le_bytes();
    [
        b"bytes of a program ".to_vec(),
        [of, &[1, 0], &extra_length, b"n"].concat().repeat(marks),
        b"uu\0\0".repeat(EXTRA_BYTES / 4 + 1_000),
    ]
    .concat()
}

fn walks_of_zip_marks() -> Vec<(&'static str, Vec<u8>)> {
    const TOLD_IN_A_ZIP64_FIELD: &[u8] =
        b"PK\x03\x04\x2d\0\0\0\x08\0\0\0\x21\0\x01\x02\x03\x04\xff\xff\xff\xff\xff\xff\xff\xff";
    const ENCRYPTED: &[u8] =
        b"PK\x03\x04\xff\0\x81\x05\x08\0\0\0\x21\0\x01\x02\x03\x04\xff\xff\xff\x7f\x3c\0\0\0";
    let mut walks: Vec<_> = [
        ("500 ZIP marks", 500),
        ("1,000 ZIP marks", 1_000),
        ("2,000 ZIP marks", 2_000),
    ]
    .map(|(named, marks)| {
        (
            named,
            zip_marks_whose_extra_fields_run_over_each_other(marks),
        )
    })
    .into();
    for (named, header, marks) in [
        (
            "100 ZIP marks with many other fields",
            TOLD_IN_A_ZIP64_FIELD,
            100,
        ),
        (
            "200 ZIP marks with many other fields",
            TOLD_IN_A_ZIP64_FIELD,
            200,
        ),
        ("500 encrypted ZIP marks with many fields", ENCRYPTED, 500),
        (
            "1,000 encrypted ZIP marks with many fields",
            ENCRYPTED,
            1_000,
        ),
    ] {
        walks.push((named, zip_marks_with_many_fields(header, marks)));
    }
    walks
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
fn walking_an_archive_never_costs_more_than_twice_what_it_is_charged() {
    let (directory, compiled) = image();
    let input = directory.join("archive");
    write_file(&input, &tar_archive(&[Entry::file("f", b"abcdefgh")])).unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let mut too_costly = Vec::new();
    for (named, archive) in walks()
        .into_iter()
        .chain(walks_of_known_headers())
        .chain(walks_of_cabinets())
        .chain(walks_of_zip_marks())
    {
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
