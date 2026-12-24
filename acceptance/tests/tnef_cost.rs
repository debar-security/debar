#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::Command;

use acceptance::tnef_file::{
    ATTACHMENT, BODY, DATA, EMBEDDED_MESSAGE, MANY_VALUES, MESSAGE, OBJECT_VALUE, RECIPIENTS,
    TEXT_VALUE, attribute, checksum_of, data, message_properties, message_text, number_property,
    property, property_named, rich_text_property, rich_text_value, title, tnef_file, version,
};
use acceptance::{
    CompiledImage, ScratchDirectory, compile, instruction_counter, release_binaries, run,
    scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "0:0:789f3e22:TNEF:CL_TYPE_ANY:CL_TYPE_TNEF\n";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 12;
const FEWEST_WHERE_TAKING_UP_OBJECTS_IS_MOST_OF_THE_CHARGE: u64 = 6;
const SHAPES_OF_MANY_SMALL_OBJECTS: [&str; 6] = [
    "attachments of a hundred bytes",
    "files of a few bytes",
    "files without a title",
    "texts of a few bytes",
    "objects behind an unknown identifier",
    "attached files of a Macintosh",
];
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_BYTES: usize = 16 * 1024;
const DOUBLINGS: u32 = 2;
const GROWS_AT_MOST_BY_TENTHS: u64 = 23;

type Shape = (&'static str, fn(usize) -> Vec<u8>);

fn database() -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("tnef-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn filled_with(one: &[u8], bytes: usize) -> (u32, Vec<u8>) {
    let count = bytes.div_ceil(one.len());
    (u32::try_from(count).unwrap(), one.repeat(count))
}

fn attributes(one: &[u8], bytes: usize) -> Vec<u8> {
    tnef_file(&[filled_with(one, bytes).1])
}

fn properties(one: &[u8], bytes: usize) -> Vec<u8> {
    let (count, all) = filled_with(one, bytes);
    tnef_file(&[message_properties(
        &[count.to_le_bytes().as_slice(), &all].concat(),
    )])
}

fn number_attribute() -> Vec<u8> {
    attribute(MESSAGE, 0x800d, 4, &[1, 0])
}

fn packed(group: &[u8], bytes: usize, unpacked_by_a_group: usize) -> Vec<u8> {
    let (count, packed) = filled_with(group, bytes);
    let unpacked = usize::try_from(count).unwrap() * unpacked_by_a_group;
    rich_text_property(&rich_text_value(
        b"LZFu",
        &packed,
        unpacked,
        checksum_of(&packed),
    ))
}

const SHAPES: [Shape; 21] = [
    ("attributes without a value", |bytes| {
        attributes(&attribute(MESSAGE, 0x8004, 1, b""), bytes)
    }),
    ("numbers as attributes", |bytes| {
        attributes(&number_attribute(), bytes)
    }),
    ("attachments of one byte", |bytes| {
        attributes(&data(b"x"), bytes)
    }),
    ("attachments of a hundred bytes", |bytes| {
        attributes(&data(&[b'x'; 100]), bytes)
    }),
    ("files of a few bytes", |bytes| {
        attributes(
            &[title(b"a"), data(b"nothing"), number_attribute()].concat(),
            bytes,
        )
    }),
    ("files without a title", |bytes| {
        attributes(&[data(b"nothing"), number_attribute()].concat(), bytes)
    }),
    ("attributes of a type their tag does not have", |bytes| {
        attributes(&attribute(ATTACHMENT, DATA, 1, b""), bytes)
    }),
    ("numbers as properties", |bytes| {
        properties(&number_property(1, 0), bytes)
    }),
    ("recipients without properties", |bytes| {
        let (count, rows) = filled_with(&[0; 4], bytes);
        tnef_file(&[attribute(
            MESSAGE,
            RECIPIENTS,
            6,
            &[count.to_le_bytes().as_slice(), &rows].concat(),
        )])
    }),
    ("empty values of one property", |bytes| {
        let values = vec![b"".as_slice(); bytes.div_ceil(4)];
        properties(&property(TEXT_VALUE | MANY_VALUES, 1, &values), 1)
    }),
    ("empty texts", |bytes| {
        properties(&property(TEXT_VALUE, 1, &[b""]), bytes)
    }),
    ("texts of a few bytes", |bytes| {
        properties(&property(TEXT_VALUE, 1, &[b"nothing"]), bytes)
    }),
    ("objects that are nothing but an identifier", |bytes| {
        properties(&property(OBJECT_VALUE, 1, &[&EMBEDDED_MESSAGE]), bytes)
    }),
    ("objects behind an unknown identifier", |bytes| {
        properties(&property(OBJECT_VALUE, 0x3701, &[&[9; 32]]), bytes)
    }),
    ("attached files of a Macintosh", |bytes| {
        let mut file = [0; 384];
        file[1] = 1;
        file[2] = b'a';
        file[86] = 128;
        file[90] = 128;
        attributes(&data(&file), bytes)
    }),
    ("properties with a name", |bytes| {
        properties(&property_named(TEXT_VALUE, b"", b""), bytes)
    }),
    ("one body", |bytes| {
        tnef_file(&[message_text(BODY, &vec![b'x'; bytes])])
    }),
    ("bytes after the last attribute", |bytes| {
        [tnef_file(&[version()]), vec![0; bytes], vec![1]].concat()
    }),
    ("rich text without copies", |bytes| {
        properties(&packed(b"\0xxxxxxxx", bytes, 8), 1)
    }),
    ("rich text of the longest copies", |bytes| {
        properties(
            &packed(
                &[[0xff].as_slice(), &[0x00, 0x0f].repeat(8)].concat(),
                bytes,
                8 * 17,
            ),
            1,
        )
    }),
    ("rich texts of nothing", |bytes| {
        let end = [1, 0x0c, 0xf0];
        properties(
            &rich_text_property(&rich_text_value(b"LZFu", &end, 0, checksum_of(&end))),
            bytes,
        )
    }),
];

fn units_to_scan(image: &Path, input: &Path) -> u64 {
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
fn a_tnef_file_of_any_shape_costs_what_it_is_charged_and_grows_in_step_with_its_length() {
    let (directory, compiled) = database();
    let input = directory.join("input");
    write_file(&input, &tnef_file(&[])).unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let charged_at_the_start = units_to_scan(&compiled.image, &input);
    let mut out_of_bounds = Vec::new();
    for (shape, file_of) in SHAPES {
        let fewest = if SHAPES_OF_MANY_SMALL_OBJECTS.contains(&shape) {
            FEWEST_WHERE_TAKING_UP_OBJECTS_IS_MOST_OF_THE_CHARGE
        } else {
            FEWEST_INSTRUCTIONS_FOR_A_UNIT
        };
        let mut before = None;
        for doubling in 0..DOUBLINGS {
            write_file(&input, &file_of(FEWEST_BYTES << doubling)).unwrap();
            let spent =
                instructions_to_scan(&compiled.image, &input, &directory).saturating_sub(started);
            let charged =
                units_to_scan(&compiled.image, &input).saturating_sub(charged_at_the_start);
            let line = format!("{shape}, doubled {doubling}: {spent} for {charged} units");
            println!("{line}");
            let grew_too_much =
                before.is_some_and(|before: u64| spent * 10 > before * GROWS_AT_MOST_BY_TENTHS);
            if spent > charged * MOST_INSTRUCTIONS_FOR_A_UNIT
                || spent < charged * fewest
                || grew_too_much
            {
                out_of_bounds.push(line);
            }
            before = Some(spent);
        }
    }
    assert_eq!(out_of_bounds, Vec::<String>::new());
}
