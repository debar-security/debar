#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::Command;

use acceptance::excel_workbook::{office_art, picture_record, workbook_with_pictures};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::{
    CompiledImage, ScratchDirectory, compile, instruction_counter, release_binaries, run,
    scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 6;
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_BYTES: usize = 512 * 1024;
const DOUBLINGS: u32 = 2;
const GROWS_AT_MOST_BY_TENTHS: u64 = 23;

type Shape = (&'static str, fn(usize) -> Vec<u8>);

fn database() -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("drawing-group-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn workbook_holding(store: &[u8]) -> Vec<u8> {
    ole2_document(&[Node::stream("Workbook", &workbook_with_pictures(store))])
}

fn filled_with(one: &[u8], bytes: usize) -> Vec<u8> {
    workbook_holding(&one.repeat(bytes.div_ceil(one.len())))
}

fn entry_naming(name_bytes: u8, picture: &[u8]) -> Vec<u8> {
    let fields = [
        [0; 20].as_slice(),
        &u32::try_from(picture.len()).unwrap().to_le_bytes(),
        &[0; 9],
        &[name_bytes, 0, 0],
        &vec![0; usize::from(name_bytes)],
        picture,
    ]
    .concat();
    office_art(2, 6, 0xf007, &fields)
}

const SHAPES: [Shape; 6] = [
    ("pictures without a body", |bytes| {
        filled_with(&office_art(0, 0x6e0, 0xf01e, &[]), bytes)
    }),
    ("pictures of a few bytes", |bytes| {
        filled_with(&picture_record(b"xyz"), bytes)
    }),
    ("records of another kind", |bytes| {
        filled_with(&office_art(0, 0, 0xf00b, &[]), bytes)
    }),
    ("stores without an entry", |bytes| {
        filled_with(&office_art(0xf, 1, 0xf001, &[]), bytes)
    }),
    ("entries without a picture", |bytes| {
        filled_with(&entry_naming(0, &[]), bytes)
    }),
    ("entries of small pictures", |bytes| {
        filled_with(&entry_naming(4, &picture_record(b"xyz")), bytes)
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
fn a_drawing_group_of_any_shape_costs_what_it_is_charged_and_grows_in_step_with_its_length() {
    let (directory, compiled) = database();
    let input = directory.join("input");
    write_file(&input, &workbook_holding(&[])).unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let charged_at_the_start = units_to_scan(&compiled.image, &input);
    let mut out_of_bounds = Vec::new();
    for (shape, file_of) in SHAPES {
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
                || spent < charged * FEWEST_INSTRUCTIONS_FOR_A_UNIT
                || grew_too_much
            {
                out_of_bounds.push(line);
            }
            before = Some(spent);
        }
    }
    assert_eq!(out_of_bounds, Vec::<String>::new());
}
