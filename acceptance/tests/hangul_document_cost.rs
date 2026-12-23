#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod distribution;

use std::path::Path;
use std::process::Command;

use acceptance::hangul_document::{
    COMPRESSED, DISTRIBUTED, document_information, header, raw_deflate,
};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use distribution::distributed;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: f64 = 35.0;
const MOST_FOR_A_UNIT: f64 = 2.0 * INSTRUCTIONS_A_UNIT_STANDS_FOR;
const LEAST_FOR_A_UNIT_ON_LARGE_STREAMS: f64 = INSTRUCTIONS_A_UNIT_STANDS_FOR / 4.0;
const LEAST_FOR_A_UNIT_ON_MANY_STREAMS: f64 = INSTRUCTIONS_A_UNIT_STANDS_FOR / 16.0;

fn noise(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|part| Sha256::digest(part.to_le_bytes()))
        .take(length)
        .collect()
}

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a section\n").into_bytes())
        .take(length)
        .collect()
}

fn document(flags: u32, name: &str, streams: usize, contents: &[u8]) -> Vec<u8> {
    let named = |number: usize| Node::stream(&format!("{name}{number:04X}"), contents);
    ole2_document(
        &[
            Node::stream("FileHeader", &header(flags)),
            Node::stream("DocInfo", &raw_deflate(&document_information(&[1]))),
        ]
        .into_iter()
        .chain((0..streams).map(named))
        .collect::<Vec<_>>(),
    )
}

fn plain_document(streams: usize, contents: &[&[u8]]) -> Vec<u8> {
    let named = |(number, contents): (usize, &&[u8])| Node::stream(&format!("P{number}"), contents);
    let each = std::iter::repeat_n(contents, streams).flatten();
    ole2_document(&each.enumerate().map(named).collect::<Vec<_>>())
}

#[derive(Clone)]
struct Shape {
    named: &'static str,
    document: Vec<u8>,
    the_same_objects_stored: Vec<u8>,
    least_for_a_unit: f64,
}

fn large(named: &'static str, document: Vec<u8>) -> Shape {
    Shape {
        named,
        document,
        the_same_objects_stored: plain_document(1, &[b"plain text"]),
        least_for_a_unit: LEAST_FOR_A_UNIT_ON_LARGE_STREAMS,
    }
}

fn many(
    named: &'static str,
    flags: u32,
    name: &str,
    streams: usize,
    contents: &[u8],
    objects: &[&[u8]],
) -> Shape {
    Shape {
        named,
        document: document(flags, name, streams, contents),
        the_same_objects_stored: plain_document(streams, objects),
        least_for_a_unit: LEAST_FOR_A_UNIT_ON_MANY_STREAMS,
    }
}

fn documents_of_large_streams() -> Vec<Shape> {
    let items: Vec<u16> = (0..=u16::MAX).cycle().take(150_000).collect();
    let copy = COMPRESSED | DISTRIBUTED;
    let of = |flags: u32, contents: &[u8]| document(flags, "Section", 1, contents);
    vec![
        large(
            "a section of text",
            of(COMPRESSED, &raw_deflate(&text(1_000_000))),
        ),
        large(
            "a section that does not compress",
            of(COMPRESSED, &raw_deflate(&noise(500_000))),
        ),
        large(
            "a section of zeros",
            of(COMPRESSED, &raw_deflate(&vec![0; 4_000_000])),
        ),
        large(
            "blocks of nothing",
            of(COMPRESSED, &[0, 0, 0, 0xff, 0xff].repeat(60_000)),
        ),
        large(
            "a stream of a distribution copy",
            of(copy, &distributed(&raw_deflate(&text(1_600_000)), 7)),
        ),
        large(
            "an enciphered stream that does not compress",
            of(DISTRIBUTED, &distributed(&noise(500_000), 7)),
        ),
        large(
            "a long list of items",
            ole2_document(&[
                Node::stream("FileHeader", &header(COMPRESSED)),
                Node::stream("DocInfo", &raw_deflate(&document_information(&items))),
                Node::stream("BIN0001.x", &[0xff; 100]),
            ]),
        ),
    ]
}

fn documents_of_many_streams() -> Vec<Shape> {
    let copy = COMPRESSED | DISTRIBUTED;
    let few = text(100);
    let deflated_few = raw_deflate(&few);
    let unlike_deflate = &noise(5_000)[1_000..1_600];
    let enciphered = distributed(&deflated_few, 7);
    vec![
        many(
            "many sections of a few bytes",
            COMPRESSED,
            "Section",
            1_500,
            &deflated_few,
            &[&few],
        ),
        many(
            "many items that do not inflate",
            COMPRESSED,
            "BIN",
            1_500,
            &[0xff; 70],
            &[&[0xff; 70]],
        ),
        many(
            "many streams of another name",
            COMPRESSED,
            "Other",
            700,
            &deflated_few,
            &[&deflated_few, &few],
        ),
        many(
            "many streams that are not compressed",
            0,
            "Other",
            700,
            unlike_deflate,
            &[unlike_deflate],
        ),
        many(
            "many short streams of a distribution copy",
            copy,
            "Other",
            700,
            &enciphered,
            &[&enciphered, &few],
        ),
    ]
}

fn work_units(image: &Path, input: &Path) -> f64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_f64().unwrap()
}

fn instructions(image: &Path, input: &Path) -> f64 {
    let profile = input.with_extension("callgrind");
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
fn a_unit_of_work_on_a_hangul_document_costs_what_a_unit_stands_for() {
    let directory = scratch_directory("hangul-document-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let image = compile(&databases, &directory, "cost")
        .unwrap()
        .image
        .clone();
    release_binaries().unwrap();
    let cost = |file: &str, document: &[u8]| {
        let input = directory.join(file);
        write_file(&input, document).unwrap();
        (instructions(&image, &input), work_units(&image, &input))
    };
    let shapes = [documents_of_large_streams(), documents_of_many_streams()].concat();
    let costs: Vec<(&Shape, f64, f64)> = std::thread::scope(|scope| {
        let running: Vec<_> = shapes
            .iter()
            .enumerate()
            .map(|(number, shape)| {
                let cost = &cost;
                scope.spawn(move || {
                    let whole = cost(&format!("hangul{number}"), &shape.document);
                    let without = cost(&format!("stored{number}"), &shape.the_same_objects_stored);
                    (shape, whole.0 - without.0, whole.1 - without.1)
                })
            })
            .collect();
        running
            .into_iter()
            .map(|shape| shape.join().unwrap())
            .collect()
    });
    let mut out_of_bounds = Vec::new();
    for (shape, spent, charged) in costs {
        let named = shape.named;
        let each = spent / charged;
        let line = format!(
            "{named}: {each:.1} instructions a unit beyond the objects it holds, {spent} for {charged}"
        );
        println!("{line}");
        if !(shape.least_for_a_unit..=MOST_FOR_A_UNIT).contains(&each) {
            out_of_bounds.push(line);
        }
    }
    assert_eq!(out_of_bounds, Vec::<String>::new());
}
