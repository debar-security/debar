#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::hostile_xml_documents::hostile_documents;
use acceptance::xml_document::Language;
use acceptance::{
    instruction_counter, run, scratch_directory, target_directory, workspace_root, write_file,
};

const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 10;
const MEASURED_AT_ONCE: usize = 4;
const BYTES_OF_EACH_DOCUMENT: usize = 64 * 1024;
const SPACES_BEFORE_THE_ENCODING: [usize; 5] = [1, 60, 900, 3_000, 9_000];
const BYTES_OF_A_DECLARATION: [usize; 5] = [1, 100, 900, 2_000, 8_100];

struct Cost {
    instructions: u64,
    units: u64,
}

fn reader_alone() -> PathBuf {
    run(Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "debar-formats",
            "--example",
            "xml_reading_cost",
        ])
        .current_dir(workspace_root()))
    .unwrap();
    target_directory()
        .join("release")
        .join("examples")
        .join("xml_reading_cost")
}

fn cost_of_reading(reader: &Path, language: Language, document: &[u8], into: &Path) -> Cost {
    std::fs::create_dir(into).unwrap();
    let input = into.join("document");
    write_file(&input, document).unwrap();
    let profile = into.join("callgrind.out");
    let charged = run(instruction_counter("callgrind")
        .arg("--toggle-collect=*read_alone*")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(reader)
        .arg(format!("{language:?}"))
        .arg(&input))
    .unwrap();
    let text = std::fs::read_to_string(&profile).unwrap();
    Cost {
        instructions: text
            .lines()
            .find_map(|line| {
                line.strip_prefix("summary:")
                    .or_else(|| line.strip_prefix("totals:"))
            })
            .and_then(|count| count.trim().parse().ok())
            .unwrap(),
        units: String::from_utf8(charged).unwrap().trim().parse().unwrap(),
    }
}

fn small_documents_that_name_their_encoding() -> Vec<(Language, String, Vec<u8>)> {
    let mut documents = Vec::new();
    for spaces in SPACES_BEFORE_THE_ENCODING {
        let between = " ".repeat(spaces);
        for encoding in ["windows-1255", "UTF-7", "IBM1364", "nothing-knows-it"] {
            documents.push((
                Language::Word,
                format!("{encoding} after {spaces} spaces"),
                format!("<?xml version=\"1.0\"{between}encoding=\"{encoding}\"?><a/>").into_bytes(),
            ));
        }
        let wide = format!("<?xml version=\"1.0\"{between}encoding=\"UTF-16\"?><a/>");
        documents.push((
            Language::Word,
            format!("UTF-16 throughout, after {spaces} spaces"),
            wide.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ));
        let spaces_in_ebcdic = b"\x40".repeat(spaces);
        documents.push((
            Language::Word,
            format!("EBCDIC throughout, after {spaces} spaces"),
            [
                b"\x4c\x6f\xa7\x94\x93".as_slice(),
                &spaces_in_ebcdic,
                b"\x85\x95\x83\x96\x84\x89\x95\x87\x7e\x7f\x83\x97\xf0\xf3\xf7\x7f\x6f\x6e\x4c\x81\x61\x6e",
            ]
            .concat(),
        ));
    }
    documents
}

fn small_documents_of_a_long_declaration() -> Vec<(Language, String, Vec<u8>)> {
    let mut documents = vec![(
        Language::Word,
        "no declaration".to_owned(),
        b"<a/>".to_vec(),
    )];
    for bytes in BYTES_OF_A_DECLARATION {
        for (repeated, before, after) in [
            (" ", "version=\"1.0\"", "encoding=\"utf-8\"?><a/>"),
            ("e", "", "?><a/>"),
            ("encoding", "", "?><a/>"),
            ("encoding ", "", ""),
            ("encoding = ", "", "?><a/>"),
            ("w", "encoding=\"", "\"?><a/>"),
            ("w", "encoding=\"", ""),
            (" ", "encoding=\"foo", ""),
            (" ", "encoding=\"cp1255\"", ""),
            (" ", "", "\u{1}?><a/>"),
            ("encoding                              ", "", "?><a/>"),
        ] {
            let many = repeated.repeat(bytes.div_ceil(repeated.len()));
            documents.push((
                Language::Word,
                format!("{} {bytes} bytes long", documents.len()),
                format!("<?xml {before}{many}{after}").into_bytes(),
            ));
        }
    }
    documents
}

#[test]
fn reading_a_small_xml_document_costs_about_what_it_is_charged_whatever_its_declaration_repeats() {
    check_the_costs(
        "xml-declaration-cost",
        &small_documents_of_a_long_declaration(),
    );
}

#[test]
fn reading_a_small_xml_document_costs_about_what_it_is_charged_wherever_it_names_its_encoding() {
    check_the_costs(
        "small-xml-reading-cost",
        &small_documents_that_name_their_encoding(),
    );
}

#[test]
fn reading_an_xml_document_costs_about_what_it_is_charged_whatever_the_document_repeats() {
    let documents: Vec<_> = hostile_documents(BYTES_OF_EACH_DOCUMENT)
        .into_iter()
        .map(|(language, named, document)| (language, named.to_owned(), document))
        .collect();
    check_the_costs("xml-reading-cost", &documents);
}

fn check_the_costs(directory: &str, documents: &[(Language, String, Vec<u8>)]) {
    let directory = scratch_directory(directory).unwrap();
    let reader = reader_alone();
    let out_of_step = std::sync::Mutex::new(Vec::new());
    let (directory, reader, out_of_step_of_all) = (&directory, &reader, &out_of_step);
    std::thread::scope(|threads| {
        for some in documents.chunks(documents.len().div_ceil(MEASURED_AT_ONCE)) {
            threads.spawn(move || {
                for (language, named, document) in some {
                    let into = directory.join(named.replace(' ', "-"));
                    let Cost {
                        instructions,
                        units,
                    } = cost_of_reading(reader, *language, document, &into);
                    let line = format!(
                        "{language:?}, {named}: {instructions} instructions for {units} units, {} each",
                        instructions.div_euclid(units.max(1))
                    );
                    println!("{line}");
                    let costs = units.saturating_mul(FEWEST_INSTRUCTIONS_FOR_A_UNIT)
                        ..=units.saturating_mul(MOST_INSTRUCTIONS_FOR_A_UNIT);
                    if !costs.contains(&instructions) {
                        out_of_step_of_all.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    assert_eq!(out_of_step.into_inner().unwrap(), Vec::<String>::new());
}
