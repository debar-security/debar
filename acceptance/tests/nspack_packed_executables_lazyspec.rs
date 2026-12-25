#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[allow(dead_code)]
#[path = "builders/lzma_symbols.rs"]
mod lzma_symbols;
#[path = "builders/nspack_packed.rs"]
mod nspack_packed;
#[allow(dead_code)]
#[path = "builders/upx_packed.rs"]
mod upx_packed;

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use nspack_packed::{
    Coded, Entry, FIRST_UNPACKED_LENGTH, HEADERS_BYTES, MARKER, Nspack, coded,
    every_kind_of_symbol, marked_text, padded, symbols_of,
};
use upx_packed::{NrvStream, nrv_compressed};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const NSPACK_UNPACKING_OFF: &[u8] = b"PE:0xFEF7F\n";
const LEAST_PROBABILITY_TABLE_BYTES: usize = 2 * (0x736 + (0x300 << 3));
const MARKED_TEXT_SHA256: &str = "b9b0e55bca5cf1d77166da7b022a9be94a647941267b13600a746c1c313db1c1";
const MARKED_TEXT_LENGTH: usize = 16896;
const EVERY_KIND_SHA256: &str = "40c74f5b4cf31a40dbf8b892c78dffaace2b49cb0e0b2511cd46ff2bc184cfe4";
const EVERY_KIND_LENGTH: usize = 8704;
const BEHIND_AN_EMPTY_SECTION_SHA256: &str =
    "4859c3b2f460d5f50220b9e6a2fa9b39be5430e6c3bfd63d862d195f6ec1bdec";
const BEHIND_AN_EMPTY_SECTION_LENGTH: usize = 17408;
const ENDED_EARLY_SHA256: &str = "8ebae6bb4929c0cdc9e0bea01d588735ce0c026a944713c326910ff1f05fdbad";
const ENDED_EARLY_LENGTH: usize = 262_656;
const LONGEST_MATCH: usize = 273;

struct ReferenceChild {
    case: &'static str,
    contents: Vec<u8>,
    length: usize,
    sha256: &'static str,
}

fn databases(
    test: &str,
    whole_images: &[ReferenceChild],
    switches: Option<&[u8]>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        format!("{IN_THE_UNPACKED_IMAGE}:0:*:{}\n", lowercase_hex(MARKER)).as_bytes(),
    )
    .unwrap();
    if !whole_images.is_empty() {
        let mut lines = String::new();
        for child in whole_images {
            writeln!(
                lines,
                "{}:{}:{WHOLE_UNPACKED_IMAGE}",
                child.sha256, child.length
            )
            .unwrap();
        }
        write_file(&databases.join("local.hsb"), lines.as_bytes()).unwrap();
    }
    if let Some(switches) = switches {
        write_file(&databases.join("daily.cfg"), switches).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn matched_content_ending(image: &Path, input: &Path, settings: &[&str]) -> Value {
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input))
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    serde_json::from_str(lines[lines.len() - 2]).unwrap()
}

fn scanned_without_extra_content(image: &Path, input: &Path) -> (Vec<String>, Vec<String>) {
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--matching.every-match=true")
        .arg("--limits.extra-content-objects=0")
        .arg(input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let named = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    (named("detections", "name"), named("findings", "limit"))
}

fn unpacked_objects(objects: &[Value]) -> Vec<&Value> {
    objects
        .iter()
        .filter(|object| object["depth"] == 1)
        .collect()
}

fn the_unpacked_image(requirement: &str, case: &str, objects: &[Value]) -> Value {
    let unpacked = unpacked_objects(objects);
    assert_eq!(unpacked.len(), 1, "{requirement}: {case}: {objects:?}");
    unpacked[0].clone()
}

fn limits_of(object: &Value) -> Vec<&str> {
    let mut limits: Vec<&str> = object["limits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|limit| limit.as_str().unwrap())
        .collect();
    limits.sort_unstable();
    limits
}

fn marked(change: impl FnOnce(&mut Nspack)) -> Vec<u8> {
    let mut packed = Nspack::of(&padded(&marked_text(), FIRST_UNPACKED_LENGTH));
    change(&mut packed);
    packed.bytes()
}

fn plain_stream() -> Coded {
    coded(
        &padded(&marked_text(), FIRST_UNPACKED_LENGTH),
        (3, 0, 2),
        false,
    )
}

fn cut_by(bytes: u32) -> Vec<u8> {
    let stream = plain_stream();
    let declared = 13 + u32::try_from(stream.stream.len()).unwrap() - bytes;
    let mut packed = Nspack::of_coded(stream, FIRST_UNPACKED_LENGTH);
    packed.source_end = Some(declared);
    packed.bytes()
}

fn every_kind(properties: (u32, u32, u32)) -> Vec<u8> {
    let data = every_kind_of_symbol();
    let stream = coded(&data, properties, false);
    for kind in [
        "literal",
        "matched literal",
        "near match",
        "far match",
        "repeat 0",
        "repeat 1",
        "repeat 2",
        "repeat 3",
        "short repeat",
    ] {
        assert!(
            stream.kinds.contains(kind),
            "the stream holds a {kind}: {:?}",
            stream.kinds
        );
    }
    Nspack::of_coded(stream, u32::try_from(data.len()).unwrap()).bytes()
}

fn every_form() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("the loader at the entry point", marked(|_| ())),
        (
            "the loader behind a jump at the entry point",
            marked(|packed| packed.entry = Entry::ThroughAJump),
        ),
    ]
}

const BEHIND_UPX_UNPACKED_LENGTH: u32 = 0xf000;
const BEHIND_UPX_STREAM_AT: usize = 0x90;
const BEHIND_UPX_SHA256: &str = "3b61b0ccb3dfd395b0e3a77b30b031e510ae27d27b1aac88fddf408d80cc390f";

fn behind_a_stream_only_debar_unpacks_as_upx() -> Vec<u8> {
    let mut packed = Nspack::of(&padded(&marked_text(), BEHIND_UPX_UNPACKED_LENGTH));
    packed.entry = Entry::ThroughAJump;
    packed.stub_at = 0x9103;
    packed.image_base = 0xb4ff_0000;
    let mut file = packed.bytes();
    file[HEADERS_BYTES + 0x45] = 0xb5;
    let stream = nrv_compressed(
        NrvStream::TwoB,
        &b"only Debar unpacks this as UPX ".repeat(8),
    );
    assert!(
        BEHIND_UPX_STREAM_AT + stream.len() <= 0x100,
        "{}",
        stream.len()
    );
    let at = HEADERS_BYTES + BEHIND_UPX_STREAM_AT;
    file[at..at + stream.len()].copy_from_slice(&stream);
    file
}

fn tried_after_a_upx_image_only_debar_unpacks(requirement: &str) {
    let contents = behind_a_stream_only_debar_unpacks_as_upx();
    let (directory, compiled) = databases(
        "nspack-behind-upx-switched-off",
        &[],
        Some(NSPACK_UNPACKING_OFF),
    );
    let found = objects(&directory, &compiled.image, &contents, &[]);
    let upx_only = the_unpacked_image(requirement, "NsPack switched off", &found);
    assert!(
        detections(&upx_only).is_empty(),
        "{requirement}: with NsPack switched off, UPX unpacks a stream only Debar finds: {upx_only}"
    );
    let (directory, compiled) = databases("nspack-behind-upx", &[], None);
    let found = objects(&directory, &compiled.image, &contents, &[]);
    let unpacked = unpacked_objects(&found);
    assert_eq!(
        unpacked
            .iter()
            .map(|object| (
                object["sha256"].clone(),
                object["parent"].clone(),
                detections(object)
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                json!(BEHIND_UPX_SHA256),
                found[0]["id"].clone(),
                vec![REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()]
            ),
            (
                upx_only["sha256"].clone(),
                found[0]["id"].clone(),
                Vec::new()
            ),
        ],
        "{requirement}: NsPack is tried when UPX's image is one only Debar unpacks, and its image is scanned, then UPX's beside it: {found:?}"
    );
    assert_eq!(
        unpacked[0]["size"],
        json!(BEHIND_UPX_UNPACKED_LENGTH + 0x200),
        "{requirement}: NsPack's image"
    );
    assert_eq!(
        scanned_without_extra_content(&compiled.image, &directory.join("input")),
        (
            vec![REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()],
            vec!["extra-content-objects".to_owned()]
        ),
        "{requirement}: UPX's image is extra content, NsPack's is not"
    );
}

#[test]
fn an_nspack_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "An NsPack-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("nspack-scanned-as-one-object", &[], None);
    let cases = every_form().into_iter().chain([
        (
            "a first section with bytes in the file, so UPX is not tried",
            marked(|packed| packed.first_section_has_bytes = true),
        ),
        (
            "a first section with no bytes in the file, UPX tried first",
            marked(|_| ()),
        ),
    ]);
    for (case, contents) in cases {
        assert!(
            !contents
                .windows(MARKER.len())
                .any(|window| window == MARKER),
            "{REQUIREMENT}: {case}: the marker is not in the packed file"
        );
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}: {case}");
        assert!(
            detections(&unpacked).contains(&REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
        assert_eq!(
            found[0]["verdict"], "strong_indicator",
            "{REQUIREMENT}: {case}"
        );
    }
    tried_after_a_upx_image_only_debar_unpacks(REQUIREMENT);
}

fn unpacked_to_the_reference_bytes() -> Vec<ReferenceChild> {
    let child = |case, contents, length, sha256| ReferenceChild {
        case,
        contents,
        length,
        sha256,
    };
    let marked_text_child =
        |case, contents| child(case, contents, MARKED_TEXT_LENGTH, MARKED_TEXT_SHA256);
    let mut children = vec![
        marked_text_child("the loader at the entry point", marked(|_| ())),
        marked_text_child(
            "the loader behind a jump",
            marked(|packed| packed.entry = Entry::ThroughAJump),
        ),
        child(
            "behind a section named empty",
            marked(|packed| packed.first_address = 0x3000),
            BEHIND_AN_EMPTY_SECTION_LENGTH,
            BEHIND_AN_EMPTY_SECTION_SHA256,
        ),
        marked_text_child(
            "a first section whose size in memory aligns up to the unpacked length",
            marked(|packed| packed.declared_first_length = Some(0x3e01)),
        ),
        marked_text_child(
            "no jump opcode where the original entry point's jump is",
            marked(|packed| packed.jump_opcode = 0),
        ),
        marked_text_child(
            "a zero word before the packer's data",
            marked(|packed| packed.zero_word_before_the_data = true),
        ),
        marked_text_child(
            "a first stream byte that is not zero",
            marked(|packed| packed.first_stream_byte = Some(0xab)),
        ),
        marked_text_child("the stream's declared end exact", cut_by(0)),
        marked_text_child("the last symbol reading one byte past the end", cut_by(1)),
        marked_text_child("the last symbol reading two bytes past the end", cut_by(2)),
        marked_text_child(
            "an end mark before the unpacked length",
            Nspack::of_coded(coded(&marked_text(), (3, 0, 2), true), 0x4000).bytes(),
        ),
        child(
            "an end mark long before a large unpacked length",
            Nspack::of_coded(coded(&marked_text(), (3, 0, 2), true), 0x4_0000).bytes(),
            ENDED_EARLY_LENGTH,
            ENDED_EARLY_SHA256,
        ),
    ];
    for (case, properties) in [
        ("every kind of symbol", (3, 0, 2)),
        (
            "every kind of symbol, 8 literal context and 4 literal position bits",
            (8, 4, 4),
        ),
        (
            "every kind of symbol, no context or position bits",
            (0, 0, 0),
        ),
        (
            "every kind of symbol, 4 literal context and 4 literal position bits",
            (4, 4, 0),
        ),
        ("every kind of symbol, 2 literal position bits", (0, 2, 0)),
    ] {
        children.push(child(
            case,
            every_kind(properties),
            EVERY_KIND_LENGTH,
            EVERY_KIND_SHA256,
        ));
    }
    children
}

#[test]
fn an_nspack_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "An NsPack-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let children = unpacked_to_the_reference_bytes();
    let (directory, compiled) = databases("nspack-unpacked-bytes", &children, None);
    for child in &children {
        let case = child.case;
        let found = objects(&directory, &compiled.image, &child.contents, &[]);
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(
            (&unpacked["size"], &unpacked["sha256"]),
            (&json!(child.length), &json!(child.sha256)),
            "{REQUIREMENT}: {case}"
        );
        assert!(
            detections(&unpacked).contains(&REPORTED_WHOLE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
    }
}

fn single_symbols(script: impl FnOnce(&mut lzma_symbols::LzmaSymbols)) -> Vec<u8> {
    Nspack::of_coded(symbols_of(script), FIRST_UNPACKED_LENGTH).bytes()
}

fn overrunning_match() -> Vec<u8> {
    let text = marked_text();
    single_symbols(|symbols| {
        symbols.literals(&text);
        let mut left = usize::try_from(FIRST_UNPACKED_LENGTH).unwrap() - text.len();
        while left > 200 {
            symbols.copied_match(text.len() - 1, 200);
            left -= 200;
        }
        symbols.uncopied_match(text.len() - 1, left + 1);
    })
}

fn damaged() -> Vec<(&'static str, Vec<u8>)> {
    let source_end = plain_stream().stream.len() + 13;
    vec![
        (
            "the packer's data outside the file",
            marked(|packed| packed.data_distance = Some(0x10_0000)),
        ),
        (
            "a declared unpacked length not the first section's size in memory",
            marked(|packed| packed.declared_unpacked_length = Some(0x3000)),
        ),
        (
            "the file ending before the declared source length with its low byte set to 0xFF",
            {
                let mut packed = Nspack::of_coded(plain_stream(), FIRST_UNPACKED_LENGTH);
                packed.file_bytes = Some(HEADERS_BYTES + 0x400 + source_end);
                packed.bytes()
            },
        ),
        (
            "the original entry point's jump outside the sections",
            marked(|packed| {
                packed.stub_at = 0x1e00;
                packed.second_bytes = Some(0x2000);
            }),
        ),
        (
            "a properties byte of 0xE1",
            marked(|packed| packed.properties = Some(0xe1)),
        ),
        (
            "a properties byte of 0xE0 over a stream coded with other properties",
            marked(|packed| packed.properties = Some(0xe0)),
        ),
        (
            "a declared stream end of 13 bytes",
            marked(|packed| packed.source_end = Some(13)),
        ),
        (
            "a short repeat first",
            single_symbols(|symbols| {
                symbols.short_rep();
                symbols.literals(MARKER);
            }),
        ),
        (
            "a match reaching before the start of the image",
            single_symbols(|symbols| {
                symbols.literal(0x41);
                symbols.uncopied_match(4, 4);
                symbols.push_decoded(&[0; 4]);
                symbols.literals(MARKER);
            }),
        ),
        (
            "a match running past the unpacked length",
            overrunning_match(),
        ),
        (
            "a symbol before the last reading past the stream's end",
            cut_by(3),
        ),
        (
            "fewer than 200 bytes after the entry point",
            marked(|packed| packed.entry = Entry::ThroughAJumpNearTheEnd),
        ),
        ("a second section too large for UPX's room", {
            let mut packed = Nspack::of(&padded(&marked_text(), 0x1000));
            packed.second_memory = 0x1000;
            packed.second_bytes = Some(0x2000);
            packed.bytes()
        }),
    ]
}

#[test]
fn an_nspack_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "An NsPack-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("nspack-not-unpacked", &[], None);
    let input = directory.join("input");
    for (case, contents) in damaged() {
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["damaged-structure"]),
            "{REQUIREMENT}: {case}: {found:?}"
        );
        assert_eq!(
            matched_content_ending(&compiled.image, &input, &[])["verdict"],
            "NotWhollyScanned",
            "{REQUIREMENT}: {case}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        &marked(|packed| packed.stub[12] = 0x08),
        &[],
    );
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec![]),
        "{REQUIREMENT}: a loader that differs in its last byte is not NsPack's: {found:?}"
    );

    let (directory, compiled) = databases("nspack-switched-off", &[], Some(NSPACK_UNPACKING_OFF));
    let input = directory.join("input");
    for (case, contents) in every_form() {
        write_file(&input, &contents).unwrap();
        let scanned = native_verdict(&compiled.image, &input).unwrap();
        assert_eq!(
            (scanned.verdict, scanned.not_scanned),
            (json!("incomplete"), vec![json!("nspack-packed-image")]),
            "{REQUIREMENT}: {case}, switched off"
        );
    }
}

fn long_run(unpacked_length: u32, first_section_has_bytes: bool) -> Vec<u8> {
    let length = usize::try_from(unpacked_length).unwrap();
    let mut packed = Nspack::of_coded(
        symbols_of(|symbols| {
            symbols.literals(MARKER);
            let mut left = length - MARKER.len();
            while left > 0 {
                let run = left.min(LONGEST_MATCH);
                symbols.copied_match(0, run);
                left -= run;
            }
        }),
        unpacked_length,
    );
    packed.first_section_has_bytes = first_section_has_bytes;
    packed.bytes()
}

fn decoder_held_to(image: &Path, input: &Path, bytes: usize) -> Value {
    matched_content_ending(image, input, &[&format!("--memory.decoder={bytes}B")])
}

fn fits_exactly(requirement: &str, image: &Path, input: &Path, held: usize) {
    let short = decoder_held_to(image, input, held - 1);
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{requirement}: the unpacked length and the table fit, but not with the stream beside them"
    );
    let exact = decoder_held_to(image, input, held);
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{requirement}: the unpacked length, the table and the stream fit together, the unpacked image scanned"
    );
}

#[test]
fn an_nspack_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "An NsPack-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("nspack-past-a-limit", &[], None);
    for (case, first_section_has_bytes) in [("UPX's checks first", false), ("NsPack's own", true)] {
        let found = objects(
            &directory,
            &compiled.image,
            &long_run(0x10_0000, first_section_has_bytes),
            &["--max-file-size", "65536"],
        );
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["file-size"]),
            "{REQUIREMENT}: the unpacked length past the file-size limit, {case}: {found:?}"
        );
        let contents = marked(|packed| packed.first_section_has_bytes = first_section_has_bytes);
        let scan_size = (contents.len() + 0x1000).to_string();
        let found = objects(
            &directory,
            &compiled.image,
            &contents,
            &["--max-scan-size", &scan_size],
        );
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["scan-size"]),
            "{REQUIREMENT}: the unpacked length past what remains of the scan-size limit, {case}: {found:?}"
        );
    }

    let input = directory.join("input");
    let mut packed = Nspack::of(&padded(&marked_text(), FIRST_UNPACKED_LENGTH));
    packed.first_section_has_bytes = true;
    let held = usize::try_from(FIRST_UNPACKED_LENGTH).unwrap()
        + LEAST_PROBABILITY_TABLE_BYTES
        + usize::try_from(packed.source_end()).unwrap()
        - 13;
    write_file(&input, &packed.bytes()).unwrap();
    fits_exactly(REQUIREMENT, &compiled.image, &input, held);

    let long = long_run(0x200_0000, true);
    let found = objects(&directory, &compiled.image, &long, &[]);
    assert_eq!(
        unpacked_objects(&found).len(),
        1,
        "{REQUIREMENT}: a long run within the scan time"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &long,
        &["--max-scan-time", "1"],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{REQUIREMENT}: decoding past the scan time"
    );
}
