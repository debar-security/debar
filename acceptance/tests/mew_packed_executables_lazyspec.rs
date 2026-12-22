#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[allow(dead_code)]
#[path = "builders/fsg_packed.rs"]
mod fsg_packed;
#[allow(dead_code)]
#[path = "builders/lzma_symbols.rs"]
mod lzma_symbols;
#[path = "builders/mew_packed.rs"]
mod mew_packed;
#[allow(dead_code)]
#[path = "builders/nspack_packed.rs"]
mod nspack_packed;

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use fsg_packed::{Token, encoded, stream};
use mew_packed::{
    IMAGE_BASE, MARKER, Mew, Section, UNPACKED_LENGTH, Variant, block, call_to, calls,
    calls_stored, lzma_stream, lzma_symbols, marked_text, pe_headers, round_up,
};
use nspack_packed::{coded, padded};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const MEW_UNPACKING_OFF: &[u8] = b"PE:0xFDFFF\n";
const PROGRAM_LENGTH: usize = 0x3000;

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

fn text() -> Vec<u8> {
    marked_text()
}

fn plain(change: impl FnOnce(&mut Mew)) -> Vec<u8> {
    let text = text();
    let mut packed = Mew::of(&[(0, &text)]);
    change(&mut packed);
    packed.bytes()
}

fn passes(payloads: &[(u32, Vec<u8>)], change: impl FnOnce(&mut Mew)) -> Vec<u8> {
    let passes: Vec<(u32, &[u8])> = payloads
        .iter()
        .map(|(destination, payload)| (*destination, payload.as_slice()))
        .collect();
    let mut packed = Mew::of(&passes);
    change(&mut packed);
    packed.bytes()
}

fn marked(suffix: &[u8]) -> Vec<u8> {
    let mut bytes = MARKER.to_vec();
    bytes.extend_from_slice(suffix);
    bytes
}

fn ninety_six_passes() -> Vec<(u32, Vec<u8>)> {
    let mut passes = vec![(0, text())];
    for index in 1..96u8 {
        passes.push((0x10 * u32::from(index), vec![b'A' + index % 26]));
    }
    passes
}

fn program() -> Vec<u8> {
    let mut data = text();
    data.extend_from_slice(&nspack_packed::every_kind_of_symbol());
    data.resize(PROGRAM_LENGTH, 0);
    data
}

fn program_length() -> u32 {
    u32::try_from(PROGRAM_LENGTH).unwrap()
}

fn lzma_of(blocks: &[Vec<u8>], variant: Variant) -> Vec<u8> {
    Mew::lzma(blocks, variant).bytes()
}

fn program_block(stream_change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut stream = lzma_stream(&program());
    stream_change(&mut stream);
    block(program_length(), 0, &stream, None)
}

fn calls_length() -> u32 {
    u32::try_from(calls().len()).unwrap()
}

fn calls_block(stream_length: Option<u32>) -> Vec<u8> {
    block(
        calls_length(),
        0,
        &lzma_stream(&calls_stored(&calls())),
        stream_length,
    )
}

fn special(blocks: &[Vec<u8>], call_fix_length: u32) -> Vec<u8> {
    lzma_of(blocks, Variant::Special(call_fix_length))
}

fn symbols_block(length: u32, script: impl FnOnce(&mut lzma_symbols::LzmaSymbols)) -> Vec<u8> {
    block(length, 0, &lzma_symbols(script), None)
}

fn ended_early() -> Vec<u8> {
    let text = text();
    lzma_of(
        &[symbols_block(0x400, |symbols| {
            symbols.literals(&text[..64]);
            symbols.end_marker();
        })],
        Variant::Normal,
    )
}

fn match_cut() -> Vec<u8> {
    let text = text();
    lzma_of(
        &[symbols_block(100, |symbols| {
            symbols.literals(&text[..40]);
            symbols.copied_match(39, 100);
        })],
        Variant::Normal,
    )
}

fn table_in_the_image() -> Vec<u8> {
    Mew::lzma_with(
        &[program_block(|_| ())],
        Variant::Normal,
        0x10000,
        -0x8000,
        mew_packed::LZMA_PROCEDURE_AT,
    )
    .bytes()
}

fn stream_at_the_buffer_end() -> Vec<u8> {
    let program_stream = lzma_stream(&program());
    let table_address = IMAGE_BASE + 0x1000 + UNPACKED_LENGTH + 0x2000;
    let data = mew_packed::lzma_data(
        &[block(program_length(), 0, &program_stream, None)],
        table_address,
        Variant::Special(0),
    );
    let procedure_at = UNPACKED_LENGTH + 0x1000;
    let procedure = b"MEWPROC!\x50STAND-IN";
    let mut packed = Mew::of(&[(procedure_at, procedure)]);
    let core = 8 + 4 + stream(procedure).len() + 4 + data.len();
    packed.lzma_data = Some(data);
    packed.call = Some(call_to(0x1000 + procedure_at, 0x154));
    packed.header_offset = 0x10000 - u32::try_from(core).unwrap();
    packed.entry_first = true;
    packed.packed_length = Some(0x10000);
    packed.packed_at = 0x10000;
    let file = packed.bytes();
    assert_eq!(file.len(), 0x20000);
    assert!(file.ends_with(&program_stream));
    file
}

fn many_empty_blocks(count: usize) -> Vec<u8> {
    let mut blocks = vec![block(0, 0, &[], Some(0)); count];
    blocks.push(calls_block(None));
    let mut packed = Mew::lzma_with(
        &blocks,
        Variant::Special(calls_length()),
        UNPACKED_LENGTH,
        0x10_0000,
        0x18_0000,
    );
    packed.packed_room = 0x20_0000;
    packed.bytes()
}

fn loader_past_the_end() -> Vec<u8> {
    let mut file = plain(|packed| packed.loader_at = 0x158);
    let entry_address = 0x1d0_u32;
    file[0x34..0x38].copy_from_slice(&entry_address.to_le_bytes());
    file[0x1d0] = 0xe9;
    file[0x1d1..0x1d5].copy_from_slice(&0x158_u32.wrapping_sub(entry_address + 5).to_le_bytes());
    file.truncate(0x158 + 0xb0 - 1);
    file
}

fn lzma_data_cut_short() -> Vec<u8> {
    let procedure_at = UNPACKED_LENGTH + 0x200;
    let procedure = b"MEWPROC!\x90LZMA-STAND-IN";
    let mut packed = Mew::of(&[(procedure_at, procedure)]);
    let core = 8 + 4 + stream(procedure).len() + 4;
    packed.lzma_data = Some(Vec::new());
    packed.call = Some(call_to(0x1000 + procedure_at, 0x154));
    packed.packed_room = 0x1000;
    packed.header_offset = 0x1000 - 10 - u32::try_from(core).unwrap();
    packed.entry_first = true;
    packed.packed_length = Some(0x1000);
    packed.packed_at = 0x1000;
    packed.bytes()
}

fn nspack_stub_at_the_loader_place() -> Vec<u8> {
    let unpacked = padded(&text(), 0x4000);
    let coded = coded(&unpacked, (3, 0, 2), false);
    let packed_address = 0x5000_u32;
    let mut body = vec![0u8; 0x600];
    let mut packer_data = vec![coded.properties];
    packer_data.extend_from_slice(&0u32.to_le_bytes());
    packer_data.extend_from_slice(&(13 + u32::try_from(coded.stream.len()).unwrap()).to_le_bytes());
    packer_data.extend_from_slice(&0x4000_u32.to_le_bytes());
    packer_data.extend_from_slice(&coded.stream);
    body.resize(body.len().max(0x200 + packer_data.len()), 0);
    body[0x200..0x200 + packer_data.len()].copy_from_slice(&packer_data);
    let entry_at = 0x400
        + usize::try_from(round_up(u32::try_from(packer_data.len()).unwrap(), 0x200)).unwrap()
        - 0x200
        + 0x100;
    body.resize(body.len().max(entry_at + 0x200), 0);
    let entry_address = packed_address + u32::try_from(entry_at).unwrap();
    body[entry_at] = 0xe9;
    body[entry_at + 1..entry_at + 5]
        .copy_from_slice(&0x154_u32.wrapping_sub(entry_address + 5).to_le_bytes());
    let sections = [
        Section {
            name: b".nsp0",
            address: 0x1000,
            room: 0x4000,
            at: 0,
            length: 0,
        },
        Section {
            name: b".nsp1",
            address: packed_address,
            room: 0x10000,
            at: 0x200,
            length: u32::try_from(body.len()).unwrap(),
        },
    ];
    let mut file = pe_headers(
        0x200 + body.len(),
        &sections,
        entry_address,
        IMAGE_BASE,
        0x1000,
    );
    file[0x200..0x200 + body.len()].copy_from_slice(&body);
    let mut stub = nspack_packed::STUB.to_vec();
    stub.extend_from_slice(&[0x2b, 0xe8, 0x8d, 0xb5]);
    stub.extend_from_slice(&0x200_u32.to_le_bytes());
    file[0x154..0x154 + stub.len()].copy_from_slice(&stub);
    file[0x300..0x304].copy_from_slice(&(0x400_u32 - 0x154).to_le_bytes());
    let jump_at = 0x154 + 0x27a;
    file[jump_at] = 0xe9;
    file[jump_at + 1..jump_at + 5].copy_from_slice(
        &0x1234_u32
            .wrapping_sub(u32::try_from(jump_at).unwrap() + 5)
            .to_le_bytes(),
    );
    file
}

fn few_entry_bytes() -> Vec<u8> {
    let text = text();
    let mut packed = Mew::of(&[(0, &text)]);
    packed.entry_tail = 20;
    let mut file = packed.bytes();
    let body_length = file.iter().rposition(|&byte| byte != 0).unwrap() + 1;
    let packed_length = u32::try_from(body_length - 0x200).unwrap();
    packed.packed_length = Some(packed_length);
    packed.file_length = Some(body_length);
    file = packed.bytes();
    file
}

fn unpacked_to_the_reference_bytes() -> Vec<ReferenceChild> {
    let mut children = plain_children();
    children.extend(lzma_children());
    children
}

fn plain_children() -> Vec<ReferenceChild> {
    let child = |case, contents, length, sha256| ReferenceChild {
        case,
        contents,
        length,
        sha256,
    };
    let one_page = |case, contents| {
        child(
            case,
            contents,
            4608,
            "2a40a2fa4747fa836ec9b1b11ef92b8057690c1de5528877427e3548416d857c",
        )
    };
    vec![
        one_page("one pass", plain(|_| ())),
        one_page(
            "the loader at 0x158",
            plain(|packed| packed.loader_at = 0x158),
        ),
        one_page(
            "a header past the section's file offset bound, with a larger offset",
            plain(|packed| {
                packed.header_offset = 0x800;
                packed.packed_at = 0x1000;
            }),
        ),
        child(
            "three passes",
            passes(
                &[
                    (0, text()),
                    (0x1100, marked(b" second")),
                    (0x2800, marked(&b" third".repeat(20))),
                ],
                |_| (),
            ),
            13312,
            "4b652b7113155b942da090a6652ebf5266bab57598630c4906bc665cd46dbcaf",
        ),
        child(
            "two passes in one page",
            passes(&[(0, text()), (0x800, marked(b" same page"))], |_| ()),
            5120,
            "03f86730ee99cdd36882519d7890fff21e614242b0b4bfef924f8c55558b9f57",
        ),
        child(
            "behind a section named empty",
            plain(|packed| packed.image_address = 0x3000),
            5120,
            "2e6e6bfd62fec4f05ddd4d4fc3afb1a0e179a158a48cfb272496409fcfd6990f",
        ),
        child(
            "an image address not on a page",
            passes(&[(0, text()), (0x1000, marked(b" two"))], |packed| {
                packed.image_address = 0x1200;
                packed.section_alignment = 0x200;
            }),
            9216,
            "4006252169399dc724129ebe13b770b3a10e20fc68f95c148f0208becf788ab7",
        ),
        child(
            "an original entry point below the image base",
            plain(|packed| packed.original_entry = 0x1000),
            4608,
            "beceb29290fff418020cef3de7e63e2000bae9eca90edbd9388669f7332858b6",
        ),
        child(
            "a section before the empty one",
            plain(|packed| {
                packed.image_address = 0x2000;
                packed.before = Some(Section {
                    name: b".data",
                    address: 0x1000,
                    room: 0x1000,
                    at: 0x200,
                    length: 0x200,
                });
                packed.packed_at = 0x400;
            }),
            8704,
            "3f96c807d990812fed5127800a756bf0af8fb1ef501deabf39cc1e00ec60b8cc",
        ),
        child(
            "96 passes",
            passes(&ninety_six_passes(), |_| ()),
            8704,
            "18519d988cc618643de90b969d24a1c24db63ad0336fdaec8a90cdd756b12d67",
        ),
    ]
}

fn lzma_children() -> Vec<ReferenceChild> {
    let child = |case, contents, length, sha256| ReferenceChild {
        case,
        contents,
        length,
        sha256,
    };
    vec![
        child(
            "an LZMA block",
            lzma_of(&[program_block(|_| ())], Variant::Normal),
            16896,
            "ee2104be2440df9d55b18e8d1e38c25e39ba868eb8bc3bcbde068378d9c64c15",
        ),
        child(
            "an LZMA block whose first stream byte is not zero",
            lzma_of(&[program_block(|stream| stream[0] = 0xab)], Variant::Normal),
            16896,
            "ee2104be2440df9d55b18e8d1e38c25e39ba868eb8bc3bcbde068378d9c64c15",
        ),
        child(
            "the special variant's call fix",
            special(&[calls_block(None)], calls_length()),
            16896,
            "ea32c90b39a2b8348427f08b5d24553220ec92ac90fe780e049017c99cb89057",
        ),
        child(
            "the special variant with no stream length",
            special(&[calls_block(Some(0))], calls_length()),
            16896,
            "ea32c90b39a2b8348427f08b5d24553220ec92ac90fe780e049017c99cb89057",
        ),
        child(
            "the special variant after an empty block",
            special(
                &[block(0, 0, &[], Some(0)), calls_block(None)],
                calls_length(),
            ),
            16896,
            "ea32c90b39a2b8348427f08b5d24553220ec92ac90fe780e049017c99cb89057",
        ),
        child(
            "the special variant with a call fix of 4 bytes",
            special(&[calls_block(None)], 4),
            16896,
            "76c4da9246981f8b91ffb838b0d5d619f5597247999a129b19c6abab3f0a8f2b",
        ),
        child(
            "two LZMA blocks",
            lzma_of(
                &[
                    program_block(|_| ()),
                    block(
                        u32::try_from(marked(&b" second block ".repeat(30)).len()).unwrap(),
                        0x3400,
                        &lzma_stream(&marked(&b" second block ".repeat(30))),
                        None,
                    ),
                ],
                Variant::Normal,
            ),
            16896,
            "6ad13694ae98c39dcbb62618655b22b98ea40ea42ebfc322496c71dacca57591",
        ),
        child(
            "the probability table inside the image",
            table_in_the_image(),
            66048,
            "b55ce99a1a9d1bc35fd31f67825d7456faa12f4009298d6f773e0c4846a7b96f",
        ),
        child(
            "an end mark before the block's length",
            ended_early(),
            16896,
            "5173ceedd9f66b59ff191ebad60da173836a9be27599a357048e0fe90b290010",
        ),
        child(
            "a match past the block's length",
            match_cut(),
            16896,
            "0d6ceddc234e4f0f5caaa3b2b1303684b591e7d9a2a1e3b02d70b6ffa47a66be",
        ),
    ]
}

fn damaged() -> Vec<(&'static str, Vec<u8>)> {
    let mut damaged = plain_damaged();
    damaged.extend(lzma_damaged());
    damaged
}

fn plain_damaged() -> Vec<(&'static str, Vec<u8>)> {
    let text = text();
    let mut too_many = ninety_six_passes();
    too_many.push((0x700, b"Z".to_vec()));
    vec![
        ("97 passes", passes(&too_many, |_| ())),
        (
            "a pass ending below the one before",
            passes(&[(0x1000, text.clone()), (0, MARKER.to_vec())], |_| ()),
        ),
        (
            "a pass past the empty section's room",
            passes(&[(0x3f80, text.clone())], |packed| {
                packed.header_offset = 0x800;
                packed.packed_at = 0x1000;
            }),
        ),
        (
            "a pass writing over its own input",
            passes(&[(0x3f80, text.clone())], |_| ()),
        ),
        (
            "a destination past the buffer",
            passes(&[(0x2_0000, text.clone())], |_| ()),
        ),
        (
            "a copy before the pass's output",
            Mew::of_streams(vec![(
                0,
                encoded(
                    text[0],
                    &[
                        Token::Literal(text[1]),
                        Token::Long {
                            distance: 0x300,
                            length: 8,
                        },
                        Token::End,
                    ],
                ),
            )])
            .bytes(),
        ),
        (
            "a header at the section's address",
            plain(|packed| {
                packed.header_offset = 0;
                packed.header_address = Some(IMAGE_BASE + 0x5000);
            }),
        ),
        (
            "a header past the section's file offset bound",
            plain(|packed| packed.header_offset = 0x1fc),
        ),
        (
            "a header offset past the two rooms",
            plain(|packed| {
                packed.header_offset = 0x1_0000;
                packed.packed_at = 0x2_0000;
                packed.packed_room = 0x1000;
            }),
        ),
        (
            "section bytes too few for the header",
            plain(|packed| {
                packed.header_offset = 0x300;
                packed.packed_at = 0x400;
                packed.packed_length = Some(0x200);
                packed.entry_first = true;
            }),
        ),
        (
            "section bytes more than its room",
            plain(|packed| {
                packed.packed_room = 0x1000;
                packed.packed_length = Some(0x1200);
                packed.file_length = Some(0x1400);
            }),
        ),
        ("the loader past the end of the file", loader_past_the_end()),
    ]
}

fn lzma_damaged() -> Vec<(&'static str, Vec<u8>)> {
    let text = text();
    let program = program_block(|_| ());
    vec![
        (
            "a match reaching before its block",
            lzma_of(
                &[symbols_block(8, |symbols| {
                    symbols.literals(&text[..4]);
                    symbols.uncopied_match(4, 4);
                })],
                Variant::Normal,
            ),
        ),
        ("an LZMA call outside the second section", {
            let mut packed = Mew::of(&[(UNPACKED_LENGTH + 0x8000, &[b'x'; 16])]);
            packed.lzma_data = Some(vec![0; 64]);
            packed.call = Some(0x10_0000);
            packed.bytes()
        }),
        ("the special tag past the buffer", {
            let mut packed = Mew::lzma(std::slice::from_ref(&program), Variant::Normal);
            packed.call = Some(0x1000 + 0x4000 + 0x1_0000 - 4 - 0x1d4);
            packed.bytes()
        }),
        ("the probability table past the buffer", {
            Mew::lzma_with(
                std::slice::from_ref(&program),
                Variant::Normal,
                UNPACKED_LENGTH,
                0xc000,
                mew_packed::LZMA_PROCEDURE_AT,
            )
            .bytes()
        }),
        ("the LZMA data cut short", lzma_data_cut_short()),
        (
            "an LZMA stream read to the end of the buffer before its last bit",
            stream_at_the_buffer_end(),
        ),
    ]
}

fn not_mew() -> Vec<(&'static str, Vec<u8>)> {
    let mut no_empty_section = plain(|_| ());
    no_empty_section[0x104 + 16..0x104 + 24].copy_from_slice(&[0, 2, 0, 0, 0, 2, 0, 0]);
    let short = plain(|packed| packed.entry_tail = 0);
    let entry_address = u32::from_le_bytes(short[0x34..0x38].try_into().unwrap());
    let entry_at = usize::try_from(entry_address - 0x5000 + 0x200).unwrap();
    vec![
        ("no empty section", no_empty_section),
        ("15 entry bytes", short[..entry_at + 15].to_vec()),
        ("a jump to 0x15C", plain(|packed| packed.loader_at = 0x15c)),
    ]
}

const NSPACK_CHILD_LENGTH: usize = 16896;
const NSPACK_CHILD_SHA256: &str =
    "0ef1033f078ae60e8f331798b6769955785fc7b4d69eafa02d5701fef142356c";

fn scanned_forms() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("the plain form", plain(|_| ())),
        (
            "the LZMA form",
            lzma_of(&[program_block(|_| ())], Variant::Normal),
        ),
        (
            "the LZMA form's special variant",
            special(&[calls_block(None)], calls_length()),
        ),
        (
            "fewer than 168 bytes after the entry point",
            few_entry_bytes(),
        ),
    ]
}

#[test]
fn a_mew_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A MEW-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("mew-scanned-as-one-object", &[], None);
    for (case, contents) in scanned_forms() {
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
    let few = few_entry_bytes();
    let entry_address = u32::from_le_bytes(few[0x34..0x38].try_into().unwrap());
    let entry_at = usize::try_from(entry_address - 0x5000 + 0x200).unwrap();
    assert!(
        (16..168).contains(&(few.len() - entry_at)),
        "{REQUIREMENT}: the short case has fewer than 168 entry bytes"
    );

    let (directory, compiled) = databases(
        "mew-left-for-nspack",
        &[ReferenceChild {
            case: "an NsPack loader at 0x154",
            contents: Vec::new(),
            length: NSPACK_CHILD_LENGTH,
            sha256: NSPACK_CHILD_SHA256,
        }],
        None,
    );
    let found = objects(
        &directory,
        &compiled.image,
        &nspack_stub_at_the_loader_place(),
        &[],
    );
    let unpacked = the_unpacked_image(REQUIREMENT, "an NsPack loader where MEW's lies", &found);
    assert_eq!(
        (
            &unpacked["size"],
            &unpacked["sha256"],
            detections(&unpacked).contains(&REPORTED_WHOLE_UNPACKED_IMAGE.to_owned())
        ),
        (
            &json!(NSPACK_CHILD_LENGTH),
            &json!(NSPACK_CHILD_SHA256),
            true
        ),
        "{REQUIREMENT}: MEW leaves an NsPack loader at 0x154 and NsPack unpacks it next: {unpacked}"
    );
}

#[test]
fn a_mew_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A MEW-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let children = unpacked_to_the_reference_bytes();
    let (directory, compiled) = databases("mew-unpacked-bytes", &children, None);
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

#[test]
fn a_mew_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A MEW-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("mew-not-unpacked", &[], None);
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
    let short = loader_past_the_end();
    assert!(
        short.len() - 0x1d0 < 168,
        "{REQUIREMENT}: the loader past the end leaves fewer than 168 entry bytes"
    );
    for (case, contents) in not_mew() {
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![]),
            "{REQUIREMENT}: {case} is not MEW-packed: {found:?}"
        );
    }

    let (directory, compiled) = databases("mew-switched-off", &[], Some(MEW_UNPACKING_OFF));
    let input = directory.join("input");
    for (case, contents) in scanned_forms() {
        write_file(&input, &contents).unwrap();
        let scanned = native_verdict(&compiled.image, &input).unwrap();
        assert_eq!(
            (scanned.verdict, scanned.not_scanned),
            (json!("incomplete"), vec![json!("mew-packed-image")]),
            "{REQUIREMENT}: {case}, switched off"
        );
    }
}

fn with_rooms(unpacked_length: u32, packed_room: u32) -> Vec<u8> {
    plain(|packed| {
        packed.unpacked_length = unpacked_length;
        packed.packed_room = packed_room;
    })
}

#[test]
fn a_mew_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "A MEW-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("mew-past-a-limit", &[], None);
    for (case, contents) in [
        ("the empty section's room", with_rooms(0x2_0000, 0x1_0000)),
        ("the next section's room", with_rooms(0x4000, 0x2_0000)),
        ("the two rooms together", with_rooms(0xc000, 0xc000)),
    ] {
        let found = objects(
            &directory,
            &compiled.image,
            &contents,
            &["--max-file-size", "65536"],
        );
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["file-size"]),
            "{REQUIREMENT}: {case} past the file-size limit: {found:?}"
        );
    }
    let contents = plain(|_| ());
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
        "{REQUIREMENT}: the rooms past what remains of the scan-size limit: {found:?}"
    );

    let input = directory.join("input");
    write_file(&input, &plain(|_| ())).unwrap();
    let buffer = usize::try_from(UNPACKED_LENGTH).unwrap() + 0x1_0000;
    let short = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={}B", buffer - 1)],
    );
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{REQUIREMENT}: the two rooms do not fit in the decoder memory"
    );
    let exact = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={buffer}B")],
    );
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{REQUIREMENT}: the two rooms fit exactly, the unpacked image scanned"
    );

    let many = many_empty_blocks(0x1_0000);
    let found = objects(&directory, &compiled.image, &many, &[]);
    assert_eq!(
        unpacked_objects(&found).len(),
        1,
        "{REQUIREMENT}: 65,536 empty blocks within the scan time"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &many,
        &["--max-scan-time", "1"],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{REQUIREMENT}: resetting the probability table for every empty block past the scan time"
    );
}
