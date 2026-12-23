#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/fsg_packed.rs"]
mod fsg_packed;
#[allow(dead_code)]
#[path = "builders/lzma_symbols.rs"]
mod lzma_symbols;
#[allow(dead_code)]
#[path = "builders/nspack_packed.rs"]
mod nspack_packed;
#[allow(dead_code)]
#[path = "builders/pespin_packed.rs"]
mod pespin_packed;
#[allow(dead_code)]
#[path = "builders/upx_packed.rs"]
mod upx_packed;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use nspack_packed::Nspack;
use pespin_packed::{
    Checksummed, ENTRY_BYTES, FIRST_LENGTH_AT, FOURTH_LENGTH_AT, LOADER_PROGRAM_LENGTH_AT, MARKER,
    MOVES_TO_EBX_AT, MOVES_TO_ECX_AT, PASSWORD_WORD_AT, SECOND_LENGTH_AT, STARTS_UNSPINNED_AT,
    Spin, SpinSection, fsg_stream, marked_text, no_operations, numbered_sections, one_section,
    programmed_in_reverse, section_key_stream, section_program,
    sections_programmed_over_the_whole_file, unmarked_text, word, wrapping_entry_test, xored,
};
use upx_packed::{NrvStream, nrv_compressed};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const IN_THE_NSPACK_IMAGE: &str = "Test.InTheNspackImage";
const IN_THE_UPX_IMAGE: &str = "Test.InTheUpxImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_IN_THE_NSPACK_IMAGE: &str = "Test.InTheNspackImage.UNOFFICIAL";
const REPORTED_IN_THE_UPX_IMAGE: &str = "Test.InTheUpxImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const UPX_ONLY_MARKER: &[u8] = b"DEBARUPXONLYMARKER";
const PESPIN_UNPACKING_OFF: &[u8] = b"PE:0xFFDFF\n";
const PESPIN_AND_NSPACK_UNPACKING_OFF: &[u8] = b"PE:0xFEDFF\n";
const NSPACK_UNPACKED_LENGTH: u32 = 0x1000;
const NSPACK_STUB_ADDRESS: u32 = 0x2100;
const LOADER_ADDRESS_BEHIND_A_JUMP: u32 = 0x1780_6000;
const UPX_IMAGE_BASE: u32 = 0x00e0_0000;
const UPX_PACKED_ADDRESS: u32 = 0x8_1000;
const UPX_STREAM_AT: usize = 0x90;
const SCAN_TIME_MILLISECONDS: &str = "100";
const IN_THE_PACKED_BYTES: &str = "Test.InThePackedBytes";
const REPORTED_IN_THE_PACKED_BYTES: &str = "Test.InThePackedBytes.UNOFFICIAL";
const LOADER_SECTION_NAME: &[u8] = b".spin\0\0\0";
const CHECKSUM_PIECE: usize = 0x1_0000;
const LARGEST_SECTION_DATA: usize = 1 << 30;
const LARGE_SECTION_BYTES: usize = 16 << 20;
const ONE_GIBIBYTE: u64 = 1 << 30;

type SpinChange = fn(&mut Spin);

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
    databases_with(test, whole_images, switches, &[])
}

fn databases_with(
    test: &str,
    whole_images: &[ReferenceChild],
    switches: Option<&[u8]>,
    more_bodies: &[(&str, &[u8])],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let mut bodies = String::new();
    for (name, marker) in [
        (IN_THE_UNPACKED_IMAGE, MARKER),
        (IN_THE_NSPACK_IMAGE, nspack_packed::MARKER),
        (IN_THE_UPX_IMAGE, &UPX_ONLY_MARKER.repeat(2)),
    ]
    .into_iter()
    .chain(more_bodies.iter().copied())
    {
        writeln!(bodies, "{name}:0:*:{}", lowercase_hex(marker)).unwrap();
    }
    write_file(&databases.join("local.ndb"), bodies.as_bytes()).unwrap();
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

fn spun(sections: Vec<SpinSection>, change: impl FnOnce(&mut Spin)) -> Vec<u8> {
    let mut spin = Spin::of(sections);
    change(&mut spin);
    spin.bytes()
}

fn entry_in_the_headers_before_the_end(bytes_after_the_entry: usize) -> Vec<u8> {
    let loader_address: usize = 0x4000;
    let mut file = spun(vec![SpinSection::of(&unmarked_text())], |spin| {
        spin.loader_address = Some(u32::try_from(loader_address).unwrap());
        spin.loader_bytes = Some(0x3c00);
    });
    let entry = file.len() - bytes_after_the_entry;
    assert!(
        (loader_address..loader_address + 0x3c00 - 0x321b).contains(&entry),
        "the entry point lies in the loader's section: {entry:#x}"
    );
    let new_header =
        usize::try_from(u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap())).unwrap();
    file[new_header + 0x28..new_header + 0x2c]
        .copy_from_slice(&u32::try_from(entry).unwrap().to_le_bytes());
    file[new_header + 0x54..new_header + 0x58].copy_from_slice(&0x5000u32.to_le_bytes());
    file[entry + 4..entry + 4 + ENTRY_BYTES.len()].copy_from_slice(&ENTRY_BYTES);
    file
}

fn keyed_text() -> Vec<u8> {
    spun(vec![SpinSection::keyed(&marked_text())], |_| ())
}

fn many_texts() -> Vec<u8> {
    marked_text().repeat(8)
}

fn resources_section() -> Vec<u8> {
    let mut section = vec![b'R'; 0x100];
    section.extend_from_slice(&fsg_stream(&many_texts()));
    section
}

fn unpacked_to_the_reference_bytes() -> Vec<ReferenceChild> {
    const KEYED_TEXT_SHA256: &str =
        "4a550e7fa65bb730ff30803feab43811d03d9ff81f6ec3ca22c1025423c996a3";
    const COMPRESSED_SHA256: &str =
        "bd2a07eda03246581cece677378963fd54b4a56c191f1218e3351b8ebe338acc";
    let child = |case, contents, length, sha256| ReferenceChild {
        case,
        contents,
        length,
        sha256,
    };
    let keyed_text_child = |case, contents| child(case, contents, 1024, KEYED_TEXT_SHA256);
    let text = marked_text();
    let resources_kept_in_part = |section: Vec<u8>, resources| {
        spun(
            vec![SpinSection {
                memory: Some(0x2000),
                ..SpinSection::of(&section)
            }],
            |spin| spin.resources = resources,
        )
    };
    let stored: Vec<u8> = (0..0x200_u32)
        .map(|byte| u8::try_from((byte * 7 + 3) & 0xff).unwrap())
        .collect();
    let overlapping = SpinSection {
        keyed: true,
        ..SpinSection::stored_at(0x400, &stored, 0x200, 0x1000)
    };
    let mut bad_resources = vec![b'R'; 0x100];
    bad_resources.push(0x41);
    bad_resources.extend_from_slice(&[0xff; 0x40]);
    vec![
        child(
            "one plain section, every bitmap empty",
            spun(vec![SpinSection::of(&unmarked_text())], |_| ()),
            1024,
            "4fdd95d94f39da26906234f354cdfb982b57381e66a77f656d08d937feb778df",
        ),
        keyed_text_child("one section under the section key", keyed_text()),
        keyed_text_child(
            "one section under the section program",
            spun(
                vec![SpinSection {
                    programmed: true,
                    ..SpinSection::of(&text)
                }],
                |_| (),
            ),
        ),
        keyed_text_child(
            "no unspinned mark and the password bit set",
            spun(vec![SpinSection::keyed(&text)], |spin| {
                spin.fields = vec![
                    (STARTS_UNSPINNED_AT, vec![0]),
                    (PASSWORD_WORD_AT, word(0x20_0000).to_vec()),
                ];
            }),
        ),
        keyed_text_child(
            "a checksum over no bytes",
            spun(vec![SpinSection::keyed(&text)], |spin| {
                spin.checksummed = Checksummed::Over(0);
            }),
        ),
        keyed_text_child(
            "a checksum over the first 0x40 bytes",
            spun(vec![SpinSection::keyed(&text)], |spin| {
                spin.checksummed = Checksummed::Over(0x40);
            }),
        ),
        keyed_text_child(
            "accepted: 0x321C of the last section's bytes in the file from the entry point on",
            spun(vec![SpinSection::keyed(&text)], |spin| {
                spin.loader_bytes = Some(0x87 + 0x321c);
            }),
        ),
        child(
            "one compressed section",
            spun(vec![SpinSection::compressed(&many_texts(), 0x2000)], |_| ()),
            8704,
            COMPRESSED_SHA256,
        ),
        child(
            "the resources address inside a compressed section",
            spun(
                vec![SpinSection::compressed(&many_texts(), 0x2000)],
                |spin| {
                    spin.resources = 0x1100;
                },
            ),
            8704,
            COMPRESSED_SHA256,
        ),
        child(
            "every layer, compression and grown resources",
            spun(
                vec![
                    SpinSection {
                        keyed: true,
                        programmed: true,
                        name: Some(b".text".to_vec()),
                        ..SpinSection::compressed(&many_texts(), 0x2000)
                    },
                    SpinSection {
                        name: Some(b".data".to_vec()),
                        ..SpinSection::keyed(&text)
                    },
                    SpinSection {
                        programmed: true,
                        name: Some(b".idata".to_vec()),
                        ..SpinSection::of(&text)
                    },
                    SpinSection {
                        memory: Some(0x2000),
                        name: Some(b".rsrc".to_vec()),
                        ..SpinSection::of(&resources_section())
                    },
                ],
                |spin| spin.resources = 0x1000 + 0x2000 + 0x1000 + 0x1000 + 0x100,
            ),
            18432,
            "36f738a249f9b417c6c76deb9be3a8ebd1e90ae72e84d3e217d86fc93ef45dcb",
        ),
        child(
            "an end mark before the section's size in memory",
            spun(vec![SpinSection::compressed(&text, 0x3000)], |_| ()),
            12800,
            "d18ae22423f7113a82610b5b51365015e7db016351748ca795f7d82b12cf7706",
        ),
        child(
            "a first section past the rebuilt header's pages",
            spun(vec![SpinSection::keyed(&text)], |spin| {
                spin.first_address = 0x3000;
            }),
            1536,
            "ed720eb741b57bf37ed115df6071cf3f10cf65a562275d8806fccacbbdb6145f",
        ),
        child(
            "a section with no bytes and no size",
            spun(
                vec![SpinSection::empty(0), SpinSection::keyed(&text)],
                |_| (),
            ),
            1536,
            "f6a02b680511e1a54d19ed260dbf177ab9dab6f0b3c86d95d138ab6596c26278",
        ),
        child(
            "resources: 0x100 bytes kept and the rest decoded",
            resources_kept_in_part(resources_section(), 0x1100),
            8704,
            "a67b3ff3c302a5b34a692859ec46a5f83fa85344ad17f011f36aab57357de075",
        ),
        child(
            "resources whose stream does not decode",
            resources_kept_in_part(bad_resources, 0x1100),
            1024,
            "9551b6b09d5045154c56c40319dd20b15598bb53379bea273755d7bc7dd7b9fb",
        ),
        child(
            "resources kept up to the section's bytes",
            resources_kept_in_part(vec![b'R'; 0x200], 0x1200),
            1024,
            "b109c6bf747d11795dd9e1267ff868497a72e48205d68d4b72a7f8b14094b529",
        ),
        child(
            "resources at the section's start",
            resources_kept_in_part(fsg_stream(&many_texts()), 0x1000),
            1024,
            "23fa8cb3a1e140becbe7c34e18755a2824eea24aa4fc693c0d887cf1164d22f0",
        ),
        child(
            "resources past the section's bytes",
            resources_kept_in_part(
                resources_section(),
                0x1000
                    + u32::try_from(resources_section().len().next_multiple_of(0x200)).unwrap()
                    + 0x10,
            ),
            1024,
            "6dd8eb613c2719183956c856f33adb2c60d9a9dc3431fba442ce0fad31f8fd7e",
        ),
        child(
            "33 sections, every bitmap full, resources in the 33rd",
            spun(
                (0..33)
                    .map(|_| SpinSection {
                        programmed: true,
                        ..SpinSection::keyed(&text)
                    })
                    .collect(),
                |spin| {
                    spin.keyed_bitmap = Some(u32::MAX);
                    spin.programmed_bitmap = Some(u32::MAX);
                    spin.resources = 0x1000 + 32 * 0x1000 + 0x10;
                    spin.headers = 0x800;
                },
            ),
            18944,
            "9be43ca220d68b45cad5ddb27e6f6c77da8d9d0f3e2666b03cc525f2f5703080",
        ),
        child(
            "a section ending inside the section program",
            spun(
                vec![SpinSection::stored_at(0x600, &[], 0xa9 + 0x757, 0x1000)],
                |spin| {
                    spin.entry_offset = 0xa9;
                    spin.programmed_bitmap = Some(1);
                    spin.section_program = pespin_packed::program(&[&[0x34, 0x30]]);
                    spin.loader_at = Some(0x600);
                },
            ),
            2560,
            "f27c0318f79b1f9a289d100fccd99fc0a6f074ffdec320320e3934235ee49073",
        ),
        child(
            "two keyed sections over the same bytes",
            spun(vec![overlapping.clone(), overlapping], |_| ()),
            2048,
            "c0b6dd1e0745b96a6313a75436b1c222f1125af45939fa2853b5bd737300204b",
        ),
        child(
            "96 sections before the loader's",
            spun(numbered_sections(96), |spin| spin.headers = 0x1200),
            53760,
            "3040778b1b8e1f2db1ba5ed42ab2f5bc9724baa3bb7f5c5e79dc49f19c12ff63",
        ),
    ]
}

fn nspack_behind_the_jump() -> Nspack {
    let mut nspack = Nspack::of(&nspack_packed::padded(
        &nspack_packed::marked_text(),
        NSPACK_UNPACKED_LENGTH,
    ));
    nspack.first_section_has_bytes = true;
    nspack
}

fn behind_a_jump_also_nspack(change: impl FnOnce(&mut Spin)) -> Vec<u8> {
    behind_a_jump_to(&nspack_behind_the_jump(), change)
}

fn behind_a_jump_to(nspack: &Nspack, change: impl FnOnce(&mut Spin)) -> Vec<u8> {
    let file = nspack.bytes();
    let second_bytes = file.len() - 0x600;
    let entry_address = LOADER_ADDRESS_BEHIND_A_JUMP + pespin_packed::ENTRY_OFFSET;
    let jump = NSPACK_STUB_ADDRESS.wrapping_sub(entry_address + 5);
    assert_eq!(jump >> 24, u32::from(ENTRY_BYTES[0]));
    let mut entry = vec![0xe9];
    entry.extend_from_slice(&jump.to_le_bytes());
    entry.extend_from_slice(&ENTRY_BYTES[1..]);
    let mut spin = Spin::of(vec![
        SpinSection {
            address: Some(0x1000),
            ..SpinSection::stored_at(0x400, &file[0x400..0x600], 0x200, NSPACK_UNPACKED_LENGTH)
        },
        SpinSection {
            address: Some(0x2000),
            ..SpinSection::stored_at(0x600, &file[0x600..], second_bytes, 0x1_0000)
        },
        SpinSection::keyed(&marked_text()),
    ]);
    spin.loader_address = Some(LOADER_ADDRESS_BEHIND_A_JUMP);
    spin.entry = Some(entry);
    change(&mut spin);
    spin.bytes()
}

fn behind_a_stream_only_debar_unpacks_as_upx(change: impl FnOnce(&mut Spin)) -> Vec<u8> {
    let mut packed = vec![0; 0x200];
    let stream = nrv_compressed(NrvStream::TwoB, &UPX_ONLY_MARKER.repeat(8));
    packed[UPX_STREAM_AT..UPX_STREAM_AT + stream.len()].copy_from_slice(&stream);
    let loads_from = UPX_IMAGE_BASE + UPX_PACKED_ADDRESS + u32::try_from(UPX_STREAM_AT).unwrap();
    let mut entry = vec![0x90, 0xbe];
    entry.extend_from_slice(&loads_from.to_le_bytes());
    assert_eq!(entry[4..6], ENTRY_BYTES[..2]);
    entry.extend_from_slice(&ENTRY_BYTES[2..]);
    let mut spin = Spin::of(vec![
        SpinSection {
            address: Some(0x1000),
            ..SpinSection::empty(UPX_PACKED_ADDRESS - 0x1000)
        },
        SpinSection {
            address: Some(UPX_PACKED_ADDRESS),
            ..SpinSection::stored_at(0x400, &packed, 0x200, 0x1000)
        },
        SpinSection::keyed(&marked_text()),
    ]);
    spin.image_base = UPX_IMAGE_BASE;
    spin.entry = Some(entry);
    change(&mut spin);
    spin.bytes()
}

fn assert_unpacked_holds(requirement: &str, case: &str, objects: &[Value], detection: &str) {
    let unpacked = the_unpacked_image(requirement, case, objects);
    assert!(
        detections(&unpacked).contains(&detection.to_owned()),
        "{requirement}: {case}: {unpacked}"
    );
}

fn unpacked_beside_a_upx_image_only_debar_unpacks(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let case = "an entry UPX alone would unpack beyond the reference";
    let found = objects(
        directory,
        image,
        &behind_a_stream_only_debar_unpacks_as_upx(|_| ()),
        &[],
    );
    let unpacked = unpacked_objects(&found);
    assert_eq!(
        unpacked
            .iter()
            .map(|object| (object["parent"].clone(), detections(object)))
            .collect::<Vec<_>>(),
        vec![
            (
                found[0]["id"].clone(),
                vec![REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()]
            ),
            (
                found[0]["id"].clone(),
                vec![REPORTED_IN_THE_UPX_IMAGE.to_owned()]
            ),
        ],
        "{requirement}: {case}: PESpin's image, then UPX's beside it: {found:?}"
    );
    assert_eq!(
        limits_of(&found[0]),
        Vec::<&str>::new(),
        "{requirement}: {case}: nothing left unscanned: {found:?}"
    );
    assert_eq!(
        scanned_without_extra_content(image, &directory.join("input")),
        (
            vec![REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()],
            vec!["extra-content-objects".to_owned()]
        ),
        "{requirement}: {case}: UPX's image is extra content, PESpin's is not"
    );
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

#[test]
fn a_pespin_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A PESpin-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("pespin-scanned-as-one-object", &[], None);
    let file = keyed_text();
    let entry_at = file.len() - 0x3400 + 0x87;
    for (case, contents) in [
        ("the loader at the entry point", file.clone()),
        (
            "the loader behind a jump that NsPack would also follow",
            behind_a_jump_also_nspack(|_| ()),
        ),
    ] {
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
        assert_eq!(
            detections(&unpacked),
            vec![REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()],
            "{REQUIREMENT}: {case}: {unpacked}"
        );
        assert_eq!(
            found[0]["verdict"], "strong_indicator",
            "{REQUIREMENT}: {case}"
        );
    }
    unpacked_beside_a_upx_image_only_debar_unpacks(REQUIREMENT, &directory, &compiled.image);

    for (case, contents) in [
        ("the entry's last test byte differs", {
            let mut entry = vec![0x90; 4];
            entry.extend_from_slice(&ENTRY_BYTES);
            entry[13] = 0xc2;
            spun(vec![SpinSection::keyed(&marked_text())], |spin| {
                spin.entry = Some(entry);
            })
        }),
        (
            "rejected: exactly 0x321B of the last section's bytes in the file from the entry point on",
            spun(vec![SpinSection::keyed(&marked_text())], |spin| {
                spin.loader_bytes = Some(0x87 + 0x321b);
            }),
        ),
        (
            "the entry point outside the last section",
            spun(
                vec![SpinSection {
                    memory: Some(0x1000),
                    ..SpinSection::keyed(&marked_text())
                }],
                |spin| spin.entry_point = Some(0x1010),
            ),
        ),
        (
            "one section",
            one_section(&spun(vec![SpinSection::of(&unmarked_text())], |_| ())),
        ),
        (
            "the file cut 200 bytes after the entry point, before the loader ends",
            {
                let mut cut = file.clone();
                cut.truncate(entry_at + 200);
                cut
            },
        ),
    ] {
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![]),
            "{REQUIREMENT}: {case}: not taken as PESpin-packed: {found:?}"
        );
    }

    let (directory, compiled) = databases("pespin-nspack-after", &[], Some(PESPIN_UNPACKING_OFF));
    let found = objects(
        &directory,
        &compiled.image,
        &behind_a_jump_also_nspack(|_| ()),
        &[],
    );
    assert_unpacked_holds(
        REQUIREMENT,
        "PESpin switched off, NsPack follows the same jump",
        &found,
        REPORTED_IN_THE_NSPACK_IMAGE,
    );
    let (directory, compiled) = databases(
        "pespin-upx-beyond-after",
        &[],
        Some(PESPIN_AND_NSPACK_UNPACKING_OFF),
    );
    let found = objects(
        &directory,
        &compiled.image,
        &behind_a_stream_only_debar_unpacks_as_upx(|_| ()),
        &[],
    );
    assert_unpacked_holds(
        REQUIREMENT,
        "PESpin and NsPack switched off, UPX unpacks a stream only Debar finds",
        &found,
        REPORTED_IN_THE_UPX_IMAGE,
    );
    let (directory, compiled) = databases("pespin-upx-beyond-damaged", &[], None);
    let found = objects(
        &directory,
        &compiled.image,
        &behind_a_stream_only_debar_unpacks_as_upx(|spin| {
            spin.raw_fields = vec![(MOVES_TO_EBX_AT, vec![0xba])];
        }),
        &[],
    );
    assert_unpacked_holds(
        REQUIREMENT,
        "PESpin and NsPack give none, so UPX's image found beyond the reference is scanned",
        &found,
        REPORTED_IN_THE_UPX_IMAGE,
    );
}

#[test]
fn a_pespin_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A PESpin-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let children = unpacked_to_the_reference_bytes();
    let (directory, compiled) = databases("pespin-unpacked-bytes", &children, None);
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
    let thirty_third = {
        let mut data = marked_text();
        data.resize(0x200, 0);
        let mut data = programmed_in_reverse(&data, &section_program());
        let stream = section_key_stream(data.len());
        xored(&mut data, 0, &stream);
        data
    };
    let input = directory.join("input");
    write_file(
        &input,
        &children
            .iter()
            .find(|child| child.case.starts_with("33 sections"))
            .unwrap()
            .contents,
    )
    .unwrap();
    let dumped = directory.join("objects");
    std::fs::create_dir_all(&dumped).unwrap();
    let found = comparison_report_objects(
        &compiled.image,
        &["--objects", dumped.to_str().unwrap(), "--every-match"],
        &input,
        &directory,
    )
    .unwrap();
    let unpacked = the_unpacked_image(REQUIREMENT, "33 sections", &found);
    let child = std::fs::read(
        directory
            .join("objects")
            .join(unpacked["sha256"].as_str().unwrap()),
    )
    .unwrap();
    assert!(
        child
            .windows(0x200)
            .any(|window| window == thirty_third.as_slice()),
        "{REQUIREMENT}: the 33rd section has no bits and is left as it is stored"
    );
}

fn past_the_section_data_budget_before_the_resources() -> Vec<u8> {
    let kept = 0x200;
    let mut resources = vec![b'R'; kept];
    resources.extend_from_slice(&fsg_stream(&unmarked_text()));
    let mut first = SpinSection::of(&resources);
    first.bytes = Some(LARGE_SECTION_BYTES);
    first.memory = Some(0x1000);
    let headers = 0x1000;
    let mut sections = vec![first];
    let overlapping = LARGEST_SECTION_DATA / LARGE_SECTION_BYTES - 1;
    sections.extend(
        (0..overlapping).map(|_| SpinSection::stored_at(headers, &[], LARGE_SECTION_BYTES, 0x1000)),
    );
    sections.push(SpinSection::of(&[b'.'; 0x200]));
    spun(sections, |spin| {
        spin.headers = headers;
        spin.resources = spin.first_address + u32::try_from(kept).unwrap();
    })
}

fn damaged() -> Vec<(&'static str, Vec<u8>)> {
    let text = marked_text();
    let keyed = || vec![SpinSection::keyed(&text)];
    let plain = || vec![SpinSection::of(&unmarked_text())];
    let mut no_end = no_operations();
    no_end[0x24] = 0xab;
    let mut bogus = no_operations();
    bogus[5] = 0x33;
    let mut overrun = no_operations();
    overrun[0x23] = 0xeb;
    let mut bogus_section_program = no_operations();
    bogus_section_program[0x10] = 0x8b;
    let mut bad_stream = vec![0x41];
    bad_stream.extend_from_slice(&[0xff; 0x40]);
    vec![
        (
            "the loader past the last section's bytes, no BB",
            wrapping_entry_test(0, false),
        ),
        (
            "the loader past the last section's bytes, reading past them",
            wrapping_entry_test(0x14b, false),
        ),
        (
            "the loader past the last section's bytes, the fixed fields in place",
            wrapping_entry_test(0, true),
        ),
        (
            "no BB",
            spun(keyed(), |spin| {
                spin.raw_fields = vec![(MOVES_TO_EBX_AT, vec![0xba])];
            }),
        ),
        (
            "no B9",
            spun(keyed(), |spin| {
                spin.raw_fields = vec![(MOVES_TO_ECX_AT, vec![0xb8])];
            }),
        ),
        (
            "a first length other than 0x11FE",
            spun(keyed(), |spin| {
                spin.raw_fields = vec![(FIRST_LENGTH_AT, word(0x11ff).to_vec())];
            }),
        ),
        (
            "a second length other than 0x5A0",
            spun(keyed(), |spin| {
                spin.fields = vec![(SECOND_LENGTH_AT, word(0x5a1).to_vec())];
            }),
        ),
        (
            "a fourth length other than 0x180",
            spun(keyed(), |spin| {
                spin.fields = vec![(FOURTH_LENGTH_AT, word(0x181).to_vec())];
            }),
        ),
        (
            "a loader program length other than 0x1A1",
            spun(keyed(), |spin| {
                spin.fields = vec![(LOADER_PROGRAM_LENGTH_AT, word(0x1a0).to_vec())];
            }),
        ),
        (
            "a keyed section over the loader",
            spun(
                vec![SpinSection::stored_at(0x600, &[], 0x800, 0x1000)],
                |spin| {
                    spin.loader_at = Some(0x600);
                    spin.keyed_bitmap = Some(1);
                },
            ),
        ),
        (
            "a checksum over the whole file",
            spun(keyed(), |spin| {
                spin.checksummed = Checksummed::ComplementOnly(0);
            }),
        ),
        (
            "a checksum longer than the file",
            spun(keyed(), |spin| {
                spin.checksummed = Checksummed::ComplementOnly(0x8000_0000);
            }),
        ),
        (
            "an opcode the loader program does not run",
            spun(plain(), |spin| {
                spin.loader_program = bogus;
                spin.loader_program_inverted = false;
            }),
        ),
        (
            "a loader program not followed by AA",
            spun(plain(), |spin| {
                spin.loader_program = no_end;
                spin.loader_program_inverted = false;
            }),
        ),
        (
            "a loader program whose last instruction runs past its end",
            spun(plain(), |spin| {
                spin.loader_program = overrun;
                spin.loader_program_inverted = false;
            }),
        ),
        (
            "an opcode the section program does not run",
            spun(keyed(), |spin| {
                spin.programmed_bitmap = Some(1);
                spin.section_program = bogus_section_program;
            }),
        ),
        (
            "a compressed section that does not decode",
            spun(
                vec![SpinSection {
                    compressed: true,
                    memory: Some(0x2000),
                    ..SpinSection::of(&bad_stream)
                }],
                |_| (),
            ),
        ),
        (
            "a keyed section with no bytes",
            spun(
                vec![SpinSection::empty(0), SpinSection::of(&unmarked_text())],
                |spin| spin.keyed_bitmap = Some(1),
            ),
        ),
        (
            "a compressed section with no size in memory",
            spun(
                vec![SpinSection::empty(0), SpinSection::of(&unmarked_text())],
                |spin| spin.compressed_bitmap = Some(1),
            ),
        ),
        (
            "a compressed section with no bytes",
            spun(
                vec![
                    SpinSection::empty(0x1000),
                    SpinSection::empty(0),
                    SpinSection::of(&unmarked_text()),
                ],
                |spin| spin.compressed_bitmap = Some(1),
            ),
        ),
        (
            "every section empty",
            spun(vec![SpinSection::empty(0)], |_| ()),
        ),
        (
            "section data past 1 GiB before the resources shrink it",
            past_the_section_data_budget_before_the_resources(),
        ),
        (
            "97 sections",
            spun(numbered_sections(97), |spin| spin.headers = 0x1200),
        ),
        (
            "96 sections behind a section named empty",
            spun(numbered_sections(96), |spin| {
                spin.headers = 0x1200;
                spin.first_address = 0x3000;
            }),
        ),
    ]
}

#[test]
fn a_pespin_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A PESpin-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("pespin-not-unpacked", &[], None);
    let (_scratch, matching_the_packed_bytes) = databases_with(
        "pespin-not-unpacked-packed-bytes",
        &[],
        None,
        &[(IN_THE_PACKED_BYTES, LOADER_SECTION_NAME)],
    );
    let input = directory.join("input");
    for (case, contents) in damaged() {
        let found = objects(&directory, &matching_the_packed_bytes.image, &contents, &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["damaged-structure"]),
            "{REQUIREMENT}: {case}: {found:?}"
        );
        assert!(
            detections(&found[0]).contains(&REPORTED_IN_THE_PACKED_BYTES.to_owned()),
            "{REQUIREMENT}: {case}: the packed bytes are matched: {found:?}"
        );
        assert_eq!(
            matched_content_ending(&compiled.image, &input, &[])["verdict"],
            "NotWhollyScanned",
            "{REQUIREMENT}: {case}"
        );
    }
    let damaged_beside_nspack: [(&str, SpinChange); 2] = [
        ("no BB", |spin| {
            spin.raw_fields = vec![(MOVES_TO_EBX_AT, vec![0xba])];
        }),
        ("a checksum over the whole file", |spin| {
            spin.checksummed = Checksummed::ComplementOnly(0);
        }),
    ];
    for (case, change) in damaged_beside_nspack {
        let found = objects(
            &directory,
            &compiled.image,
            &behind_a_jump_also_nspack(change),
            &[],
        );
        assert_unpacked_holds(
            REQUIREMENT,
            &format!("{case}, NsPack tried next"),
            &found,
            REPORTED_IN_THE_NSPACK_IMAGE,
        );
        assert!(
            limits_of(&found[0]).is_empty(),
            "{REQUIREMENT}: {case}: NsPack gives an image, so damaged-structure is not named: {found:?}"
        );
    }

    let found = objects(
        &directory,
        &compiled.image,
        &entry_in_the_headers_before_the_end(199),
        &[],
    );
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["damaged-structure"]),
        "{REQUIREMENT}: 199 bytes after an entry point recognised as PESpin's, which the reference scanner stops before: {found:?}"
    );

    let (directory, compiled) = databases("pespin-switched-off", &[], Some(PESPIN_UNPACKING_OFF));
    let input = directory.join("input");
    write_file(&input, &keyed_text()).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("pespin-packed-image")]),
        "{REQUIREMENT}: switched off"
    );
    let found = objects(&directory, &compiled.image, &keyed_text(), &[]);
    assert_eq!(
        found.len(),
        1,
        "{REQUIREMENT}: switched off, nothing is unpacked: {found:?}"
    );
}

fn compressed_beside_nspack(memory: u32) -> Vec<u8> {
    compressed_behind_a_jump_to(&nspack_behind_the_jump(), memory)
}

fn compressed_behind_a_jump_to(nspack: &Nspack, memory: u32) -> Vec<u8> {
    behind_a_jump_to(nspack, |spin| {
        spin.sections
            .push(SpinSection::compressed(&many_texts(), memory));
    })
}

fn compressed_alone(memory: u32) -> Vec<u8> {
    spun(vec![SpinSection::compressed(&many_texts(), memory)], |_| ())
}

fn decoder_held_to(image: &Path, input: &Path, bytes: usize) -> Value {
    matched_content_ending(image, input, &[&format!("--memory.decoder={bytes}B")])
}

fn sparse_objects(directory: &Path, image: &Path, head: &[u8], length: u64) -> Vec<Value> {
    let input = directory.join("sparse-input");
    let mut file = std::fs::File::create(&input).unwrap();
    file.write_all(head).unwrap();
    file.set_len(length).unwrap();
    drop(file);
    comparison_report_objects(
        image,
        &[
            "--every-match",
            "--max-file-size",
            "0",
            "--max-scan-size",
            "0",
        ],
        &input,
        directory,
    )
    .unwrap()
}

#[test]
fn a_pespin_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "A PESpin-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("pespin-past-a-limit", &[], None);

    let contents = behind_a_jump_also_nspack(|_| ());
    let refused = (2 * contents.len() - 1).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-size", &refused],
    );
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["scan-size"]),
        "{REQUIREMENT}: the file's length past what remains of the scan-size limit, NsPack not tried: {found:?}"
    );
    let admitted = (2 * contents.len()).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-size", &admitted],
    );
    assert_unpacked_holds(
        REQUIREMENT,
        "the file's length within what remains of the scan-size limit",
        &found,
        REPORTED_IN_THE_UNPACKED_IMAGE,
    );
    let found = sparse_objects(&directory, &compiled.image, &contents, ONE_GIBIBYTE);
    assert_eq!(
        limits_of(&found[0]),
        vec!["decoder"],
        "{REQUIREMENT}: a file of 1 GiB, the size limits off: {found:?}"
    );
    assert_unpacked_holds(
        REQUIREMENT,
        "a file of 1 GiB is copied, past memory.decoder, so NsPack is tried next",
        &found,
        REPORTED_IN_THE_NSPACK_IMAGE,
    );
    let found = sparse_objects(&directory, &compiled.image, &contents, ONE_GIBIBYTE + 1);
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["damaged-structure"]),
        "{REQUIREMENT}: a file larger than 1 GiB, the size limits off, NsPack not tried: {found:?}"
    );

    let found = objects(
        &directory,
        &compiled.image,
        &compressed_beside_nspack(0x1_1000),
        &["--max-file-size", "65536"],
    );
    assert_eq!(
        limits_of(&found[0]),
        vec!["file-size"],
        "{REQUIREMENT}: a compressed section's size in memory past the file-size limit: {found:?}"
    );
    assert_unpacked_holds(
        REQUIREMENT,
        "past the file-size limit, NsPack tried next",
        &found,
        REPORTED_IN_THE_NSPACK_IMAGE,
    );

    let input = directory.join("input");
    let memory = 0x8000_usize;
    let alone = compressed_alone(u32::try_from(memory).unwrap());
    write_file(&input, &alone).unwrap();
    let held = alone.len() + CHECKSUM_PIECE + memory;
    let short = decoder_held_to(&compiled.image, &input, held - 1);
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{REQUIREMENT}: the file and the decoded section do not fit together"
    );
    let exact = decoder_held_to(&compiled.image, &input, held);
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{REQUIREMENT}: the file and the decoded section fit together, the unpacked image scanned"
    );
    let beside_nspack = compressed_beside_nspack(u32::try_from(memory).unwrap());
    write_file(&input, &beside_nspack).unwrap();
    let refused = decoder_held_to(
        &compiled.image,
        &input,
        beside_nspack.len() + CHECKSUM_PIECE + memory - 1,
    );
    assert_eq!(
        (&refused["limits"], &refused["reported"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!([REPORTED_IN_THE_NSPACK_IMAGE])
        ),
        "{REQUIREMENT}: decoder memory refused, NsPack tried next: {refused}"
    );
    let mut nspack_damaged = nspack_behind_the_jump();
    nspack_damaged.declared_unpacked_length = Some(0x3000);
    let beside_damaged_nspack =
        compressed_behind_a_jump_to(&nspack_damaged, u32::try_from(memory).unwrap());
    write_file(&input, &beside_damaged_nspack).unwrap();
    let refused = decoder_held_to(
        &compiled.image,
        &input,
        beside_damaged_nspack.len() + CHECKSUM_PIECE + memory - 1,
    );
    assert!(
        refused["limits"]
            .as_array()
            .unwrap()
            .contains(&json!("LargestDecoderHistory"))
            && refused["verdict"] == "NotWhollyScanned"
            && refused["reported"] == json!([]),
        "{REQUIREMENT}: decoder memory refused and NsPack unpacking nothing, the refusal is still named and the scan not wholly scanned: {refused}"
    );

    let long = sections_programmed_over_the_whole_file(0x10_0000).bytes();
    let found = objects(
        &directory,
        &compiled.image,
        &long,
        &["--max-scan-time", SCAN_TIME_MILLISECONDS],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{REQUIREMENT}: the section programs past the scan time"
    );
    let (directory, compiled) = databases(
        "pespin-past-a-limit-switched-off",
        &[],
        Some(PESPIN_UNPACKING_OFF),
    );
    let found = objects(
        &directory,
        &compiled.image,
        &long,
        &["--max-scan-time", SCAN_TIME_MILLISECONDS],
    );
    assert_eq!(
        found[0]["limits"],
        json!([]),
        "{REQUIREMENT}: without the section programs the same file is scanned within the scan time"
    );
}
