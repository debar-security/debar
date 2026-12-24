#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/upx_packed.rs"]
mod upx_packed;
#[path = "builders/upx_packed_wide.rs"]
mod upx_packed_wide;

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::cabinet::{Compression, File, Folder, cabinet};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_verdict, peak_heap_bytes_to_scan, release_binaries, run, scratch_directory, write_file,
};
use upx_packed::{
    Decompressor, NrvStream, UnpackedSection, UpxPacked, lzma_compressed,
    lzma_compressed_with_an_end_marker, nrv_compressed, nrv2b_run_cut_short, nrv2b_with_a_run,
    unpacked_program,
};
use upx_packed_wide::{
    CALLS_JUMPS_AND_CONDITIONAL_JUMPS, ProgramSection, UNPACKED_AT, WideMethod, WideUpxPacked,
    filtered_operand,
};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB\n";
const UNPACKED_MARKER: &[u8] = b"UNPACKEDUNPACKEDUNPACKEDUNPACKED";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const UPX_UNPACKING_OFF: &[u8] = b"PE:0xBFF5F\n";
const EXECUTABLE_MODULES_OFF: &[u8] = b"PE:0x9FF4F\n";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const ROOM_BESIDE_THE_PACKED_DATA: u32 = 0x3000;
const MSZIP_HISTORY_BYTES: u64 = 32 * 1024;

const LZMA_REBUILT_OVER_THE_DATA_SHA256: &str =
    "1956a3a899289ed696b0a888a2c4f0c4ded6500195af4e1b39ec79b3890ed329";
const REBUILT_IMAGE_SHA256: &str =
    "6ca49ff108d6fee1f724263476bc5bd1b3aa0e33f3f2cd511061917a960016bf";
const IMAGE_BEHIND_A_FIXED_HEADER_SHA256: &str =
    "e8fa1d564e89b2015f67f22ea1f81dbcf6c8d677f80417a08819623d6dbccaca";
const GAVE_UP_ON_THE_DECOY_SHA256: &str =
    "b088ac59d79ae484e1192f3713583f62a86b40b862124e7b911c63d92925e632";
const LZMA_DECLARING_NO_OUTPUT_OVER_AN_NRV_IMAGE_SHA256: &str =
    "aa387399fbce4b11b1b37d9a32d974e019582f5c18d348a9682cbde1302a6862";
const DECODED_DATA_SHA256: &str =
    "1616ae5c4b4e3264085236a0746fe3c61bce2dd65f930f92f40333964e56ec99";

fn databases(
    test: &str,
    whole_image: Option<(usize, &str)>,
    switches: Option<&[u8]>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        format!(
            "{IN_THE_UNPACKED_IMAGE}:0:*:{}\n",
            lowercase_hex(UNPACKED_MARKER)
        )
        .as_bytes(),
    )
    .unwrap();
    if let Some((length, sha256)) = whole_image {
        write_file(
            &databases.join("local.hsb"),
            format!("{sha256}:{length}:{WHOLE_UNPACKED_IMAGE}\n").as_bytes(),
        )
        .unwrap();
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

fn marked_text() -> Vec<u8> {
    let mut text = b"text of the program ".repeat(8);
    text.extend_from_slice(UNPACKED_MARKER);
    text.extend(b"more text of the program ".repeat(40));
    text
}

fn program_with_its_header(sections: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    program_with_its_header_at(sections, 0x2000, 0x2200)
}

fn program_with_its_header_at(
    sections: &[(u32, u32, Vec<u8>)],
    header_at: usize,
    length: usize,
) -> Vec<u8> {
    let sections: Vec<UnpackedSection> = sections
        .iter()
        .map(|(address, size_in_memory, bytes)| UnpackedSection {
            address: *address,
            size_in_memory: *size_in_memory,
            bytes: bytes.clone(),
        })
        .collect();
    unpacked_program(&sections, header_at, length)
}

fn rebuilt_program() -> Vec<u8> {
    program_with_its_header(&[
        (0x1000, 0x800, marked_text()),
        (0x2000, 0x600, b"data of the program, ".repeat(30)),
    ])
}

fn program_listing_a_section_outside() -> Vec<u8> {
    program_with_its_header(&[
        (0x1000, 0x800, marked_text()),
        (0x2000, 0x3000, b"data past the unpacked image ".repeat(10)),
    ])
}

fn headerless_data() -> Vec<u8> {
    let mut data = Vec::new();
    for line in 0..120u32 {
        data.extend_from_slice(format!("line {line} of data without a header; ").as_bytes());
    }
    data.extend_from_slice(UNPACKED_MARKER);
    data
}

const LZMA_PLAIN_LENGTH: u32 = 0x2200;
const BYTES_READ_PAST_THE_PACKED_DATA: u64 = 2;

fn lzma_packed(named: Decompressor, plain: &[u8]) -> UpxPacked {
    let (literal_context_bits, position_bits) = match named {
        Decompressor::LzmaReadingProperties { properties, .. } => {
            ((properties & 0xff).min(8), (properties >> 16) & 0xff)
        }
        _ => (3, 2),
    };
    UpxPacked {
        packed: lzma_compressed(plain, literal_context_bits, position_bits.min(4)),
        decompressor: named,
        ..packed(NrvStream::TwoB, Decompressor::Unnamed, plain)
    }
}

fn lzma_fixed_properties() -> UpxPacked {
    lzma_packed(
        Decompressor::Lzma {
            output_length: LZMA_PLAIN_LENGTH,
        },
        &rebuilt_program(),
    )
}

fn nrv_under_a_later_lzma_stub() -> UpxPacked {
    packed(
        NrvStream::TwoB,
        Decompressor::LaterLzma {
            output_length: 0x1000,
        },
        &rebuilt_program(),
    )
}

fn lzma_cut_midway() -> UpxPacked {
    let whole = lzma_fixed_properties();
    let half = 2 + (whole.packed.len() - 2) / 2;
    UpxPacked {
        packed: whole.packed[..half].to_vec(),
        ..lzma_fixed_properties()
    }
}

fn lzma_ending_before_its_declared_length() -> UpxPacked {
    UpxPacked {
        packed: lzma_compressed_with_an_end_marker(&rebuilt_program()),
        decompressor: Decompressor::Lzma {
            output_length: LZMA_PLAIN_LENGTH + 0x100,
        },
        ..lzma_fixed_properties()
    }
}

fn lzma_skewed_behind_a_decoy_header() -> UpxPacked {
    UpxPacked {
        skew: 0x15,
        import_pointer: Some(IMPORTS_AT),
        ..lzma_packed(
            Decompressor::Lzma {
                output_length: 0x2400,
            },
            &program_behind_a_decoy_header(),
        )
    }
}

fn later_lzma() -> UpxPacked {
    lzma_packed(
        Decompressor::LaterLzma {
            output_length: LZMA_PLAIN_LENGTH,
        },
        &rebuilt_program(),
    )
}

fn packed(stream: NrvStream, named: Decompressor, plain: &[u8]) -> UpxPacked {
    UpxPacked {
        packed: nrv_compressed(stream, plain),
        decompressor: named,
        room_in_memory: ROOM_BESIDE_THE_PACKED_DATA,
        packed_room_in_memory: None,
        wide: false,
        bytes_after_the_entry_point: None,
        skew: 0,
        import_pointer: None,
        packed_address: None,
        file_alignment: None,
        packed_bytes_in_the_file: None,
        entry_point_address: None,
        image_base: None,
    }
}

const IMPORTS_AT: u32 = 0x2000;
const HEADER_AFTER_THE_IMPORTS_AT: usize = 0x2004;
const DECOY_HEADER_AT: usize = 0x2200;

fn program_behind_a_decoy_header() -> Vec<u8> {
    let mut program = program_with_its_header_at(
        &[
            (0x1000, 0x800, marked_text()),
            (0x2000, 0x600, b"data of the program, ".repeat(30)),
        ],
        HEADER_AFTER_THE_IMPORTS_AT,
        0x2400,
    );
    program[DECOY_HEADER_AT..DECOY_HEADER_AT + 4].copy_from_slice(b"PE\0\0");
    program[DECOY_HEADER_AT + 6..DECOY_HEADER_AT + 8].copy_from_slice(&1u16.to_le_bytes());
    program[DECOY_HEADER_AT + 0x38..DECOY_HEADER_AT + 0x3c]
        .copy_from_slice(&0x1000u32.to_le_bytes());
    program
}

fn found_through_the_imports() -> UpxPacked {
    UpxPacked {
        import_pointer: Some(IMPORTS_AT),
        ..found_searching_backwards()
    }
}

fn found_searching_backwards() -> UpxPacked {
    packed(
        NrvStream::TwoB,
        Decompressor::Named(NrvStream::TwoB),
        &program_behind_a_decoy_header(),
    )
}

fn skewed() -> UpxPacked {
    UpxPacked {
        skew: 0x15,
        ..rebuilt()
    }
}

fn rebuilt() -> UpxPacked {
    packed(
        NrvStream::TwoB,
        Decompressor::Named(NrvStream::TwoB),
        &rebuilt_program(),
    )
}

fn behind_a_fixed_header() -> UpxPacked {
    packed(
        NrvStream::TwoD,
        Decompressor::Named(NrvStream::TwoB),
        &headerless_data(),
    )
}

fn with_a_section_outside() -> UpxPacked {
    packed(
        NrvStream::TwoE,
        Decompressor::Named(NrvStream::TwoE),
        &program_listing_a_section_outside(),
    )
}

fn unpacked_objects(objects: &[Value]) -> Vec<&Value> {
    objects
        .iter()
        .filter(|object| object["depth"] == 1)
        .collect()
}

fn the_unpacked_image(requirement: &str, objects: &[Value]) -> Value {
    let unpacked = unpacked_objects(objects);
    assert_eq!(unpacked.len(), 1, "{requirement}: {objects:?}");
    unpacked[0].clone()
}

fn unpacked_as_one_object() -> Vec<(&'static str, UpxPacked, &'static str)> {
    vec![
        ("NRV2B, named", rebuilt(), "CL_TYPE_MSEXE"),
        (
            "NRV2D, NRV2B named",
            behind_a_fixed_header(),
            "CL_TYPE_MSEXE",
        ),
        (
            "NRV2E, named",
            with_a_section_outside(),
            "CL_TYPE_TEXT_ASCII",
        ),
        (
            "NRV2D, none named",
            packed(NrvStream::TwoD, Decompressor::Unnamed, &rebuilt_program()),
            "CL_TYPE_MSEXE",
        ),
        (
            "NRV2E, NRV2D named",
            packed(
                NrvStream::TwoE,
                Decompressor::Named(NrvStream::TwoD),
                &headerless_data(),
            ),
            "CL_TYPE_MSEXE",
        ),
        (
            "NRV2D, NRV2B named, loaded 48 bytes in",
            loaded_past_where_the_reference_tries(),
            "CL_TYPE_MSEXE",
        ),
        (
            "LZMA, fixed properties",
            lzma_fixed_properties(),
            "CL_TYPE_MSEXE",
        ),
        (
            "LZMA, properties read from the code at the entry point",
            lzma_packed(
                Decompressor::LzmaReadingProperties {
                    output_length: LZMA_PLAIN_LENGTH,
                    properties: 0x0000_0000,
                },
                &rebuilt_program(),
            ),
            "CL_TYPE_MSEXE",
        ),
        (
            "LZMA, as UPX 3.94 and later write it",
            later_lzma(),
            "CL_TYPE_MSEXE",
        ),
        (
            "NRV2B, the later LZMA stub declaring a shorter output",
            nrv_under_a_later_lzma_stub(),
            "CL_TYPE_MSEXE",
        ),
        (
            "NRV2B, LZMA named with a longer output",
            packed(
                NrvStream::TwoB,
                Decompressor::Lzma {
                    output_length: 0x10000,
                },
                &rebuilt_program(),
            ),
            "CL_TYPE_MSEXE",
        ),
    ]
}

#[test]
fn a_upx_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A UPX-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("upx-scanned-as-one-object", None, None);
    for (case, executable, kind) in unpacked_as_one_object() {
        let contents = executable.bytes();
        assert!(
            !contents
                .windows(UNPACKED_MARKER.len())
                .any(|window| window == UNPACKED_MARKER),
            "{REQUIREMENT}: {case}: the marker is not in the packed file"
        );
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
        let unpacked = the_unpacked_image(REQUIREMENT, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], kind, "{REQUIREMENT}: {case}");
        assert_eq!(
            detections(&unpacked),
            [REPORTED_IN_THE_UNPACKED_IMAGE],
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            found[0]["verdict"], "strong_indicator",
            "{REQUIREMENT}: {case}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        &loaded_past_where_the_reference_tries().bytes(),
        &[],
    );
    assert_eq!(
        the_unpacked_image(REQUIREMENT, &found)["sha256"],
        REBUILT_IMAGE_SHA256,
        "{REQUIREMENT}: loaded 48 bytes in, the image the reference unpacks when the matching decoder is named"
    );
}

fn loaded_through_an_address_that_wraps() -> UpxPacked {
    UpxPacked {
        skew: 0x30,
        image_base: Some(0xffff_f000),
        ..rebuilt()
    }
}

fn loaded_past_where_the_reference_tries() -> UpxPacked {
    UpxPacked {
        skew: 0x30,
        ..packed(
            NrvStream::TwoD,
            Decompressor::Named(NrvStream::TwoB),
            &rebuilt_program(),
        )
    }
}

fn unpacked_to_the_reference_bytes() -> Vec<(&'static str, UpxPacked, usize, &'static str)> {
    vec![
        ("its own header", rebuilt(), 0x3000, REBUILT_IMAGE_SHA256),
        (
            "packed data 21 bytes in",
            skewed(),
            0x3000,
            REBUILT_IMAGE_SHA256,
        ),
        (
            "packed data 48 bytes in, its address past the end of the 32-bit address space",
            loaded_through_an_address_that_wraps(),
            0x3000,
            REBUILT_IMAGE_SHA256,
        ),
        (
            "its own header after the imports",
            found_through_the_imports(),
            0x3000,
            REBUILT_IMAGE_SHA256,
        ),
        (
            "a decoy header found first searching backwards",
            found_searching_backwards(),
            0x4000,
            GAVE_UP_ON_THE_DECOY_SHA256,
        ),
        (
            "no header",
            behind_a_fixed_header(),
            0x2200,
            IMAGE_BEHIND_A_FIXED_HEADER_SHA256,
        ),
        (
            "a section outside",
            with_a_section_outside(),
            0x4000,
            DECODED_DATA_SHA256,
        ),
        (
            "LZMA, its own header",
            lzma_fixed_properties(),
            0x4000,
            LZMA_REBUILT_OVER_THE_DATA_SHA256,
        ),
        (
            "LZMA ending before its declared length",
            lzma_ending_before_its_declared_length(),
            0x4000,
            LZMA_REBUILT_OVER_THE_DATA_SHA256,
        ),
        (
            "LZMA loaded 21 bytes in, behind a decoy header",
            lzma_skewed_behind_a_decoy_header(),
            0x4000,
            GAVE_UP_ON_THE_DECOY_SHA256,
        ),
        (
            "NRV2B under the later LZMA stub, which the reference scanner does not read",
            nrv_under_a_later_lzma_stub(),
            0x3000,
            REBUILT_IMAGE_SHA256,
        ),
        (
            "LZMA as UPX 3.94 and later write it, as the reference scanner unpacks the same data",
            later_lzma(),
            0x4000,
            LZMA_REBUILT_OVER_THE_DATA_SHA256,
        ),
        (
            "NRV2B under an LZMA stub declaring no output",
            packed(
                NrvStream::TwoB,
                Decompressor::Lzma { output_length: 0 },
                &rebuilt_program(),
            ),
            0x3000,
            LZMA_DECLARING_NO_OUTPUT_OVER_AN_NRV_IMAGE_SHA256,
        ),
    ]
}

#[test]
fn a_upx_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A UPX-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    for (case, executable, length, sha256) in unpacked_to_the_reference_bytes() {
        let (directory, compiled) = databases(
            &format!("upx-unpacked-bytes-{}", case.replace(' ', "-")),
            Some((length, sha256)),
            None,
        );
        let found = objects(&directory, &compiled.image, &executable.bytes(), &[]);
        let unpacked = the_unpacked_image(REQUIREMENT, &found);
        assert_eq!(unpacked["size"], json!(length), "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["sha256"], json!(sha256), "{REQUIREMENT}: {case}");
        let mut names = detections(&unpacked);
        names.sort();
        assert_eq!(
            names,
            [
                REPORTED_IN_THE_UNPACKED_IMAGE,
                REPORTED_WHOLE_UNPACKED_IMAGE
            ],
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn a_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("upx-not-unpacked", None, None);
    let wide = UpxPacked {
        wide: true,
        ..rebuilt()
    };
    let room_no_larger_than_the_packed_data = UpxPacked {
        decompressor: Decompressor::Unnamed,
        ..room_no_larger_than_the_packed_data()
    };
    let short_after_the_entry_point = UpxPacked {
        bytes_after_the_entry_point: Some(167),
        ..rebuilt()
    };
    for (case, executable) in [
        (
            "decodes as no stream, none named",
            UpxPacked {
                decompressor: Decompressor::Unnamed,
                packed: vec![0xff; 0x400],
                ..rebuilt()
            },
        ),
        ("64-bit, without UPX's pack header", wide),
        (
            "room no larger than the packed data",
            room_no_larger_than_the_packed_data,
        ),
        (
            "167 bytes after the entry point",
            short_after_the_entry_point,
        ),
    ] {
        let found = objects(&directory, &compiled.image, &executable.bytes(), &[]);
        assert_eq!(found.len(), 1, "{REQUIREMENT}: {case}: {found:?}");
        assert_eq!(
            found[0]["verdict"], "nothing_found",
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(found[0]["limits"], json!([]), "{REQUIREMENT}: {case}");
    }
    recognised_but_not_unpacked_names_why(REQUIREMENT, &directory, &compiled.image);
    too_little_to_unpack_names_why(REQUIREMENT, &directory, &compiled.image);
    let enough_after_the_entry_point = UpxPacked {
        bytes_after_the_entry_point: Some(168),
        ..rebuilt()
    };
    let found = objects(
        &directory,
        &compiled.image,
        &enough_after_the_entry_point.bytes(),
        &[],
    );
    assert_eq!(
        unpacked_objects(&found).len(),
        1,
        "{REQUIREMENT}: 168 bytes after the entry point"
    );

    let (directory, compiled) = databases("upx-switched-off", None, Some(UPX_UNPACKING_OFF));
    let found = objects(&directory, &compiled.image, &rebuilt().bytes(), &[]);
    assert_eq!(found.len(), 1, "{REQUIREMENT}: switched off: {found:?}");
    assert_eq!(found[0]["verdict"], "nothing_found", "{REQUIREMENT}");
    switched_off_unpacking_names_only_what_it_would_have_unpacked(REQUIREMENT);
}

fn switched_off_unpacking_names_only_what_it_would_have_unpacked(requirement: &str) {
    for (case, switches) in [
        ("UPX unpacking off", UPX_UNPACKING_OFF),
        (
            "UPX unpacking, section hashes and certificates off",
            EXECUTABLE_MODULES_OFF,
        ),
    ] {
        let (directory, compiled) = databases("upx-switched-off-named", None, Some(switches));
        let input = directory.join("input");
        for (executable, verdict, named) in [
            (
                rebuilt().bytes(),
                "incomplete",
                vec![json!("upx-packed-image")],
            ),
            (
                UpxPacked {
                    decompressor: Decompressor::Unnamed,
                    ..rebuilt()
                }
                .bytes(),
                "incomplete",
                vec![json!("upx-packed-image")],
            ),
            (
                program_with_its_header(&[(0x1000, 0x800, b"text of the program ".repeat(40))]),
                "clean",
                vec![],
            ),
        ] {
            write_file(&input, &executable).unwrap();
            let scanned = native_verdict(&compiled.image, &input).unwrap();
            assert_eq!(
                (scanned.verdict, scanned.not_scanned),
                (json!(verdict), named),
                "{requirement}: {case}"
            );
        }
    }
}

fn room_no_larger_than_the_packed_data() -> UpxPacked {
    UpxPacked {
        packed: vec![0x55; 0x3000],
        room_in_memory: 0x1000,
        packed_room_in_memory: Some(0x200),
        ..rebuilt()
    }
}

fn too_little_packed_data() -> UpxPacked {
    UpxPacked {
        packed: Vec::new(),
        file_alignment: Some(0x10),
        packed_bytes_in_the_file: Some(0x10),
        ..rebuilt()
    }
}

fn too_little_to_unpack_names_why(requirement: &str, directory: &Path, image: &Path) {
    for (case, executable) in [
        ("16 bytes of packed data", too_little_packed_data()),
        (
            "room no larger than the packed data",
            room_no_larger_than_the_packed_data(),
        ),
    ] {
        let found = objects(directory, image, &executable.bytes(), &[]);
        assert_eq!(
            (found.len(), &found[0]["limits"]),
            (1, &json!(["damaged-structure"])),
            "{requirement}: named, {case}: {found:?}"
        );
        assert_eq!(
            matched_content_ending(image, &directory.join("input"), &[])["verdict"],
            "NotWhollyScanned",
            "{requirement}: named, {case}"
        );
    }
}

fn recognised_but_not_unpacked_names_why(requirement: &str, directory: &Path, image: &Path) {
    let undecodable = UpxPacked {
        packed: vec![0xff; 0x400],
        ..rebuilt()
    };
    let found = objects(directory, image, &undecodable.bytes(), &[]);
    assert_eq!(
        found.len(),
        1,
        "{requirement}: named, decodes as no stream: {found:?}"
    );
    assert_eq!(
        found[0]["limits"],
        json!(["damaged-structure"]),
        "{requirement}: named, decodes as no stream"
    );
    let input = directory.join("input");
    assert_eq!(
        matched_content_ending(image, &input, &[])["verdict"],
        "NotWhollyScanned",
        "{requirement}: named, decodes as no stream"
    );
    let longer_lzma_over_nothing_decoded = UpxPacked {
        decompressor: Decompressor::Lzma {
            output_length: 0x10000,
        },
        packed: undecodable.packed.clone(),
        ..rebuilt()
    };
    let found = objects(
        directory,
        image,
        &longer_lzma_over_nothing_decoded.bytes(),
        &[],
    );
    assert_eq!(
        found.len(),
        1,
        "{requirement}: longer LZMA output named, no stream decoded: {found:?}"
    );
    assert_eq!(
        found[0]["limits"],
        json!(["damaged-structure"]),
        "{requirement}: longer LZMA output named, no stream decoded"
    );
    assert_eq!(
        matched_content_ending(image, &directory.join("input"), &[])["verdict"],
        "NotWhollyScanned",
        "{requirement}: longer LZMA output named, no stream decoded"
    );
    lzma_named_but_not_unpacked_names_why(requirement, directory, image);
}

fn lzma_named_but_not_unpacked_names_why(requirement: &str, directory: &Path, image: &Path) {
    let input = directory.join("input");
    let lzma_named = packed(
        NrvStream::TwoB,
        Decompressor::Lzma {
            output_length: 0x1000,
        },
        &rebuilt_program(),
    );
    let lzma_named_over_nothing_decoded = UpxPacked {
        decompressor: Decompressor::Lzma {
            output_length: 0x1000,
        },
        packed: vec![0xff; 0x400],
        ..rebuilt()
    };
    let found = objects(
        directory,
        image,
        &lzma_named_over_nothing_decoded.bytes(),
        &[],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: LZMA named, its data no LZMA stream: {found:?}"
    );
    let found = objects(directory, image, &lzma_named.bytes(), &[]);
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: LZMA named over an NRV2B stream, which LZMA then fails on: {found:?}"
    );
    let mut unfinished_after_its_end_marker = lzma_ending_before_its_declared_length();
    if let Some(last) = unfinished_after_its_end_marker.packed.last_mut() {
        *last ^= 1;
    }
    let found = objects(
        directory,
        image,
        &unfinished_after_its_end_marker.bytes(),
        &[],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: LZMA whose end marker leaves its range coder unfinished: {found:?}"
    );
    assert_eq!(
        matched_content_ending(image, &input, &[])["verdict"],
        "NotWhollyScanned",
        "{requirement}: LZMA named over an NRV2B stream"
    );
    let found = objects(
        directory,
        image,
        &lzma_ending_before_its_declared_length().bytes(),
        &[],
    );
    assert_eq!(
        (unpacked_objects(&found).len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: LZMA ending before its declared length: {found:?}"
    );
    assert_eq!(
        matched_content_ending(image, &input, &[])["limits"],
        json!(["DamagedStructure"]),
        "{requirement}: LZMA ending before its declared length, its image detected"
    );
    let found = objects(directory, image, &lzma_cut_midway().bytes(), &[]);
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: LZMA cut midway, the entry code after it: {found:?}"
    );
    let lzma_properties_out_of_range = lzma_packed(
        Decompressor::LzmaReadingProperties {
            output_length: LZMA_PLAIN_LENGTH,
            properties: 0x0002_0009,
        },
        &rebuilt_program(),
    );
    let found = objects(directory, image, &lzma_properties_out_of_range.bytes(), &[]);
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: LZMA named with 9 literal context bits: {found:?}"
    );
}

fn native_scan_record(image: &Path, input: &Path, settings: &[&str]) -> Value {
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(text.lines().next().unwrap()).unwrap()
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

fn not_scanned_findings(image: &Path, input: &Path) -> Vec<Value> {
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg(input)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let record: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == "not-scanned")
        .cloned()
        .collect()
}

#[test]
fn an_unpacked_lzma_image_leaves_nothing_named_unscanned() {
    let (directory, compiled) = databases("upx-lzma-wholly-scanned", None, None);
    let input = directory.join("input");
    let unpacked_by_lzma = [
        ("fixed properties", lzma_fixed_properties()),
        (
            "properties read from the code at the entry point",
            lzma_packed(
                Decompressor::LzmaReadingProperties {
                    output_length: LZMA_PLAIN_LENGTH,
                    properties: 0x0000_0000,
                },
                &rebuilt_program(),
            ),
        ),
        ("as UPX 3.94 and later write it", later_lzma()),
        ("loaded 0x15 bytes in", lzma_skewed_behind_a_decoy_header()),
    ];
    for (case, executable) in unpacked_by_lzma {
        write_file(&input, &executable.bytes()).unwrap();
        assert_eq!(
            not_scanned_findings(&compiled.image, &input),
            Vec::<Value>::new(),
            "LZMA, {case}"
        );
    }
}

#[test]
fn an_unpacked_image_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str = "An Unpacked Image Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("upx-past-a-limit", None, None);
    let large_room = UpxPacked {
        room_in_memory: 0x10_0000,
        ..rebuilt()
    };
    let contents = large_room.bytes();
    let file_size = (contents.len() + 1).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-file-size", &file_size],
    );
    assert_eq!(found.len(), 1, "{REQUIREMENT}: {found:?}");
    assert_eq!(found[0]["limits"], json!(["file-size"]), "{REQUIREMENT}");
    let scan_size = (contents.len() * 2).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(found.len(), 1, "{REQUIREMENT}: {found:?}");
    assert_eq!(found[0]["limits"], json!(["scan-size"]), "{REQUIREMENT}");
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-file-size", &file_size, "--alert-exceeds-max"],
    );
    assert_eq!(detections(&found[0]), [MAX_FILE_SIZE], "{REQUIREMENT}");
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        unpacked_objects(&found).len(),
        1,
        "{REQUIREMENT}: within the limits"
    );

    let input = directory.join("input");
    write_file(&input, &contents).unwrap();
    let held_back = matched_content_ending(&compiled.image, &input, &["--memory.decoder=1MiB"]);
    assert_eq!(
        held_back["limits"],
        json!(["LargestDecoderHistory"]),
        "{REQUIREMENT}"
    );
    assert_eq!(held_back["verdict"], "NotWhollyScanned", "{REQUIREMENT}");
    assert_eq!(held_back["reported"], json!([]), "{REQUIREMENT}");
    the_decoder_bound_counts_everything_unpacking_holds(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &large_room,
    );
    refused_by_the_bound_whatever_the_entry_point_holds(REQUIREMENT, &compiled.image, &input);
    the_copy_before_lzma_counts_against_the_bound(REQUIREMENT, &compiled.image, &input);
    the_lzma_probability_tables_count_against_the_bound(REQUIREMENT, &compiled.image, &input);
    write_file(&input, &contents).unwrap();
    let unpacked = matched_content_ending(&compiled.image, &input, &["--memory.decoder=2MiB"]);
    assert_eq!(unpacked["limits"], json!([]), "{REQUIREMENT}");
    assert_eq!(
        unpacked["verdict"], "StrongIndicator",
        "{REQUIREMENT}: {unpacked}"
    );

    decoding_counts_against_the_scan_time(REQUIREMENT);
    unpacking_holds_only_the_packed_data_and_its_working_image(REQUIREMENT);
}

const LZMA_DECODING_BYTES_AT_LC3_LP0_PB2: u64 = 15_974 + 65_536;

fn the_lzma_probability_tables_count_against_the_bound(
    requirement: &str,
    image: &Path,
    input: &Path,
) {
    let lzma = lzma_fixed_properties();
    write_file(input, &lzma.bytes()).unwrap();
    let unpacking = u64::from(lzma.room_in_memory_together())
        + 8192
        + u64::from(lzma.packed_data_length())
        + BYTES_READ_PAST_THE_PACKED_DATA;
    let with_the_tables = unpacking + LZMA_DECODING_BYTES_AT_LC3_LP0_PB2;
    let one_short = matched_content_ending(
        image,
        input,
        &[&format!("--memory.decoder={}B", with_the_tables - 1)],
    );
    assert_eq!(
        one_short["limits"],
        json!(["LargestDecoderHistory"]),
        "{requirement}: no room for the LZMA probability tables"
    );
    let enough = matched_content_ending(
        image,
        input,
        &[&format!("--memory.decoder={with_the_tables}B")],
    );
    assert_eq!(
        (&enough["limits"], &enough["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{requirement}: room for the LZMA probability tables: {enough}"
    );
}

fn the_copy_before_lzma_counts_against_the_bound(requirement: &str, image: &Path, input: &Path) {
    let nrv_under_an_lzma_name = packed(
        NrvStream::TwoB,
        Decompressor::Lzma {
            output_length: 0x1000,
        },
        &rebuilt_program(),
    );
    write_file(input, &nrv_under_an_lzma_name.bytes()).unwrap();
    let unpacking = u64::from(nrv_under_an_lzma_name.room_in_memory_together())
        + 8192
        + u64::from(nrv_under_an_lzma_name.packed_data_length())
        + BYTES_READ_PAST_THE_PACKED_DATA;
    let no_room_for_the_copy =
        matched_content_ending(image, input, &[&format!("--memory.decoder={unpacking}B")]);
    assert_eq!(
        no_room_for_the_copy["limits"],
        json!(["LargestDecoderHistory"]),
        "{requirement}: no room to copy the rebuilt image before LZMA"
    );
    let rebuilt_image = 0x3000;
    let room_for_the_copy_and_the_tables = rebuilt_image.max(LZMA_DECODING_BYTES_AT_LC3_LP0_PB2);
    let room_for_the_copy = matched_content_ending(
        image,
        input,
        &[&format!(
            "--memory.decoder={}B",
            unpacking + room_for_the_copy_and_the_tables
        )],
    );
    assert_eq!(
        room_for_the_copy["limits"],
        json!(["DamagedStructure"]),
        "{requirement}: room to copy, then LZMA fails on an NRV2B stream"
    );
}

fn refused_by_the_bound_whatever_the_entry_point_holds(
    requirement: &str,
    image: &Path,
    input: &Path,
) {
    let too_little_past_the_bound = UpxPacked {
        room_in_memory: 0x10_0000,
        ..too_little_packed_data()
    };
    write_file(input, &too_little_past_the_bound.bytes()).unwrap();
    let too_little = matched_content_ending(image, input, &["--memory.decoder=1MiB"]);
    assert_eq!(
        too_little["limits"],
        json!(["DamagedStructure"]),
        "{requirement}: 16 bytes of packed data past the bound"
    );
    let entry_outside_the_file = UpxPacked {
        room_in_memory: 0x10_0000,
        entry_point_address: Some(0x1000),
        ..rebuilt()
    };
    write_file(input, &entry_outside_the_file.bytes()).unwrap();
    let entry_outside = matched_content_ending(image, input, &["--memory.decoder=1MiB"]);
    assert_eq!(
        (&entry_outside["limits"], &entry_outside["reported"]),
        (&json!([]), &json!([])),
        "{requirement}: entry point in no byte of the file, past the bound"
    );
    let unnamed = UpxPacked {
        decompressor: Decompressor::Unnamed,
        room_in_memory: 0x10_0000,
        ..rebuilt()
    };
    write_file(input, &unnamed.bytes()).unwrap();
    let nothing_named = matched_content_ending(image, input, &["--memory.decoder=1MiB"]);
    assert_eq!(
        nothing_named["limits"],
        json!(["LargestDecoderHistory"]),
        "{requirement}: no decompressor named"
    );
    assert_eq!(
        nothing_named["verdict"], "NotWhollyScanned",
        "{requirement}: no decompressor named"
    );
    assert_eq!(
        nothing_named["reported"],
        json!([]),
        "{requirement}: no decompressor named"
    );
    let short_after_the_entry_point = UpxPacked {
        bytes_after_the_entry_point: Some(167),
        decompressor: Decompressor::Unnamed,
        room_in_memory: 0x10_0000,
        ..rebuilt()
    };
    write_file(input, &short_after_the_entry_point.bytes()).unwrap();
    let entry_window_cut_short = matched_content_ending(image, input, &["--memory.decoder=1MiB"]);
    assert_eq!(
        (
            &entry_window_cut_short["limits"],
            &entry_window_cut_short["verdict"]
        ),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{requirement}: 167 bytes after the entry point"
    );
}

fn the_decoder_bound_counts_everything_unpacking_holds(
    requirement: &str,
    directory: &Path,
    image: &Path,
    large_room: &UpxPacked,
) {
    let input = directory.join("input");
    write_file(&input, &large_room.bytes()).unwrap();
    let needed = u64::from(large_room.room_in_memory_together())
        + 8192
        + u64::from(large_room.packed_data_length())
        + BYTES_READ_PAST_THE_PACKED_DATA;
    let just_short = matched_content_ending(
        image,
        &input,
        &[&format!("--memory.decoder={}B", needed - 1)],
    );
    assert_eq!(
        just_short["limits"],
        json!(["LargestDecoderHistory"]),
        "{requirement}: the packed data counts"
    );
    let just_enough =
        matched_content_ending(image, &input, &[&format!("--memory.decoder={needed}B")]);
    assert_eq!(
        just_enough["limits"],
        json!([]),
        "{requirement}: just enough"
    );
    assert_eq!(
        just_enough["verdict"], "StrongIndicator",
        "{requirement}: just enough unpacks: {just_enough}"
    );
    unpacking_in_a_cabinet_counts_its_history_held(requirement, image, &input, large_room, needed);
    let over_a_gibibyte = UpxPacked {
        room_in_memory: 0x4000_1000,
        ..rebuilt()
    };
    let found = objects(
        directory,
        image,
        &over_a_gibibyte.bytes(),
        &["--max-file-size", "0", "--max-scan-size", "0"],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["decoder"]),
        "{requirement}: room over 1 GiB, size limits off"
    );
    let natively = native_scan_record(
        image,
        &directory.join("input"),
        &[
            "--limits.file-size=unbounded",
            "--limits.scan-size=unbounded",
        ],
    );
    assert_eq!(
        natively["verdict"], "incomplete",
        "{requirement}: room over 1 GiB, size limits off, not wholly scanned: {natively}"
    );
    let wrapping_in_32_bits = UpxPacked {
        room_in_memory: 0x7fff_f001,
        packed_room_in_memory: Some(0x7fff_f001),
        packed_address: Some(0x4000),
        ..rebuilt()
    };
    let found = objects(directory, image, &wrapping_in_32_bits.bytes(), &[]);
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["scan-size"])),
        "{requirement}: two rooms of 2 GiB, whose 32-bit sum wraps to 0: {found:?}"
    );
    let found = objects(
        directory,
        image,
        &wrapping_in_32_bits.bytes(),
        &["--max-file-size", "0", "--max-scan-size", "0"],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["decoder"])),
        "{requirement}: two rooms of 2 GiB, size limits off: {found:?}"
    );
    let natively = native_scan_record(
        image,
        &directory.join("input"),
        &[
            "--limits.file-size=unbounded",
            "--limits.scan-size=unbounded",
        ],
    );
    assert_eq!(
        natively["verdict"], "incomplete",
        "{requirement}: two rooms of 2 GiB, size limits off, not wholly scanned: {natively}"
    );
    write_file(&input, &large_room.bytes()).unwrap();
}

const LONG_RUN_ROOM: u32 = 0x200_0000;
const LONG_RUN: u32 = 0x1e0_0000;

fn long_run_cut_short() -> UpxPacked {
    UpxPacked {
        packed: nrv2b_run_cut_short(b'R', LONG_RUN),
        room_in_memory: LONG_RUN_ROOM,
        ..rebuilt()
    }
}

fn lzma_short_under_a_long_declared_length() -> UpxPacked {
    UpxPacked {
        packed: lzma_compressed_with_an_end_marker(&headerless_data()),
        decompressor: Decompressor::Lzma {
            output_length: LONG_RUN_ROOM,
        },
        room_in_memory: LONG_RUN_ROOM,
        ..packed(NrvStream::TwoB, Decompressor::Unnamed, &headerless_data())
    }
}

fn decoding_counts_against_the_scan_time(requirement: &str) {
    let (directory, compiled) = databases("upx-scan-time", None, None);
    let contents = long_run_cut_short().bytes();
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        found[0]["limits"],
        json!(["damaged-structure"]),
        "{requirement}: within the scan time"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", "1"],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{requirement}: decoding past the scan time"
    );
    let short_decode = lzma_searching_far_for_its_header().bytes();
    let found = objects(&directory, &compiled.image, &short_decode, &[]);
    assert_eq!(
        found[0]["limits"],
        json!(["damaged-structure"]),
        "{requirement}: a short LZMA decode under a long declared length, within the scan time"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &short_decode,
        &["--max-scan-time", "2"],
    );
    assert!(
        unpacked_objects(&found).is_empty(),
        "{requirement}: searching a short LZMA decode's declared length for its header stops at the scan time: {found:?}"
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{requirement}: searching a short LZMA decode's declared length for its header past the scan time"
    );
}

fn unpacking_holds_only_the_packed_data_and_its_working_image(requirement: &str) {
    let executable = long_run_cut_short();
    let held = u64::from(executable.room_in_memory_together())
        + 8192
        + u64::from(executable.packed_data_length());
    let (directory, compiled) = databases("upx-peak-heap", None, None);
    let (_scratch, switched_off) = databases("upx-peak-heap-off", None, Some(UPX_UNPACKING_OFF));
    let input = directory.join("long-run");
    write_file(&input, &executable.bytes()).unwrap();
    let unpacking = peak_heap_bytes_to_scan(&compiled.image, &input, &directory).unwrap();
    let not_unpacking = peak_heap_bytes_to_scan(&switched_off.image, &input, &directory).unwrap();
    let extra = unpacking.saturating_sub(not_unpacking);
    assert!(
        extra >= u64::from(LONG_RUN_ROOM) / 2,
        "{requirement}: the working image is measured: {extra} bytes"
    );
    assert!(
        extra <= held + 1024 * 1024,
        "{requirement}: every try holds only the packed data and one working image: {extra} bytes over {held}"
    );
}

fn scanned_natively(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Value {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--matching.every-match=true")
        .args(settings)
        .arg(&input)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn named(record: &Value, field: &str, key: &str) -> Vec<String> {
    record[field]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry[key].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn an_image_only_debar_unpacks_is_extra_content_and_one_the_reference_unpacks_is_not() {
    let (directory, compiled) = databases("upx-image-beyond-the-reference", None, None);
    let no_extra_content = ["--limits.extra-content-objects=0"];
    let unpacked_found = [REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()];
    for (case, executable) in [
        ("LZMA, as UPX 3.94 and later write it", later_lzma()),
        (
            "loaded 48 bytes in, past where the reference tries",
            loaded_past_where_the_reference_tries(),
        ),
    ] {
        let contents = executable.bytes();
        let scanned = scanned_natively(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            named(&scanned, "detections", "name"),
            unpacked_found,
            "{case}: {scanned}"
        );
        let left_out = scanned_natively(&directory, &compiled.image, &contents, &no_extra_content);
        assert!(
            named(&left_out, "detections", "name").is_empty(),
            "{case}: {left_out}"
        );
        assert!(
            named(&left_out, "findings", "limit").contains(&"extra-content-objects".to_owned()),
            "{case}: {left_out}"
        );
        let no_required_room = scanned_natively(
            &directory,
            &compiled.image,
            &contents,
            &["--memory.produced-bytes=0B", "--spill.space=0B"],
        );
        assert_eq!(
            named(&no_required_room, "detections", "name"),
            unpacked_found,
            "{case}: {no_required_room}"
        );
        assert!(
            named(&no_required_room, "findings", "limit").is_empty(),
            "{case}: {no_required_room}"
        );
    }
    let scanned = scanned_natively(
        &directory,
        &compiled.image,
        &rebuilt().bytes(),
        &no_extra_content,
    );
    assert_eq!(
        named(&scanned, "detections", "name"),
        unpacked_found,
        "NRV2B, named: {scanned}"
    );
}

fn databases_typing_zip(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let file_types = format!("{FILE_TYPES}0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n");
    write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        format!(
            "{IN_THE_UNPACKED_IMAGE}:0:*:{}\n",
            lowercase_hex(UNPACKED_MARKER)
        )
        .as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

#[test]
fn spending_the_extra_content_work_on_an_image_only_debar_unpacks_leaves_later_members_scanned() {
    let (directory, compiled) = databases_typing_zip("upx-added-scan-time-spent");
    let archive = zip_archive(&[
        Member::stored("packed.exe", &later_lzma().bytes()),
        Member::deflated("later.txt", &marked_text()),
    ]);

    let scanned = scanned_natively(
        &directory,
        &compiled.image,
        &archive,
        &["--limits.extra-content-work=0ms"],
    );

    assert_eq!(
        named(&scanned, "detections", "name"),
        [REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()],
        "{scanned}"
    );
    let limits = named(&scanned, "findings", "limit");
    assert!(
        limits.contains(&"extra-content-work".to_owned()),
        "{scanned}"
    );
    assert!(!limits.contains(&"scan-work".to_owned()), "{scanned}");
}

fn loading_its_data_one_byte_in(mut executable: Vec<u8>) -> Vec<u8> {
    let entry = executable
        .windows(6)
        .position(|code| code[..2] == [0x60, 0xbe] && code[4..] == [0x40, 0x00])
        .unwrap();
    let address = u32::from_le_bytes(executable[entry + 2..entry + 6].try_into().unwrap());
    executable[entry + 2..entry + 6].copy_from_slice(&(address + 1).to_le_bytes());
    executable
}

#[test]
fn the_reference_lzma_attempt_unpacks_whatever_the_extra_content_work_left() {
    let (directory, compiled) = databases_typing_zip("upx-reference-lzma-with-no-added-time");
    let archive = zip_archive(&[
        Member::stored("spends-the-added-time.exe", &later_lzma().bytes()),
        Member::stored(
            "reference-lzma.exe",
            &loading_its_data_one_byte_in(lzma_fixed_properties().bytes()),
        ),
    ]);

    let scanned = scanned_natively(
        &directory,
        &compiled.image,
        &archive,
        &["--limits.extra-content-work=0ms"],
    );

    assert_eq!(
        named(&scanned, "detections", "name"),
        [REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()],
        "{scanned}"
    );
    let limits = named(&scanned, "findings", "limit");
    assert!(
        limits.contains(&"extra-content-work".to_owned()),
        "{scanned}"
    );
    assert!(!limits.contains(&"scan-work".to_owned()), "{scanned}");
}

fn unpacking_in_a_cabinet_counts_its_history_held(
    requirement: &str,
    image: &Path,
    input: &Path,
    large_room: &UpxPacked,
    needed: u64,
) {
    write_file(
        input,
        &cabinet(&[Folder::of(
            Compression::Mszip,
            vec![File::new("packed.exe", &large_room.bytes())],
        )])
        .unwrap(),
    )
    .unwrap();
    let in_a_cabinet_short = matched_content_ending(
        image,
        input,
        &[&format!(
            "--memory.decoder={}B",
            needed + MSZIP_HISTORY_BYTES - 1
        )],
    );
    assert_eq!(
        (
            &in_a_cabinet_short["limits"],
            &in_a_cabinet_short["verdict"]
        ),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{requirement}: in an MSZIP CAB folder, one byte short of unpacking beside its history"
    );
    let in_a_cabinet = matched_content_ending(
        image,
        input,
        &[&format!(
            "--memory.decoder={}B",
            needed + MSZIP_HISTORY_BYTES
        )],
    );
    assert_eq!(
        (&in_a_cabinet["limits"], &in_a_cabinet["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{requirement}: in an MSZIP CAB folder, exactly unpacking beside its history: {in_a_cabinet}"
    );
}

const FAR_DECLARED_LENGTH: u32 = 0x200_0000;
const SHORT_IMPORT_NAMES: usize = 7 * 1024 * 1024;
const COPIED_IMAGE_LENGTH: usize = 0x80_0000;
const READ_FIRST_IMPORT_AT: usize = 0x10c;
const HEADERS_BYTES: usize = 0x400;

fn lzma_searching_far_for_its_header() -> UpxPacked {
    UpxPacked {
        packed: lzma_compressed_with_an_end_marker(&rebuilt_program()),
        decompressor: Decompressor::Lzma {
            output_length: FAR_DECLARED_LENGTH,
        },
        room_in_memory: FAR_DECLARED_LENGTH,
        ..lzma_fixed_properties()
    }
}

fn program_behind_short_import_names() -> Vec<u8> {
    let imports_at = usize::try_from(IMPORTS_AT).unwrap();
    let names_at = imports_at + 8;
    let names_end = names_at + 2 * SHORT_IMPORT_NAMES;
    let header_at = names_end + 5;
    let mut program = program_with_its_header_at(
        &[(0x1000, 0x800, marked_text())],
        header_at,
        header_at + 0x200,
    );
    program[imports_at] = 1;
    for name in program[names_at..names_end].chunks_mut(2) {
        name[0] = b'a';
    }
    program
}

fn searched_for_its_import_pointer(executable: &UpxPacked) -> Vec<u8> {
    let entry = HEADERS_BYTES + executable.packed.len().next_multiple_of(16);
    let mut executable = executable.bytes();
    executable[entry + READ_FIRST_IMPORT_AT..entry + READ_FIRST_IMPORT_AT + 2]
        .copy_from_slice(&[0x8b, 0x07]);
    executable
}

fn lzma_walking_short_import_names() -> Vec<u8> {
    let program = program_behind_short_import_names();
    let length = u32::try_from(program.len()).unwrap();
    searched_for_its_import_pointer(&UpxPacked {
        packed: lzma_compressed_with_an_end_marker(&program),
        decompressor: Decompressor::Lzma {
            output_length: length,
        },
        room_in_memory: length.next_multiple_of(0x1000),
        import_pointer: Some(IMPORTS_AT),
        ..lzma_fixed_properties()
    })
}

fn nrv_image_copied_under_an_lzma_stub() -> UpxPacked {
    let header_at = COPIED_IMAGE_LENGTH;
    let size_in_memory = u32::try_from(COPIED_IMAGE_LENGTH).unwrap();
    let program = program_with_its_header_at(
        &[(0x1000, size_in_memory, marked_text())],
        header_at,
        header_at + 0x200,
    );
    let marked = marked_text().len();
    UpxPacked {
        packed: nrv2b_with_a_run(
            &program[..marked],
            b'R',
            header_at - marked,
            &program[header_at..],
        ),
        decompressor: Decompressor::Lzma {
            output_length: 0x1000,
        },
        room_in_memory: size_in_memory + 0x1000,
        ..packed(NrvStream::TwoB, Decompressor::Unnamed, b"")
    }
}

const BYTES_PAST_THE_ENTRY_CODE: u32 = 0x100_0000;

fn import_pointer_searched_for_through_a_long_packed_section() -> Vec<u8> {
    let in_the_file =
        loaded_past_where_the_reference_tries().packed_data_length() + BYTES_PAST_THE_ENTRY_CODE;
    let mut executable = UpxPacked {
        packed_bytes_in_the_file: Some(in_the_file),
        packed_room_in_memory: Some(in_the_file.next_multiple_of(0x1000)),
        ..loaded_past_where_the_reference_tries()
    }
    .bytes();
    executable.resize(
        executable.len() + usize::try_from(BYTES_PAST_THE_ENTRY_CODE).unwrap(),
        0,
    );
    executable
}

fn stopped_before_any_unpacked_image(case: &str, found: &[Value]) {
    assert!(unpacked_objects(found).is_empty(), "{case}: {found:?}");
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{case}: {found:?}"
    );
}

#[test]
fn walking_short_import_names_stops_at_the_scan_work_limit() {
    let (directory, compiled) = databases("upx-short-import-names", None, None);
    let contents = lzma_walking_short_import_names();
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        the_unpacked_image("within the scan time", &found)["detections"],
        json!([REPORTED_IN_THE_UNPACKED_IMAGE])
    );
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", "3"],
    );
    stopped_before_any_unpacked_image("walking past the scan time", &found);
}

#[test]
fn moving_a_headerless_image_behind_its_fixed_headers_stops_at_the_scan_work_limit() {
    let (directory, compiled) = databases("upx-headerless-move", None, None);
    let contents = lzma_short_under_a_long_declared_length().bytes();
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        found[0]["limits"],
        json!(["damaged-structure"]),
        "{found:?}"
    );
    assert_eq!(unpacked_objects(&found).len(), 1, "{found:?}");
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", "6"],
    );
    stopped_before_any_unpacked_image("moving past the scan time", &found);
}

#[test]
fn copying_an_nrv_image_over_the_working_image_for_lzma_stops_at_the_scan_work_limit() {
    let (directory, compiled) = databases("upx-copy-before-lzma", None, None);
    let contents = nrv_image_copied_under_an_lzma_stub().bytes();
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        found[0]["limits"],
        json!(["damaged-structure"]),
        "{found:?}"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", "2"],
    );
    stopped_before_any_unpacked_image("copying past the scan time", &found);
}

#[test]
fn searching_the_packed_section_for_the_import_pointer_stops_at_the_extra_content_work_limit() {
    let (directory, compiled) = databases("upx-packed-section-search", None, None);
    let contents = import_pointer_searched_for_through_a_long_packed_section();
    let scanned = scanned_natively(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        named(&scanned, "detections", "name"),
        [REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()],
        "{scanned}"
    );
    let stopped = scanned_natively(
        &directory,
        &compiled.image,
        &contents,
        &["--limits.extra-content-work=1ms"],
    );
    assert!(
        named(&stopped, "detections", "name").is_empty(),
        "{stopped}"
    );
    assert_eq!(
        named(&stopped, "findings", "limit"),
        ["extra-content-work".to_owned()],
        "{stopped}"
    );
}

#[test]
fn handing_out_an_unpacked_image_stops_at_the_scan_work_limit() {
    let (directory, compiled) = databases("upx-hand-out", None, None);
    let contents = UpxPacked {
        room_in_memory: FAR_DECLARED_LENGTH,
        ..with_a_section_outside()
    }
    .bytes();
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(unpacked_objects(&found).len(), 1, "{found:?}");
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", "2"],
    );
    stopped_before_any_unpacked_image("handing out past the scan time", &found);
}

#[test]
fn an_lzma_stub_declaring_no_output_needs_no_room_for_the_lzma_decoder() {
    let (directory, compiled) = databases("upx-lzma-no-output-bound", None, None);
    let executable = packed(
        NrvStream::TwoB,
        Decompressor::Lzma { output_length: 0 },
        &rebuilt_program(),
    );
    let input = directory.join("input");
    write_file(&input, &executable.bytes()).unwrap();
    let unpacking_and_the_copy = u64::from(executable.room_in_memory_together())
        + 8192
        + u64::from(executable.packed_data_length())
        + BYTES_READ_PAST_THE_PACKED_DATA
        + 0x3000;
    let unpacked = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={unpacking_and_the_copy}B")],
    );
    assert_eq!(
        (&unpacked["limits"], &unpacked["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{unpacked}"
    );
}

const IN_THE_UNPACKED_PROGRAM: &str = "Test.InTheUnpackedProgram";
const REPORTED_IN_THE_UNPACKED_PROGRAM: &str = "Test.InTheUnpackedProgram.UNOFFICIAL";
const CALL_TARGET: u32 = 0x0000_0123;
const CONDITIONAL_JUMP_TARGET: u32 = 0x0000_0456;

fn program_code() -> (Vec<u8>, Vec<u8>) {
    let mut code = b"code of the 64-bit program ".repeat(6);
    code.extend_from_slice(UNPACKED_MARKER);
    let mut restored = code.clone();
    code.push(0xe8);
    code.extend(filtered_operand(code.len(), CALL_TARGET));
    code.extend([0x0f, 0x85]);
    code.extend(filtered_operand(code.len(), CONDITIONAL_JUMP_TARGET));
    restored.push(0xe8);
    restored.extend(CALL_TARGET.to_le_bytes());
    restored.extend([0x0f, 0x85]);
    restored.extend(CONDITIONAL_JUMP_TARGET.to_le_bytes());
    code.extend(b"more code of the program ".repeat(30));
    (code, restored)
}

fn wide_packed(method: WideMethod) -> WideUpxPacked {
    let (code, _) = program_code();
    WideUpxPacked {
        method,
        filter: CALLS_JUMPS_AND_CONDITIONAL_JUMPS,
        code_length: u32::try_from(code.len()).unwrap(),
        sections: vec![
            ProgramSection {
                address: UNPACKED_AT,
                size_in_memory: 0x900,
                bytes: code,
            },
            ProgramSection {
                address: UNPACKED_AT + 0x1000,
                size_in_memory: 0x300,
                bytes: b"data of the 64-bit program, ".repeat(20),
            },
        ],
        packed_replaced_by: None,
        stored_magic: 0x20b,
        section_listed_past_the_data: false,
    }
}

fn wide_databases(test: &str, switches: Option<&[u8]>) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let (_, restored) = program_code();
    write_file(
        &databases.join("local.ndb"),
        format!(
            "{IN_THE_UNPACKED_PROGRAM}:0:*:{}\n",
            lowercase_hex(&restored[restored.len() - UNPACKED_MARKER.len() - 11..])
        )
        .as_bytes(),
    )
    .unwrap();
    if let Some(switches) = switches {
        write_file(&databases.join("daily.cfg"), switches).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    lowercase_hex(&sha2::Sha256::digest(bytes))
}

#[test]
fn a_upx_packed_64_bit_windows_executable_is_unpacked_only_as_unproved_extra_content() {
    const REQUIREMENT: &str =
        "A UPX-Packed 64-Bit Windows Executable Is Unpacked Only As Unproved Extra Content";
    let (directory, compiled) = wide_databases("upx-wide", None);
    let input = directory.join("input");
    for (case, method) in [
        ("NRV2B", WideMethod::Nrv(NrvStream::TwoB)),
        ("NRV2D", WideMethod::Nrv(NrvStream::TwoD)),
        ("NRV2E", WideMethod::Nrv(NrvStream::TwoE)),
        ("LZMA", WideMethod::Lzma),
    ] {
        let packed = wide_packed(method);
        let file = packed.bytes();
        let scanned = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(scanned.len(), 1, "{REQUIREMENT}: {case}: {scanned:?}");
        assert_eq!(
            scanned[0]["limits"],
            json!(["not-built"]),
            "{REQUIREMENT}: {case}"
        );
        assert!(detections(&scanned[0]).is_empty(), "{REQUIREMENT}: {case}");
        write_file(&input, &file).unwrap();
        assert_eq!(
            native_verdict(&compiled.image, &input).unwrap().verdict,
            json!("incomplete"),
            "{REQUIREMENT}: {case}"
        );

        let found = objects(
            &directory,
            &compiled.image,
            &file,
            &["--unproved-extra-content"],
        );
        let unpacked = the_unpacked_image(REQUIREMENT, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}: {case}");
        assert_eq!(
            detections(&unpacked),
            [REPORTED_IN_THE_UNPACKED_PROGRAM],
            "{REQUIREMENT}: {case}: the calls and jumps hold their own targets again"
        );
        assert_eq!(
            unpacked["sha256"],
            json!(sha256_hex(&packed.expected_image(&file))),
            "{REQUIREMENT}: {case}: laid out at its addresses in memory"
        );
    }
    wide_damage_names_damaged_structure(REQUIREMENT, &directory, &compiled.image);
    wide_switched_off_names_the_packed_image(REQUIREMENT);
}

fn wide_damage_names_damaged_structure(requirement: &str, directory: &Path, image: &Path) {
    for (case, packed) in [
        (
            "data that does not decode",
            WideUpxPacked {
                packed_replaced_by: Some(vec![0xff; 0x400]),
                ..wide_packed(WideMethod::Nrv(NrvStream::TwoB))
            },
        ),
        (
            "a stored header that is not a 64-bit program's",
            WideUpxPacked {
                stored_magic: 0x10b,
                ..wide_packed(WideMethod::Nrv(NrvStream::TwoB))
            },
        ),
        (
            "a section outside the decoded data",
            WideUpxPacked {
                section_listed_past_the_data: true,
                ..wide_packed(WideMethod::Lzma)
            },
        ),
        (
            "a filter UPX does not write for 64-bit executables",
            WideUpxPacked {
                filter: 0x26,
                ..wide_packed(WideMethod::Nrv(NrvStream::TwoB))
            },
        ),
    ] {
        let found = objects(
            directory,
            image,
            &packed.bytes(),
            &["--unproved-extra-content"],
        );
        assert_eq!(found.len(), 1, "{requirement}: {case}: {found:?}");
        assert_eq!(
            found[0]["limits"],
            json!(["not-built", "damaged-structure"]),
            "{requirement}: {case}"
        );
    }
}

fn wide_switched_off_names_the_packed_image(requirement: &str) {
    let (directory, compiled) = wide_databases("upx-wide-switched-off", Some(UPX_UNPACKING_OFF));
    let file = wide_packed(WideMethod::Nrv(NrvStream::TwoB)).bytes();
    let found = objects(
        &directory,
        &compiled.image,
        &file,
        &["--unproved-extra-content"],
    );
    assert_eq!(found.len(), 1, "{requirement}: switched off: {found:?}");
    let input = directory.join("input");
    write_file(&input, &file).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("upx-packed-image")]),
        "{requirement}: switched off"
    );
}
