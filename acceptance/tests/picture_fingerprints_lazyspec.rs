#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

#[path = "builders/bmps.rs"]
mod bmps;
#[path = "builders/jpegs.rs"]
mod jpegs;
#[path = "builders/pictures.rs"]
mod pictures;
#[path = "builders/tiffs.rs"]
mod tiffs;

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::scan_time_envelope::most_instructions_for;
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, instructions_to_measure_scan,
    release_binaries, run, scratch_directory, write_file,
};
use bmps::{
    BMP_REFERENCE, STUDY_BMP, STUDY_BMP_FINGERPRINT, bmp_declaring_a_large_picture,
    bmp_expected_fingerprints, bmp_fixtures, bmp_of_many_deltas, bmp_of_many_literals,
    bmp_of_runs_past_a_full_row, tall_bmp,
};
use jpegs::{
    Expected, JPEG_REFERENCE, STUDY_JPEG, STUDY_JPEG_FINGERPRINT, ScanSymbols, SegmentsPlace,
    colour, grey, jpeg_declaring_a_large_picture, jpeg_expected_fingerprints, jpeg_fixtures,
    jpeg_of_empty_scans, jpeg_of_progressive_scans,
    jpeg_of_refining_scans_skipping_zeros_for_the_whole_picture_decoder, jpeg_of_restarted_scans,
    jpeg_of_scans_of_symbols, jpeg_restarting_after_every_block, repeated_to,
    segments_of_every_kind, with_a_progressive_mark_only_the_header_walk_reads, with_segments,
};
use pictures::{
    REFERENCE, Rows, STUDY_GIF, STUDY_GIF_FINGERPRINT, STUDY_PNG, STUDY_PNG_FINGERPRINT, chunk,
    damaged_png_just_under_the_reference_bound, expected_fingerprints,
    gif_after_comment_sub_blocks, gif_marked, gif_of_clear_codes_in_one_byte_sub_blocks, other_png,
    png, png_after_empty_chunks, png_after_text_chunks, png_beyond_the_reference_bound, sha256_hex,
    study_fixture, study_fixtures, with_bytes_appended,
};
use serde_json::{Value, json};
use tiffs::{
    DEFLATE_TABLE_THE_INFLATER_REFUSES, STUDY_TIFF, STUDY_TIFF_FINGERPRINT, TIFF_REFERENCE,
    rgb_float, tall_tiff, tiff_expected_fingerprints, tiff_fixtures,
};

const FILE_TYPES: &str = "\
0:0:89504e47:PNG:CL_TYPE_ANY:CL_TYPE_PNG
0:0:474946:GIF:CL_TYPE_ANY:CL_TYPE_GIF
0:0:ffd8ff:JPEG:CL_TYPE_ANY:CL_TYPE_JPEG
0:0:49492a00:TIFF:CL_TYPE_ANY:CL_TYPE_TIFF
0:0:4d4d002a:TIFF:CL_TYPE_ANY:CL_TYPE_TIFF
0:0:424d:BMP:CL_TYPE_ANY:CL_TYPE_GRAPHICS
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";
const BODY_SIGNATURE: &str = "Test.Body:0:*:6e6f7468696e6720686572652061742061646c\n";
const BODY: &[u8] = b"nothing here at adl";
const SCANNED_DETECTED: i32 = 1;
const ADDRESS_SPACE_KIBIBYTES: u64 = 4 << 20;
const ADDRESS_SPACE_FOR_LESS_THAN_THE_METADATA_KIBIBYTES: u64 = 512 << 10;
const METADATA_BYTES: usize = 95_000_000;
const FLOAT_PREDICTOR: u16 = 3;
const PICTURES_NEEDING_MOST_OF_IT: usize = 24;
const JPEG_THAT_PANICS_THE_DECODER: &str = "jpeg-luma-upsampled-h2v2-96x64.jpg";
const SECOND_FRAME_FINGERPRINT: &str = "d5de40dd40d544dd";

fn fingerprint_signatures(target: u32) -> String {
    let mut fingerprints = expected_fingerprints();
    fingerprints.extend(jpeg_expected_fingerprints());
    fingerprints.extend(bmp_expected_fingerprints());
    fingerprints.extend(tiff_expected_fingerprints());
    fingerprints.sort();
    fingerprints.dedup();
    fingerprints
        .iter()
        .fold(String::new(), |mut signatures, fingerprint| {
            writeln!(
                signatures,
                "Test.Fingerprint.{fingerprint};Engine:150-255,Target:{target};0;fuzzy_img#{fingerprint}"
            )
            .unwrap();
            signatures
        })
}

fn signature_for(fingerprint: &str) -> String {
    format!("Test.Fingerprint.{fingerprint}.UNOFFICIAL")
}

fn databases_with(
    test: &str,
    fingerprints: Option<&str>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODY_SIGNATURE.as_bytes()).unwrap();
    if let Some(fingerprints) = fingerprints {
        write_file(&databases.join("local.ldb"), fingerprints.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases_with(test, Some(&fingerprint_signatures(5)))
}

fn native(image: &Path, directory: &Path, file: &[u8], options: &[&str]) -> Value {
    let input = directory.join("input");
    write_file(&input, file).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .args(options)
        .arg("--image")
        .arg(image)
        .arg(&input)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn not_scanned(record: &Value) -> Vec<Value> {
    record["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| finding["kind"] == "not-scanned")
        .cloned()
        .collect()
}

fn picture_finding(cause: &str) -> Value {
    json!({"kind": "not-scanned", "what": "fact", "fact": "picture-fingerprint", "cause": cause})
}

fn detected_in(directory: &Path, image: &Path, file: &[u8]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, file).unwrap();
    comparison_report_objects(image, &[], &input, directory)
        .unwrap()
        .iter()
        .flat_map(detections)
        .collect()
}

fn tall_grey_png(interlaced: bool) -> Vec<u8> {
    let rows: Rows = (0..20_000_u32)
        .map(|y| (0..256_u32).map(|x| vec![(x * 3 + y * 7) % 256]).collect())
        .collect();
    png(256, 20_000, 0, 8, &rows, interlaced, &[])
}

#[test]
fn a_pictures_fingerprint_is_matched_by_the_signatures_that_test_it() {
    const REQUIREMENT: &str = "A Picture's Fingerprint Is Matched By The Signatures That Test It";
    let jpegs = jpeg_fixtures();
    let (directory, compiled) = databases("picture-fingerprint-matched");
    let detected = |file: &[u8]| detected_in(&directory, &compiled.image, file);
    let study_png = study_fixture(STUDY_PNG);
    assert_eq!(
        detected(&study_png),
        [signature_for(STUDY_PNG_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&study_fixture(STUDY_GIF)),
        [signature_for(STUDY_GIF_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let study_jpeg = jpegs[STUDY_JPEG].clone();
    assert_eq!(
        detected(&study_jpeg),
        [signature_for(STUDY_JPEG_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let study_bmp = bmp_fixtures()[STUDY_BMP].clone();
    assert_eq!(
        detected(&study_bmp),
        [signature_for(STUDY_BMP_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let archive = zip_archive(&[Member::stored("picture.bmp", &study_bmp)]);
    assert_eq!(
        detected(&archive),
        [signature_for(STUDY_BMP_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let study_tiff = tiff_fixtures()[STUDY_TIFF].clone();
    assert_eq!(
        detected(&study_tiff),
        [signature_for(STUDY_TIFF_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let archive = zip_archive(&[Member::stored("picture.tif", &study_tiff)]);
    assert_eq!(
        detected(&archive),
        [signature_for(STUDY_TIFF_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let archive = zip_archive(&[Member::stored("picture.png", &study_png)]);
    assert_eq!(
        detected(&archive),
        [signature_for(STUDY_PNG_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    let archive = zip_archive(&[Member::stored("picture.jpg", &study_jpeg)]);
    assert_eq!(
        detected(&archive),
        [signature_for(STUDY_JPEG_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&other_png()),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );

    let (any_directory, any_target) = databases_with(
        "picture-fingerprint-any-target",
        Some(&fingerprint_signatures(0)),
    );
    assert_eq!(
        detected_in(&any_directory, &any_target.image, &study_png),
        [signature_for(STUDY_PNG_FINGERPRINT)],
        "{REQUIREMENT}: Target:0"
    );
}

#[test]
fn every_picture_the_reference_fingerprints_is_fingerprinted_at_the_default_settings() {
    const REQUIREMENT: &str =
        "Every Picture The Reference Fingerprints Is Fingerprinted At The Default Settings";
    let (directory, compiled) = databases("picture-fingerprint-every-reference-case");
    let files = study_fixtures();
    assert_eq!(files.len(), REFERENCE.len(), "{REQUIREMENT}");
    for (name, sha256, expected) in REFERENCE {
        let file = &files[name];
        assert_eq!(
            sha256_hex(file),
            sha256,
            "{REQUIREMENT}: {name} is not the study's"
        );
        let found = detected_in(&directory, &compiled.image, file);
        if let Some(fingerprint) = expected {
            assert_eq!(
                found,
                [signature_for(&format!("{fingerprint:016x}"))],
                "{REQUIREMENT}: {name}"
            );
        } else {
            assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}: {name}");
            let record = native(&compiled.image, &directory, file, &[]);
            assert_eq!(
                not_scanned(&record),
                [picture_finding("damage")],
                "{REQUIREMENT}: {name}: {record}"
            );
        }
    }
    let jpegs = jpeg_fixtures();
    assert_eq!(jpegs.len(), JPEG_REFERENCE.len(), "{REQUIREMENT}");
    let bmps = bmp_fixtures();
    assert_eq!(bmps.len(), BMP_REFERENCE.len(), "{REQUIREMENT}");
    let tiffs = tiff_fixtures();
    assert_eq!(tiffs.len(), TIFF_REFERENCE.len(), "{REQUIREMENT}");
    for (files, reference) in [
        (&jpegs, &JPEG_REFERENCE[..]),
        (&bmps, &BMP_REFERENCE[..]),
        (&tiffs, &TIFF_REFERENCE[..]),
    ] {
        for (name, sha256, expected) in reference {
            if *name == DEFLATE_TABLE_THE_INFLATER_REFUSES {
                continue;
            }
            let file = &files[name];
            assert_eq!(
                sha256_hex(file),
                *sha256,
                "{REQUIREMENT}: {name} is not the one the reference was measured on"
            );
            let found = detected_in(&directory, &compiled.image, file);
            match expected {
                Expected::Fingerprint(fingerprint) => assert_eq!(
                    found,
                    [signature_for(&format!("{fingerprint:016x}"))],
                    "{REQUIREMENT}: {name}"
                ),
                Expected::NoFingerprint(cause) => {
                    assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}: {name}");
                    let record = native(&compiled.image, &directory, file, &[]);
                    assert_eq!(
                        not_scanned(&record),
                        [picture_finding(cause)],
                        "{REQUIREMENT}: {name}: {record}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_picture_is_fingerprinted_from_its_first_frame_whatever_follows_it() {
    const REQUIREMENT: &str = "A Picture Is Fingerprinted From Its First Frame Whatever Follows It";
    let (directory, compiled) = databases("picture-fingerprint-first-frame");
    let detected = |file: &[u8]| detected_in(&directory, &compiled.image, file);
    assert_eq!(
        detected(&study_fixture("gif-second-frame-alone-96x64.gif")),
        [signature_for(SECOND_FRAME_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&study_fixture("gif-animated-96x64.gif")),
        [signature_for(STUDY_GIF_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&with_bytes_appended(&study_fixture(STUDY_PNG))),
        [signature_for(STUDY_PNG_FINGERPRINT)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&with_bytes_appended(&study_fixture(STUDY_GIF))),
        [signature_for(STUDY_GIF_FINGERPRINT)],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_pictures_fingerprint_is_the_same_on_every_platform() {
    const REQUIREMENT: &str = "A Picture's Fingerprint Is The Same On Every Platform";
    let jpegs = jpeg_fixtures();
    let (directory, compiled) = databases("picture-fingerprint-platform");
    let architecture = std::env::consts::ARCH;
    for (name, fingerprint) in [
        (STUDY_PNG, STUDY_PNG_FINGERPRINT),
        (STUDY_GIF, STUDY_GIF_FINGERPRINT),
    ] {
        assert_eq!(
            detected_in(&directory, &compiled.image, &study_fixture(name)),
            [signature_for(fingerprint)],
            "{REQUIREMENT}: {name} on {architecture}"
        );
    }
    let bmps = bmp_fixtures();
    let tiffs = tiff_fixtures();
    for (files, reference) in [
        (&jpegs, &JPEG_REFERENCE[..]),
        (&bmps, &BMP_REFERENCE[..]),
        (&tiffs, &TIFF_REFERENCE[..]),
    ] {
        for (name, _, expected) in reference {
            if *name == DEFLATE_TABLE_THE_INFLATER_REFUSES {
                continue;
            }
            if let Expected::Fingerprint(fingerprint) = expected {
                assert_eq!(
                    detected_in(&directory, &compiled.image, &files[name].clone()),
                    [signature_for(&format!("{fingerprint:016x}"))],
                    "{REQUIREMENT}: {name} on {architecture}"
                );
            }
        }
    }
}

#[test]
fn a_picture_is_fingerprinted_only_when_its_bytes_are_a_format_it_is_typed_as() {
    const REQUIREMENT: &str =
        "A Picture Is Fingerprinted Only When Its Bytes Are A Format It Is Typed As";
    let (directory, compiled) = databases("picture-fingerprint-format");
    let record = native(&compiled.image, &directory, &gif_marked(*b"GIF90a"), &[]);
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        Vec::<Value>::new(),
        "{REQUIREMENT}: {record}"
    );
}

fn damaged_jpegs_bmps_and_tiffs() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    let jpegs = jpeg_fixtures();
    let bmps = bmp_fixtures();
    let tiffs = tiff_fixtures();
    [
        ("jpeg-truncated-half-1000x700.jpg", Some("d5f3aaa255b5aa80")),
        ("jpeg-no-eoi-1000x700.jpg", Some("abd1b7a28531c5d4")),
        ("jpeg-corrupt-scan-1000x700.jpg", Some("f1f3d7a2a2b15580")),
        ("jpeg-headers-only-1000x700.jpg", Some("8000000000000000")),
        (
            "jpeg-progressive-truncated-1000x700.jpg",
            Some("abd1b7a28531c5d4"),
        ),
        (
            "jpeg-progressive-100-scans-64x64.jpg",
            Some("a10b182356bed73b"),
        ),
        ("jpeg-progressive-101-scans-64x64.jpg", None),
        ("jpeg-no-frame.jpg", None),
        ("jpeg-luma-upsampled-h2v2-96x64.jpg", None),
        ("jpeg-progressive-luma-upsampled-h2v2-96x64.jpg", None),
        ("bmp-header-cut.bmp", None),
        ("bmp-palette-cut-96x64.bmp", None),
        ("bmp-rgb24-cut-in-half-96x64.bmp", None),
        ("bmp-rgb24-without-the-last-padding-37x23.bmp", None),
        ("bmp-rle8-cut-96x64.bmp", None),
        ("bmp-rle8-delta-off-top-6x4.bmp", None),
        ("bmp-rle4-run-past-row-6x4.bmp", None),
        (
            "bmp-rle8-end-of-bitmap-early-96x64.bmp",
            Some("e718e718e718e718"),
        ),
        ("tiff-header-cut.tif", None),
        ("tiff-directory-cut-in-entries.tif", None),
        ("tiff-strip-cut.tif", None),
        ("tiff-lzw-cut.tif", None),
        ("tiff-lzw-corrupt.tif", None),
        ("tiff-packbits-cut.tif", None),
        ("tiff-deflate-cut.tif", None),
        ("tiff-deflate-adler-mismatch.tif", None),
        ("tiff-group-4-cut.tif", None),
        ("tiff-group-4-corrupt.tif", None),
        ("tiff-jpeg-not-jpeg.tif", None),
        (DEFLATE_TABLE_THE_INFLATER_REFUSES, None),
    ]
    .into_iter()
    .map(|(name, expected)| {
        let picture = [&jpegs, &bmps, &tiffs]
            .into_iter()
            .find_map(|files| files.get(name))
            .unwrap()
            .clone();
        (name, picture, expected)
    })
    .collect()
}

#[test]
fn a_damaged_picture_gives_the_fingerprint_of_what_decodes_or_none() {
    const REQUIREMENT: &str = "A Damaged Picture Gives The Fingerprint Of What Decodes, Or None";
    let jpegs = jpeg_fixtures();
    let (directory, compiled) = databases("picture-fingerprint-damaged");
    for name in [
        "png-truncated-idat-96x64.png",
        "png-no-iend-96x64.png",
        "gif-truncated-96x64.gif",
    ] {
        let damaged = study_fixture(name);
        assert_eq!(
            detected_in(&directory, &compiled.image, &damaged),
            Vec::<String>::new(),
            "{REQUIREMENT}: {name}"
        );
        let record = native(&compiled.image, &directory, &damaged, &[]);
        assert_eq!(
            not_scanned(&record),
            [picture_finding("damage")],
            "{REQUIREMENT}: {name}: {record}"
        );
    }
    for (name, picture, expected) in damaged_jpegs_bmps_and_tiffs() {
        let found = detected_in(&directory, &compiled.image, &picture);
        let Some(fingerprint) = expected else {
            assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}: {name}");
            let record = native(&compiled.image, &directory, &picture, &[]);
            assert_eq!(
                not_scanned(&record),
                [picture_finding("damage")],
                "{REQUIREMENT}: {name}: {record}"
            );
            continue;
        };
        assert_eq!(found, [signature_for(fingerprint)], "{REQUIREMENT}: {name}");
    }

    let archive = zip_archive(&[
        Member::stored(
            "panics-the-decoder.jpg",
            &jpegs[JPEG_THAT_PANICS_THE_DECODER].clone(),
        ),
        Member::stored("body.txt", BODY),
    ]);
    let input = directory.join("panicking-picture-in-an-archive");
    write_file(&input, &archive).unwrap();
    let scanned = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--matching.every-match=true")
        .arg("--image")
        .arg(&compiled.image)
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(
        scanned.status.code(),
        Some(SCANNED_DETECTED),
        "{REQUIREMENT}: a decoder panic ends the scan normally: {scanned:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&scanned.stderr),
        "",
        "{REQUIREMENT}: a decoder panic Debar catches writes nothing to standard error"
    );
    let record: Value = serde_json::from_slice(&scanned.stdout).unwrap();
    assert_eq!(record["verdict"], "detected", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        [picture_finding("damage")],
        "{REQUIREMENT}: {record}"
    );
    assert_eq!(
        detected_in(&directory, &compiled.image, &archive),
        ["Test.Body.UNOFFICIAL"],
        "{REQUIREMENT}: the member after a picture that panics the decoder"
    );
}

fn tiffs_not_fingerprinted() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let tiffs = tiff_fixtures();
    vec![
        (
            "tiff cut short",
            tiffs["tiff-strip-cut.tif"].clone(),
            "damage",
        ),
        (
            "tiff over 512 MiB",
            tiffs["tiff-bound-rgb8-past-the-reserve.tif"].clone(),
            "unsupported",
        ),
        (
            "tiff of strips longer than the reference holds",
            tiffs["tiff-bound-byte-count-past.tif"].clone(),
            "unsupported",
        ),
        (
            "tiff of a value list longer than the reference reads",
            tiffs["tiff-bound-value-list-past.tif"].clone(),
            "unsupported",
        ),
        (
            "tiff of planes stored apart",
            tiffs["tiff-planar-2-rgb.tif"].clone(),
            "unsupported",
        ),
        (
            "palette tiff",
            tiffs["tiff-palette.tif"].clone(),
            "unsupported",
        ),
        ("ycbcr tiff", tiffs["tiff-ycbcr.tif"].clone(), "unsupported"),
        (
            "tiff of 64-bit floats",
            tiffs["tiff-rgb-float64.tif"].clone(),
            "unsupported",
        ),
        (
            "tiff compressed as group 3",
            tiffs["tiff-compression-group-3.tif"].clone(),
            "unsupported",
        ),
        (
            "tiff compressed as zstd",
            tiffs["tiff-compression-zstd.tif"].clone(),
            "unsupported",
        ),
        (
            "group 4 tiff of strips taller than 65,535 rows",
            tiffs["tiff-group-4-rows-per-strip-65536.tif"].clone(),
            "unsupported",
        ),
        (
            "tiff of a jpeg wider than 16,384 pixels",
            tiffs["tiff-jpeg-headers-only-16385-wide.tif"].clone(),
            "unsupported",
        ),
    ]
}

fn pictures_not_fingerprinted() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let jpegs = jpeg_fixtures();
    let bmps = bmp_fixtures();
    let mut pictures = vec![
        (
            "truncated png",
            study_fixture("png-truncated-idat-96x64.png"),
            "damage",
        ),
        (
            "truncated gif",
            study_fixture("gif-truncated-96x64.gif"),
            "damage",
        ),
        (
            "png over 512 MiB",
            png_beyond_the_reference_bound(),
            "unsupported",
        ),
        (
            "jpeg without a frame",
            jpegs["jpeg-no-frame.jpg"].clone(),
            "damage",
        ),
        (
            "12-bit jpeg",
            jpegs["jpeg-12bit-96x64.jpg"].clone(),
            "unsupported",
        ),
        (
            "arithmetic-coded jpeg",
            jpegs["jpeg-arithmetic-96x64.jpg"].clone(),
            "unsupported",
        ),
        (
            "lossless jpeg",
            jpegs["jpeg-lossless-96x64.jpg"].clone(),
            "unsupported",
        ),
        (
            "bmp cut short",
            bmps["bmp-rgb24-cut-in-half-96x64.bmp"].clone(),
            "damage",
        ),
        (
            "bmp wider than 65,535 pixels",
            bmps["bmp-width-past-65535.bmp"].clone(),
            "unsupported",
        ),
        (
            "bmp taller than 65,535 pixels stored bottom row first",
            bmps["bmp-bottom-up-taller-than-65535.bmp"].clone(),
            "unsupported",
        ),
        (
            "bmp compressed as jpeg",
            bmps["bmp-jpeg-compressed.bmp"].clone(),
            "unsupported",
        ),
        (
            "bmp compressed as png",
            bmps["bmp-png-compressed.bmp"].clone(),
            "unsupported",
        ),
        ("cmyk bmp", bmps["bmp-cmyk.bmp"].clone(), "unsupported"),
        (
            "bmp with a header the reference does not read",
            bmps["bmp-header-64-bytes.bmp"].clone(),
            "unsupported",
        ),
    ];
    pictures.extend(tiffs_not_fingerprinted());
    pictures
}

#[test]
fn a_picture_debar_does_not_fingerprint_leaves_its_file_not_wholly_scanned() {
    const REQUIREMENT: &str =
        "A Picture Debar Does Not Fingerprint Leaves Its File Not Wholly Scanned";
    let (directory, compiled) = databases("picture-fingerprint-incomplete");
    for (name, file, cause) in pictures_not_fingerprinted() {
        let record = native(&compiled.image, &directory, &file, &[]);
        assert_eq!(
            record["verdict"], "incomplete",
            "{REQUIREMENT}: {name}: {record}"
        );
        assert_eq!(
            not_scanned(&record),
            [picture_finding(cause)],
            "{REQUIREMENT}: {name}: {record}"
        );
    }
    for (name, picture, cause) in [
        (
            "pictures over 512 MiB",
            png_beyond_the_reference_bound(),
            "unsupported",
        ),
        (
            "damaged pictures declared just under 512 MiB",
            damaged_png_just_under_the_reference_bound(),
            "damage",
        ),
    ] {
        let archive = zip_archive(&[
            Member::stored("first.png", &picture),
            Member::stored("second.png", &picture),
            Member::stored("third.png", &picture),
            Member::stored("body.txt", BODY),
        ]);
        assert_eq!(
            detected_in(&directory, &compiled.image, &archive),
            ["Test.Body.UNOFFICIAL"],
            "{REQUIREMENT}: {name} beside a detected member"
        );
        let record = native(
            &compiled.image,
            &directory,
            &archive,
            &["--matching.every-match=true"],
        );
        assert_eq!(
            record["verdict"], "detected",
            "{REQUIREMENT}: {name}: {record}"
        );
        assert_eq!(
            not_scanned(&record),
            [picture_finding(cause)],
            "{REQUIREMENT}: {name}: {record}"
        );
    }
    a_jpeg_charged_past_the_scan_time_names_it(&directory, &compiled.image, REQUIREMENT);
}

fn a_jpeg_charged_past_the_scan_time_names_it(directory: &Path, image: &Path, requirement: &str) {
    let picture = jpeg_of_restarted_scans(1_000, 1);
    let within = native(image, directory, &picture, &[]);
    assert_eq!(
        not_scanned(&within),
        Vec::<Value>::new(),
        "{requirement}: {within}"
    );
    let cut = native(image, directory, &picture, &["--limits.scan-work=100ms"]);
    assert_eq!(cut["verdict"], "incomplete", "{requirement}: {cut}");
    assert!(
        not_scanned(&cut).iter().any(|finding| {
            finding["limit"] == "scan-work" && finding["setting"] == "limits.scan-work"
        }),
        "{requirement}: a JPEG charged past the scan time names it: {cut}"
    );
}

#[test]
fn a_picture_is_decoded_only_when_a_loaded_signature_tests_its_fingerprint() {
    const REQUIREMENT: &str =
        "A Picture Is Decoded Only When A Loaded Signature Tests Its Fingerprint";
    let (directory, compiled) = databases_with("picture-fingerprint-unloaded", None);
    let record = native(
        &compiled.image,
        &directory,
        &study_fixture("png-truncated-idat-96x64.png"),
        &[],
    );
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        Vec::<Value>::new(),
        "{REQUIREMENT}: {record}"
    );
}

fn pngs_of_large_metadata() -> [(&'static str, Vec<u8>); 2] {
    let rows: Rows = (0..64_u32)
        .map(|y| (0..96_u32).map(|x| vec![(x + y) % 256]).collect())
        .collect();
    let after = |chunks: &[u8]| png(96, 64, 0, 8, &rows, false, chunks);
    let plain = after(&[]);
    let mut header = plain[16..29].to_vec();
    header.resize(METADATA_BYTES, 0);
    [
        (
            "metadata.png",
            after(&chunk(b"eXIf", &vec![0; METADATA_BYTES])),
        ),
        (
            "header.png",
            [&plain[..8], &chunk(b"IHDR", &header), &plain[33..]].concat(),
        ),
    ]
}

#[test]
fn a_picture_larger_than_memory_picture_allows_is_not_decoded_and_the_setting_is_named() {
    const REQUIREMENT: &str = "A Picture Larger Than memory.picture-or-script Allows Is Not Decoded, And The Setting Is Named";
    let (directory, compiled) = databases("picture-fingerprint-memory");
    let record = native(
        &compiled.image,
        &directory,
        &study_fixture(STUDY_PNG),
        &["--memory.picture-or-script=1KiB"],
    );
    assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        [json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})],
        "{REQUIREMENT}: {record}"
    );
    for (name, picture) in pngs_of_large_metadata() {
        let record = native(
            &compiled.image,
            &directory,
            &picture,
            &["--memory.picture-or-script=64MiB"],
        );
        assert_eq!(
            not_scanned(&record),
            [
                json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})
            ],
            "{REQUIREMENT}: {name}: {record}"
        );
    }
}

fn tiff_of_a_tile_padded_to(columns: u32, samples: u16) -> Vec<u8> {
    rgb_float(1, 1, samples)
        .predicted(FLOAT_PREDICTOR)
        .tiled(columns, 1)
        .with_chunk_data(vec![vec![0; 16]])
        .encoded()
}

#[test]
fn a_picture_the_system_refuses_memory_for_ends_its_own_scan_not_the_run() {
    const REQUIREMENT: &str =
        "A Picture The System Refuses Memory For Ends Its Own Scan, Not The Run";
    let (directory, compiled) = databases("picture-memory-refused");
    let run_of_files = directory.join("run");
    std::fs::create_dir(&run_of_files).unwrap();
    for (samples, columns) in [
        (3, 400_000_000),
        (3, 1_000_000_000),
        (3, u32::MAX),
        (4, 400_000_000),
        (4, u32::MAX),
    ] {
        write_file(
            &run_of_files.join(format!("{samples}-{columns}.tif")),
            &tiff_of_a_tile_padded_to(columns, samples),
        )
        .unwrap();
    }
    for place in 0..PICTURES_NEEDING_MOST_OF_IT {
        write_file(
            &run_of_files.join(format!("fits-{place}.tif")),
            &tiff_of_a_tile_padded_to(250_000_000, 3),
        )
        .unwrap();
    }
    for text in ["text-first", "text-last"] {
        write_file(&run_of_files.join(text), BODY).unwrap();
    }
    for settings in [&[][..], &["--limits.scan-work=unbounded"]] {
        let output = Command::new("sh")
            .env_clear()
            .arg("-c")
            .arg(format!(
                r#"ulimit -v {ADDRESS_SPACE_KIBIBYTES} && exec "$0" "$@""#
            ))
            .arg(&release_binaries().unwrap().debar)
            .args([
                "scan",
                "--threads.scans=4",
                "--memory.picture-or-script=unbounded",
            ])
            .args(settings)
            .arg("--image")
            .arg(&compiled.image)
            .arg(&run_of_files)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(SCANNED_DETECTED),
            "{REQUIREMENT}: {settings:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let records: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            records.len(),
            7 + PICTURES_NEEDING_MOST_OF_IT,
            "{REQUIREMENT}: {settings:?}: {records:?}"
        );
        for record in records {
            let path = record["path"].as_str().unwrap();
            if path.contains("/text-") {
                assert_eq!(record["verdict"], "detected", "{REQUIREMENT}: {record}");
                continue;
            }
            assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
            let expected = if path.contains("/fits-") {
                picture_finding("damage")
            } else {
                json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})
            };
            assert_eq!(
                not_scanned(&record),
                [expected],
                "{REQUIREMENT}: {settings:?}: {record}"
            );
        }
    }
}

#[test]
fn a_png_the_system_refuses_memory_for_its_metadata_ends_its_own_scan_not_the_run() {
    const REQUIREMENT: &str =
        "A Picture The System Refuses Memory For Ends Its Own Scan, Not The Run";
    let (directory, compiled) = databases("picture-metadata-refused");
    let run_of_files = directory.join("run");
    std::fs::create_dir(&run_of_files).unwrap();
    for (name, picture) in pngs_of_large_metadata() {
        write_file(&run_of_files.join(name), &picture).unwrap();
    }
    write_file(&run_of_files.join("text"), BODY).unwrap();
    let output = Command::new("sh")
        .env_clear()
        .arg("-c")
        .arg(format!(
            r#"ulimit -v {ADDRESS_SPACE_FOR_LESS_THAN_THE_METADATA_KIBIBYTES} && exec "$0" "$@""#
        ))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--threads.scans=1"])
        .args(["--memory.picture-or-script=unbounded", "--image"])
        .arg(&compiled.image)
        .arg(&run_of_files)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(SCANNED_DETECTED),
        "{REQUIREMENT}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut records: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    records.sort_by_key(|record| record["path"].to_string());
    let [pictures @ .., text] = records.as_slice() else {
        panic!("{REQUIREMENT}: {records:?}");
    };
    assert_eq!(pictures.len(), 2, "{REQUIREMENT}: {pictures:?}");
    assert_eq!(text["verdict"], "detected", "{REQUIREMENT}: {text}");
    for picture in pictures {
        assert_eq!(picture["verdict"], "incomplete", "{REQUIREMENT}: {picture}");
        assert_eq!(
            not_scanned(picture),
            [
                json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})
            ],
            "{REQUIREMENT}: {picture}"
        );
    }
}

#[test]
fn a_streamed_picture_holds_memory_for_its_width_not_its_height() {
    const REQUIREMENT: &str = "A Streamed Picture Holds Memory For Its Width, Not Its Height";
    let (directory, compiled) = databases("picture-fingerprint-streamed");
    let streamed = native(
        &compiled.image,
        &directory,
        &tall_grey_png(false),
        &["--memory.picture-or-script=1MiB"],
    );
    assert_eq!(streamed["verdict"], "clean", "{REQUIREMENT}: {streamed}");
    assert_eq!(
        not_scanned(&streamed),
        Vec::<Value>::new(),
        "{REQUIREMENT}: 256 x 20000 pixels within 1 MiB: {streamed}"
    );
    let held = native(
        &compiled.image,
        &directory,
        &tall_grey_png(true),
        &["--memory.picture-or-script=1MiB"],
    );
    assert_eq!(
        not_scanned(&held),
        [json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})],
        "{REQUIREMENT}: interlaced: {held}"
    );
    let streamed = native(
        &compiled.image,
        &directory,
        &tall_bmp(false),
        &["--memory.picture-or-script=256KiB"],
    );
    assert_eq!(
        not_scanned(&streamed),
        Vec::<Value>::new(),
        "{REQUIREMENT}: a 64 x 20000 BMP within 256 KiB: {streamed}"
    );
    let held = native(
        &compiled.image,
        &directory,
        &tall_bmp(true),
        &["--memory.picture-or-script=256KiB"],
    );
    assert_eq!(
        not_scanned(&held),
        [json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})],
        "{REQUIREMENT}: coded in runs: {held}"
    );
    let streamed = native(
        &compiled.image,
        &directory,
        &tall_tiff(false),
        &["--memory.picture-or-script=1MiB"],
    );
    assert_eq!(
        not_scanned(&streamed),
        Vec::<Value>::new(),
        "{REQUIREMENT}: a 256 x 20000 TIFF of many strips within 1 MiB: {streamed}"
    );
    let held = native(
        &compiled.image,
        &directory,
        &tall_tiff(true),
        &["--memory.picture-or-script=1MiB"],
    );
    assert_eq!(
        not_scanned(&held),
        [json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})],
        "{REQUIREMENT}: in one strip: {held}"
    );
}

#[test]
fn a_baseline_jpeg_of_one_scan_holds_memory_for_a_row_of_its_blocks_not_its_picture() {
    const REQUIREMENT: &str =
        "A Baseline JPEG Of One Scan Holds Memory For A Row Of Its Blocks, Not Its Picture";
    const MEMORY: &str = "--memory.picture-or-script=12MiB";
    const MEMORY_BYTES: usize = 12 << 20;
    let grey = jpegs::grey(4096, 4096);
    let colour = jpegs::colour(2560, 2048, (2, 2));
    let four_components = jpegs::four_components(2560, 2048, Some(2));
    const { assert!(4096 * 4096 > MEMORY_BYTES) };
    const { assert!(2560 * 2048 * 3 > MEMORY_BYTES) };
    let (directory, compiled) = databases("picture-fingerprint-jpeg-scans");
    for (name, one_scan, held) in [
        (
            "grey, progressive",
            grey.encoded(),
            grey.clone().progressive(0).encoded(),
        ),
        (
            "colour, a scan for each component",
            colour.encoded(),
            colour.clone().scan_per_component().encoded(),
        ),
        (
            "four components, progressive",
            four_components.encoded(),
            four_components.clone().progressive(0).encoded(),
        ),
        (
            "grey at the reference's bound, progressive",
            jpegs::grey(23_000, 23_000).headers_only(),
            jpegs::grey(23_000, 23_000).progressive(0).headers_only(),
        ),
        (
            "colour at the reference's bound, a scan for each component",
            jpegs::colour(13_000, 13_000, (2, 2)).headers_only(),
            jpegs::colour(13_000, 13_000, (2, 2))
                .scan_per_component()
                .headers_only(),
        ),
    ] {
        let fingerprinted = native(&compiled.image, &directory, &one_scan, &[MEMORY]);
        assert_eq!(
            not_scanned(&fingerprinted),
            Vec::<Value>::new(),
            "{REQUIREMENT}: {name}: one scan: {fingerprinted}"
        );
        let refused = native(&compiled.image, &directory, &held, &[MEMORY]);
        assert_eq!(
            not_scanned(&refused),
            [
                json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture-or-script"})
            ],
            "{REQUIREMENT}: {name}: {refused}"
        );
    }
}

#[test]
fn matching_picture_hashes_off_decodes_no_picture_and_names_the_pictures_left() {
    const REQUIREMENT: &str =
        "matching.picture-hashes Off Decodes No Picture And Names The Pictures Left";
    let (directory, compiled) = databases("picture-fingerprint-off");
    let inner = zip_archive(&[Member::stored("inner.gif", &study_fixture(STUDY_GIF))]);
    let switched_off = json!({
        "kind": "not-scanned",
        "what": "fact",
        "fact": "picture-fingerprint",
        "cause": "setting",
        "setting": "matching.picture-hashes"
    });
    for (name, file) in [
        ("a png", study_fixture(STUDY_PNG)),
        (
            "a gif at depth 2",
            zip_archive(&[Member::stored("inner.zip", &inner)]),
        ),
        (
            "a png at depth 1 and a gif at depth 2",
            zip_archive(&[
                Member::stored("outer.png", &study_fixture(STUDY_PNG)),
                Member::stored("inner.zip", &inner),
            ]),
        ),
    ] {
        let record = native(
            &compiled.image,
            &directory,
            &file,
            &["--matching.picture-hashes=false"],
        );
        assert_eq!(
            record["verdict"], "incomplete",
            "{REQUIREMENT}: {name}: {record}"
        );
        assert_eq!(
            not_scanned(&record),
            std::slice::from_ref(&switched_off),
            "{REQUIREMENT}: {name}: {record}"
        );
    }
}

fn units_to_measure_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    assert_eq!(measured["cut_by_the_scan_time_limit"], 0, "{measured}");
    measured["work_units"].as_u64().unwrap()
}

fn tiff_cost_cases() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "tiff declaring a large picture",
            tiffs::tiff_declaring_a_large_picture(),
        ),
        (
            "tiff of a progressive jpeg strip making up symbols of the longest code",
            tiffs::tiff_of_a_progressive_jpeg_strip_making_up_symbols(98),
        ),
        (
            "tiff of one-row strips",
            tiffs::tiff_of_one_row_strips(100_000, tiffs::NONE),
        ),
        (
            "tiff of one-row lzw strips",
            tiffs::tiff_of_one_row_strips(100_000, tiffs::LZW),
        ),
        (
            "tiff of one-row deflate strips",
            tiffs::tiff_of_one_row_strips(20_000, tiffs::DEFLATE),
        ),
        (
            "tiff of strips sharing one deflate stream",
            tiffs::tiff_of_strips_sharing_one_deflate_stream(2_000),
        ),
        (
            "tiff of deflate strips ahead of their rows",
            tiffs::tiff_of_deflate_strips_ahead_of_their_rows(2_000),
        ),
        (
            "tiff of jpeg strips sharing one jpeg",
            tiffs::tiff_of_jpeg_strips_sharing_one_jpeg(4, 2_048),
        ),
        (
            "tiff of one-row jpeg strips",
            tiffs::tiff_of_one_row_jpeg_strips(20_000),
        ),
        (
            "tiff of one jpeg strip",
            tiffs::tiff_of_one_jpeg_strip(1_024),
        ),
        (
            "tiff after lzw clear codes",
            tiffs::tiff_after_lzw_clear_codes(1_000_000),
        ),
        (
            "tiff after packbits no-ops",
            tiffs::tiff_after_packbits_no_ops(1_000_000),
        ),
        (
            "tiff of a long value list",
            tiffs::tiff_of_a_long_value_list(1_000_000),
        ),
        (
            "tiff of many directory entries",
            tiffs::tiff_of_many_directory_entries(65_000),
        ),
        ("tiff rgb8", tiffs::rgb8(96, 64).encoded()),
        (
            "tiff of a jpeg strip declaring a second, larger frame",
            tiffs::tiff_of_a_jpeg_strip_declaring_a_second_frame(16_385, 2_048),
        ),
    ]
}

fn cost_cases() -> Vec<(&'static str, Vec<u8>)> {
    let jpegs = jpeg_fixtures();
    let bmps = bmp_fixtures();
    let mut cases = vec![
        ("study png", study_fixture(STUDY_PNG)),
        ("study gif", study_fixture(STUDY_GIF)),
        (
            "gif of clear codes in one-byte sub-blocks",
            gif_of_clear_codes_in_one_byte_sub_blocks(1_000_000),
        ),
        (
            "gif with a comment of one-byte sub-blocks",
            gif_after_comment_sub_blocks(300_000),
        ),
        ("png after empty chunks", png_after_empty_chunks(100_000)),
        ("png after text chunks", png_after_text_chunks(100_000)),
        ("study jpeg", jpegs[STUDY_JPEG].clone()),
        (
            "jpeg declaring a large picture",
            jpeg_declaring_a_large_picture(),
        ),
        (
            "jpeg of 100 progressive scans",
            jpeg_of_progressive_scans(100),
        ),
        ("jpeg of many empty scans", jpeg_of_empty_scans(100_000)),
        (
            "jpeg of many scans each restarted",
            jpeg_of_restarted_scans(1_000, 1),
        ),
        (
            "jpeg of scans each restarted many times",
            jpeg_of_restarted_scans(4, 100),
        ),
        (
            "jpeg restarting after every block",
            jpeg_restarting_after_every_block(),
        ),
        (
            "jpeg of restarted scans behind a progressive mark the decoder skips",
            with_a_progressive_mark_only_the_header_walk_reads(&jpeg_of_restarted_scans(1_000, 1)),
        ),
        (
            "jpeg of progressive scans without coded bytes",
            jpeg_of_scans_of_symbols(98, ScanSymbols::InFirstScans),
        ),
        (
            "jpeg of refining scans without coded bytes",
            jpeg_of_scans_of_symbols(98, ScanSymbols::InRefiningScans),
        ),
        (
            "jpeg of progressive scans without coded bytes, left to the whole-picture decoder",
            jpeg_of_scans_of_symbols(98, ScanSymbols::InScansOfTheWholePictureDecoder),
        ),
        (
            "jpeg of progressive scans making up symbols of the longest code",
            jpeg_of_scans_of_symbols(98, ScanSymbols::OfTheLongestCodeInFirstScans),
        ),
        (
            "jpeg of progressive scans making up symbols of the longest code, left to the whole-picture decoder",
            jpeg_of_scans_of_symbols(
                98,
                ScanSymbols::OfTheLongestCodeInScansOfTheWholePictureDecoder,
            ),
        ),
        (
            "jpeg of progressive scans full of two-bit values",
            jpeg_of_scans_of_symbols(20, ScanSymbols::EveryOneWritten),
        ),
        (
            "jpeg of progressive scans full of two-bit values, left to the whole-picture decoder",
            jpeg_of_scans_of_symbols(20, ScanSymbols::EveryOneWrittenForTheWholePictureDecoder),
        ),
        (
            "jpeg of refining scans skipping zeros, left to the whole-picture decoder",
            jpeg_of_refining_scans_skipping_zeros_for_the_whole_picture_decoder(98),
        ),
        (
            "jpeg of progressive scans restarting after every three blocks",
            jpeg_of_scans_of_symbols(12, ScanSymbols::AroundRestarts),
        ),
        ("study bmp", bmps[STUDY_BMP].clone()),
        (
            "bmp stored bottom row first",
            bmps["bmp-rgb24-1000x700.bmp"].clone(),
        ),
        (
            "bmp declaring a large picture",
            bmp_declaring_a_large_picture(),
        ),
        ("bmp of many deltas", bmp_of_many_deltas(200_000)),
        ("bmp of many literals", bmp_of_many_literals(60_000)),
        (
            "bmp of runs past a full row",
            bmp_of_runs_past_a_full_row(200_000),
        ),
    ];
    cases.extend(tiff_cost_cases());
    cases
}

fn jpegs_of_many_segments() -> Vec<(String, Vec<u8>)> {
    const LENGTH: usize = 60_000;
    let whole = colour(16, 16, (1, 1)).encoded();
    let progressive = grey(16, 16).progressive(0).encoded();
    let of_every_kind = segments_of_every_kind();
    let mut cases = Vec::new();
    for (kind, segment) in &of_every_kind {
        let segments = repeated_to(segment, LENGTH);
        cases.extend([
            (
                format!("jpeg: {kind}"),
                with_segments(&whole, &segments, &SegmentsPlace::BeforeTheFrame),
            ),
            (
                format!("progressive jpeg: {kind}"),
                with_segments(&progressive, &segments, &SegmentsPlace::BeforeTheFrame),
            ),
            (
                format!("progressive jpeg, between scans: {kind}"),
                with_segments(&progressive, &segments, &SegmentsPlace::BeforeTheSecondScan),
            ),
            (
                format!("tiff of a jpeg strip: {kind}"),
                tiffs::tiff_of_a_jpeg_strip_with_segments(&segments),
            ),
        ]);
    }
    let (_, dearest) = &of_every_kind[0];
    cases.extend([2, 4].map(|times| {
        (
            format!("progressive jpeg of {times} times as many huffman tables"),
            with_segments(
                &progressive,
                &repeated_to(dearest, LENGTH * times),
                &SegmentsPlace::BeforeTheFrame,
            ),
        )
    }));
    cases
}

fn overspent(test: &str, cases: Vec<(String, Vec<u8>)>) -> Vec<String> {
    let (directory, fingerprinting) = databases(test);
    let (_scratch, not_fingerprinting) = databases_with(&format!("{test}-unloaded"), None);
    let mut overspent = Vec::new();
    for (name, file) in cases {
        let input = directory.join("cost-input");
        write_file(&input, &file).unwrap();
        let instructions = |image: &Path| {
            instructions_to_measure_scan(image, std::slice::from_ref(&input), &directory).unwrap()
        };
        let spent = instructions(&fingerprinting.image)
            .saturating_sub(instructions(&not_fingerprinting.image));
        let charged = units_to_measure_scan(&fingerprinting.image, &input)
            .saturating_sub(units_to_measure_scan(&not_fingerprinting.image, &input));
        if spent > most_instructions_for(charged) {
            overspent.push(format!(
                "{name}: {spent} instructions spent, {charged} units charged ({} bytes)",
                file.len()
            ));
        }
    }
    overspent
}

#[test]
fn decoding_a_picture_never_costs_more_than_twice_what_it_is_charged() {
    const REQUIREMENT: &str = "Decoding A Picture Never Costs More Than Twice What It Is Charged";
    let cases = cost_cases()
        .into_iter()
        .map(|(name, file)| (name.to_owned(), file))
        .collect();
    let overspent = overspent("picture-fingerprint-cost", cases);
    assert_eq!(overspent, Vec::<String>::new(), "{REQUIREMENT}");
}

#[test]
fn reading_the_segments_of_a_jpeg_never_costs_more_than_twice_what_it_is_charged() {
    const REQUIREMENT: &str = "Decoding A Picture Never Costs More Than Twice What It Is Charged";
    let overspent = overspent("jpeg-segments-cost", jpegs_of_many_segments());
    assert_eq!(overspent, Vec::<String>::new(), "{REQUIREMENT}");
}
