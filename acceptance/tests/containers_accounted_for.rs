#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "samples/mod.rs"]
#[allow(dead_code)]
mod samples;

use std::path::{Path, PathBuf};

use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use samples::apple_disk_image::planted_disk_image;
use samples::arj::planted_arj_archive;
use samples::autoit::{Version, planted_autoit_script};
use samples::hangul::planted_hangul_document;
use samples::hangul3_documents::planted_hangul_3_document;
use samples::lha::{planted_lha_archives, planted_lha_archives_behind_an_end_mark};
use samples::ole2::planted_ole2_document;
use samples::rar::{PackedBy, planted_rar_archive, planted_rar14_archive};
use samples::seven_zip::planted_7z_archive;
use samples::szdd::{NO_LETTER, planted_szdd_file};
use samples::tnef::planted_tnef_file;
use samples::zip::planted_zip_archive;
use samples::{Marks, Planted};

const MARKERS: Marks = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
0:2:2d6c68:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
1:EOF-512:6b6f6c79:DMG:CL_TYPE_ANY:CL_TYPE_DMG
0:0:789f3e22:TNEF:CL_TYPE_ANY:CL_TYPE_TNEF
0:0:48575020446f63756d656e742046696c652056332e3030201a0102030405:HWP3:CL_TYPE_ANY:CL_TYPE_HWP3
0:0:60ea:ARJ:CL_TYPE_ANY:CL_TYPE_ARJ
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";
fn scanner(directory: &Path) -> (Image, Scanner) {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let signatures: String = MARKERS
        .iter()
        .enumerate()
        .map(|(index, marker)| format!("Test.Marker{index}:0:*:{}\n", lowercase_hex(marker)))
        .collect::<Vec<String>>()
        .concat();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    let compiled = compile(&databases, directory, "markers").unwrap();
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
        ],
    })
    .unwrap();
    let image = Image::open(&compiled.image, &settings).unwrap();
    let scanner = Scanner::new(&image, settings).unwrap();
    (image, scanner)
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    EveryMarker,
    SomethingNamed,
    Silent,
}

fn seen(scanner: &Scanner, file: &[u8], markers: usize) -> Seen {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("planted"));
    if result.detections().len() == markers {
        return Seen::EveryMarker;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } if not_scanned.is_empty() => Seen::Silent,
        FileResult::Scanned { .. } | FileResult::Failed { .. } => Seen::SomethingNamed,
        FileResult::Skipped { .. } => Seen::Silent,
    }
}

fn silent_losses(scanner: &Scanner, planted: &Planted) -> Vec<(&'static str, usize, u8)> {
    assert_eq!(
        seen(scanner, &planted.file, planted.markers),
        Seen::EveryMarker,
        "{}: untouched",
        planted.name
    );
    let mut silent = Vec::new();
    let mut judge = |how: &'static str, at: usize, byte: u8, damaged: &[u8]| {
        if seen(scanner, damaged, planted.markers) == Seen::Silent {
            silent.push((how, at, byte));
        }
    };
    let mut file = planted.file.clone();
    let a_few_values = planted
        .structure
        .iter()
        .cloned()
        .flatten()
        .map(|at| (at, vec![file[at] ^ 0x01, file[at] ^ 0x80, 0x00, 0xff]));
    let every_value = planted
        .fields_at_every_value
        .iter()
        .cloned()
        .flatten()
        .map(|at| (at, (0..=0xff).collect()));
    let changes: Vec<(usize, Vec<u8>)> = a_few_values.chain(every_value).collect();
    for (at, values) in changes {
        let whole = file[at];
        for changed in values {
            if changed == whole {
                continue;
            }
            file[at] = changed;
            judge("changed", at, changed, &file);
            let mut resealed = file.clone();
            (planted.resealed)(&mut resealed);
            if resealed != file {
                judge("changed and resealed", at, changed, &resealed);
            }
        }
        file[at] = whole;
    }
    for at in planted.where_bytes_come_and_go.iter().cloned().flatten() {
        let (before, from_here) = planted.file.split_at(at);
        for more in [b'x', 0xff] {
            judge("inserted", at, more, &[before, &[more], from_here].concat());
        }
        judge("deleted", at, 0, &[before, &from_here[1..]].concat());
        if let [one, two, behind @ ..] = from_here {
            judge(
                "changed with the next",
                at,
                0,
                &[before, &[one ^ 0x50, two ^ 0x50], behind].concat(),
            );
        }
    }
    silent
}

fn never_lose_a_part_silently(of: &str, every: &[Planted]) {
    let directory = scratch_directory(&format!("{of}-accounted-for")).unwrap();
    let (_image, scanner) = scanner(&directory);
    for planted in every {
        let silent = silent_losses(&scanner, planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![
        planted_ole2_document(&MARKERS),
        planted_7z_archive(&MARKERS),
        planted_arj_archive(&MARKERS),
        planted_tnef_file(&MARKERS),
        planted_szdd_file(&MARKERS, "szdd", NO_LETTER),
        planted_szdd_file(&MARKERS, "szdd-keeping-a-letter", b'l'),
        planted_autoit_script(&MARKERS, Version::Ea05),
        planted_autoit_script(&MARKERS, Version::Ea06),
    ];
    for level in [0, 1, 2, 3] {
        every.push(planted_lha_archives(&MARKERS, level, &[4]));
        every.push(planted_lha_archives(&MARKERS, level, &[1, 3]));
    }
    every.extend(planted_lha_archives_behind_an_end_mark(&MARKERS));
    never_lose_a_part_silently("containers", &every);
}

#[test]
fn a_rar_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![planted_rar14_archive(&MARKERS)];
    every.extend(PackedBy::ALL.map(|packed_by| planted_rar_archive(&MARKERS, packed_by)));
    never_lose_a_part_silently("rar", &every);
}

#[test]
fn a_zip_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently(
        "zip",
        &[
            planted_zip_archive(&MARKERS, b""),
            planted_zip_archive(
                &MARKERS,
                b"\x01\x02 bytes of a file that holds an archive \xff\x00",
            ),
        ],
    );
}

#[test]
fn a_disk_image_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("disk-images", &[planted_disk_image(&MARKERS)]);
}

#[test]
fn a_hangul_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("hangul", &[planted_hangul_document(&MARKERS)]);
}

#[test]
fn a_hangul_3_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("hangul-3", &[planted_hangul_3_document(&MARKERS)]);
}
