#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/binhex.rs"]
#[allow(dead_code)]
mod binhex;
#[path = "../../../acceptance/src/binhex_hostile.rs"]
mod binhex_hostile;
#[path = "../../../acceptance/src/install_shield.rs"]
#[allow(dead_code)]
mod install_shield;
#[path = "../../../acceptance/src/install_shield_cabinets.rs"]
#[allow(dead_code)]
mod install_shield_cabinets;
#[path = "../../../acceptance/src/install_shield_hostile.rs"]
mod install_shield_hostile;
#[path = "../../../acceptance/src/symbian.rs"]
#[allow(dead_code)]
mod symbian;
#[path = "../../../acceptance/src/symbian_hostile.rs"]
mod symbian_hostile;
#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;
#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;

use binhex::BinHexFile;
use debar_formats::{
    BINHEX_FILES, ContentBeingScanned, INSTALL_SHIELD_PACKAGES, INSTALL_SHIELD_PROGRAMS, Limit,
    SYMBIAN_PACKAGES,
};
use debar_image::ObjectKind;
use install_shield_cabinets::{CabinetFile, CabinetSet, Edition, Packed};
use symbian::{OldRecord, OldSymbianPackage, Packing};
use walked_between_parts::{Module, PartSeen, measured_alone, walked_with_its_accounts_within};

const CONTENTS: [ContentBeingScanned; 2] =
    [ContentBeingScanned::Required, ContentBeingScanned::Extra];
const FILES_OF_A_HOSTILE_FILE: usize = 1 << 11;
const HELD_BY_ONE_READER: usize = 8192;
const NO_ROOM: Limit = Limit::RegeneratedReadingMemory;
const KEPT_FOR_A_CABINET: u64 = 160;
const BINHEX: Module = (&BINHEX_FILES, ObjectKind::BinHex, None);
const SYMBIAN: Module = (&SYMBIAN_PACKAGES, ObjectKind::SymbianInstaller, None);
const PACKAGES: Module = (&INSTALL_SHIELD_PACKAGES, ObjectKind::InstallShieldMsi, None);
const PROGRAMS: Module = (
    &INSTALL_SHIELD_PROGRAMS,
    ObjectKind::WindowsExecutable,
    None,
);
const CABINETS: Module = (
    &INSTALL_SHIELD_PACKAGES,
    ObjectKind::InstallShieldCabinet,
    None,
);

fn install_shield(file: &[u8]) -> Module {
    if file.starts_with(b"MZ") {
        PROGRAMS
    } else if file.starts_with(b"ISc(") {
        CABINETS
    } else {
        PACKAGES
    }
}

fn a_symbian_package_of_a_file_in_languages(languages: u16) -> Vec<u8> {
    let contents = (0..languages)
        .map(|language| [b"file in a language".as_slice(), &language.to_le_bytes()].concat())
        .collect();
    OldSymbianPackage {
        packing: Packing::Stored,
        languages,
        records: vec![OldRecord::FileForEachLanguage { contents }],
        ..OldSymbianPackage::holding(&[])
    }
    .bytes()
}

fn a_cabinet_with_a_gap_after_each_file(files: usize) -> Vec<u8> {
    let files: Vec<CabinetFile> = (0..files)
        .map(|place| {
            let mut file = CabinetFile::holding(
                &format!("{place}.exe"),
                format!("file {place} and what lies behind it, {}", place * 7).as_bytes(),
                Packed::NotAtAll,
            );
            file.expanded = 6;
            file
        })
        .collect();
    CabinetSet::in_one_cabinet(Edition::FilesInRecords, &files)
}

fn hold_nothing_uncharged(files: impl IntoIterator<Item = (Module, &'static str, Vec<u8>)>) {
    for (module, shape, file) in files {
        for content in CONTENTS {
            walked_with_its_accounts_within(module, file.clone(), None, content)
                .holds_uncharged_at_most(
                    HELD_BY_ONE_READER,
                    &format!("{shape}, {:?}, {content:?}", module.1),
                );
        }
    }
}

#[test]
fn a_binhex_file_keeps_nothing_uncharged_between_two_forks() {
    let _alone = measured_alone();
    hold_nothing_uncharged(
        binhex_hostile::hostile_files(FILES_OF_A_HOSTILE_FILE)
            .into_iter()
            .map(|file| (BINHEX, file.shape, file.bytes)),
    );
}

#[test]
fn a_binhex_file_whose_block_finds_no_room_names_it_and_is_read_by_the_format_alone() {
    let _alone = measured_alone();
    let file = BinHexFile::holding(b"a data fork of a file", b"and its resource fork").bytes();
    let read = |most, content| walked_with_its_accounts_within(BINHEX, file.clone(), most, content);

    let whole = read(None, ContentBeingScanned::Required);
    assert!(whole.holds(b"a data fork of a file"));
    assert!(whole.limits.is_empty(), "{:?}", whole.limits);

    let refused = read(Some(1024), ContentBeingScanned::Required);
    assert!(refused.limits.contains(&NO_ROOM), "{:?}", refused.limits);
    assert_eq!(refused.parts, [PartSeen::of(&file)]);
    let by_the_format = read(Some(0), ContentBeingScanned::Extra);
    assert!(by_the_format.holds(b"a data fork of a file"));
    assert!(by_the_format.holds(b"and its resource fork"));
}

#[test]
fn a_symbian_package_keeps_nothing_uncharged_between_two_files() {
    let _alone = measured_alone();
    let in_many_languages = a_symbian_package_of_a_file_in_languages(40_000);
    hold_nothing_uncharged(
        symbian_hostile::hostile_files(FILES_OF_A_HOSTILE_FILE)
            .into_iter()
            .map(|file| (SYMBIAN, file.shape, file.bytes))
            .chain([(SYMBIAN, "a file in many languages", in_many_languages)]),
    );
}

#[test]
fn installshield_files_keep_nothing_uncharged_between_two_parts() {
    let _alone = measured_alone();
    let with_gaps = a_cabinet_with_a_gap_after_each_file(10_000);
    hold_nothing_uncharged(
        install_shield_hostile::hostile_files(FILES_OF_A_HOSTILE_FILE)
            .into_iter()
            .map(|file| (install_shield(&file.bytes), file.shape, file.bytes))
            .chain([(CABINETS, "a cabinet with many gaps", with_gaps)]),
    );
}

#[test]
fn every_gap_of_a_cabinet_is_handed_on_where_only_a_few_find_room_to_be_listed() {
    let _alone = measured_alone();
    let file = a_cabinet_with_a_gap_after_each_file(500);
    let within = |most| {
        walked_with_its_accounts_within(CABINETS, file.clone(), most, ContentBeingScanned::Extra)
    };
    let whole = within(None);
    assert!(whole.parts.len() > 1000);
    for most in [KEPT_FOR_A_CABINET, 1024] {
        let few = within(Some(most));
        assert_eq!(few.parts, whole.parts, "within {most}");
        assert_eq!(few.limits, whole.limits, "within {most}");
    }
}
