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

use acceptance::apple_disk_image::{DiskImage, Holding, Partition, apple_disk_image};
use acceptance::hfs_plus_volume::{File, HEADER_AT, HfsPlusVolume, hfs_plus_volume};
use acceptance::nullsoft_installers::Method;
use acceptance::partition_tables::{
    AppleRange, GUID_ENTRIES, GuidDisk, SECTOR, STATUS_AT, apple_disk, boot_record, disk_holding,
    slot,
};
use acceptance::xar_archive::{archive_around, table_of_contents, zlib};
use acceptance::xml_document::file_types;
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use samples::alz::{an_alz_of, planted_alz_archive, small_alz_archive};
use samples::apple_disk_image::planted_disk_image;
use samples::arj::planted_arj_archive;
use samples::autoit::{Version, planted_autoit_script};
use samples::binhex::planted_binhex_file;
use samples::cabinet::planted_cabinets;
use samples::cpio::{Variant, planted_cpio_archive};
use samples::cryptff::planted_cryptff_file;
use samples::egg::{
    EGG_MAGIC_BYTES, a_plain_egg_of, a_solid_egg_of, planted_egg_archive,
    planted_solid_egg_archive, small_egg_archives,
};
use samples::hangul::planted_hangul_document;
use samples::hangul3_documents::planted_hangul_3_document;
use samples::help_file::planted_help_file;
use samples::install_shield::{
    Edition, Packed, planted_installshield_cabinets, planted_installshield_packages,
};
use samples::iso_9660::planted_iso_9660_image;
use samples::lha::{planted_lha_archives, planted_lha_archives_behind_an_end_mark};
use samples::nullsoft_installer::{planted_installer, planted_solid_installer};
use samples::ole2::planted_ole2_document;
use samples::onenote::{planted_section_kept_on_disk, planted_section_saved_online};
use samples::rar::{PackedBy, planted_rar_archive, planted_rar14_archive};
use samples::seven_zip::planted_7z_archive;
use samples::symbian::{Packing, planted_symbian_packages};
use samples::szdd::{NO_LETTER, planted_szdd_file};
use samples::tar::planted_tar_archive;
use samples::tnef::planted_tnef_file;
use samples::udf::planted_udf_image;
use samples::uuencoded_files::planted_uuencoded_file;
use samples::xar_archive::{members_of_every_method, planted_xar_archive};
use samples::xml_documents::{planted_hwpml_document, planted_package, planted_word_document};
use samples::zip::planted_zip_archive;
use samples::{Marks, Planted, position_of, text_starting_with};

const MARKERS: Marks = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:b6b9acaefeffffff:CryptFF:CL_TYPE_ANY:CL_TYPE_CRYPTFF
0:0:626567696e20:UUencoded:CL_TYPE_ANY:CL_TYPE_UUENCODED
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
1:8,12:19040010:SIS:CL_TYPE_ANY:CL_TYPE_SIS
0:0:45474741:EGG:CL_TYPE_ANY:CL_TYPE_EGG
0:0:414c5a01:ALZ:CL_TYPE_ANY:CL_TYPE_ALZ
0:0:e4525c7b8cd8a74daeb15378d02996d3:OneNote:CL_TYPE_ANY:CL_TYPE_ONENOTE
0:0:49545346:MS CHM:CL_TYPE_ANY:CL_TYPE_MSCHM
1:*:014344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
1:0,32768:004245413031:UDF:CL_TYPE_ANY:CL_TYPE_UDF
0:0:78617221:XAR:CL_TYPE_ANY:CL_TYPE_XAR
0:0:425a68:BZip2:CL_TYPE_ANY:CL_TYPE_BZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
0:0:28546869732066696c65206d75737420626520636f6e76657274656420776974682042696e48657820342e3029:BinHex:CL_TYPE_ANY:CL_TYPE_BINHEX
0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:496e7374616c6c536869656c6400{292}0600000000000000????????????????0000000001:ISHIELD-MSI:CL_TYPE_ANY:CL_TYPE_ISHIELD_MSI
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
0:2:2d6c68:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:c771:CPIO-OLD-LE:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:71c7:CPIO-OLD-BE:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:303730373037:CPIO-ODC:CL_TYPE_ANY:CL_TYPE_CPIO_ODC
0:0:303730373031:CPIO-NEWC:CL_TYPE_ANY:CL_TYPE_CPIO_NEWC
0:0:303730373032:CPIO-CRC:CL_TYPE_ANY:CL_TYPE_CPIO_CRC
1:EOF-512:6b6f6c79:DMG:CL_TYPE_ANY:CL_TYPE_DMG
0:0:789f3e22:TNEF:CL_TYPE_ANY:CL_TYPE_TNEF
0:0:48575020446f63756d656e742046696c652056332e3030201a0102030405:HWP3:CL_TYPE_ANY:CL_TYPE_HWP3
4:1024:482b0004:HFS+:CL_TYPE_PART_ANY:CL_TYPE_PART_HFSPLUS
0:512:4546492050415254:GPT:CL_TYPE_ANY:CL_TYPE_GPT
1:0:4552{510}504d0000:APM:CL_TYPE_ANY:CL_TYPE_APM
1:510:55aa:MBR:CL_TYPE_ANY:CL_TYPE_MBR
0:0:60ea:ARJ:CL_TYPE_ANY:CL_TYPE_ARJ
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:efbeadde4e756c6c736f6674496e7374:NSIS:CL_TYPE_ANY:CL_TYPE_NULSFT
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkersLie {
    AtTheStartOfAPart,
    AnywhereInAnObject,
}

fn scanner(directory: &Path, markers_lie: MarkersLie) -> (Image, Scanner) {
    let databases = directory.join(format!("{markers_lie:?}"));
    let offset = match markers_lie {
        MarkersLie::AtTheStartOfAPart => "0",
        MarkersLie::AnywhereInAnObject => "*",
    };
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        (FILE_TYPES.to_owned() + &file_types()).as_bytes(),
    )
    .unwrap();
    let signatures: String = MARKERS
        .iter()
        .enumerate()
        .map(|(index, marker)| format!("Test.Marker{index}:0:{offset}:{}\n", lowercase_hex(marker)))
        .collect::<Vec<String>>()
        .concat();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    let compiled = compile(&databases, directory, &format!("markers-{markers_lie:?}")).unwrap();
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
    never_lose_a_part_marked(MarkersLie::AnywhereInAnObject, of, every);
}

fn never_lose_a_part_marked(markers_lie: MarkersLie, of: &str, every: &[Planted]) {
    let directory = scratch_directory(&format!("{of}-accounted-for")).unwrap();
    let (_image, scanner) = scanner(&directory, markers_lie);
    for planted in every {
        let silent = silent_losses(&scanner, planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

fn planted_hfs_plus_volume_in_a_disk_image() -> Planted {
    const VOLUME_MARK_BYTES: usize = 4;
    const TEXT_BYTES: usize = 900;
    const BYTES_CHANGED_BESIDE_WHAT_IS_STORED: usize = 4;
    let files = MARKERS
        .map(|marker| File::holding("file", &text_starting_with(marker, TEXT_BYTES)))
        .into();
    let volume = hfs_plus_volume(&HfsPlusVolume::of(files));
    let sectors = volume.bytes.len() / SECTOR;
    let image = apple_disk_image(&DiskImage::of(vec![
        Partition::named("volume")
            .followed_by(Holding::Stored, sectors, volume.bytes.clone())
            .terminated(),
    ]));
    let volume_at = position_of(&volume.bytes, &image.bytes);
    let is_near_something_stored = |at: &usize| {
        volume.bytes
            [at - BYTES_CHANGED_BESIDE_WHAT_IS_STORED..at + BYTES_CHANGED_BESIDE_WHAT_IS_STORED]
            .iter()
            .any(|byte| *byte != 0)
    };
    let structure = [
        HEADER_AT + VOLUME_MARK_BYTES..HEADER_AT + SECTOR,
        volume.allocation,
        volume.extents,
        volume.catalog,
        volume.attributes,
    ]
    .into_iter()
    .flatten()
    .filter(is_near_something_stored)
    .map(|at| volume_at + at..volume_at + at + 1)
    .collect();
    sample_damaged_in("hfs-plus-in-a-disk-image", image.bytes, structure)
}

fn planted_disks_with_partition_tables() -> [Planted; 3] {
    const SECTORS: usize = 100;
    const FIRST: usize = 40;
    const STEP: usize = 4;
    const LENGTH: usize = 2;
    const PRIMARY_PARTITIONS: usize = 4;
    const BOOT_RECORD_MARK_AT: usize = 510;
    const MAP_MARK_BYTES: usize = 4;
    const GUID_MARK_BYTES: usize = 8;
    const GUID_SECOND_TABLE: usize = 67;
    let texts = MARKERS.map(|marker| text_starting_with(marker, LENGTH * SECTOR));
    let firsts: [usize; MARKERS.len()] = std::array::from_fn(|number| FIRST + number * STEP);
    let pieces: Vec<(usize, &[u8])> = firsts
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    let short = |number: usize| u32::try_from(number).unwrap();
    let long = |number: usize| u64::try_from(number).unwrap();

    let listed = &pieces[..PRIMARY_PARTITIONS];
    let slots: Vec<_> = listed
        .iter()
        .map(|(first, _)| slot(0x83, short(*first), short(LENGTH)))
        .collect();
    let record = boot_record(b"", &slots);
    let boot_record_disk = disk_holding(SECTORS, &[&[(0, record.as_slice())], listed].concat());
    let guid_disk = GuidDisk::of(
        SECTOR,
        SECTORS,
        &firsts.map(|first| (long(first), long(first + LENGTH - 1))),
    )
    .written(&pieces);
    let map_disk = apple_disk(
        u16::try_from(SECTOR).unwrap(),
        SECTORS,
        &firsts.map(|first| AppleRange {
            name: b"one",
            holds: b"Apple_HFS",
            first: short(first),
            blocks: short(LENGTH),
        }),
        &pieces,
    );
    let entries = MARKERS.len() * GUID_ENTRIES;
    [
        Planted {
            markers: PRIMARY_PARTITIONS,
            ..sample_damaged_in(
                "mbr",
                boot_record_disk,
                std::iter::once(STATUS_AT..BOOT_RECORD_MARK_AT).collect(),
            )
        },
        sample_damaged_in(
            "gpt",
            guid_disk,
            vec![
                STATUS_AT..BOOT_RECORD_MARK_AT,
                SECTOR + GUID_MARK_BYTES..2 * SECTOR + entries,
                GUID_SECOND_TABLE * SECTOR..GUID_SECOND_TABLE * SECTOR + entries,
                (SECTORS - 1) * SECTOR..SECTORS * SECTOR,
            ],
        ),
        sample_damaged_in(
            "apple-partition-map",
            map_disk,
            vec![
                2..SECTOR,
                SECTOR + MAP_MARK_BYTES..(MARKERS.len() + 2) * SECTOR,
            ],
        ),
    ]
}

fn sample_damaged_in(name: &str, file: Vec<u8>, structure: Vec<std::ops::Range<usize>>) -> Planted {
    Planted {
        name: name.to_owned(),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

#[test]
fn a_binhex_file_damaged_in_one_byte_never_loses_a_fork_silently() {
    never_lose_a_part_silently("binhex", &[planted_binhex_file(&MARKERS)]);
}

fn no_cabinet_loses_a_file_silently(edition: Edition, packed: Packed) {
    never_lose_a_part_silently(
        &format!("installshield-{edition:?}-{packed:?}"),
        &planted_installshield_cabinets(&MARKERS, edition, packed),
    );
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![
        planted_ole2_document(&MARKERS),
        planted_egg_archive(&MARKERS),
        planted_solid_egg_archive(&MARKERS),
        planted_alz_archive(&MARKERS),
        planted_section_kept_on_disk(&MARKERS),
        planted_section_saved_online(&MARKERS),
        planted_7z_archive(&MARKERS),
        planted_arj_archive(&MARKERS),
        planted_tnef_file(&MARKERS),
        planted_iso_9660_image(&MARKERS),
        planted_udf_image(&MARKERS),
        planted_uuencoded_file(&MARKERS),
        planted_cryptff_file(&MARKERS),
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
fn a_help_file_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "help-files",
        &[planted_help_file(&MARKERS, b"what no entry lists")],
    );
}

#[test]
fn a_rar_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![planted_rar14_archive(&MARKERS)];
    every.extend(PackedBy::ALL.map(|packed_by| planted_rar_archive(&MARKERS, packed_by)));
    never_lose_a_part_silently("rar", &every);
}

#[test]
fn a_tar_or_cpio_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![planted_tar_archive(&MARKERS)];
    every.extend(Variant::ALL.map(|variant| planted_cpio_archive(&MARKERS, variant)));
    never_lose_a_part_marked(MarkersLie::AtTheStartOfAPart, "tar-and-cpio", &every);
}

#[test]
fn a_cabinet_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "cabinets",
        &planted_cabinets(&MARKERS),
    );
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

#[test]
fn a_symbian_package_of_compressed_files_damaged_in_one_byte_never_loses_one_silently() {
    never_lose_a_part_silently(
        "symbian-packed",
        &planted_symbian_packages(&MARKERS, Packing::Compressed),
    );
}

#[test]
fn a_symbian_package_of_stored_files_damaged_in_one_byte_never_loses_one_silently() {
    never_lose_a_part_silently(
        "symbian-stored",
        &planted_symbian_packages(&MARKERS, Packing::Stored),
    );
}

#[test]
fn an_installshield_package_damaged_in_one_byte_never_loses_a_file_silently() {
    never_lose_a_part_silently(
        "installshield-packages",
        &planted_installshield_packages(&MARKERS),
    );
}

#[test]
fn an_installshield_cabinet_of_the_first_versions_holding_files_in_chunks_never_loses_one_silently()
{
    no_cabinet_loses_a_file_silently(Edition::FilesPointedAt, Packed::InChunks);
}

#[test]
fn an_installshield_cabinet_of_the_first_versions_holding_files_as_one_stream_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesPointedAt, Packed::AsOneStream);
}

#[test]
fn an_installshield_cabinet_of_the_first_versions_holding_files_as_they_are_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesPointedAt, Packed::NotAtAll);
}

#[test]
fn an_installshield_cabinet_of_the_later_versions_holding_files_in_chunks_never_loses_one_silently()
{
    no_cabinet_loses_a_file_silently(Edition::FilesInRecords, Packed::InChunks);
}

#[test]
fn an_installshield_cabinet_of_the_later_versions_holding_files_as_one_stream_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesInRecords, Packed::AsOneStream);
}

#[test]
fn an_installshield_cabinet_of_the_later_versions_holding_files_as_they_are_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesInRecords, Packed::NotAtAll);
}

#[test]
fn a_small_archive_with_a_byte_of_any_other_value_never_loses_a_file_silently() {
    let directory = scratch_directory("small-archives-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory, MarkersLie::AnywhereInAnObject);
    let [plain, solid] = small_egg_archives(&MARKERS);
    for planted in [plain, solid, small_alz_archive(&MARKERS)] {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

#[test]
fn three_archives_behind_each_other_never_lose_a_file_silently() {
    let directory = scratch_directory("three-archives-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory, MarkersLie::AnywhereInAnObject);
    let kinds = [a_plain_egg_of, a_solid_egg_of, an_alz_of];
    let [first, second, third, ..] = MARKERS;
    for (one, two, three) in kinds.iter().flat_map(|one| {
        let others = kinds.iter().flat_map(|two| kinds.map(|three| (two, three)));
        others.map(move |(two, three)| (one, two, three))
    }) {
        let before = one(first);
        let marker_at = before
            .windows(first.len())
            .position(|bytes| bytes == first)
            .unwrap();
        let mut file = [before.clone(), two(second), three(third)].concat();
        let its_structure =
            (EGG_MAGIC_BYTES..marker_at).chain(marker_at + first.len()..before.len());
        for at in its_structure {
            let whole = file[at];
            for changed in 0..=u8::MAX {
                file[at] = changed;
                assert_ne!(
                    seen(&scanner, &file, 3),
                    Seen::Silent,
                    "byte {at} is {changed} in {}",
                    lowercase_hex(&file)
                );
            }
            file[at] = whole;
        }
    }
}

#[test]
fn a_word_2003_xml_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("word-2003-xml", &[planted_word_document(&MARKERS)]);
}

#[test]
fn an_hwpml_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("hwpml", &[planted_hwpml_document(&MARKERS)]);
}

#[test]
fn an_xdp_package_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("xdp", &[planted_package(&MARKERS)]);
}

#[test]
fn an_hfs_plus_volume_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "hfs-plus",
        &[planted_hfs_plus_volume_in_a_disk_image()],
    );
}

#[test]
fn a_partition_table_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "partition-tables",
        &planted_disks_with_partition_tables(),
    );
}

#[test]
fn a_xar_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("xar", &[planted_xar_archive(&MARKERS)]);
}

#[test]
fn a_xar_archive_whose_table_is_changed_in_one_byte_never_loses_a_part_silently() {
    const BYTES_OF_EACH_MEMBER: usize = 100;
    let members = members_of_every_method(&MARKERS, BYTES_OF_EACH_MEMBER);
    let table = table_of_contents(&members.files);
    let directory = scratch_directory("containers-accounted-for-xar-table").unwrap();
    let (_image, scanner) = scanner(&directory, MarkersLie::AnywhereInAnObject);
    let mut silent = Vec::new();
    for at in 0..table.len() {
        for changed in [table[at] ^ 0x01, table[at] ^ 0x80, 0x00, b'<', b'9'] {
            if changed == table[at] {
                continue;
            }
            let mut damaged = table.clone();
            damaged[at] = changed;
            let archive = archive_around(&zlib(&damaged).unwrap(), damaged.len(), &members.heap);
            if seen(&scanner, &archive, MARKERS.len()) == Seen::Silent {
                silent.push((at, changed));
            }
        }
    }
    assert_eq!(silent, []);
}

#[test]
fn a_stored_nsis_installer_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "nsis",
        &[
            planted_installer(&MARKERS, "nsis-stored", Method::Stored),
            planted_solid_installer(&MARKERS, "nsis-solid-stored", Method::Stored),
        ],
    );
}
