#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "../../../acceptance/tests/builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;
#[path = "../../../acceptance/tests/builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;
#[path = "../../../acceptance/src/binhex.rs"]
#[allow(dead_code)]
mod binhex;
#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/cabinet.rs"]
#[allow(dead_code)]
mod cabinet;
#[path = "../../../acceptance/tests/builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "../../../acceptance/src/cryptff_file.rs"]
#[allow(dead_code)]
mod cryptff_file;
#[path = "../../../acceptance/tests/builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;
#[path = "../../../acceptance/src/hangul3_document.rs"]
#[allow(dead_code)]
mod hangul3_document;
#[path = "../../../acceptance/src/hangul_document.rs"]
#[allow(dead_code)]
mod hangul_document;
#[path = "../../../acceptance/src/install_shield.rs"]
#[allow(dead_code)]
mod install_shield;
#[path = "../../../acceptance/src/install_shield_cabinets.rs"]
#[allow(dead_code)]
mod install_shield_cabinets;
#[path = "../../../acceptance/tests/builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
#[path = "../../../acceptance/src/lzx_compression.rs"]
#[allow(dead_code)]
mod lzx_compression;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/quantum_compression.rs"]
#[allow(dead_code)]
mod quantum_compression;
#[path = "../../../acceptance/tests/builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "../../../acceptance/tests/builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "../../../acceptance/tests/builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "../../../acceptance/tests/builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "../../../acceptance/tests/builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "../../../acceptance/tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "../../../acceptance/tests/builders/rar_of_each_version.rs"]
#[allow(dead_code)]
mod rar_of_each_version;
#[path = "../../../acceptance/src/repeated_strings.rs"]
#[allow(dead_code)]
mod repeated_strings;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/seven_zip_archive.rs"]
#[allow(dead_code)]
mod seven_zip_archive;
#[path = "../../../acceptance/src/symbian.rs"]
#[allow(dead_code)]
mod symbian;
#[path = "../../../acceptance/src/szdd_file.rs"]
#[allow(dead_code)]
mod szdd_file;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;
#[path = "../../../acceptance/src/tnef_file.rs"]
#[allow(dead_code)]
mod tnef_file;
#[path = "../../../acceptance/src/uuencoded_text.rs"]
#[allow(dead_code)]
mod uuencoded_text;
#[path = "../../../acceptance/src/xar_archive.rs"]
#[allow(dead_code)]
mod xar_archive;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;
#[path = "../../../acceptance/src/xz_files.rs"]
#[allow(dead_code)]
mod xz_files;
#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use autoit_script::{
    EQUALS, Member, TOKENISED_SCRIPT, Version, autoit_archive, quoted, script, variable,
};
use binhex::BinHexFile;
use bzip2_files::bzip2_file;
use cpio_archive::{Variant, cpio_archive};
use cryptff_file::cryptff_file;
use debar_formats::{
    ALZ_ARCHIVES, ARJ_ARCHIVES, AUTOIT_SCRIPTS, AccountsForItself, AfterTheEntry, BINHEX_FILES,
    CABINET_ARCHIVES, CPIO_ARCHIVES, CRYPTFF_FILES, ContainerEntry, EGG_ARCHIVES, ENCODED_BLOCKS,
    FormatModule, HANGUL_3_DOCUMENTS, HANGUL_XML_DOCUMENTS, HeaderCheck, INSTALL_SHIELD_PACKAGES,
    LHA_ARCHIVES, ModuleContext, ModuleError, ModuleOutput, NULLSOFT_INSTALLERS, OLE2_DOCUMENTS,
    ONENOTE_SECTIONS, Object, PartSource, RAR_ARCHIVES, SEVEN_ZIP_ARCHIVES, SYMBIAN_PACKAGES,
    SZDD_FILES, Stage, TAR_ARCHIVES, TNEF_FILES, UUENCODED_FILES, WORD_XML_DOCUMENTS, XAR_ARCHIVES,
    XML_DATA_PACKAGES, ZIP_ARCHIVES,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use hangul_document::{COMPRESSED, document_information, header, raw_deflate};
use hangul3_document::{
    Hangul3Document, LINK_MACRO_BYTES, OLE2_BLOCK, PRESENTATION_BLOCK, PREVIEW_PICTURE_BLOCK,
    background_picture, block, body, checksum_and_length, drawing, links, paragraph, picture,
};
use install_shield::{EncodedFile, encoded_package};
use install_shield_cabinets::{CabinetFile, CabinetSet, Edition, Packed};
use lha_archive::{Entry as LhaEntry, lha_archive};
use lzx_compression::LzxBlocks;
use nullsoft_installers::{Method as InstallerMethod, installer, solid_installer};
use ole2_document::{
    Node, directory_entry_offset, ole2_document, ole2_document_with_layout, sector_offset,
};
use onenote_file::{attachment, author, id, image, outline, outline_element, page, section_of};
use quantum_compression::QuantumMatches;
use rar_of_each_version::PackedBy;
use rar14_archive::{Archive14, Comment14, Entry14};
use scans_by_one_module::scanned_by;
use seven_zip_archive::{Archive, Branches, Entry, Folder, Method, PPMD_MEMORY, seven_zip_archive};
use symbian::{OldSymbianPackage, SymbianPackageOfFields};
use szdd_file::{NO_LETTER, Token, compressed, data_of, szdd_file, tokens_with_copies};
use tnef_file::{
    BODY, TEXT_VALUE, data, message_properties, message_text, packed_rich_text, property,
    property_list, rich_text_property, title, tnef_file, version,
};
use uuencoded_text::{in_base64, uuencoded};
use xar_archive::{Members, Method as XarMethod};
use xml_document::base64_lines;
use zip_archive::{Member as ZipMember, zip_archive};

const END_OF_CHAIN: u32 = 0xffff_fffe;

const PARTS_OF_THE_HANGUL_DOCUMENT: usize = 9;
const PARTS_OF_THE_HANGUL_3_DOCUMENT: usize = 12;
const THE_HISTORY_AS_STORED: usize = 4;

struct EveryBlockOfAUuencodedFile;

impl FormatModule for EveryBlockOfAUuencodedFile {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Uuencoded]
    }

    fn stage(&self) -> Stage {
        ENCODED_BLOCKS.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        ENCODED_BLOCKS.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        ENCODED_BLOCKS.open(object, context)
    }
}

struct Forgetting {
    by: &'static dyn FormatModule,
    the_part: Option<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        self.by.kinds()
    }

    fn stage(&self) -> Stage {
        self.by.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.by.accounts_for_itself()
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        entry: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        self.by.header_check(from, entry)
    }

    fn kind_in_binary_data(&self, first_bytes: &[u8]) -> Option<ObjectKind> {
        self.by.kind_in_binary_data(first_bytes)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: self.by.open(object, context)?,
            to_the_part: self.the_part,
        }))
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            if !output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                return Ok(output);
            }
            match self.to_the_part {
                Some(0) => self.to_the_part = None,
                Some(parts) => {
                    self.to_the_part = Some(parts - 1);
                    return Ok(output);
                }
                None => return Ok(output),
            }
        }
    }
}

fn text(name: u32, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of stream {name}\n").into_bytes())
        .take(length)
        .collect()
}

const START_AT: usize = 116;
const LENGTHS: [usize; 7] = [70, 6_000, 512, 4_096, 9_001, 64, 130];
const FIRST_LARGE_STREAM: usize = 2;

fn number_at(document: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(document[at..at + 4].try_into().unwrap())
}

fn document_and_one_whose_small_sector_stream_runs_on_into_a_large_stream() -> [Vec<u8>; 2] {
    let streams: Vec<Node> = (0u32..)
        .zip(LENGTHS)
        .map(|(name, length)| Node::stream(&format!("Stream{name}"), &text(name, length)))
        .collect();
    let (document, layout) = ole2_document_with_layout(&streams);
    let start_of = |entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT);
    let next_of =
        |sector: u32| sector_offset(layout.first_fat_sector) + usize::try_from(sector).unwrap() * 4;
    let mut last = start_of(0);
    while number_at(&document, next_of(last)) != END_OF_CHAIN {
        last = number_at(&document, next_of(last));
    }
    let mut runs_on = document.clone();
    runs_on[next_of(last)..][..4].copy_from_slice(&start_of(FIRST_LARGE_STREAM).to_le_bytes());
    [document, runs_on]
}

fn each_part_forgotten_is_named(by: &'static dyn FormatModule, file: &[u8], parts: usize) {
    assert_eq!(forgotten_silently(by, file, parts), [0usize; 0]);
}

fn each_part_forgotten_is_named_beside_what_is_not_built(
    by: &'static dyn FormatModule,
    file: &[u8],
    parts: usize,
) {
    let causes_without = |the_part| -> Vec<_> {
        let report = scanned_by(&Forgetting { by, the_part }, file, None);
        report.not_scanned.iter().map(|left| left.cause).collect()
    };
    assert_eq!(causes_without(None), [NotScannedCause::NotBuilt]);
    for the_part in 0..parts {
        let causes = causes_without(Some(the_part));
        assert!(
            causes.contains(&NotScannedCause::NotAccountedFor),
            "{the_part}: {causes:?}"
        );
    }
}

fn forgotten_silently(by: &'static dyn FormatModule, file: &[u8], parts: usize) -> Vec<usize> {
    let scanned = |the_part| -> ScanReport { scanned_by(&Forgetting { by, the_part }, file, None) };
    let whole = scanned(None);
    assert_eq!(whole.verdict, Verdict::NothingFound, "{:?}", whole.limits);
    assert_eq!(whole.not_scanned, []);
    let past_the_last = scanned(Some(parts));
    assert_eq!(past_the_last.verdict, Verdict::NothingFound);

    (0..parts)
        .filter(|the_part| {
            let report = scanned(Some(*the_part));
            let causes: Vec<_> = report.not_scanned.iter().map(|left| left.cause).collect();
            let named = report.verdict == Verdict::NotWhollyScanned
                && causes == [NotScannedCause::NotAccountedFor];
            assert!(
                named || (report.verdict == Verdict::NothingFound && causes.is_empty()),
                "{the_part}: {causes:?}"
            );
            !named
        })
        .collect()
}

#[test]
fn a_stream_a_module_forgets_is_named_whichever_it_is() {
    for document in document_and_one_whose_small_sector_stream_runs_on_into_a_large_stream() {
        each_part_forgotten_is_named(&OLE2_DOCUMENTS, &document, LENGTHS.len());
    }
}

#[test]
fn a_fork_of_a_binhex_file_a_module_forgets_is_named_whichever_it_is() {
    for (data, resource) in [(70, 300), (20_000, 9_000)] {
        let file = BinHexFile::holding(&text(0, data), &text(1, resource));
        each_part_forgotten_is_named(&BINHEX_FILES, &file.bytes(), 2);
    }
}

#[test]
fn a_file_of_a_symbian_package_a_module_forgets_is_named_whichever_it_is() {
    let files: Vec<Vec<u8>> = (0u32..)
        .zip([70, 6_000, 512])
        .map(|(name, length)| text(name, length))
        .collect();
    let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    for (file, parts) in [
        (OldSymbianPackage::holding(&files).bytes(), files.len()),
        (
            SymbianPackageOfFields::holding(b"the controller", &files).bytes(),
            files.len() + 1,
        ),
    ] {
        let scanned = |the_part| {
            let by = &SYMBIAN_PACKAGES;
            scanned_by(&Forgetting { by, the_part }, &file, None).verdict
        };
        assert_eq!(scanned(None), Verdict::NothingFound);
        for the_part in 0..parts {
            assert_eq!(
                scanned(Some(the_part)),
                Verdict::NotWhollyScanned,
                "{the_part}"
            );
        }
    }
}

#[test]
fn a_file_of_an_installshield_package_a_module_forgets_is_named_whichever_it_is() {
    let files: Vec<EncodedFile> = (0u32..)
        .zip([70, 6_000, 512])
        .map(|(name, length)| EncodedFile::holding(&format!("{name}.exe"), &text(name, length)))
        .collect();
    let package = encoded_package(&files);
    let by = &INSTALL_SHIELD_PACKAGES;
    for the_part in [None, Some(0), Some(1), Some(2)] {
        let report = scanned_by(&Forgetting { by, the_part }, &package, None);
        assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{the_part:?}");
        assert!(!report.not_scanned.is_empty(), "{the_part:?}");
    }
}

#[test]
fn a_file_of_an_installshield_cabinet_a_module_forgets_is_named_whichever_it_is() {
    for edition in [Edition::FilesPointedAt, Edition::FilesInRecords] {
        for packed in [Packed::InChunks, Packed::AsOneStream, Packed::NotAtAll] {
            let files: Vec<CabinetFile> = (0u32..)
                .zip([70, 30_000, 512])
                .map(|(name, length)| {
                    CabinetFile::holding(&format!("{name}.exe"), &text(name, length), packed)
                })
                .collect();
            let cabinet = CabinetSet::in_one_cabinet(edition, &files);
            let scanned = |the_part| {
                let by = &INSTALL_SHIELD_PACKAGES;
                scanned_by(&Forgetting { by, the_part }, &cabinet, None).verdict
            };
            assert_eq!(scanned(None), Verdict::NothingFound);
            for the_part in 0..files.len() {
                assert_eq!(
                    scanned(Some(the_part)),
                    Verdict::NotWhollyScanned,
                    "{edition:?}, {packed:?}: {the_part}"
                );
            }
        }
    }
}

#[test]
fn a_file_or_picture_in_a_section_saved_online_that_a_module_forgets_is_named_whichever_it_is() {
    let [first, second, third, picture] =
        [(0, 70), (1, 6_000), (2, 513), (3, 900)].map(|(name, length)| text(name, length));
    let mut objects = Vec::new();
    objects.extend(attachment(0x20_100, "first.bin", &first));
    objects.extend(attachment(0x20_102, "second.bin", &second));
    objects.extend(attachment(0x20_104, "third.bin", &third));
    objects.extend(image(0x20_106, &picture));
    let held = [0x20_100, 0x20_102, 0x20_104, 0x20_106].map(id).to_vec();
    objects.push(outline(0x20_010, vec![id(0x20_020)]));
    objects.push(outline_element(0x20_020, held, Vec::new()));
    objects.push(author(0x20_021));
    let section = section_of(vec![page(0, vec![id(0x20_010)], objects)]).bytes();
    each_part_forgotten_is_named(&ONENOTE_SECTIONS, &section, 4);
}

#[test]
fn a_file_in_an_xml_document_that_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 513];
    let forms: [(&'static dyn FormatModule, [&str; 4]); 3] = [
        (
            &WORD_XML_DOCUMENTS,
            [
                "<?xml version='1.0'?><w:wordDocument xmlns:w='u'>",
                "<w:binData>",
                "</w:binData>",
                "</w:wordDocument>",
            ],
        ),
        (
            &HANGUL_XML_DOCUMENTS,
            [
                "<?xml version='1.0'?><HWPML>",
                "<BINDATA Encoding='Base64'>",
                "</BINDATA>",
                "</HWPML>",
            ],
        ),
        (
            &XML_DATA_PACKAGES,
            [
                "<?xml version='1.0'?><xdp:xdp xmlns:xdp='u'>",
                "<document><chunk>",
                "</chunk></document>",
                "</xdp:xdp>",
            ],
        ),
    ];
    for (by, [opens, before, after, closes]) in forms {
        let mut document = opens.to_owned();
        for (name, length) in (0u32..).zip(lengths) {
            let file = [b"%PDF-1.4 ".as_slice(), &text(name, length)].concat();
            document.push_str(before);
            document.push_str(&base64_lines(&file));
            document.push_str(after);
        }
        document.push_str(closes);
        each_part_forgotten_is_named(by, document.as_bytes(), lengths.len());
    }
}

#[test]
fn a_member_of_a_xar_archive_that_a_module_forgets_is_named_whichever_it_is() {
    let methods = [
        XarMethod::Stored,
        XarMethod::Zlib,
        XarMethod::LzmaAlone,
        XarMethod::Stored,
    ];
    let texts: Vec<Vec<u8>> = (0u32..)
        .zip([70, 6_000, 513, 9_000])
        .map(|(name, length)| text(name, length))
        .collect();
    let members: Vec<(XarMethod, &[u8])> = methods
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    let archive = Members::holding(&members).unwrap().archive().unwrap();
    each_part_forgotten_is_named(&XAR_ARCHIVES, &archive, methods.len() + 1);
}

#[test]
fn a_file_of_an_nsis_installer_that_a_module_forgets_is_named_whichever_it_is() {
    let texts: Vec<Vec<u8>> = (0u32..)
        .zip([900, 70, 6_000, 513, 90_000])
        .map(|(name, length)| text(name, length))
        .collect();
    let files: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
    for method in [
        InstallerMethod::Deflate,
        InstallerMethod::Bzip2,
        InstallerMethod::USUAL_LZMA,
    ] {
        for file in [
            installer(&files, method).unwrap(),
            solid_installer(&files, method).unwrap(),
        ] {
            each_part_forgotten_is_named(&NULLSOFT_INSTALLERS, &file, files.len() + 1);
        }
    }
    let filtered = InstallerMethod::LzmaBehindAFilterByte { is_filtered: true };
    let read_in_two_ways = [
        (
            installer(&files, filtered).unwrap(),
            files.len().saturating_mul(2),
        ),
        (
            solid_installer(&files, filtered).unwrap(),
            files.len().saturating_add(1),
        ),
    ];
    for (file, parts) in read_in_two_ways {
        each_part_forgotten_is_named(&NULLSOFT_INSTALLERS, &file, parts);
    }
}

#[test]
fn a_reading_of_an_szdd_file_a_module_forgets_is_named_whichever_it_is() {
    let contents = text(0, 6_000);
    let read_alike = compressed(NO_LETTER, &contents);
    let for_debar_alone = compressed(b'l', &contents);
    let a_copy_of_spaces = szdd_file(
        NO_LETTER,
        6_005,
        &data_of(
            &[
                vec![Token::Copy {
                    back: 100,
                    length: 5,
                }],
                tokens_with_copies(&contents),
            ]
            .concat(),
        ),
    );
    for (file, readings) in [(read_alike, 1), (for_debar_alone, 1), (a_copy_of_spaces, 2)] {
        each_part_forgotten_is_named(&SZDD_FILES, &file, readings);
    }
}

#[test]
fn a_block_of_a_uuencoded_file_or_what_a_cryptff_file_holds_a_module_forgets_is_named() {
    let blocks = [
        uuencoded("first", &text(0, 6_000)),
        uuencoded("second", &text(1, 900)),
        in_base64("third", &text(2, 900)),
    ];
    each_part_forgotten_is_named(&UUENCODED_FILES, &blocks[0], 1);
    each_part_forgotten_is_named_beside_what_is_not_built(
        &EveryBlockOfAUuencodedFile,
        &blocks.concat(),
        blocks.len() - 1,
    );
    let encrypted = cryptff_file(&text(0, 6_000));
    each_part_forgotten_is_named_beside_what_is_not_built(&CRYPTFF_FILES, &encrypted, 1);
}

#[test]
fn a_member_of_an_autoit_script_a_module_forgets_is_named_whichever_it_is() {
    for version in Version::ALL {
        let mut members = vec![
            Member::stored("FILE", &text(0, 70)),
            Member::packed(version, "FILE", &text(1, 6_000)),
            Member::packed(version, ">AUTOIT SCRIPT<", &text(2, 900)),
            Member::stored("FILE", &text(3, 40_000)),
        ];
        let mut parts = members.len();
        if version == Version::Ea06 {
            for words in ["words in Latin letters", "слова не латинскими буквами"]
            {
                members.push(Member::packed(
                    version,
                    TOKENISED_SCRIPT,
                    &script(&[vec![variable("A"), EQUALS, quoted(words)]]),
                ));
            }
            parts += 3;
        }
        each_part_forgotten_is_named(
            &AUTOIT_SCRIPTS,
            &autoit_archive(version, &members).bytes,
            parts,
        );
    }
}

#[test]
fn a_file_or_text_of_an_arj_archive_a_module_forgets_is_named_whichever_it_is() {
    let mut archive = arj_archive::main_header(&text(9, 300));
    for (name, method) in (0u32..).zip([0, 1, 2, 3, 4]) {
        let entry = arj_archive::Entry::compressed("file", method, &text(name, 30_000));
        archive.extend_from_slice(&entry.bytes());
    }
    let with_texts = arj_archive::Entry::stored("last", &text(5, 400))
        .commented(&text(6, 200))
        .extended_by(&text(7, 100));
    archive.extend_from_slice(&with_texts.bytes());
    archive.extend_from_slice(&arj_archive::END_MARK);
    each_part_forgotten_is_named(&ARJ_ARCHIVES, &archive, 9);
}

#[test]
fn a_file_or_comment_of_an_lha_archive_a_module_forgets_is_named_whichever_it_is() {
    const COMMENT: u8 = 0x3f;
    let packed = [
        "-lh0-", "-lh1-", "-lh5-", "-lh7-", "-lzs-", "-lz5-", "-lh2-", "-lh3-", "-lhx-", "-pm1-",
        "-pm2-",
    ];
    for level in [0, 1, 2, 3] {
        let mut entries: Vec<LhaEntry> = (0u32..)
            .zip(packed)
            .map(|(name, method)| {
                LhaEntry::compressed("file", method, &text(name, 2_000)).at_level(level)
            })
            .collect();
        entries.push(LhaEntry::by_lhark("file", &text(99, 3_000)));
        let comment = if level == 0 {
            LhaEntry::directory("folder").with_bytes_beside_the_name(&text(98, 100))
        } else {
            LhaEntry::directory("folder")
                .at_level(level)
                .extended_by(COMMENT, &text(98, 100))
        };
        entries.push(comment);
        each_part_forgotten_is_named(&LHA_ARCHIVES, &lha_archive(&entries), entries.len());
    }
}

#[test]
fn a_file_or_text_of_an_egg_archive_a_module_forgets_is_named_whichever_it_is() {
    let mut archive = egg_archive::head();
    for name in 0u32..4 {
        let contents = text(name, 30_000);
        let entry = if name.is_multiple_of(2) {
            egg_archive::Entry::stored("file", &contents)
        } else {
            egg_archive::Entry::deflated("file", &contents)
        };
        archive.extend_from_slice(&entry.bytes());
    }
    let with_a_comment = egg_archive::Entry::stored("last", &text(4, 400)).commented(&text(5, 200));
    archive.extend_from_slice(&with_a_comment.bytes());
    archive.extend_from_slice(&egg_archive::comment(&text(6, 300)));
    archive.extend_from_slice(&egg_archive::END_MARK);
    each_part_forgotten_is_named(&EGG_ARCHIVES, &archive, 7);
}

#[test]
fn a_file_of_a_solid_egg_archive_a_module_forgets_is_named_whichever_it_is() {
    let files = [text(0, 9_000), text(1, 70), text(2, 30_000)];
    let run = files.concat();
    let named: Vec<(&str, &[u8])> = files.iter().map(|file| ("file", file.as_slice())).collect();
    let blocks: Vec<egg_archive::Block> = run
        .chunks(10_000)
        .map(egg_archive::Block::deflated)
        .collect();
    let archive = egg_archive::solid_egg_archive(&named, &blocks);
    each_part_forgotten_is_named(&EGG_ARCHIVES, &archive, files.len());
}

#[test]
fn a_file_of_an_alz_archive_a_module_forgets_is_named_whichever_it_is() {
    let entries: Vec<alz_archive::Entry> = (0u32..6)
        .map(|name| {
            let contents = text(name, 20_000);
            if name.is_multiple_of(2) {
                alz_archive::Entry::stored("file", &contents)
            } else {
                alz_archive::Entry::deflated("file", &contents)
            }
        })
        .collect();
    let archive = alz_archive::alz_archive(&entries);
    each_part_forgotten_is_named(&ALZ_ARCHIVES, &archive, entries.len());
}

#[test]
fn a_file_of_a_7z_archive_a_module_forgets_is_named_whichever_it_is() {
    let methods = [
        Folder::of(Method::Copy),
        Folder::of(Method::Lzma),
        Folder::of(Method::LzmaEndingInAMarker),
        Folder::of(Method::Lzma2),
        Folder::of(Method::Ppmd {
            memory: PPMD_MEMORY,
        }),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma2, Branches::Arm),
        Folder::with_branches(Method::Lzma, Branches::X86InFourStreams),
    ];
    let lengths = [70, 6_000, 90_000];
    for method in methods {
        for encoded_header in [false, true] {
            let entries = (0u32..)
                .zip(lengths.iter().chain(&lengths[..1]))
                .map(|(number, length)| {
                    let folder = usize::from(number == 3);
                    Entry::file(&format!("file{number}"), &text(number, *length), folder)
                })
                .collect();
            let archive = Archive::new(&[method, method], entries);
            let archive = if encoded_header {
                archive.with_an_encoded_header(Method::Lzma)
            } else {
                archive
            };
            each_part_forgotten_is_named(
                &SEVEN_ZIP_ARCHIVES,
                &seven_zip_archive(&archive).unwrap().bytes,
                lengths.len() + 1,
            );
        }
    }
}

#[test]
fn a_part_of_a_tnef_file_a_module_forgets_is_named_whichever_it_is() {
    let list = message_properties(&property_list(&[
        property(TEXT_VALUE, 0x1000, &[&text(3, 90)]),
        rich_text_property(&packed_rich_text(&text(4, 900))),
    ]));
    let read_apart = tnef_file(&[
        version(),
        message_text(BODY, &text(2, 70)),
        title(b"one.txt"),
        data(&text(0, 700)),
        list,
        title(b"two.txt"),
        data(&text(1, 6_000)),
    ]);
    let joined = tnef_file(&[title(b"one.txt"), data(&text(0, 700)), data(&text(1, 800))]);
    for (file, parts) in [(read_apart, 7), (joined, 4)] {
        each_part_forgotten_is_named(&TNEF_FILES, &file, parts);
    }
}

#[test]
fn a_stream_of_a_hangul_document_a_module_forgets_is_named_whichever_it_is() {
    let compressed = |name: u32, length: usize| raw_deflate(&text(name, length));
    let document = ole2_document(&[
        Node::stream("FileHeader", &header(COMPRESSED)),
        Node::stream("DocInfo", &raw_deflate(&document_information(&[0x1a]))),
        Node::storage(
            "BodyText",
            vec![
                Node::stream("Section0", &compressed(1, 90_000)),
                Node::stream("Section1", &[compressed(2, 3_000), text(3, 70)].concat()),
            ],
        ),
        Node::storage(
            "DocHistory",
            vec![Node::stream("VersionLog0", &compressed(4, 9_000))],
        ),
        Node::storage(
            "BinData",
            vec![Node::stream("BIN001A.txt", &text(5, 5_000))],
        ),
    ]);

    assert_eq!(
        forgotten_silently(&OLE2_DOCUMENTS, &document, PARTS_OF_THE_HANGUL_DOCUMENT),
        [THE_HISTORY_AS_STORED]
    );
}

#[test]
fn a_part_of_a_hangul_3_document_a_module_forgets_is_named_whichever_it_is() {
    let link = text(2, LINK_MACRO_BYTES).try_into().unwrap();
    let whole = [
        body(
            &[paragraph(drawing(&text(3, 90)))],
            &[
                picture(&text(4, 700)),
                block(OLE2_BLOCK, &text(1, 900)),
                links(&[link]),
                block(PRESENTATION_BLOCK, &text(5, 80)),
                background_picture(&text(6, 90)),
            ],
        ),
        vec![0; 60],
    ]
    .concat();
    let document = Hangul3Document {
        first_block: text(8, 50),
        behind_the_body: [
            checksum_and_length(&whole),
            block(PREVIEW_PICTURE_BLOCK, &text(9, 300)),
        ]
        .concat(),
        ..Hangul3Document::compressed(whole)
    };

    let silent = forgotten_silently(
        &HANGUL_3_DOCUMENTS,
        &document.file(),
        PARTS_OF_THE_HANGUL_3_DOCUMENT,
    );

    assert_eq!(silent, [0usize; 0]);
}

#[test]
fn a_file_or_comment_of_a_rar_archive_a_module_forgets_is_named_whichever_it_is() {
    let comment = text(9, 400);
    let files = [70, 6_000, 512, 9_001];
    let files: Vec<Vec<u8>> = (0u32..)
        .zip(files)
        .map(|(name, length)| text(name, length))
        .collect();
    let borrowed: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    for packed_by in PackedBy::ALL {
        let archive = packed_by.archive(&borrowed).with_comment(&comment);
        each_part_forgotten_is_named(&RAR_ARCHIVES, &archive.bytes(), files.len() + 1);
    }

    for solid in [false, true] {
        let mut writer = rar15_compression::Writer::new();
        let entries: Vec<Entry14> = files
            .iter()
            .map(|contents| {
                if !solid {
                    writer = rar15_compression::Writer::new();
                }
                Entry14::stored("file", contents)
                    .packed_as(writer.entry(&rar15_compression::literals(contents)))
            })
            .collect();
        let archive = Archive14::new(&entries)
            .behind(b"")
            .with_comment(Comment14::Stored(comment.clone()));
        let archive = if solid {
            archive.marked_as_solid()
        } else {
            archive
        };
        each_part_forgotten_is_named(&RAR_ARCHIVES, &archive.bytes(), files.len() + 1);
    }
}

#[test]
fn a_member_of_a_zip_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 90_000, 9];
    let texts: Vec<Vec<u8>> = (0u32..)
        .zip(lengths)
        .map(|(name, length)| text(name, length))
        .collect();
    let bzip2 = |name: &str, text: &[u8]| ZipMember::coded(name, 12, 0, &bzip2_file(text), text);
    for member in [ZipMember::stored, ZipMember::deflated, bzip2] {
        let members: Vec<ZipMember> = texts
            .iter()
            .enumerate()
            .map(|(number, text)| member(&format!("member{number}"), text))
            .collect();
        let archive = zip_archive(&members);
        each_part_forgotten_is_named(&ZIP_ARCHIVES, &archive, lengths.len());
    }
}

#[test]
fn a_file_of_a_tar_or_what_follows_its_end_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 512, 9_001];
    for standard in [true, false] {
        let entries: Vec<tar_archive::Entry> = (0u32..)
            .zip(lengths)
            .map(|(name, length)| {
                let entry = tar_archive::Entry::file(&format!("file{name}"), &text(name, length));
                if standard {
                    entry
                } else {
                    entry.without_magic()
                }
            })
            .collect();
        let mut archive = tar_archive::tar_archive(&entries);
        each_part_forgotten_is_named(&TAR_ARCHIVES, &archive, lengths.len());
        archive.extend(text(9, 700));
        each_part_forgotten_is_named(&TAR_ARCHIVES, &archive, lengths.len() + 1);
    }
}

#[test]
fn an_entry_of_a_cpio_or_what_follows_its_end_a_module_forgets_is_named_whichever_it_is() {
    const FIFO: u32 = 0o010_644;
    let lengths = [70, 6_000, 513, 9_001];
    for variant in Variant::ALL {
        let entries: Vec<cpio_archive::Entry> = (0u32..)
            .zip(lengths)
            .map(|(name, length)| {
                let entry = cpio_archive::Entry::file(&format!("file{name}"), &text(name, length));
                if name == 2 {
                    entry.with_mode(FIFO)
                } else {
                    entry
                }
            })
            .collect();
        let mut archive = cpio_archive(variant, &entries);
        each_part_forgotten_is_named(&CPIO_ARCHIVES, &archive, lengths.len());
        archive.resize(archive.len() + 512, 0);
        archive.extend(text(9, 700));
        each_part_forgotten_is_named(&CPIO_ARCHIVES, &archive, lengths.len() + 1);
    }
}

#[test]
fn a_file_of_a_cabinet_or_what_follows_it_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 40_000, 512, 9_001];
    for compression in [
        cabinet::Compression::Stored,
        cabinet::Compression::Mszip,
        cabinet::Compression::lzx(15, LzxBlocks::Verbatim),
        cabinet::Compression::quantum(15, QuantumMatches::WithinTheWindow),
    ] {
        let files: Vec<cabinet::File> = (0u32..)
            .zip(lengths)
            .map(|(name, length)| cabinet::File::new(&format!("file{name}"), &text(name, length)))
            .collect();
        let folders = [
            cabinet::Folder::of(compression, files.clone()),
            cabinet::Folder::of(compression, files),
        ];
        let mut archive = cabinet::cabinet(&folders).unwrap();
        let files = 2 * lengths.len();
        each_part_forgotten_is_named(&CABINET_ARCHIVES, &archive, files);
        archive.extend(text(9, 700));
        each_part_forgotten_is_named(&CABINET_ARCHIVES, &archive, files + 1);
    }
}
