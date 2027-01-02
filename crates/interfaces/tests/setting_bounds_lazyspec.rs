#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/src/binhex.rs"]
#[allow(dead_code)]
mod binhex;
#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "modules/containers_in_little_room.rs"]
mod containers_in_little_room;
#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "../../../acceptance/src/lzfse_stream.rs"]
#[allow(dead_code)]
mod lzfse_stream;
#[path = "../../../acceptance/src/cabinet/mszip_frames.rs"]
mod mszip_frames;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/quantum_compression.rs"]
#[allow(dead_code)]
mod quantum_compression;
#[path = "../../../acceptance/tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "../../../acceptance/tests/builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;
#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;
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

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use debar::confinement::ConfinementInForce;
use debar::for_the_crates_own_tests::{
    ComparisonReportError, file_result, write_comparison_report,
};
use debar::{EffectiveSettings, GivenSettings, Provenance, json_line};
use debar_formats::{
    AccountsForItself, BoundedMemory, Fact, FormatModule, HTML_PAGES, ModuleContext, ModuleError,
    ModuleOutput, Object, PLAIN_TEXT, Part, PartBytes, PartRole, PartSource, Stage,
    executable_icons,
};
use debar_image::{
    ByteComparison, ByteEncoding, ByteOrder, ByteSet, CaseFolding, Category, ContentSubsignature,
    CountComparison, CountTest, Digest, EmbeddedObject, EngineFeature, Expression,
    ExpressionAnchoring, ExpressionForm, ExpressionMatches, ExpressionTree, FoundAtAnOffset,
    FoundBy, Greed, GroupMalformed, HashPurpose, HashSignature, HashedSize, HeldStarts, HookRules,
    Hosts, IconGroup, IconGroupNames, IconGroups, IconMetrics, IconPoint, IconSignature, Image,
    ImageBuilder, Indicator, KindDescription, KindsMalformed, LogicalConditions, LogicalOutcome,
    LogicalSignature, LookDirection, MacroGroup, MacroSubsignature, MagicTable, MaskedByte,
    MatchingCounts, NameClasses, NormalisedTextTrusted, ObjectKind, OffsetsRecorded, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, PointerNumbering,
    ProgramKind, ProgramRules, RecognitionRank, RegularExpressionSubsignature, SectionKind,
    SectionRecord, SignatureGroup, SignatureProgram, SignatureProgramId, Subsignature,
    TextNormalisation, TreeRepetition, TypeFinding, TypingRules, ValueComparison,
    WithItsOptionsSwitchedOff, X86InstructionRecord,
};
use debar_matching::{
    DEFAULT_WAITING_CANDIDATES, DigestNeed, GroupSelection, MeasuredIcon, MeasuredPoint,
    ObjectContext, ObjectDigests, PatternRequest, PatternScanError, PatternSettings,
    SecondPassRoute, UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL, UnwantedCategories, WorkMeter,
    largest_matching_state_bytes, scan_object,
};
use debar_platform::filesystem::{publish_read_only_file, regular_files_in, write_file_atomically};
use debar_platform::input::{InputError, ScannedFile};
use debar_platform::mapped_file::{CopyRefusal, MappedFile, MappingError};
use debar_platform::spill::{KeyPagesError, SpillSetupError, SpillWriteError};
use debar_platform::threads::{ThreadCount, each_in_parallel};
use debar_scan::{
    Completion, DEFAULT_DEEPEST_LEVEL, DEFAULT_LARGEST_FILE, DEFAULT_LARGEST_PICTURE,
    DEFAULT_LARGEST_SCAN, DEFAULT_LARGEST_SOLID_BLOCKS, FinishedObject, FormatModules, LayerId,
    Limit, NotScannedRecords, ObjectBytes, ObjectObserver, ProcessSpill, ScanFailure, ScanReport,
    ScanSettings, ScanTime, Shortage, Sight, SpillOfTheProcess, StoreFault, TypingError,
    Unobserved, UnprovedExtraContent, Verdict, WhatWasNotScanned, matched_content, scan,
    scan_with_modules,
};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::{Compression, Crc};
use lzma_rust2::filter::bcj::BcjWriter;
use lzma_rust2::filter::bcj2::{Bcj2Options, Bcj2Writer};
use lzma_rust2::{Lzma2Options, Lzma2Writer};
use ppmd_rust::Ppmd7Encoder;

const RAW: SignatureGroup = SignatureGroup(0);
const NORMALISED: SignatureGroup = SignatureGroup(1);
const PAGE: &[u8] = b"<html>ALPHA <b>BETA</b> pad pad pad\n";
const WITHOUT_COMMENTS: &str = "Test.WithoutComments";
const WITHOUT_TAGS: &str = "Test.WithoutTags";
const TEXT: &[u8] = b"Text   HELLO   World and more\n";
const IN_OWN_BYTES: &str = "Test.OwnBytes";
const IN_NORMALISED_TEXT: &str = "Test.NormalisedText";
const OUTPUTS_MAGIC: &[u8] = b"TOYC";
const OUTPUTS_BEYOND_ONE_PER_BYTE: u64 = 5;
const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b, 0x08];
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const IN_A_MEMBER: &str = "Test.InAMember";
const MEMBER_LINES: u32 = 20_000;

fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn add_body(builder: &mut ImageBuilder, group: SignatureGroup, name: &str, body: &[u8]) {
    builder
        .add_pattern_signature(&PatternSignature {
            group,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(body),
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
}

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, groups: Vec<SignatureGroup>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups,
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::NotMatched,
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
}

fn builder_typing(magic: &[u8], kind: ObjectKind) -> ImageBuilder {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
    });
    builder.add_type_magic(MagicTable::Files, 0, magic, kind);
    builder
}

fn page_image() -> Vec<u8> {
    page_image_of(builder_typing(b"<html>", ObjectKind::Html))
}

fn page_image_typing_the_outputs() -> Vec<u8> {
    page_image_of(typing_the_outputs_too(b"<html>", ObjectKind::Html))
}

fn typing_the_outputs_too(magic: &[u8], kind: ObjectKind) -> ImageBuilder {
    let mut builder = builder_typing(magic, kind);
    builder.add_type_magic(MagicTable::Files, 0, OUTPUTS_MAGIC, ObjectKind::Xar);
    describe(&mut builder, ObjectKind::Xar, vec![RAW]);
    builder
}

fn page_image_of(mut builder: ImageBuilder) -> Vec<u8> {
    describe(&mut builder, ObjectKind::Html, vec![RAW]);
    add_body(&mut builder, RAW, WITHOUT_COMMENTS, b"alpha <b>beta");
    add_body(&mut builder, RAW, WITHOUT_TAGS, b"alpha beta");
    builder.finish().unwrap()
}

fn text_image() -> Vec<u8> {
    text_image_of(builder_typing(b"Text", ObjectKind::Text))
}

fn text_image_typing_the_outputs() -> Vec<u8> {
    text_image_of(typing_the_outputs_too(b"Text", ObjectKind::Text))
}

fn text_image_of(mut builder: ImageBuilder) -> Vec<u8> {
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: 131_072,
        of_texts_found_to_be_pages: false,
        trusted: NormalisedTextTrusted::ByItsOwnHashToo,
    });
    builder.describe_object_kind(
        ObjectKind::Text,
        KindDescription {
            format_name: "Text".to_owned(),
            groups: vec![RAW, NORMALISED],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    builder.match_group_against_normalised_text(NORMALISED);
    add_body(&mut builder, RAW, IN_OWN_BYTES, b"HELLO   World");
    add_body(
        &mut builder,
        NORMALISED,
        IN_NORMALISED_TEXT,
        b"text hello world",
    );
    builder.finish().unwrap()
}

fn outputs_image() -> Vec<u8> {
    let mut builder = builder_typing(OUTPUTS_MAGIC, ObjectKind::Xar);
    describe(&mut builder, ObjectKind::Xar, vec![RAW]);
    builder.finish().unwrap()
}

fn spill_of_the_process() -> &'static Arc<ProcessSpill> {
    static SPILL: OnceLock<Arc<ProcessSpill>> = OnceLock::new();
    SPILL
        .get_or_init(|| ProcessSpill::in_directory(Path::new("/tmp"), ThreadCount::new(4).unwrap()))
}

fn settings(given: &[(&str, String)]) -> ScanSettings<'static> {
    let mut command_line = vec![("matching.every-match".to_owned(), "true".to_owned())];
    command_line.extend(
        given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone())),
    );
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    })
    .unwrap()
    .scan_settings();
    ScanSettings {
        spill: SpillOfTheProcess(spill_of_the_process()),
        ..settings
    }
}

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn complete(report: ScanReport) -> Vec<String> {
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}, limits reached {:?}",
        report.completion,
        report.limits
    );
    let mut names: Vec<String> = report
        .reported
        .into_iter()
        .map(|reported| reported.name.to_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn detections(image: &[u8], object: &[u8], given: &[(&str, String)]) -> Vec<String> {
    let image = Image::open(image).unwrap();
    complete(scan(
        &image,
        &Held(object),
        &settings(given),
        &mut Unobserved,
    ))
}

fn bytes(length: usize) -> String {
    format!("{length}B")
}

#[derive(Debug, PartialEq, Eq)]
struct ViewsMatched {
    detections: Vec<String>,
    limits: Vec<Limit>,
}

fn views_matched(image: &[u8], object: &[u8], given: &[(&str, String)]) -> ViewsMatched {
    let image = Image::open(image).unwrap();
    let report = scan(&image, &Held(object), &settings(given), &mut Unobserved);
    let mut limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
    limits.dedup();
    let completion_agrees = if limits.is_empty() {
        matches!(report.completion, Completion::Complete)
    } else {
        matches!(report.completion, Completion::LimitReached)
    };
    assert!(
        completion_agrees,
        "{:?}, limits reached {limits:?}",
        report.completion
    );
    let mut detections: Vec<String> = report
        .reported
        .into_iter()
        .map(|reported| reported.name.to_string())
        .collect();
    detections.sort();
    detections.dedup();
    ViewsMatched { detections, limits }
}

fn expected(detections: &[&str], limits: &[Limit]) -> ViewsMatched {
    ViewsMatched {
        detections: detections.iter().map(|name| (*name).to_owned()).collect(),
        limits: limits.to_vec(),
    }
}

#[test]
fn limits_normalised_page_size_bounds_the_web_pages_that_are_normalised() {
    const REQUIREMENT: &str =
        "limits.normalised-page-size Bounds The Web Pages That Are Normalised";
    let image = page_image();
    let setting = "limits.normalised-page-size";
    for (value, wanted) in [
        (
            bytes(PAGE.len()),
            expected(&[WITHOUT_COMMENTS, WITHOUT_TAGS], &[]),
        ),
        (
            bytes(PAGE.len() - 1),
            expected(&[], &[Limit::LargestNormalisedPage]),
        ),
        (
            "unbounded".to_owned(),
            expected(&[WITHOUT_COMMENTS, WITHOUT_TAGS], &[]),
        ),
    ] {
        assert_eq!(
            views_matched(&image, PAGE, &[(setting, value.clone())]),
            wanted,
            "{REQUIREMENT}: {value}"
        );
    }
    assert_eq!(
        views_matched(
            &image,
            PAGE,
            &[
                (setting, bytes(PAGE.len())),
                ("limits.page-without-tags-size", bytes(PAGE.len() - 1)),
            ]
        ),
        expected(&[WITHOUT_COMMENTS], &[Limit::LargestPageWithoutTags]),
        "{REQUIREMENT}: a page of exactly it, past limits.page-without-tags-size"
    );
}

#[test]
fn limits_page_without_tags_size_bounds_the_web_pages_matched_through_their_page_without_tags() {
    const REQUIREMENT: &str = "limits.page-without-tags-size Bounds The Web Pages Matched Through Their Page Without Tags";
    let image = page_image();
    let setting = "limits.page-without-tags-size";
    for (value, wanted) in [
        (
            bytes(PAGE.len()),
            expected(&[WITHOUT_COMMENTS, WITHOUT_TAGS], &[]),
        ),
        (
            bytes(PAGE.len() - 1),
            expected(&[WITHOUT_COMMENTS], &[Limit::LargestPageWithoutTags]),
        ),
    ] {
        assert_eq!(
            views_matched(&image, PAGE, &[(setting, value.clone())]),
            wanted,
            "{REQUIREMENT}: {value}"
        );
    }
    for value in [bytes(PAGE.len()), bytes(PAGE.len() - 1)] {
        assert_eq!(
            views_matched(
                &image,
                PAGE,
                &[
                    (setting, value.clone()),
                    ("limits.normalised-page-size", bytes(PAGE.len() - 1)),
                ]
            ),
            expected(&[], &[Limit::LargestNormalisedPage]),
            "{REQUIREMENT}: {value}, past limits.normalised-page-size"
        );
    }
}

const IN_SCRIPTS: &str = "Test.InScripts";

#[test]
fn memory_picture_bounds_the_memory_held_to_normalise_a_web_pages_script() {
    const REQUIREMENT: &str =
        "memory.picture-or-script Bounds The Memory Held To Normalise A Web Page's Script";
    let mut builder = builder_typing(b"<html>", ObjectKind::Html);
    describe(&mut builder, ObjectKind::Html, vec![RAW]);
    describe(&mut builder, ObjectKind::Text, vec![RAW]);
    add_body(&mut builder, RAW, WITHOUT_TAGS, b"alpha beta");
    add_body(&mut builder, RAW, IN_SCRIPTS, b"n000=\"ab\"");
    let image = builder.finish().unwrap();
    let small = "<script>var One = 'ab';</script>";
    let large = format!("<script>{}</script>", "a;".repeat(64 * 1024));
    let page = format!("<html>ALPHA <b>BETA</b>{large}{small}");
    let page_alone = format!("<html>ALPHA <b>BETA</b>{small}");
    let packed = format!(
        "eval(function(p,a,c,k,e,d){{return p}}('{}',9,1,'{}'.split('|'),0,{{}}));",
        "0 ".repeat(512),
        "a;".repeat(256)
    );
    let page_packed = format!("<html>ALPHA <b>BETA</b><script>{packed}</script>{small}");
    let setting = "memory.picture-or-script";

    for (object, value, wanted) in [
        (&page, "64MiB", expected(&[IN_SCRIPTS, WITHOUT_TAGS], &[])),
        (
            &page,
            "64KiB",
            expected(&[IN_SCRIPTS, WITHOUT_TAGS], &[Limit::ScriptMemory]),
        ),
        (
            &page_packed,
            "64MiB",
            expected(&[IN_SCRIPTS, WITHOUT_TAGS], &[]),
        ),
        (
            &page_packed,
            "64KiB",
            expected(&[IN_SCRIPTS, WITHOUT_TAGS], &[Limit::ScriptMemory]),
        ),
        (
            &page_alone,
            "64KiB",
            expected(&[IN_SCRIPTS, WITHOUT_TAGS], &[]),
        ),
        (
            &page_alone,
            "0B",
            expected(&[WITHOUT_TAGS], &[Limit::ScriptMemory]),
        ),
    ] {
        assert_eq!(
            views_matched(&image, object.as_bytes(), &[(setting, value.to_owned())]),
            wanted,
            "{REQUIREMENT}: {value}"
        );
    }
    assert_eq!(
        DEFAULT_LARGEST_PICTURE,
        576 * 1024 * 1024,
        "{REQUIREMENT}: the default"
    );
}

#[test]
fn limits_normalised_text_size_bounds_the_text_matched_through_its_normalised_text() {
    const REQUIREMENT: &str =
        "limits.normalised-text-size Bounds The Text Matched Through Its Normalised Text";
    let image = text_image();
    let setting = "limits.normalised-text-size";
    for (value, wanted) in [
        (
            bytes(TEXT.len()),
            expected(&[IN_NORMALISED_TEXT, IN_OWN_BYTES], &[]),
        ),
        (
            bytes(TEXT.len() - 1),
            expected(&[IN_OWN_BYTES], &[Limit::LargestNormalisedText]),
        ),
    ] {
        assert_eq!(
            views_matched(&image, TEXT, &[(setting, value.clone())]),
            wanted,
            "{REQUIREMENT}: {value}"
        );
    }
}

struct HoldsAPartOnlyDebarFinds;

static HOLDS_A_PART_ONLY_DEBAR_FINDS: HoldsAPartOnlyDebarFinds = HoldsAPartOnlyDebarFinds;

struct PartOnlyDebarFinds {
    length: Option<u64>,
}

impl FormatModule for HoldsAPartOnlyDebarFinds {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Xar]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(PartOnlyDebarFinds {
            length: object
                .length()
                .checked_sub(u64::try_from(OUTPUTS_MAGIC.len()).unwrap()),
        }))
    }
}

impl<'o> PartSource<'o> for PartOnlyDebarFinds {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.length.take().map(|length| {
            ModuleOutput::Part(Part {
                bytes: PartBytes::Window {
                    offset: u64::try_from(OUTPUTS_MAGIC.len()).unwrap(),
                    length,
                },
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                },
            })
        }))
    }
}

#[test]
fn the_size_settings_of_web_pages_and_text_do_not_bound_content_only_debar_finds() {
    const REQUIREMENT: &str =
        "The Size Settings Of Web Pages And Text Do Not Bound Content Only Debar Finds";
    let modules: [&dyn FormatModule; 3] =
        [&HOLDS_A_PART_ONLY_DEBAR_FINDS, &HTML_PAGES, &PLAIN_TEXT];
    let setting_and_limit = [
        ("limits.normalised-page-size", Limit::LargestNormalisedPage),
        (
            "limits.page-without-tags-size",
            Limit::LargestPageWithoutTags,
        ),
        ("limits.normalised-text-size", Limit::LargestNormalisedText),
    ];
    for (image, content, wanted) in [
        (
            page_image_typing_the_outputs(),
            PAGE,
            vec![WITHOUT_COMMENTS, WITHOUT_TAGS],
        ),
        (
            text_image_typing_the_outputs(),
            TEXT,
            vec![IN_NORMALISED_TEXT, IN_OWN_BYTES],
        ),
    ] {
        let image = Image::open(&image).unwrap();
        for value in ["1B", "unbounded"] {
            let found = scan_with_modules(
                &image,
                &Held(&[OUTPUTS_MAGIC, content].concat()),
                &settings(&setting_and_limit.map(|(setting, _)| (setting, value.to_owned()))),
                FormatModules::new(&modules),
                &mut Unobserved,
            );
            assert_eq!(complete(found), wanted, "{REQUIREMENT}: {value}");
        }
        let without_added_time = scan_with_modules(
            &image,
            &Held(&[OUTPUTS_MAGIC, content].concat()),
            &settings(&[("limits.extra-content-work", "0ms".to_owned())]),
            FormatModules::new(&modules),
            &mut Unobserved,
        );
        assert!(
            without_added_time
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::AddedScanTime),
            "{REQUIREMENT}: {:?}",
            without_added_time.limits
        );
    }
}

struct FactsBeyondOnePerByte;

static FACTS_BEYOND_ONE_PER_BYTE: FactsBeyondOnePerByte = FactsBeyondOnePerByte;

struct Facts {
    left: u64,
}

impl FormatModule for FactsBeyondOnePerByte {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Xar]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Facts {
            left: object.length().saturating_add(OUTPUTS_BEYOND_ONE_PER_BYTE),
        }))
    }
}

impl<'o> PartSource<'o> for Facts {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left = self.left.saturating_sub(1);
        Ok(Some(ModuleOutput::Fact(Fact::ExternalLink)))
    }
}

#[test]
fn limits_excess_container_records_bounds_the_records_read_from_one_scans_containers_beyond_one_for_each_of_their_bytes()
 {
    const REQUIREMENT: &str = "limits.excess-container-records Bounds The Records Read From One Scan's Containers Beyond One For Each Of Their Bytes";
    let image = outputs_image();
    let image = Image::open(&image).unwrap();
    let object = b"TOYC and some bytes";
    let modules: [&dyn FormatModule; 1] = [&FACTS_BEYOND_ONE_PER_BYTE];
    let scanned = |most: u64| {
        scan_with_modules(
            &image,
            &Held(object),
            &settings(&[("limits.excess-container-records", most.to_string())]),
            FormatModules::new(&modules),
            &mut Unobserved,
        )
    };
    complete(scanned(OUTPUTS_BEYOND_ONE_PER_BYTE));
    let bound = OUTPUTS_BEYOND_ONE_PER_BYTE - 1;
    let beyond = scanned(bound);
    let most_taken = bound + u64::try_from(object.len()).unwrap();
    assert!(
        matches!(
            beyond.completion,
            Completion::Incomplete(ScanFailure::ModuleOutputsBeyondBound { most }) if most == most_taken
        ),
        "{REQUIREMENT}: {:?}",
        beyond.completion
    );
}

fn file_holding(test: &str, contents: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    write_file_atomically(&path, contents).unwrap();
    path
}

#[test]
fn limits_reads_per_scanned_byte_bounds_the_bytes_one_scan_reads_from_the_file() {
    const REQUIREMENT: &str =
        "limits.reads-per-scanned-byte Bounds The Bytes One Scan Reads From The File";
    let image = text_image();
    let image = Image::open(&image).unwrap();
    let path = file_holding("reads-per-scanned-byte", TEXT);
    let room_for_the_file_and_its_normalised_text = 2 * TEXT.len();
    let scan_size = bytes(room_for_the_file_and_its_normalised_text);
    for reads in [1u64, 3, 8] {
        let settings = settings(&[
            ("limits.scan-size", scan_size.clone()),
            ("limits.reads-per-scanned-byte", reads.to_string()),
        ]);
        assert_eq!(
            settings.read_allowance(),
            reads * u64::try_from(room_for_the_file_and_its_normalised_text).unwrap(),
            "{REQUIREMENT}"
        );
    }
    let scanned = |reads: u64| {
        let settings = settings(&[
            ("limits.scan-size", scan_size.clone()),
            ("limits.reads-per-scanned-byte", reads.to_string()),
        ]);
        let file = ScannedFile::open(&path, settings.read_allowance()).unwrap();
        let report = scan(&image, &file, &settings, &mut Unobserved);
        (report, file.bytes_read())
    };
    let (report, read) = scanned(8);
    complete(report);
    assert!(
        read <= 8 * u64::try_from(TEXT.len()).unwrap(),
        "{REQUIREMENT}"
    );
    let (report, _) = scanned(0);
    assert!(
        matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::Input(InputError::AllowanceSpent { .. }))
        ),
        "{REQUIREMENT}: {:?}",
        report.completion
    );
    a_pdf_holding_no_produced_bytes_keeps_its_allowance(REQUIREMENT);
    a_pdf_stream_decoded_again_builds_its_source_at_most_once_more_for_each_filter(REQUIREMENT);
}

const RETRIED_FLATE_FILTERS: usize = 8;

fn pdf_with_one_stream(data: &[u8], filters: usize) -> Vec<u8> {
    let mut document = b"%PDF-1.5\n".to_vec();
    document.extend_from_slice(
        format!(
            "1 0 obj\n<< /Filter [{}] /Length {}>>\nstream\n",
            "/FlateDecode ".repeat(filters),
            data.len()
        )
        .as_bytes(),
    );
    document.extend_from_slice(data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn searched_for_an_end_record(document: &[u8]) -> u64 {
    const SEARCHED_AT_ONCE: usize = 64 * 1024;
    const SEARCHED_TWICE_WHERE_TWO_MEET: usize = 3;
    let further = document.len().saturating_sub(SEARCHED_AT_ONCE);
    let meetings = further.div_ceil(SEARCHED_AT_ONCE - SEARCHED_TWICE_WHERE_TWO_MEET);
    u64::try_from(document.len() + meetings * SEARCHED_TWICE_WHERE_TWO_MEET).unwrap()
}

fn after_a_first_line_that_inflates_to_nothing(second_line: &[u8]) -> Vec<u8> {
    [&[0x78, 0x9c, b'\r'], second_line].concat()
}

fn a_pdf_stream_decoded_again_builds_its_source_at_most_once_more_for_each_filter(
    requirement: &str,
) {
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let payload: Vec<u8> = (0..64 * 1024u32)
        .flat_map(|at| format!("{at:x} ").into_bytes())
        .collect();
    let once = zlib(&payload);
    let mut retried = payload.clone();
    for _ in 0..RETRIED_FLATE_FILTERS {
        retried = after_a_first_line_that_inflates_to_nothing(&zlib(&retried));
    }
    let nothing_held = [
        ("memory.produced-bytes", "0B".to_owned()),
        ("memory.decoder", "0B".to_owned()),
    ];
    let test = "reads-per-scanned-byte-pdf-stream-filters";
    let built_once =
        report_from_the_file(&image, test, &pdf_with_one_stream(&once, 1), &nothing_held);
    let retried_document = pdf_with_one_stream(&retried, RETRIED_FLATE_FILTERS);
    let built_for_each_filter =
        report_from_the_file(&image, test, &retried_document, &nothing_held);
    for scanned in [&built_once, &built_for_each_filter] {
        assert!(
            matches!(scanned.report.completion, Completion::Complete),
            "{requirement}: {test} {:?}",
            scanned.report.completion
        );
    }
    let filters = u64::try_from(RETRIED_FLATE_FILTERS).unwrap();
    let retried_length = u64::try_from(retried.len()).unwrap();
    let searched = searched_for_an_end_record(&retried_document);
    let most = (filters + 1) * retried_length + searched;
    let least = filters * retried_length + searched;
    let read_again = built_for_each_filter.bytes_read_again;
    assert!(
        built_once.bytes_read_again == searched_for_an_end_record(&pdf_with_one_stream(&once, 1))
            && (least..most).contains(&read_again),
        "{requirement}: {test} read {read_again} bytes again for {RETRIED_FLATE_FILTERS} retried filters, outside {least}..{most}"
    );
}

fn a_pdf_holding_no_produced_bytes_keeps_its_allowance(requirement: &str) {
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let document = pdf_with_scripts_in_one_object_stream(8, 0);
    let test = "reads-per-scanned-byte-pdf-holding-nothing";
    let one_read = || ("limits.reads-per-scanned-byte", "1".to_owned());
    let held = report_from_the_file(&image, test, &document, &[one_read()]);
    let read_again = report_from_the_file(
        &image,
        test,
        &document,
        &[one_read(), ("memory.produced-bytes", "0B".to_owned())],
    );
    for scanned in [&held, &read_again] {
        assert!(
            matches!(scanned.report.completion, Completion::Complete),
            "{requirement}: {test} {:?}",
            scanned.report.completion
        );
    }
    assert_eq!(
        detected(&read_again.report),
        detected(&held.report),
        "{requirement}: {test}"
    );
    assert!(
        read_again.bytes_read_again <= held.bytes_read_again,
        "{requirement}: {test} read {} bytes again holding nothing and {} holding the stream",
        read_again.bytes_read_again,
        held.bytes_read_again
    );
    assert_eq!(
        read_again.bytes_read, held.bytes_read,
        "{requirement}: {test} drew {} bytes from the allowance holding nothing and {} holding the stream",
        read_again.bytes_read, held.bytes_read
    );
}

fn compressed_image() -> Vec<u8> {
    compressed_image_builder().finish().unwrap()
}

fn compressed_image_builder() -> ImageBuilder {
    let mut builder = builder_typing(GZIP_MAGIC, ObjectKind::Gzip);
    builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
    for kind in [
        ObjectKind::Gzip,
        ObjectKind::Zip,
        ObjectKind::Text,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    add_body(&mut builder, RAW, IN_A_MEMBER, b"MEMBER-END-MARK");
    builder
}

fn member_contents() -> Vec<u8> {
    let mut contents = Vec::new();
    for line in 0..MEMBER_LINES {
        contents.extend_from_slice(format!("line {line} of a member\n").as_bytes());
    }
    contents.extend_from_slice(b"MEMBER-END-MARK\n");
    contents
}

fn gzip_file(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn zip_file_with_a_member_sized_only_in_its_central_directory(
    name: &str,
    contents: &[u8],
) -> Vec<u8> {
    const DEFLATED: u16 = 8;
    const VERSION: u16 = 20;
    const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    let deflated = encoder.finish().unwrap();
    let mut crc = Crc::new();
    crc.update(contents);
    let sizes = |into: &mut Vec<u8>| {
        into.extend_from_slice(&crc.sum().to_le_bytes());
        into.extend_from_slice(&u32::try_from(deflated.len()).unwrap().to_le_bytes());
        into.extend_from_slice(&u32::try_from(contents.len()).unwrap().to_le_bytes());
    };
    let header_start = |into: &mut Vec<u8>| {
        into.extend_from_slice(&VERSION.to_le_bytes());
        into.extend_from_slice(&SIZES_IN_A_DATA_DESCRIPTOR.to_le_bytes());
        into.extend_from_slice(&DEFLATED.to_le_bytes());
        into.extend_from_slice(&0u32.to_le_bytes());
    };
    let name_and_extra_lengths = |into: &mut Vec<u8>| {
        into.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        into.extend_from_slice(&0u16.to_le_bytes());
    };

    let mut file = b"PK\x03\x04".to_vec();
    header_start(&mut file);
    file.extend_from_slice(&[0; 12]);
    name_and_extra_lengths(&mut file);
    file.extend_from_slice(name.as_bytes());
    file.extend_from_slice(&deflated);
    file.extend_from_slice(b"PK\x07\x08");
    sizes(&mut file);

    let central_directory_at = u32::try_from(file.len()).unwrap();
    file.extend_from_slice(b"PK\x01\x02");
    file.extend_from_slice(&VERSION.to_le_bytes());
    header_start(&mut file);
    sizes(&mut file);
    name_and_extra_lengths(&mut file);
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&0u32.to_le_bytes());
    file.extend_from_slice(&0u32.to_le_bytes());
    file.extend_from_slice(name.as_bytes());
    let central_directory_size = u32::try_from(file.len()).unwrap() - central_directory_at;

    file.extend_from_slice(b"PK\x05\x06");
    file.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
    file.extend_from_slice(&central_directory_size.to_le_bytes());
    file.extend_from_slice(&central_directory_at.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file
}

struct ScannedFromTheFile {
    verdict: Verdict,
    detections: Vec<String>,
    limits_reached: usize,
    bytes_read: u64,
    bytes_read_again: u64,
    work_spent: u64,
    pages_opened_from_the_spill: u64,
}

fn scanned_from_the_file(
    image: &Image<'_>,
    test: &str,
    contents: &[u8],
    produced_bytes: Option<&str>,
) -> ScannedFromTheFile {
    let path = file_holding(test, contents);
    let given: Vec<(&str, String)> = produced_bytes
        .map(|value| ("memory.produced-bytes", value.to_owned()))
        .into_iter()
        .collect();
    let settings = settings(&given);
    let file = ScannedFile::open(&path, settings.read_allowance()).unwrap();
    let report = scan(image, &file, &settings, &mut Unobserved);
    let verdict = report.verdict;
    let limits_reached = report.limits.len();
    let work_spent = report.work_spent;
    let pages_opened_from_the_spill = report.pages_opened_from_the_spill;
    ScannedFromTheFile {
        work_spent,
        pages_opened_from_the_spill,
        verdict,
        detections: complete(report),
        limits_reached,
        bytes_read: file.bytes_read(),
        bytes_read_again: file.bytes_read_again(),
    }
}

#[test]
fn memory_produced_bytes_leaves_detections_unchanged_in_a_decompressed_gzip_or_zip_member() {
    const REQUIREMENT: &str =
        "memory.produced-bytes Leaves Detections Unchanged In A Decompressed Gzip Or ZIP Member";
    let image = compressed_image();
    let image = Image::open(&image).unwrap();
    let contents = member_contents();
    for (test, file) in [
        ("produced-bytes-gzip", gzip_file(&contents)),
        (
            "produced-bytes-zip",
            zip_file_with_a_member_sized_only_in_its_central_directory("member.txt", &contents),
        ),
    ] {
        let held = scanned_from_the_file(&image, test, &file, None);
        let spilled = scanned_from_the_file(&image, test, &file, Some("0B"));
        assert_eq!(held.detections, [IN_A_MEMBER], "{REQUIREMENT}: {test}");
        assert_eq!(spilled.detections, held.detections, "{REQUIREMENT}: {test}");
        assert_eq!(spilled.verdict, held.verdict, "{REQUIREMENT}: {test}");
        assert!(
            spilled.bytes_read <= held.bytes_read,
            "{REQUIREMENT}: {test} read {} bytes of the file at 0B and {} at the default",
            spilled.bytes_read,
            held.bytes_read
        );
    }
}

const LESS_THAN_ONE_SPILL_STEP: &str = "16MiB";
const ONE_SPILL_STEP_AND_MORE: &str = "32MiB";

struct SeenWithASpillSpace {
    verdict: Verdict,
    completion: Completion,
    detections: Vec<String>,
    limits: Vec<Limit>,
}

fn seen_with_a_spill_space(
    image: &Image<'_>,
    file: &[u8],
    spill_space: &str,
) -> SeenWithASpillSpace {
    let settings = settings(&[
        ("memory.produced-bytes", "0B".to_owned()),
        ("spill.space", spill_space.to_owned()),
    ]);
    let report = scan(image, &Held(file), &settings, &mut Unobserved);
    let mut detections: Vec<String> = report
        .reported
        .iter()
        .map(|reported| reported.name.to_string())
        .collect();
    detections.sort();
    detections.dedup();
    SeenWithASpillSpace {
        verdict: report.verdict,
        completion: report.completion,
        detections,
        limits: report.limits.iter().map(|reached| reached.limit).collect(),
    }
}

#[test]
fn spill_space_refuses_produced_content_past_its_steps_at_the_same_point_on_every_run() {
    const REQUIREMENT: &str =
        "spill.space Refuses Produced Content Past Its Steps At The Same Point On Every Run";
    let image = compressed_image();
    let image = Image::open(&image).unwrap();
    let file = gzip_file(&member_contents());

    let unbounded = seen_with_a_spill_space(&image, &file, "unbounded");
    assert_eq!(unbounded.detections, [IN_A_MEMBER], "{REQUIREMENT}");
    assert!(
        unbounded.limits.is_empty(),
        "{REQUIREMENT}: {:?}",
        unbounded.limits
    );

    for within_its_steps in ["auto", ONE_SPILL_STEP_AND_MORE] {
        let within = seen_with_a_spill_space(&image, &file, within_its_steps);
        assert_eq!(
            within.detections, unbounded.detections,
            "{REQUIREMENT}: {within_its_steps}"
        );
        assert_eq!(
            within.verdict, unbounded.verdict,
            "{REQUIREMENT}: {within_its_steps}"
        );
        assert_eq!(
            within.limits, unbounded.limits,
            "{REQUIREMENT}: {within_its_steps}"
        );
    }

    let refused = seen_with_a_spill_space(&image, &file, LESS_THAN_ONE_SPILL_STEP);
    assert!(
        refused.detections.is_empty(),
        "{REQUIREMENT}: {:?}",
        refused.detections
    );
    assert_eq!(refused.limits, [Limit::SpillSpace], "{REQUIREMENT}");
    assert!(
        matches!(refused.completion, Completion::LimitReached),
        "{REQUIREMENT}: {:?}",
        refused.completion
    );
    let again = seen_with_a_spill_space(&image, &file, LESS_THAN_ONE_SPILL_STEP);
    assert_eq!(again.detections, refused.detections, "{REQUIREMENT}");
    assert_eq!(again.verdict, refused.verdict, "{REQUIREMENT}");
    assert_eq!(again.limits, refused.limits, "{REQUIREMENT}");
}

#[test]
fn a_file_listed_as_a_false_positive_that_reaches_spill_space_is_trusted() {
    use sha2::{Digest as _, Sha256};
    let file = gzip_file(&member_contents());
    let mut builder = compressed_image_builder();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(file.len()).unwrap()),
            digest: Digest::Sha256(Sha256::digest(&file).into()),
            name: "Test.TrustedGzip",
            indicator: Indicator::Strong,
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();

    let refused = seen_with_a_spill_space(&image, &file, LESS_THAN_ONE_SPILL_STEP);

    assert_eq!(refused.limits, [Limit::SpillSpace]);
    assert_eq!(refused.verdict, Verdict::Trusted);
}

const CABINET_MAGIC: &[u8] = b"MSCF";
const CABINET_HEADER_BYTES: usize = 36;
const CABINET_FOLDER_BYTES: usize = 8;
const CABINET_FILE_ENTRY_FIXED_BYTES: usize = 16;
const CABINET_BLOCK_HEADER_BYTES: usize = 8;
const CABINET_BLOCK_DATA_BYTES: usize = 32 * 1024;
const CABINET_MSZIP: u16 = 1;
const CABINET_QUANTUM: u16 = 2;
const CABINET_LZX: u16 = 3;
const CABINET_LZX_WINDOW_BITS: u16 = 16;
const CABINET_QUANTUM_WINDOW_BITS: u16 = 16;
const MSZIP_MARK: &[u8] = b"CK";
const LZX_UNCOMPRESSED_BLOCK: u64 = 3;
const LZX_BLOCK_HEADER_BITS: u32 = 27;
const LZX_REPEATED_OFFSETS_AT_START: [u32; 3] = [1, 1, 1];
const DECODED_PAST_A_MEBIBYTE: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
enum CabinetCompression {
    Mszip,
    Lzx,
    Quantum,
}

fn mszip_cabinet_with_one_file(contents: &[u8]) -> Vec<u8> {
    cabinet_of(CabinetCompression::Mszip, &[contents.to_vec()])
}

fn cabinet_of(compression: CabinetCompression, files: &[Vec<u8>]) -> Vec<u8> {
    let folder = files.concat();
    let (blocks, compression_code) = match compression {
        CabinetCompression::Mszip => (mszip_blocks(&folder), CABINET_MSZIP),
        CabinetCompression::Lzx => (
            lzx_uncompressed_frames(&folder),
            CABINET_LZX | CABINET_LZX_WINDOW_BITS << 8,
        ),
        CabinetCompression::Quantum => (
            quantum_blocks(&folder),
            CABINET_QUANTUM | CABINET_QUANTUM_WINDOW_BITS << 8,
        ),
    };
    let names: Vec<Vec<u8>> = (0..files.len())
        .map(|index| format!("f{index}\0").into_bytes())
        .collect();
    let files_at = CABINET_HEADER_BYTES + CABINET_FOLDER_BYTES;
    let data_at = files_at
        + names
            .iter()
            .map(|name| CABINET_FILE_ENTRY_FIXED_BYTES + name.len())
            .sum::<usize>();
    let length = data_at
        + blocks
            .iter()
            .map(|(payload, _)| CABINET_BLOCK_HEADER_BYTES + payload.len())
            .sum::<usize>();
    let mut cabinet = Vec::with_capacity(length);
    cabinet.extend_from_slice(CABINET_MAGIC);
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&u32::try_from(length).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&u32::try_from(files_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&[3, 1]);
    cabinet.extend_from_slice(&1u16.to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(files.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0; 6]);
    cabinet.extend_from_slice(&u32::try_from(data_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(blocks.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&compression_code.to_le_bytes());
    let mut offset_in_the_folder = 0usize;
    for (file, name) in files.iter().zip(&names) {
        cabinet.extend_from_slice(&u32::try_from(file.len()).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&u32::try_from(offset_in_the_folder).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&[0; 8]);
        cabinet.extend_from_slice(name);
        offset_in_the_folder += file.len();
    }
    for (payload, decoded_length) in &blocks {
        cabinet.extend_from_slice(&0u32.to_le_bytes());
        cabinet.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&u16::try_from(*decoded_length).unwrap().to_le_bytes());
        cabinet.extend_from_slice(payload);
    }
    cabinet
}

fn mszip_blocks(folder: &[u8]) -> Vec<(Vec<u8>, usize)> {
    folder
        .chunks(CABINET_BLOCK_DATA_BYTES)
        .map(|block| {
            (
                [MSZIP_MARK, &mszip_frames::mszip_deflated(block).unwrap()].concat(),
                block.len(),
            )
        })
        .collect()
}

fn quantum_blocks(folder: &[u8]) -> Vec<(Vec<u8>, usize)> {
    let window_bits = u32::from(CABINET_QUANTUM_WINDOW_BITS);
    let steps = quantum_compression::quantum_steps(
        folder,
        quantum_compression::QuantumSettings {
            window_bits,
            matches: quantum_compression::QuantumMatches::WithinTheWindow,
        },
    );
    quantum_compression::quantum_frames(&steps, window_bits)
        .unwrap()
        .into_iter()
        .zip(folder.chunks(CABINET_BLOCK_DATA_BYTES))
        .map(|(frame, contents)| (frame, contents.len()))
        .collect()
}

fn lzx_uncompressed_frames(folder: &[u8]) -> Vec<(Vec<u8>, usize)> {
    folder
        .chunks(CABINET_BLOCK_DATA_BYTES)
        .enumerate()
        .map(|(index, frame)| {
            let mut header = LZX_UNCOMPRESSED_BLOCK << 24 | u64::try_from(frame.len()).unwrap();
            let translation_flag_bits = u32::from(index == 0);
            let mut header_bits = LZX_BLOCK_HEADER_BITS + translation_flag_bits;
            let padding = 16 - header_bits % 16;
            header <<= padding;
            header_bits += padding;
            let mut packed = Vec::with_capacity(frame.len() + 16);
            for word in (0..header_bits / 16).rev() {
                let bits = u16::try_from(header >> (16 * word) & 0xffff).unwrap();
                packed.extend_from_slice(&bits.to_le_bytes());
            }
            for offset in LZX_REPEATED_OFFSETS_AT_START {
                packed.extend_from_slice(&offset.to_le_bytes());
            }
            packed.extend_from_slice(frame);
            if frame.len() % 2 == 1 {
                packed.push(0);
            }
            (packed, frame.len())
        })
        .collect()
}

fn archives_image() -> Vec<u8> {
    archives_image_matching(&[
        ObjectKind::Xz,
        ObjectKind::SevenZip,
        ObjectKind::MicrosoftCabinet,
        ObjectKind::BinaryData,
        ObjectKind::Text,
    ])
}

fn archives_image_matching(matched: &[ObjectKind]) -> Vec<u8> {
    let mut builder = builder_typing(XZ_MAGIC, ObjectKind::Xz);
    builder.add_type_magic(MagicTable::Files, 0, SEVEN_ZIP_MAGIC, ObjectKind::SevenZip);
    builder.add_type_magic(
        MagicTable::Files,
        0,
        CABINET_MAGIC,
        ObjectKind::MicrosoftCabinet,
    );
    for kind in [
        ObjectKind::Xz,
        ObjectKind::SevenZip,
        ObjectKind::MicrosoftCabinet,
        ObjectKind::BinaryData,
        ObjectKind::Text,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: if matched.contains(&kind) {
                    vec![RAW]
                } else {
                    Vec::new()
                },
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    add_body(&mut builder, RAW, IN_A_MEMBER, b"MEMBER-END-MARK");
    builder.finish().unwrap()
}

fn decoded_past_a_mebibyte() -> Vec<u8> {
    let mut contents = Vec::with_capacity(DECODED_PAST_A_MEBIBYTE + 64);
    let mut line = 0u32;
    while contents.len() < DECODED_PAST_A_MEBIBYTE {
        contents.extend_from_slice(format!("line {line} of a decoded member\n").as_bytes());
        line += 1;
    }
    contents.extend_from_slice(b"MEMBER-END-MARK\n");
    contents
}

#[test]
fn memory_produced_bytes_leaves_an_xz_file_a_7z_member_and_a_cab_file_decoded_once() {
    const REQUIREMENT: &str =
        "memory.produced-bytes Leaves An Xz File, A 7z Member And A CAB File Decoded Once";
    let image = archives_image();
    let image = Image::open(&image).unwrap();
    let contents = decoded_past_a_mebibyte();
    for (test, file) in [
        (
            "decoded-once-xz",
            xz_with_a_large_dictionary(&contents, &[]),
        ),
        ("decoded-once-7z", seven_zip_with_one_file(&contents, 1)),
        ("decoded-once-cab", mszip_cabinet_with_one_file(&contents)),
    ] {
        let held = scanned_from_the_file(&image, test, &file, None);
        let spilled = scanned_from_the_file(&image, test, &file, Some("0B"));
        assert_eq!(held.detections, [IN_A_MEMBER], "{REQUIREMENT}: {test}");
        assert_eq!(spilled.detections, held.detections, "{REQUIREMENT}: {test}");
        assert_eq!(spilled.verdict, held.verdict, "{REQUIREMENT}: {test}");
        assert!(
            spilled.bytes_read <= held.bytes_read,
            "{REQUIREMENT}: {test} read {} bytes of the file at 0B and {} at the default",
            spilled.bytes_read,
            held.bytes_read
        );
        let spent_beyond_the_default = spilled.work_spent - held.work_spent;
        assert_eq!(held.pages_opened_from_the_spill, 0, "{REQUIREMENT}: {test}");
        assert_eq!(
            spilled.pages_opened_from_the_spill,
            pages_spilled_holding_none(contents.len()),
            "{REQUIREMENT}: {test} opens each page it spills once"
        );
        assert_eq!(
            spent_beyond_the_default,
            spilled.pages_opened_from_the_spill * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL,
            "{REQUIREMENT}: {test} spent {} of its scan work limit at 0B and {} at the default, other than one opening of each page it spilled",
            spilled.work_spent,
            held.work_spent
        );
    }
}

const SPILL_PAGE_BYTES: u64 = 4096;
const CHUNKS_THE_STORE_KEEPS_IN_MEMORY: u64 = 2;
const STORE_CHUNK_BYTES: u64 = 128 * 1024;

fn pages_spilled_holding_none(length: usize) -> u64 {
    u64::try_from(length)
        .unwrap()
        .div_ceil(STORE_CHUNK_BYTES)
        .saturating_sub(CHUNKS_THE_STORE_KEEPS_IN_MEMORY)
        * (STORE_CHUNK_BYTES / SPILL_PAGE_BYTES)
}
const MEASURED_NANOSECONDS_TO_OPEN_A_SPILLED_PAGE: [(&str, u64); 2] = [
    ("x86_64, AMD EPYC 9V74, run 48303917684", 4_294),
    ("arm64, Neoverse-N2, run 48303917684", 3_065),
];

#[test]
fn each_page_opened_from_the_spill_counts_its_measured_cost_against_the_scan_work_limit() {
    const REQUIREMENT: &str =
        "Each Page Opened From The Spill Counts Its Measured Cost Against The Scan Work Limit";
    let image = compressed_image();
    let image = Image::open(&image).unwrap();
    let contents = member_contents().repeat(8);
    let file = gzip_file(&contents);
    let test = "spilled-pages-charged";

    let unbounded = scanned_from_the_file(&image, test, &file, Some("unbounded"));
    let spilling_nothing = scanned_from_the_file(&image, test, &file, None);
    let spilled = scanned_from_the_file(&image, test, &file, Some("0B"));

    assert_eq!(unbounded.detections, [IN_A_MEMBER], "{REQUIREMENT}");
    assert_eq!(spilled.detections, unbounded.detections, "{REQUIREMENT}");
    assert_eq!(
        spilling_nothing.work_spent, unbounded.work_spent,
        "{REQUIREMENT}: a scan that spills nothing is charged as if there were no spill"
    );
    let spent_reading_back = spilled.work_spent - unbounded.work_spent;
    let pages_spilled = pages_spilled_holding_none(contents.len());
    assert_eq!(unbounded.pages_opened_from_the_spill, 0, "{REQUIREMENT}");
    assert_eq!(
        spilling_nothing.pages_opened_from_the_spill, 0,
        "{REQUIREMENT}"
    );
    assert_eq!(
        spilled.pages_opened_from_the_spill, pages_spilled,
        "{REQUIREMENT}: each spilled page is opened once"
    );
    assert_eq!(
        spent_reading_back,
        spilled.pages_opened_from_the_spill * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL,
        "{REQUIREMENT}: {spent_reading_back} units for its {pages_spilled} spilled pages, each opened once"
    );
    let nanoseconds_a_unit =
        1_000_000.0 / f64::from(u32::try_from(work_units_a_millisecond()).unwrap());
    let charged_nanoseconds =
        f64::from(u32::try_from(UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL).unwrap())
            * nanoseconds_a_unit;
    for (machine, measured) in MEASURED_NANOSECONDS_TO_OPEN_A_SPILLED_PAGE {
        let measured = f64::from(u32::try_from(measured).unwrap());
        assert!(
            measured <= charged_nanoseconds,
            "{REQUIREMENT}: on {machine} opening a spilled page took {measured} ns, longer than the {charged_nanoseconds:.0} ns it is charged"
        );
        assert!(
            measured <= 2.0 * charged_nanoseconds,
            "{REQUIREMENT}: on {machine} opening a spilled page took {measured} ns, more than twice the {charged_nanoseconds:.0} ns it is charged"
        );
    }
}

fn scanned_spilled_with_a_read_ahead(
    image: &Image<'_>,
    test: &str,
    contents: &[u8],
    read_ahead: Option<&str>,
) -> ScannedFromTheFile {
    let path = file_holding(test, contents);
    let mut given = vec![("memory.produced-bytes", "0B".to_owned())];
    given.extend(read_ahead.map(|value| ("memory.read-ahead", value.to_owned())));
    let settings = settings(&given);
    let file = ScannedFile::open(&path, settings.read_allowance()).unwrap();
    let report = scan(image, &file, &settings, &mut Unobserved);
    ScannedFromTheFile {
        work_spent: report.work_spent,
        pages_opened_from_the_spill: report.pages_opened_from_the_spill,
        verdict: report.verdict,
        limits_reached: report.limits.len(),
        detections: complete(report),
        bytes_read: file.bytes_read(),
        bytes_read_again: file.bytes_read_again(),
    }
}

fn zip_file_with_a_stored_member(name: &str, contents: &[u8]) -> Vec<u8> {
    const STORED: u16 = 0;
    const VERSION: u16 = 20;
    let mut crc = Crc::new();
    crc.update(contents);
    let length = u32::try_from(contents.len()).unwrap();
    let header = |into: &mut Vec<u8>| {
        into.extend_from_slice(&VERSION.to_le_bytes());
        into.extend_from_slice(&0u16.to_le_bytes());
        into.extend_from_slice(&STORED.to_le_bytes());
        into.extend_from_slice(&0u32.to_le_bytes());
        into.extend_from_slice(&crc.sum().to_le_bytes());
        into.extend_from_slice(&length.to_le_bytes());
        into.extend_from_slice(&length.to_le_bytes());
        into.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        into.extend_from_slice(&0u16.to_le_bytes());
    };

    let mut file = b"PK\x03\x04".to_vec();
    header(&mut file);
    file.extend_from_slice(name.as_bytes());
    file.extend_from_slice(contents);

    let central_directory_at = u32::try_from(file.len()).unwrap();
    file.extend_from_slice(b"PK\x01\x02");
    file.extend_from_slice(&VERSION.to_le_bytes());
    header(&mut file);
    file.extend_from_slice(&[0; 14]);
    file.extend_from_slice(name.as_bytes());
    let central_directory_size = u32::try_from(file.len()).unwrap() - central_directory_at;

    file.extend_from_slice(b"PK\x05\x06");
    file.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
    file.extend_from_slice(&central_directory_size.to_le_bytes());
    file.extend_from_slice(&central_directory_at.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file
}

fn read_ahead_given(value: &str) -> Result<EffectiveSettings, impl std::fmt::Debug> {
    EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![("memory.read-ahead".to_owned(), value.to_owned())],
    })
}

const PAGES_LOOKED_AT_FOR_A_PARTITION_TABLE: u64 = 3;

#[test]
fn memory_read_ahead_keeps_open_every_spilled_page_the_touch_model_holds() {
    const REQUIREMENT: &str =
        "memory.read-ahead Keeps Open Every Spilled Page The Touch Model Holds";
    const MEBIBYTE: usize = 1024 * 1024;
    let image = compressed_image();
    let image = Image::open(&image).unwrap();
    let gzip_holding_a_stored_member = |length: usize| {
        let mut contents = Vec::with_capacity(length + 64);
        let mut line = 0u32;
        while contents.len() < length {
            contents.extend_from_slice(format!("line {line} of a member\n").as_bytes());
            line += 1;
        }
        contents.extend_from_slice(b"MEMBER-END-MARK\n");
        let archive = zip_file_with_a_stored_member("member.txt", &contents);
        (
            gzip_file(&archive),
            pages_spilled_holding_none(archive.len()),
        )
    };

    let (file, spilled) = gzip_holding_a_stored_member(3 * MEBIBYTE);
    let test = "read-ahead-keeps-the-model";
    let at_the_default = scanned_spilled_with_a_read_ahead(&image, test, &file, None);
    let larger = scanned_spilled_with_a_read_ahead(&image, test, &file, Some("64MiB"));
    assert_eq!(at_the_default.detections, [IN_A_MEMBER], "{REQUIREMENT}");
    assert_eq!(
        at_the_default.pages_opened_from_the_spill, spilled,
        "{REQUIREMENT}: each spilled page is opened once"
    );
    assert_eq!(
        larger.detections, at_the_default.detections,
        "{REQUIREMENT}"
    );
    assert_eq!(larger.verdict, at_the_default.verdict, "{REQUIREMENT}");
    assert_eq!(
        larger.work_spent, at_the_default.work_spent,
        "{REQUIREMENT}"
    );
    assert_eq!(
        larger.pages_opened_from_the_spill, at_the_default.pages_opened_from_the_spill,
        "{REQUIREMENT}"
    );

    let (file, spilled) = gzip_holding_a_stored_member(6 * MEBIBYTE);
    let test = "read-ahead-gives-up-the-least-recent";
    let at_the_default = scanned_spilled_with_a_read_ahead(&image, test, &file, None);
    let holding_it_all = scanned_spilled_with_a_read_ahead(&image, test, &file, Some("8MiB"));
    assert_eq!(at_the_default.detections, [IN_A_MEMBER], "{REQUIREMENT}");
    assert_eq!(holding_it_all.detections, [IN_A_MEMBER], "{REQUIREMENT}");
    assert_eq!(
        at_the_default.pages_opened_from_the_spill,
        3 * spilled + PAGES_LOOKED_AT_FOR_A_PARTITION_TABLE,
        "{REQUIREMENT}: past the model each spilled page is given up before it is read again"
    );
    assert_eq!(
        holding_it_all.pages_opened_from_the_spill, spilled,
        "{REQUIREMENT}: each spilled page is opened once at 8 MiB"
    );

    assert!(read_ahead_given("4MiB").is_ok(), "{REQUIREMENT}");
    assert!(read_ahead_given("1GiB").is_ok(), "{REQUIREMENT}");
    for refused in ["4095KiB", "0B", "unbounded", "1025MiB"] {
        let refusal = format!("{:?}", read_ahead_given(refused).unwrap_err());
        assert!(
            refusal.contains("MiB") || refusal.contains("GiB"),
            "{REQUIREMENT}: {refused} is refused naming the size it takes: {refusal}"
        );
    }
}

#[test]
fn a_library_scan_with_the_default_settings_spills_a_large_7z_member_and_reaches_the_file_after_it()
{
    let image = archives_image_matching(&[ObjectKind::BinaryData, ObjectKind::Text]);
    let image = Image::open(&image).unwrap();
    let mut large = Vec::with_capacity(20 * 1024 * 1024 + 64);
    let mut line = 0u32;
    while large.len() < 20 * 1024 * 1024 {
        large.extend_from_slice(format!("line {line} of a large member\n").as_bytes());
        line += 1;
    }
    let after = b"the file after it: MEMBER-END-MARK\n".to_vec();
    let stored = [0x01, 0x01, 0x00];
    let archive = seven_zip_files_in_a_folder(
        &[[large.as_slice(), after.as_slice()].concat()],
        &stored,
        &[large.len() + after.len()],
        2,
        &[large.len()],
    );

    let report = scan(
        &image,
        &archive.as_slice(),
        &ScanSettings::default(),
        &mut Unobserved,
    );

    assert!(
        report
            .reported
            .iter()
            .any(|reported| reported.name == IN_A_MEMBER),
        "{report:?}"
    );
}

struct ScanningAgainFromAnObserver<'i, 's> {
    image: &'i Image<'i>,
    file: &'i [u8],
    settings: ScanSettings<'s>,
    nested: Option<ScanReport>,
}

impl ObjectObserver for ScanningAgainFromAnObserver<'_, '_> {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {
        if self.nested.is_none() {
            self.nested = Some(scan(
                self.image,
                &self.file,
                &self.settings,
                &mut Unobserved,
            ));
        }
    }
}

struct WaitingForAnotherThreadsScan<'w> {
    waiting: &'w Mutex<mpsc::Sender<()>>,
    other_scan: &'w Mutex<mpsc::Receiver<ScanReport>>,
    waited_for: Option<Result<ScanReport, mpsc::RecvTimeoutError>>,
}

impl ObjectObserver for WaitingForAnotherThreadsScan<'_> {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {
        if self.waited_for.is_none() {
            self.waiting.lock().unwrap().send(()).unwrap();
            self.waited_for = Some(
                self.other_scan
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(120)),
            );
        }
    }
}

enum ScanOnItsThread {
    WaitingInItsObserver,
    WaitedFor,
}

fn scanned_with_its_observer_waiting_for_the_other(
    image: &Image<'_>,
    file: &[u8],
    at_0b: &ScanSettings<'_>,
) -> (ScanReport, ScanReport) {
    const REQUIREMENT: &str = "memory.produced-bytes At 0B Lets A Scan's Observer Start Or Wait For Another Scan That Spills";
    let (finished, other_scan) = mpsc::channel();
    let finished = Mutex::new(finished);
    let other_scan = Mutex::new(other_scan);
    let (waiting, observer_waiting) = mpsc::channel();
    let waiting = Mutex::new(waiting);
    let observer_waiting = Mutex::new(observer_waiting);
    let mut scans = each_in_parallel(
        &[
            ScanOnItsThread::WaitingInItsObserver,
            ScanOnItsThread::WaitedFor,
        ],
        ThreadCount::new(2).unwrap(),
        |on_its_thread| match on_its_thread {
            ScanOnItsThread::WaitingInItsObserver => {
                let mut waiting = WaitingForAnotherThreadsScan {
                    waiting: &waiting,
                    other_scan: &other_scan,
                    waited_for: None,
                };
                let own = scan(image, &file, at_0b, &mut waiting);
                let waited_for = waiting.waited_for.unwrap();
                assert!(
                    waited_for.is_ok(),
                    "{REQUIREMENT}: the scan on the other thread never finished"
                );
                Some((own, waited_for.ok()))
            }
            ScanOnItsThread::WaitedFor => {
                let observer_is_waiting = observer_waiting
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(120));
                assert!(
                    observer_is_waiting.is_ok(),
                    "{REQUIREMENT}: the observer never began waiting"
                );
                let report = scan(image, &file, at_0b, &mut Unobserved);
                finished.lock().unwrap().send(report).unwrap();
                None
            }
        },
    )
    .unwrap();

    let (own, waited_for) = scans.swap_remove(0).unwrap();
    (own, waited_for.unwrap())
}

const TRY_AGAIN: i32 = 11;
const OUT_OF_MEMORY: i32 = 12;
const TOO_MANY_FILES_OPEN_IN_THE_SYSTEM: i32 = 23;
const TOO_MANY_FILES_OPEN_IN_THE_PROCESS: i32 = 24;

fn spill_faults_a_nested_scan_can_end_with() -> Vec<(StoreFault, Shortage)> {
    let spill_file_refused = |error| {
        StoreFault::SpillNotSetUp(SpillSetupError::SpillFile {
            path: PathBuf::from("spill"),
            reason: std::io::Error::from_raw_os_error(error),
        })
    };
    let key_page_lock_refused = |error| {
        StoreFault::SpillNotSetUp(SpillSetupError::KeyPages(KeyPagesError::Lock {
            reason: std::io::Error::from_raw_os_error(error),
        }))
    };
    vec![
        (
            spill_file_refused(TOO_MANY_FILES_OPEN_IN_THE_PROCESS),
            Shortage::FileDescriptors,
        ),
        (
            spill_file_refused(TOO_MANY_FILES_OPEN_IN_THE_SYSTEM),
            Shortage::FileDescriptors,
        ),
        (key_page_lock_refused(TRY_AGAIN), Shortage::LockedMemory),
        (key_page_lock_refused(OUT_OF_MEMORY), Shortage::LockedMemory),
        (
            StoreFault::SpillNotWritten(SpillWriteError::DiskFull {
                reason: std::io::Error::from(std::io::ErrorKind::StorageFull),
            }),
            Shortage::Disk,
        ),
        (spill_file_refused_for_want_of_disk(), Shortage::Disk),
    ]
}

fn spill_file_refused_for_want_of_disk() -> StoreFault {
    StoreFault::SpillNotSetUp(SpillSetupError::SpillFile {
        path: PathBuf::from("spill"),
        reason: std::io::Error::from(std::io::ErrorKind::StorageFull),
    })
}

fn a_nested_scan_that_cannot_spill_ends_with_its_fault<'i>(
    image: &'i Image<'i>,
    file: &'i [u8],
    at_0b: &ScanSettings<'_>,
) {
    const REQUIREMENT: &str = "memory.produced-bytes At 0B Lets A Scan's Observer Start Or Wait For Another Scan That Spills";
    let one_key = ProcessSpill::in_directory(Path::new("/tmp"), ThreadCount::ONE);
    let with_one_key = ScanSettings {
        spill: SpillOfTheProcess(&one_key),
        ..*at_0b
    };
    let mut starting = ScanningAgainFromAnObserver {
        image,
        file,
        settings: with_one_key,
        nested: None,
    };
    let outer = scan(image, &file, &with_one_key, &mut starting);
    let nested = starting.nested.unwrap();
    assert!(
        matches!(
            nested.completion,
            Completion::Incomplete(ScanFailure::Store(StoreFault::SpillNotSetUp(
                SpillSetupError::KeyPages(KeyPagesError::EveryKeyTaken { .. })
            )))
        ),
        "{REQUIREMENT}: a scan past the spill's keys: {nested:?}"
    );
    if let Completion::Incomplete(ScanFailure::Store(fault)) = &nested.completion {
        assert_eq!(
            fault.shortage(),
            Some(Shortage::SpillKeys),
            "{REQUIREMENT}: a shortage of spill keys the caller may retry"
        );
    }
    let no_directory = ProcessSpill::in_directory(
        Path::new("/no-such-directory/for-the-spill"),
        ThreadCount::ONE,
    );
    let mut starting_without_a_spill = ScanningAgainFromAnObserver {
        image,
        file,
        settings: ScanSettings {
            spill: SpillOfTheProcess(&no_directory),
            ..*at_0b
        },
        nested: None,
    };
    let outer_of_it = scan(image, &file, at_0b, &mut starting_without_a_spill);
    let without_a_spill = starting_without_a_spill.nested.unwrap();
    assert!(
        matches!(
            &without_a_spill.completion,
            Completion::Incomplete(ScanFailure::Store(fault)) if fault.shortage().is_none()
        ),
        "{REQUIREMENT}: a spill fault that is no shortage: {without_a_spill:?}"
    );
    assert_eq!(
        complete(outer_of_it),
        [IN_A_MEMBER],
        "{REQUIREMENT}: the scan whose observer started it"
    );
    for (fault, ran_short) in spill_faults_a_nested_scan_can_end_with() {
        assert_eq!(
            fault.shortage(),
            Some(ran_short),
            "{REQUIREMENT}: a shortage the caller may retry: {fault:?}"
        );
    }
    assert_eq!(
        complete(outer),
        [IN_A_MEMBER],
        "{REQUIREMENT}: the scan holding the only key"
    );
}

#[test]
fn memory_produced_bytes_at_0b_lets_a_scans_observer_start_or_wait_for_another_scan_that_spills() {
    const REQUIREMENT: &str = "memory.produced-bytes At 0B Lets A Scan's Observer Start Or Wait For Another Scan That Spills";
    let image = archives_image();
    let image = Image::open(&image).unwrap();
    let file = xz_with_a_large_dictionary(&decoded_past_a_mebibyte(), &[]);
    let at_0b = settings(&[("memory.produced-bytes", "0B".to_owned())]);

    let mut starting = ScanningAgainFromAnObserver {
        image: &image,
        file: &file,
        settings: at_0b,
        nested: None,
    };
    let outer = scan(&image, &file.as_slice(), &at_0b, &mut starting);
    assert_eq!(
        complete(outer),
        [IN_A_MEMBER],
        "{REQUIREMENT}: the outer scan"
    );
    assert_eq!(
        complete(starting.nested.unwrap()),
        [IN_A_MEMBER],
        "{REQUIREMENT}: the scan its observer started"
    );

    let (own, waited_for) = scanned_with_its_observer_waiting_for_the_other(&image, &file, &at_0b);
    assert_eq!(
        complete(own),
        [IN_A_MEMBER],
        "{REQUIREMENT}: the waiting scan"
    );
    assert_eq!(
        complete(waited_for),
        [IN_A_MEMBER],
        "{REQUIREMENT}: the scan it waited for"
    );

    a_nested_scan_that_cannot_spill_ends_with_its_fault(&image, &file, &at_0b);
}

#[test]
fn a_comparison_report_spills_into_the_spill_its_caller_gives() {
    let image = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("comparison-report-spill-image");
    publish_read_only_file(&image, &archives_image()).unwrap();
    let input = file_holding(
        "comparison-report-spill-input",
        &xz_with_a_large_dictionary(&decoded_past_a_mebibyte(), &[]),
    );
    let report = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("comparison-report-spill");
    let report_with = |spill: &Arc<ProcessSpill>| {
        let settings = ScanSettings {
            spill: SpillOfTheProcess(spill),
            ..settings(&[("memory.produced-bytes", "0B".to_owned())])
        };
        write_comparison_report(
            &image,
            &input,
            &report,
            None,
            &settings,
            UnprovedExtraContent::LeftOut,
            &EffectiveSettings::defaults()
                .command_settings()
                .mapping_rules(),
        )
    };

    let into_a_directory_that_exists = report_with(&ProcessSpill::in_directory(
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        ThreadCount::ONE,
    ));
    let into_one_that_cannot_exist = report_with(&ProcessSpill::in_directory(
        &input.join("under-a-file"),
        ThreadCount::ONE,
    ));

    assert!(
        into_a_directory_that_exists.is_ok(),
        "{into_a_directory_that_exists:?}"
    );
    assert!(
        matches!(
            into_one_that_cannot_exist,
            Err(ComparisonReportError::Scan(ScanFailure::Store(
                StoreFault::SpillNotSetUp(_)
            )))
        ),
        "{into_one_that_cannot_exist:?}"
    );
}

const PDF_MAGIC: &[u8] = b"%PDF-";
const IN_AN_OBJECT_STREAM: &str = "Test.InAnObjectStream";
const SCRIPT_IN_AN_OBJECT_STREAM: &[u8] = b"SCRIPT-IN-AN-OBJECT-STREAM";
const SCRIPT_BYTES: usize = 64 * 1024;
const MOST_SCRIPTS: usize = 32;
const LENGTH_OBJECT: u32 = 999;
const WIDE_DICTIONARIES: usize = 12;
const WIDE_DICTIONARY_BYTES: usize = 400 * 1024;
fn pdf_image() -> Vec<u8> {
    let mut builder = builder_typing(PDF_MAGIC, ObjectKind::Pdf);
    builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
    builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
    describe(&mut builder, ObjectKind::Pdf, vec![RAW]);
    for kind in [
        ObjectKind::Gzip,
        ObjectKind::Zip,
        ObjectKind::Text,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    add_body(
        &mut builder,
        RAW,
        IN_AN_OBJECT_STREAM,
        SCRIPT_IN_AN_OBJECT_STREAM,
    );
    for script in 0..MOST_SCRIPTS {
        add_body(
            &mut builder,
            RAW,
            &script_signature(script),
            script_body(script).as_bytes(),
        );
    }
    builder.finish().unwrap()
}

fn script_body(script: usize) -> String {
    format!("SCRIPT-{script:04}-IN-ONE-OF-MANY")
}

fn script_signature(script: usize) -> String {
    format!("Test.Script{script:04}")
}

fn pdf_with_a_script_after_wide_dictionaries() -> Vec<u8> {
    let wide = " ".repeat(WIDE_DICTIONARY_BYTES);
    let mut bodies: Vec<Vec<u8>> = (0..WIDE_DICTIONARIES)
        .map(|object| format!("<< /Number {object} {wide} >>").into_bytes())
        .collect();
    bodies.push(
        format!("<< /S /JavaScript /JS (var x = 'SCRIPT-IN-AN-OBJECT-STREAM';) {wide} >>")
            .into_bytes(),
    );
    let mut header = String::new();
    let mut offset = 0usize;
    for (number, body) in (1000..).zip(&bodies) {
        write!(header, "{number} {offset} ").unwrap();
        offset += body.len();
    }
    let mut decoded = header.clone().into_bytes();
    decoded.extend(bodies.concat());
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&decoded).unwrap();
    let data = encoder.finish().unwrap();
    let mut document = b"%PDF-1.5\n".to_vec();
    document.extend_from_slice(
        format!(
            "1 0 obj\n<< /Type/ObjStm /N {} /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
            bodies.len(),
            header.len(),
            data.len()
        )
        .as_bytes(),
    );
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

fn pdf_with_scripts_in_one_object_stream(scripts: usize, indirect_lengths: usize) -> Vec<u8> {
    pdf_with_scripts_in_one_object_stream_decoding_to(scripts, indirect_lengths).0
}

fn pdf_with_scripts_in_one_object_stream_decoding_to(
    scripts: usize,
    indirect_lengths: usize,
) -> (Vec<u8>, usize) {
    pdf_with_scripts_in_one_object_stream_encoded(scripts, indirect_lengths, zlib_best)
}

fn zlib_best(decoded: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(decoded).unwrap();
    encoder.finish().unwrap()
}

fn pdf_with_scripts_in_one_object_stream_encoded(
    scripts: usize,
    indirect_lengths: usize,
    encoded: fn(&[u8]) -> Vec<u8>,
) -> (Vec<u8>, usize) {
    let mut bodies = Vec::new();
    for script in 0..scripts {
        let mut body = format!(
            "<< /S /JavaScript /JS (var x = '{}'; '",
            script_body(script)
        )
        .into_bytes();
        let filler = format!("{script:08} ");
        while body.len() < SCRIPT_BYTES {
            body.extend_from_slice(filler.as_bytes());
        }
        body.extend_from_slice(b"';) >>\n");
        bodies.push((1000 + script, body));
    }
    bodies.push((usize::try_from(LENGTH_OBJECT).unwrap(), b"1 ".to_vec()));
    let mut header = String::new();
    let mut offset = 0usize;
    for (number, body) in &bodies {
        write!(header, "{number} {offset} ").unwrap();
        offset += body.len();
    }
    let mut decoded = header.clone().into_bytes();
    for (_, body) in &bodies {
        decoded.extend_from_slice(body);
    }
    let data = encoded(&decoded);
    let mut document = b"%PDF-1.5\n".to_vec();
    document.extend_from_slice(
        format!(
            "1 0 obj\n<< /Type/ObjStm /N {} /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
            bodies.len(),
            header.len(),
            data.len()
        )
        .as_bytes(),
    );
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\n");
    for stream in 0..indirect_lengths {
        document.extend_from_slice(
            format!(
                "{} 0 obj\n<< /Length {LENGTH_OBJECT} 0 R >>\nstream\nX\nendstream\nendobj\n",
                stream + 2
            )
            .as_bytes(),
        );
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    (document, decoded.len())
}

#[test]
fn memory_produced_bytes_leaves_detections_unchanged_in_a_pdfs_object_streams() {
    const REQUIREMENT: &str =
        "memory.produced-bytes Leaves Detections Unchanged In A PDF's Object Streams";
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    for (scripts, indirect_lengths) in [(8usize, 0usize), (MOST_SCRIPTS, 40)] {
        let document = pdf_with_scripts_in_one_object_stream(scripts, indirect_lengths);
        let test = format!("object-stream-{scripts}-scripts-{indirect_lengths}-lengths");
        let whole = scanned_from_the_file(&image, &test, &document, Some("unbounded"));
        let objects_only = scanned_from_the_file(&image, &test, &document, Some("256KiB"));
        let nothing = scanned_from_the_file(&image, &test, &document, Some("0B"));
        let mut every_script: Vec<String> = (0..scripts).map(script_signature).collect();
        every_script.sort();
        assert_eq!(whole.detections, every_script, "{REQUIREMENT}: {test}");
        for (held, scanned) in [("256KiB", &objects_only), ("0B", &nothing)] {
            assert_eq!(
                scanned.detections, whole.detections,
                "{REQUIREMENT}: {test} at {held}"
            );
            assert_eq!(
                scanned.verdict, whole.verdict,
                "{REQUIREMENT}: {test} at {held}"
            );
            assert_eq!(scanned.limits_reached, 0, "{REQUIREMENT}: {test} at {held}");
        }
        assert_eq!(whole.limits_reached, 0, "{REQUIREMENT}: {test}");
        for (held, scanned) in [("256KiB", &objects_only), ("0B", &nothing)] {
            decoded_once(REQUIREMENT, &format!("{test} at {held}"), &whole, scanned);
        }
    }

    let document = pdf_with_a_script_after_wide_dictionaries();
    let test = "object-stream-of-wide-dictionaries";
    let whole = scanned_from_the_file(&image, test, &document, Some("unbounded"));
    let objects_only = scanned_from_the_file(&image, test, &document, Some("1MiB"));
    let nothing = scanned_from_the_file(&image, test, &document, Some("0B"));
    assert_eq!(
        whole.detections,
        [IN_AN_OBJECT_STREAM],
        "{REQUIREMENT}: {test}"
    );
    for (held, scanned) in [("1MiB", &objects_only), ("0B", &nothing)] {
        assert_eq!(
            scanned.detections, whole.detections,
            "{REQUIREMENT}: {test} at {held}"
        );
        assert_eq!(
            scanned.verdict, whole.verdict,
            "{REQUIREMENT}: {test} at {held}"
        );
        assert_eq!(scanned.limits_reached, 0, "{REQUIREMENT}: {test} at {held}");
    }
    for (held, scanned) in [("1MiB", &objects_only), ("0B", &nothing)] {
        decoded_once(REQUIREMENT, &format!("{test} at {held}"), &whole, scanned);
    }

    a_pdf_in_a_zip_member_stops_on_scan_time_named(&image, REQUIREMENT);
    a_pdf_in_a_zip_member_sees_alike_at_any_read_allowance(&image, REQUIREMENT);
}

fn decoded_once(
    requirement: &str,
    test: &str,
    whole: &ScannedFromTheFile,
    scanned: &ScannedFromTheFile,
) {
    assert!(
        scanned.bytes_read <= whole.bytes_read
            && scanned.bytes_read_again <= whole.bytes_read_again,
        "{requirement}: {test} read {} bytes of the file, {} of them again, and {} and {} holding the whole stream",
        scanned.bytes_read,
        scanned.bytes_read_again,
        whole.bytes_read,
        whole.bytes_read_again
    );
    assert_eq!(
        whole.pages_opened_from_the_spill, 0,
        "{requirement}: {test}"
    );
    assert_eq!(
        scanned.work_spent - whole.work_spent,
        scanned.pages_opened_from_the_spill * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL,
        "{requirement}: {test} spent {} of its scan work limit and {} holding the whole stream, other than one opening of each page it spilled",
        scanned.work_spent,
        whole.work_spent
    );
}

const ONE_GIBIBYTE: u32 = 1 << 30;

struct HeadersThenZeros {
    headers: Vec<u8>,
    length: u64,
}

impl ObjectBytes for HeadersThenZeros {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        for (at, byte) in (offset..).zip(into.iter_mut()) {
            *byte = usize::try_from(at)
                .ok()
                .and_then(|at| self.headers.get(at))
                .copied()
                .unwrap_or(0);
        }
        Ok(())
    }
}

fn with_a_section_over_one_gibibyte() -> HeadersThenZeros {
    let one_section = Layout {
        length: 0x4000,
        sections: 1,
        spacing: 0x200,
    };
    let mut headers = one_section.program();
    let section_length = (ONE_GIBIBYTE + 0x200).to_le_bytes();
    let table = NEW_HEADER_AT + 24 + 0xe0;
    headers[table + 8..table + 12].copy_from_slice(&section_length);
    headers[table + 16..table + 20].copy_from_slice(&section_length);
    headers.truncate(0x200);
    HeadersThenZeros {
        headers,
        length: 0x200 + u64::from(ONE_GIBIBYTE + 0x200),
    }
}

#[derive(Clone, Copy)]
struct Layout {
    length: u32,
    sections: u32,
    spacing: u32,
}

const OVERLAPPING: Layout = Layout {
    length: 0x4000,
    sections: 24,
    spacing: 0x200,
};
const SPREAD: Layout = Layout {
    length: 0x10_0000,
    sections: 7,
    spacing: 0x2_0000,
};
const NEW_HEADER_AT: usize = 0x80;

impl Layout {
    fn section_length(self, index: u32) -> u32 {
        self.length - self.spacing * index
    }

    fn program(self) -> Vec<u8> {
        let mut program: Vec<u8> = (0..self.length)
            .map(|at| u8::try_from((at * 7 + at / 256 + at / 65_536) % 251).unwrap())
            .collect();
        let table = NEW_HEADER_AT + 24 + 0xe0;
        program[..table + 40 * usize::try_from(self.sections).unwrap()].fill(0);
        let mut put =
            |at: usize, field: &[u8]| program[at..at + field.len()].copy_from_slice(field);
        put(0, b"MZ");
        put(0x3c, &u32::try_from(NEW_HEADER_AT).unwrap().to_le_bytes());
        put(NEW_HEADER_AT, b"PE\0\0");
        put(
            NEW_HEADER_AT + 6,
            &u16::try_from(self.sections).unwrap().to_le_bytes(),
        );
        put(NEW_HEADER_AT + 20, &0xe0u16.to_le_bytes());
        let optional = NEW_HEADER_AT + 24;
        put(optional, &0x10bu16.to_le_bytes());
        put(optional + 16, &0x1010u32.to_le_bytes());
        put(optional + 32, &0x1000u32.to_le_bytes());
        put(optional + 36, &0x200u32.to_le_bytes());
        put(optional + 60, &0x200u32.to_le_bytes());
        put(optional + 92, &16u32.to_le_bytes());
        for index in 1..=self.sections {
            let at = table + 40 * (usize::try_from(index).unwrap() - 1);
            let length = self.section_length(index);
            put(at + 8, &length.to_le_bytes());
            put(at + 12, &(0x1000 * index).to_le_bytes());
            put(at + 16, &length.to_le_bytes());
            put(at + 20, &(self.spacing * index).to_le_bytes());
        }
        program
    }

    fn image(self, program: &[u8], listed: u32) -> Vec<u8> {
        let mut builder = builder_typing(b"MZ", ObjectKind::WindowsExecutable);
        builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
        builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
        describe(&mut builder, ObjectKind::WindowsExecutable, vec![RAW]);
        describe(&mut builder, ObjectKind::Gzip, vec![RAW]);
        describe(&mut builder, ObjectKind::Zip, vec![RAW]);
        builder.set_engine_features(&[
            EngineFeature::ArchiveGzip,
            EngineFeature::ArchiveZip,
            EngineFeature::ExecutableSectionHashes,
        ]);
        let md5 = DigestNeed {
            md5: true,
            ..DigestNeed::default()
        };
        for index in 1..=listed {
            let window = &program[usize::try_from(self.spacing * index).unwrap()..];
            builder
                .add_hash_signature(&HashSignature {
                    purpose: HashPurpose::ExecutableSectionDetection,
                    category: Category::Malware,
                    size: HashedSize::Exactly(u32::try_from(window.len()).unwrap()),
                    digest: Digest::Md5(ObjectDigests::of(window, md5).md5.unwrap()),
                    name: &section_name(index),
                    indicator: Indicator::Strong,
                })
                .unwrap();
        }
        builder.finish().unwrap()
    }
}

fn section_name(index: u32) -> String {
    format!("Test.Section{index}")
}

const WIDE: Layout = Layout {
    length: 0x40_0000,
    sections: 64,
    spacing: 0x200,
};
fn work_units_a_millisecond() -> u64 {
    ScanTime::from_milliseconds(1).work_allowed()
}

const PARTS_OF_A_UNIT: u64 = 1024;
const THREE_DIGESTS_PARTS_A_BYTE: u64 = 3 * 4;
const ONE_READ_PARTS_A_BYTE: u64 = 1;

fn scan_time_reached_after_matching(program: &[u8]) -> String {
    let unlisted = WIDE.image(program, 0);
    let unlisted = Image::open(&unlisted).unwrap();
    let report = scan(
        &unlisted,
        &Held(program),
        &settings(&[("limits.scan-work", "unbounded".to_owned())]),
        &mut Unobserved,
    );
    format!("{}ms", report.work_spent / work_units_a_millisecond() + 1)
}

fn hashes_at_most_its_bound_whatever_the_scan_time(
    program: &[u8],
    image: &Image<'_>,
    requirement: &str,
) {
    let every_section = usize::try_from(OVERLAPPING.sections).unwrap();
    for scan_time in ["unbounded", "3600000ms"] {
        for (per_object_byte, most_hashed) in [("1", 1usize), ("4", 4)] {
            let report = scan(
                image,
                &Held(program),
                &settings(&[
                    ("limits.scan-work", scan_time.to_owned()),
                    (
                        "limits.section-hash-bytes-per-object-byte",
                        per_object_byte.to_owned(),
                    ),
                ]),
                &mut Unobserved,
            );
            assert!(
                matches!(report.completion, Completion::LimitReached)
                    && report
                        .limits
                        .iter()
                        .any(|reached| reached.limit == Limit::SectionHashBytesPerObjectByte),
                "{requirement}: {scan_time} {:?} {:?}",
                report.completion,
                report.limits
            );
            let found: Vec<String> = report
                .reported
                .into_iter()
                .map(|found| found.name.to_string())
                .collect();
            let hashed: usize = (1..=OVERLAPPING.sections)
                .filter(|index| found.contains(&section_name(*index)))
                .map(|index| usize::try_from(OVERLAPPING.section_length(index)).unwrap())
                .sum();
            assert!(
                !found.is_empty()
                    && found.len() < every_section
                    && hashed <= most_hashed * usize::try_from(OVERLAPPING.length).unwrap(),
                "{requirement}: {scan_time} {found:?}"
            );
        }
    }
}

fn digests_no_more_bytes_than_its_bound_whatever_is_reported(requirement: &str) {
    let program = OVERLAPPING.program();
    let listed = OVERLAPPING.image(&program, OVERLAPPING.sections);
    let image = Image::open(&listed).unwrap();
    for per_object_byte in [1u64, 4] {
        let observed = matched_content(|observer| {
            scan(
                &image,
                &Held(&program),
                &settings(&[(
                    "limits.section-hash-bytes-per-object-byte",
                    per_object_byte.to_string(),
                )]),
                observer,
            )
        });
        let digested = bytes_digested_for_sections(&observed.seen);
        assert!(
            digested > 0 && digested <= per_object_byte * u64::from(OVERLAPPING.length),
            "{requirement}: {per_object_byte} per object byte: {digested} bytes digested"
        );
    }
}

fn bytes_digested_for_sections(seen: &[debar_scan::Sighting]) -> u64 {
    let mut longest_from_each_start: BTreeMap<u32, u32> = BTreeMap::new();
    for sighting in seen {
        if let Sight::SectionHashed { start, length, .. } = sighting.sight {
            let longest = longest_from_each_start.entry(start).or_default();
            *longest = (*longest).max(length);
        }
    }
    longest_from_each_start
        .values()
        .map(|length| u64::from(*length))
        .sum()
}

type SectionsHashed = (Vec<String>, Vec<Limit>, u64);

fn spends_at_most_the_limit_and_its_room(
    scanned: &dyn Fn(&str) -> SectionsHashed,
    scan_time: &str,
    length: u64,
    requirement: &str,
) {
    let allowed: u64 =
        scan_time.trim_end_matches("ms").parse::<u64>().unwrap() * work_units_a_millisecond();
    for per_object_byte in [1u64, 4] {
        let room_bytes = per_object_byte * length;
        let room = (room_bytes * THREE_DIGESTS_PARTS_A_BYTE + length * ONE_READ_PARTS_A_BYTE)
            / PARTS_OF_A_UNIT;
        let (_, limits, spent) = scanned(&per_object_byte.to_string());
        assert!(
            spent <= allowed + room,
            "{requirement}: {per_object_byte} {spent} {allowed} {room} {limits:?}"
        );
    }
}

#[test]
fn limits_section_hash_bytes_per_object_byte_bounds_the_bytes_hashed_for_one_windows_programs_sections()
 {
    const REQUIREMENT: &str = "limits.section-hash-bytes-per-object-byte Bounds The Bytes Hashed For One Windows Program's Sections";
    digests_no_more_bytes_than_its_bound_whatever_is_reported(REQUIREMENT);
    let program = WIDE.program();
    let listed = WIDE.image(&program, WIDE.sections);
    let image = Image::open(&listed).unwrap();
    let every_section = usize::try_from(WIDE.sections).unwrap();
    let scan_time = scan_time_reached_after_matching(&program);
    let scanned = |per_object_byte: &str| {
        let report = scan(
            &image,
            &Held(&program),
            &settings(&[
                ("limits.scan-work", scan_time.clone()),
                (
                    "limits.section-hash-bytes-per-object-byte",
                    per_object_byte.to_owned(),
                ),
            ]),
            &mut Unobserved,
        );
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        let found: Vec<String> = report
            .reported
            .into_iter()
            .map(|found| found.name.to_string())
            .collect();
        (found, limits, report.work_spent)
    };

    spends_at_most_the_limit_and_its_room(
        &scanned,
        &scan_time,
        u64::try_from(program.len()).unwrap(),
        REQUIREMENT,
    );

    let room_for_every_section = WIDE.sections.to_string();
    let (with_room, limits, _) = scanned(&room_for_every_section);
    assert!(
        with_room.len() == every_section && limits == [Limit::ScanTime],
        "{REQUIREMENT}: {with_room:?} {limits:?}"
    );

    let refused = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![(
            "limits.section-hash-bytes-per-object-byte".to_owned(),
            "unbounded".to_owned(),
        )],
    });
    assert!(refused.is_err(), "{REQUIREMENT}");

    let program = OVERLAPPING.program();
    let image = OVERLAPPING.image(&program, OVERLAPPING.sections);
    let image = Image::open(&image).unwrap();
    let every_section = usize::try_from(OVERLAPPING.sections).unwrap();
    hashes_at_most_its_bound_whatever_the_scan_time(&program, &image, REQUIREMENT);
    a_section_over_one_gibibyte_is_still_skipped_and_named(&image, REQUIREMENT);

    let path = file_holding("section-hash-bytes-per-object-byte", &program);
    let low_allowance = settings(&[
        (
            "limits.scan-size",
            bytes(usize::try_from(OVERLAPPING.length).unwrap()),
        ),
        ("limits.reads-per-scanned-byte", "4".to_owned()),
        (
            "limits.section-hash-bytes-per-object-byte",
            OVERLAPPING.sections.to_string(),
        ),
    ]);
    let file = ScannedFile::open(&path, low_allowance.read_allowance()).unwrap();
    let report = scan(&image, &file, &low_allowance, &mut Unobserved);
    assert_eq!(complete(report).len(), every_section, "{REQUIREMENT}");

    let spread = SPREAD.program();
    let compressed = gzip_file(&spread);
    let gzip = file_holding("section-hashes-in-one-pass", &compressed);
    let produced_again = settings(&[("memory.produced-bytes", "0B".to_owned())]);
    let read_from_the_file = |listed: u32| {
        let compiled = SPREAD.image(&spread, listed);
        let image = Image::open(&compiled).unwrap();
        let file = ScannedFile::open(&gzip, produced_again.read_allowance()).unwrap();
        let found = complete(scan(&image, &file, &produced_again, &mut Unobserved));
        assert_eq!(
            found.len(),
            usize::try_from(listed).unwrap(),
            "{REQUIREMENT}"
        );
        file.bytes_read()
    };
    let without_hashing = read_from_the_file(0);
    let with_hashing = read_from_the_file(SPREAD.sections);
    let one_decode = u64::try_from(compressed.len()).unwrap();
    println!(
        "{with_hashing} bytes read with hashing, {without_hashing} without, one decode {one_decode}"
    );
    assert!(
        with_hashing <= without_hashing + one_decode,
        "{REQUIREMENT}: {with_hashing} bytes read with hashing, {without_hashing} without, one decode {one_decode}"
    );
}

fn a_section_over_one_gibibyte_is_still_skipped_and_named(image: &Image<'_>, requirement: &str) {
    let over_one_gibibyte = with_a_section_over_one_gibibyte();
    let report = scan(
        image,
        &over_one_gibibyte,
        &settings(&[
            ("limits.file-size", "unbounded".to_owned()),
            ("limits.scan-size", "unbounded".to_owned()),
        ]),
        &mut Unobserved,
    );
    assert!(
        matches!(report.completion, Completion::LimitReached)
            && report
                .limits
                .iter()
                .map(|reached| reached.limit)
                .eq([Limit::LargestHashedSection]),
        "{requirement}: {:?} {:?}",
        report.completion,
        report.limits
    );
}

#[test]
fn section_hashing_of_a_program_kept_from_a_zip_member_costs_what_hashing_the_program_itself_does_but_for_the_pages_it_opens_from_the_spill()
 {
    let program = SPREAD.program();
    let member = zip_file_with_a_member_sized_only_in_its_central_directory("program", &program);
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Dropped,
        ..settings(&[("memory.produced-bytes", "0B".to_owned())])
    };
    let work_with = |scanned: &[u8], listed: u32| {
        let image = SPREAD.image(&program, listed);
        let image = Image::open(&image).unwrap();
        let report = scan(&image, &Held(scanned), &settings, &mut Unobserved);
        (report.work_spent, report.pages_opened_from_the_spill)
    };
    let hashing_work = |scanned: &[u8]| {
        let (with, pages_with) = work_with(scanned, SPREAD.sections);
        let (without, pages_without) = work_with(scanned, 0);
        (with - without, pages_with - pages_without)
    };

    let (hashing_the_program_itself, pages_hashing_the_program_opens) = hashing_work(&program);
    let (hashing_it_kept, pages_hashing_it_kept_opens) = hashing_work(&member);

    let opening_spilled_pages = hashing_it_kept - hashing_the_program_itself;
    let most_pages_hashing_opens = pages_spilled_holding_none(program.len());
    assert_eq!(pages_hashing_the_program_opens, 0);
    assert!(
        pages_hashing_it_kept_opens > 0
            && pages_hashing_it_kept_opens <= most_pages_hashing_opens
            && opening_spilled_pages
                == pages_hashing_it_kept_opens * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL,
        "{hashing_it_kept} units hashing it kept, {hashing_the_program_itself} hashing the program itself, beyond one opening of each of its {most_pages_hashing_opens} spilled pages"
    );
}

const MARK: &[u8] = b"MARK";
const BACKTRACKED: &str = "Test.Backtracked";
const LINEAR: &str = "Test.Linear";
const COMPARED: &str = "Test.Compared";
const FROM_THE_END: &str = "Test.FromTheEnd";
const IN_THE_SECOND_PASS: &str = "Test.InTheSecondPass";
const TAIL: &[u8] = b"TAIL1234\n";

fn leaf(index: u16) -> Expression {
    Expression::Subsignature { index, count: None }
}

fn content(body: &[u8]) -> Subsignature {
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![exact(body)],
    })
}

fn regular_expression(placement: Placement, expression: ExpressionForm) -> Subsignature {
    Subsignature::RegularExpression(RegularExpressionSubsignature {
        trigger: Some(leaf(0)),
        placement,
        expression,
        anchoring: ExpressionAnchoring::AtAnUnshiftedPlacement,
        matches: ExpressionMatches::First,
        bounded_by_shift: false,
        with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
    })
}

fn triggered_by_the_mark(expression: ExpressionForm) -> Vec<Subsignature> {
    vec![
        content(MARK),
        regular_expression(Placement::Anywhere, expression),
    ]
}

fn matched_kind(kind: ObjectKind) -> KindDescription {
    KindDescription {
        format_name: format!("{kind:?}"),
        groups: vec![RAW],
        recognition: RecognitionRank::default(),
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types: false,
        },
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable: false,
    }
}

fn logical_image(signatures: &[(&str, Expression, Vec<Subsignature>)]) -> Vec<u8> {
    logical_image_and_bodies(signatures, &[])
}

fn logical_image_and_bodies(
    signatures: &[(&str, Expression, Vec<Subsignature>)],
    bodies: &[(&str, &[u8])],
) -> Vec<u8> {
    logical_builder(signatures, bodies).finish().unwrap()
}

fn logical_builder(
    signatures: &[(&str, Expression, Vec<Subsignature>)],
    bodies: &[(&str, &[u8])],
) -> ImageBuilder {
    let mut builder = builder_typing(MARK, ObjectKind::BinaryData);
    builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
    builder.add_type_magic(MagicTable::Files, 0, XZ_MAGIC, ObjectKind::Xz);
    builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
    builder.add_type_magic(MagicTable::Files, 0, PDF_MAGIC, ObjectKind::Pdf);
    for kind in [
        ObjectKind::BinaryData,
        ObjectKind::Gzip,
        ObjectKind::Xz,
        ObjectKind::Zip,
        ObjectKind::Pdf,
        ObjectKind::Text,
    ] {
        builder.describe_object_kind(kind, matched_kind(kind));
    }
    for (name, expression, subsignatures) in signatures {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: RAW,
                category: Category::Malware,
                name,
                indicator: Indicator::Strong,
                expression,
                subsignatures,
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
    }
    for (name, body) in bodies {
        add_body(&mut builder, RAW, name, body);
    }
    builder
}

fn backtracking_image(tree: ExpressionTree) -> Vec<u8> {
    logical_image(&[(
        BACKTRACKED,
        leaf(1),
        triggered_by_the_mark(ExpressionForm::Backtracking(tree)),
    )])
}

const RECOGNITION: SignatureGroup = SignatureGroup(15);

fn recognising_image(tree: ExpressionTree) -> Vec<u8> {
    recognising_image_of(vec![(
        BACKTRACKED,
        triggered_by_the_mark(ExpressionForm::Backtracking(tree)),
    )])
}

fn recognising_image_of(signatures: Vec<(&str, Vec<Subsignature>)>) -> Vec<u8> {
    recognising_image_typing_as(signatures, matched_kind(ObjectKind::Text))
}

fn recognising_image_typing_as(
    signatures: Vec<(&str, Vec<Subsignature>)>,
    text: KindDescription,
) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
    });
    builder.describe_object_kind(ObjectKind::Text, text);
    for (name, subsignatures) in signatures {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: RECOGNITION,
                category: Category::Malware,
                name,
                indicator: Indicator::Strong,
                expression: &leaf(1),
                subsignatures: &subsignatures,
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn byte(value: u8) -> ExpressionTree {
    ExpressionTree::Byte(ByteSet::of([value]))
}

fn repeated(min: u32, item: ExpressionTree) -> ExpressionTree {
    ExpressionTree::Repetition(Box::new(TreeRepetition {
        min,
        max: None,
        greed: Greed::Greedy,
        item,
    }))
}

fn captured(item: ExpressionTree) -> ExpressionTree {
    ExpressionTree::Capture {
        group: 1,
        item: Box::new(item),
    }
}

fn marked(pieces: &[&[u8]]) -> Vec<u8> {
    let mut object = MARK.to_vec();
    for piece in pieces {
        object.extend_from_slice(piece);
    }
    object
}

struct Backtracked {
    found: bool,
    limits: Vec<Limit>,
    complete: bool,
    work_spent: u64,
}

fn backtracked(image: &[u8], object: &[u8], given: &[(&str, String)]) -> Backtracked {
    let image = Image::open(image).unwrap();
    let report = scan(&image, &Held(object), &settings(given), &mut Unobserved);
    assert!(
        report
            .reported
            .iter()
            .all(|reported| reported.name == BACKTRACKED),
        "{:?}",
        report.reported
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    Backtracked {
        found: !report.reported.is_empty(),
        limits: report.limits.iter().map(|reached| reached.limit).collect(),
        complete: matches!(report.completion, Completion::Complete),
        work_spent: report.work_spent,
    }
}

fn assert_detected_and_complete(scanned: &Backtracked, requirement: &str, value: &str) {
    assert!(scanned.found, "{requirement}: {value} detects");
    assert!(
        scanned.limits.is_empty(),
        "{requirement}: {value} names no limit"
    );
    assert!(scanned.complete, "{requirement}: {value} completes");
}

fn assert_cut_by(scanned: &Backtracked, limit: Limit, requirement: &str, value: &str) {
    assert!(!scanned.found, "{requirement}: {value} does not detect");
    assert_eq!(
        scanned.limits,
        [limit],
        "{requirement}: {value} names the bound"
    );
    assert!(!scanned.complete, "{requirement}: {value} is not complete");
}

fn refused(name: &str, value: &str) -> bool {
    EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![(name.to_owned(), value.to_owned())],
    })
    .is_err()
}

const TWO_FOUND: &str = "Test.TwoFound";
const THREE_FOUND: &str = "Test.ThreeFound";

fn found_exactly(index: u16, matches: u32) -> Expression {
    Expression::Subsignature {
        index,
        count: Some(CountTest {
            comparison: CountComparison::Exactly(matches),
            distinct_at_least: 0,
        }),
    }
}

fn every_match_image(tree: ExpressionTree) -> Vec<u8> {
    let subsignatures = vec![
        content(MARK),
        Subsignature::RegularExpression(RegularExpressionSubsignature {
            trigger: Some(leaf(0)),
            placement: Placement::Anywhere,
            expression: ExpressionForm::Backtracking(tree),
            anchoring: ExpressionAnchoring::AtAnUnshiftedPlacement,
            matches: ExpressionMatches::EveryOneNotOverlapping,
            bounded_by_shift: false,
            with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
        }),
    ];
    logical_image(&[
        (TWO_FOUND, found_exactly(1, 2), subsignatures.clone()),
        (THREE_FOUND, found_exactly(1, 3), subsignatures),
    ])
}

fn found_and_limits(
    image: &[u8],
    object: &[u8],
    given: &[(&str, String)],
) -> (Vec<String>, Vec<Limit>, Completion) {
    let image = Image::open(image).unwrap();
    let report = scan(&image, &Held(object), &settings(given), &mut Unobserved);
    let mut names: Vec<String> = report
        .reported
        .iter()
        .map(|reported| reported.name.to_string())
        .collect();
    names.sort();
    names.dedup();
    (
        names,
        report.limits.iter().map(|reached| reached.limit).collect(),
        report.completion,
    )
}

fn every_partition_of_a_run_of_a() -> ExpressionTree {
    ExpressionTree::Concat(vec![
        repeated(1, captured(repeated(1, byte(b'a')))),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
        byte(b'b'),
    ])
}

fn a_search_past_its_bounds_with_the_steps_it_spares_ends_soon(requirement: &str) {
    let one_or_more = |repeats| repeated(1, byte(repeats));
    let image = backtracking_image(ExpressionTree::Concat(vec![
        one_or_more(b'a'),
        one_or_more(b' '),
        byte(b'='),
        one_or_more(b' '),
        byte(b'"'),
    ]));
    let (letters, spaces) = (vec![b'a'; 145_000], vec![b' '; 145_000]);
    assert_cut_by(
        &backtracked(
            &image,
            &marked(&[&letters, &spaces, b"=", &spaces, b";\""]),
            &[],
        ),
        Limit::RegularExpressionSteps,
        requirement,
        "145,000 letters and twice as many spaces, looked through again from every letter",
    );
}

fn a_run_that_what_follows_cannot_begin_with_takes_no_steps(requirement: &str) {
    let spaces_then_a_doubled_letter = ExpressionTree::Concat(vec![
        byte(b':'),
        repeated(0, byte(b' ')),
        captured(byte(b'a')),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    let image = backtracking_image(spaces_then_a_doubled_letter);
    let spaces = vec![b' '; 200_000];
    assert_detected_and_complete(
        &backtracked(
            &image,
            &marked(&[b":", &spaces, b"b :", &spaces, b"aa"]),
            &[],
        ),
        requirement,
        "a match behind a long run",
    );
}

fn a_search_without_the_byte_every_match_needs_names_no_bound(image: &[u8], requirement: &str) {
    let without_the_needed_byte = marked(&[&[b'a'; 18], b"c aa"]);
    for tightened in [
        Vec::new(),
        vec![("limits.regular-expression-choices", "4".to_owned())],
        vec![("limits.regular-expression-stack", "4".to_owned())],
    ] {
        let nothing_to_find = backtracked(image, &without_the_needed_byte, &tightened);
        assert!(
            !nothing_to_find.found && nothing_to_find.limits.is_empty() && nothing_to_find.complete,
            "{requirement}: {tightened:?}: without the byte every match needs, no limit is named: {:?}",
            nothing_to_find.limits
        );
    }
}

#[test]
fn limits_regular_expression_steps_bounds_the_steps_a_backtracking_regular_expression_takes_from_one_position()
 {
    const REQUIREMENT: &str = "limits.regular-expression-steps Bounds The Steps A Backtracking Regular Expression Takes From One Position";
    let a_run_partitioned_every_way = every_partition_of_a_run_of_a();
    let recognising = recognising_image(a_run_partitioned_every_way.clone());
    let image = backtracking_image(a_run_partitioned_every_way);
    let object = marked(&[&[b'a'; 18], b"c aab"]);
    let setting = "limits.regular-expression-steps";
    let while_recognising = backtracked(&recognising, &object, &[]);
    assert!(
        !while_recognising.found,
        "{REQUIREMENT}: recognition detects nothing"
    );
    assert_eq!(
        while_recognising.limits,
        [Limit::RegularExpressionSteps],
        "{REQUIREMENT}: a search recognising the type names the bound"
    );
    assert!(!while_recognising.complete, "{REQUIREMENT}: recognising");
    let recognised = backtracked(&recognising, &object, &[(setting, "100000000".to_owned())]);
    assert!(
        recognised.limits.is_empty() && recognised.complete,
        "{REQUIREMENT}: recognising within the bound names no limit"
    );
    let unbounded_while_recognising = backtracked(
        &recognising,
        &object,
        &[
            (setting, "unbounded".to_owned()),
            ("limits.scan-work", "1ms".to_owned()),
        ],
    );
    assert_eq!(
        unbounded_while_recognising.limits,
        [Limit::ScanTime],
        "{REQUIREMENT}: recognising with no step bound counts against the scan time"
    );
    assert!(!unbounded_while_recognising.complete, "{REQUIREMENT}");
    recognition_that_spends_the_scan_time_names_it(&object, REQUIREMENT);
    trials_that_take_no_step_stop_at_the_instructions_the_steps_allow(REQUIREMENT);
    the_other_endings_with_no_step_bound(REQUIREMENT);
    a_bound_reached_before_the_scan_time_is_named_with_it(REQUIREMENT);
    a_run_that_what_follows_cannot_begin_with_takes_no_steps(REQUIREMENT);
    a_search_past_its_bounds_with_the_steps_it_spares_ends_soon(REQUIREMENT);
    a_search_without_the_byte_every_match_needs_names_no_bound(&image, REQUIREMENT);
    let matched_before_the_bound = every_match_image(every_partition_of_a_run_of_a());
    let two_then_a_run_then_one = marked(&[b" aab aab ", &[b'a'; 18], b"c aab"]);
    let (found, limits, completion) =
        found_and_limits(&matched_before_the_bound, &two_then_a_run_then_one, &[]);
    assert_eq!(
        (found, limits),
        (
            vec![TWO_FOUND.to_owned()],
            vec![Limit::RegularExpressionSteps]
        ),
        "{REQUIREMENT}: the matches found before the bound are kept, and none after it"
    );
    assert!(
        matches!(completion, Completion::LimitReached),
        "{REQUIREMENT}: the scan that reached the bound is not complete: {completion:?}"
    );
    let (found, limits, completion) = found_and_limits(
        &matched_before_the_bound,
        &two_then_a_run_then_one,
        &[(setting, "100000000".to_owned())],
    );
    assert_eq!(
        (found, limits),
        (vec![THREE_FOUND.to_owned()], Vec::new()),
        "{REQUIREMENT}: allowed enough more, the match after the run is found too"
    );
    assert!(
        matches!(completion, Completion::Complete),
        "{REQUIREMENT}: allowed enough more, and no other limit stops it, the scan is complete: {completion:?}"
    );
    assert_detected_and_complete(
        &backtracked(&image, b"MARK aab", &[]),
        REQUIREMENT,
        "a match within the default",
    );
    for value in ["the default", "100000"] {
        let given: Vec<(&str, String)> = (value != "the default")
            .then(|| (setting, value.to_owned()))
            .into_iter()
            .collect();
        assert_cut_by(
            &backtracked(&image, &object, &given),
            Limit::RegularExpressionSteps,
            REQUIREMENT,
            value,
        );
    }
    assert_detected_and_complete(
        &backtracked(&image, &object, &[(setting, "100000000".to_owned())]),
        REQUIREMENT,
        "100000000",
    );
    assert!(refused(setting, "0"), "{REQUIREMENT}: 0 is refused");
    for taken in ["1", "unbounded"] {
        assert!(!refused(setting, taken), "{REQUIREMENT}: {taken} is taken");
    }
}

#[test]
fn limits_regular_expression_choices_bounds_the_choices_a_backtracking_regular_expression_holds_open()
 {
    const REQUIREMENT: &str = "limits.regular-expression-choices Bounds The Choices A Backtracking Regular Expression Holds Open";
    let two_choices_for_each_a = ExpressionTree::Concat(vec![
        repeated(
            0,
            ExpressionTree::Alternation(vec![
                ExpressionTree::literal(b"a"),
                ExpressionTree::literal(b"ab"),
            ]),
        ),
        byte(b'c'),
    ]);
    let image = backtracking_image(two_choices_for_each_a);
    let object = marked(&[&[b'a'; 1_500], b"c"]);
    let setting = "limits.regular-expression-choices";
    assert_cut_by(
        &backtracked(&image, &object, &[]),
        Limit::RegularExpressionChoices,
        REQUIREMENT,
        "the default",
    );
    assert_cut_by(
        &backtracked(&image, &object, &[(setting, "2999".to_owned())]),
        Limit::RegularExpressionChoices,
        REQUIREMENT,
        "2999, more than the default and still too few",
    );
    assert_detected_and_complete(
        &backtracked(&image, &object, &[(setting, "4000".to_owned())]),
        REQUIREMENT,
        "4000",
    );
    assert!(refused(setting, "0"), "{REQUIREMENT}: 0 is refused");
    for taken in ["1", "unbounded"] {
        assert!(!refused(setting, taken), "{REQUIREMENT}: {taken} is taken");
    }
}

#[test]
fn limits_regular_expression_stack_bounds_the_entries_a_backtracking_regular_expression_holds_to_return_to()
 {
    const REQUIREMENT: &str = "limits.regular-expression-stack Bounds The Entries A Backtracking Regular Expression Holds To Return To";
    let a_choice_and_two_captures_for_each_b =
        ExpressionTree::Concat(vec![repeated(0, captured(byte(b'b'))), byte(b'c')]);
    let image = backtracking_image(a_choice_and_two_captures_for_each_b);
    let object = marked(&[&[b'b'; 100], b"c"]);
    let setting = "limits.regular-expression-stack";
    assert_detected_and_complete(
        &backtracked(&image, &object, &[]),
        REQUIREMENT,
        "the default",
    );
    assert_cut_by(
        &backtracked(&image, &object, &[(setting, "200".to_owned())]),
        Limit::RegularExpressionStack,
        REQUIREMENT,
        "200, more than the 100 choices but fewer than the choices and captures",
    );
    assert_detected_and_complete(
        &backtracked(&image, &object, &[(setting, "400".to_owned())]),
        REQUIREMENT,
        "400",
    );
    for not_taken in ["0", "unbounded"] {
        assert!(
            refused(setting, not_taken),
            "{REQUIREMENT}: {not_taken} is refused"
        );
    }
    assert!(!refused(setting, "1"), "{REQUIREMENT}: 1 is taken");
}

fn trials_that_take_no_step_stop_at_the_instructions_the_steps_allow(requirement: &str) {
    let no_a_run_then_b_behind = ExpressionTree::Lookaround {
        direction: LookDirection::Behind,
        negated: true,
        item: Box::new(ExpressionTree::Concat(vec![
            ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 0,
                max: Some(200),
                greed: Greed::Possessive,
                item: byte(b'a'),
            })),
            byte(b'b'),
        ])),
    };
    let image = backtracking_image(ExpressionTree::Concat(vec![
        no_a_run_then_b_behind,
        byte(b'c'),
    ]));
    let object = marked(&[&[b'a'; 250], b"c"]);
    assert_detected_and_complete(
        &backtracked(&image, &object, &[]),
        requirement,
        "lookbehind trials at the defaults",
    );
    assert_cut_by(
        &backtracked(
            &image,
            &object,
            &[("limits.regular-expression-steps", "1".to_owned())],
        ),
        Limit::RegularExpressionSteps,
        requirement,
        "lookbehind trials with one step",
    );
}

fn the_other_endings_with_no_step_bound(requirement: &str) {
    let no_step_bound = |more: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
        [("limits.regular-expression-steps", "unbounded")]
            .iter()
            .chain(more)
            .map(|(name, value)| (*name, (*value).to_owned()))
            .collect()
    };
    let not_there = backtracked(
        &backtracking_image(ExpressionTree::literal(b"PAYLOAD")),
        b"MARK....PAYLOD",
        &no_step_bound(&[]),
    );
    assert_eq!(
        (not_there.found, not_there.limits, not_there.complete),
        (false, Vec::new(), true),
        "{requirement}: with no step bound a search can end with no match"
    );
    let exponential = backtracking_image(every_partition_of_a_run_of_a());
    let a_run = marked(&[&[b'a'; 18], b"c aab"]);
    for (bound, limit) in [
        (
            "limits.regular-expression-choices",
            Limit::RegularExpressionChoices,
        ),
        (
            "limits.regular-expression-stack",
            Limit::RegularExpressionStack,
        ),
    ] {
        let given = no_step_bound(&[(bound, "4")]);
        assert_cut_by(
            &backtracked(&exponential, &a_run, &given),
            limit,
            requirement,
            "with no step bound",
        );
    }
}

fn whole_object_image() -> Vec<u8> {
    let parse = |pattern: &str| {
        regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(pattern)
            .unwrap()
    };
    let repeated_word = ExpressionTree::Concat(vec![
        ExpressionTree::literal(b"var "),
        captured(repeated(1, ExpressionTree::Byte(ByteSet::of(b'a'..=b'z')))),
        byte(b'='),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    let tail_length = u32::try_from(TAIL.len()).unwrap();
    logical_image(&[
        (
            LINEAR,
            leaf(1),
            triggered_by_the_mark(ExpressionForm::Linear(parse("x[0-9]+y"))),
        ),
        (
            BACKTRACKED,
            leaf(1),
            triggered_by_the_mark(ExpressionForm::Backtracking(repeated_word)),
        ),
        (
            COMPARED,
            leaf(1),
            vec![
                content(b"CMP:"),
                Subsignature::ByteComparison(ByteComparison {
                    subsignature: 0,
                    displacement: 4,
                    encoding: ByteEncoding::Binary(ByteOrder::Big),
                    length: 2,
                    exact: false,
                    comparisons: vec![ValueComparison::Greater(512)],
                }),
            ],
        ),
        (
            FROM_THE_END,
            leaf(1),
            vec![
                content(MARK),
                regular_expression(
                    Placement::BeforeEnd {
                        distance: tail_length,
                        shift: 0,
                    },
                    ExpressionForm::Linear(parse("TAIL[0-9]+")),
                ),
            ],
        ),
    ])
}

fn whole_object_contents() -> Vec<u8> {
    let filler = vec![b'.'; 300 * 1024];
    marked(&[&filler, b" x123y var abc=abc; CMP:\x02\x01 ", TAIL])
}

const EVERY_WHOLE_OBJECT_DETECTION: [&str; 4] = [BACKTRACKED, COMPARED, FROM_THE_END, LINEAR];
const WHOLE_OBJECT_BYTES: [Option<&str>; 3] = [None, Some("256KiB"), Some("0B")];

struct ScannedWhole {
    names: Vec<String>,
    limits: Vec<Limit>,
    complete: bool,
    work_spent: u64,
    bytes_read_again: u64,
}

fn scanned_whole(
    image: &Image<'_>,
    path: &std::path::Path,
    given: &[(&str, String)],
) -> ScannedWhole {
    let settings = settings(given);
    let file = ScannedFile::open(path, settings.read_allowance()).unwrap();
    let report = scan(image, &file, &settings, &mut Unobserved);
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    let mut names: Vec<String> = report
        .reported
        .iter()
        .map(|reported| reported.name.to_string())
        .collect();
    names.sort();
    names.dedup();
    ScannedWhole {
        names,
        limits: report.limits.iter().map(|reached| reached.limit).collect(),
        complete: matches!(report.completion, Completion::Complete),
        work_spent: report.work_spent,
        bytes_read_again: file.bytes_read_again(),
    }
}

const SCRIPTS_AFTER_THE_DECOY: usize = 24;
const DECOY_BYTES: usize = 1024 * 1024;

fn pdf_of_scripts_after_a_decoy() -> Vec<u8> {
    let mut document = b"%PDF-1.5\n".to_vec();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let decoy: Vec<u8> = (0..DECOY_BYTES)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            0x80 | u8::try_from(state >> 57).unwrap()
        })
        .collect();
    document
        .extend_from_slice(format!("1 0 obj\n<< /Length {DECOY_BYTES} >>\nstream\n").as_bytes());
    document.extend_from_slice(&decoy);
    document.extend_from_slice(b"\nendstream\nendobj\n");
    for script in 0..SCRIPTS_AFTER_THE_DECOY {
        let body = format!(
            "<< /S /JavaScript /JS (var x = '{}';) >>",
            script_body(script)
        );
        let header = format!("{} 0 ", 1000 + script);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(header.as_bytes()).unwrap();
        encoder.write_all(body.as_bytes()).unwrap();
        let data = encoder.finish().unwrap();
        document.extend_from_slice(
            format!(
                "{} 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
                script + 2,
                header.len(),
                data.len()
            )
            .as_bytes(),
        );
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    zip_file_with_a_member_sized_only_in_its_central_directory("scripts.pdf", &document)
}

struct ReportFromTheFile {
    report: ScanReport,
    bytes_read: u64,
    bytes_read_again: u64,
}

fn report_from_the_file(
    image: &Image<'_>,
    test: &str,
    contents: &[u8],
    given: &[(&str, String)],
) -> ReportFromTheFile {
    let path = file_holding(test, contents);
    let settings = settings(given);
    let file = ScannedFile::open(&path, settings.read_allowance()).unwrap();
    let report = scan(image, &file, &settings, &mut Unobserved);
    ReportFromTheFile {
        report,
        bytes_read: file.bytes_read(),
        bytes_read_again: file.bytes_read_again(),
    }
}

fn whole_object_bytes(value: Option<&str>) -> Vec<(&'static str, String)> {
    value
        .map(|value| ("memory.whole-object-bytes", value.to_owned()))
        .into_iter()
        .collect()
}

fn with_scan_time(
    mut given: Vec<(&'static str, String)>,
    milliseconds: u64,
) -> Vec<(&'static str, String)> {
    given.push(("limits.scan-work", format!("{milliseconds}ms")));
    given
}

const WORK_IN_A_MILLISECOND_OF_SCAN_TIME: u64 = 31_590;

#[test]
fn memory_whole_object_bytes_leaves_detections_unchanged_and_counts_reading_or_producing_an_object_again_against_the_scan_work_limit()
 {
    const REQUIREMENT: &str = "memory.whole-object-bytes Leaves Detections Unchanged And Counts Reading Or Producing An Object Again Against The Scan Work Limit";
    let image = whole_object_image();
    let image = Image::open(&image).unwrap();
    let contents = whole_object_contents();
    let as_the_file = file_holding("whole-object-bytes", &contents);
    let in_a_member = file_holding("whole-object-bytes-gzip", &gzip_file(&contents));
    let in_an_xz_member = file_holding(
        "whole-object-bytes-xz",
        &xz_declaring_a_large_dictionary(&contents),
    );
    for value in WHOLE_OBJECT_BYTES {
        for path in [&as_the_file, &in_a_member, &in_an_xz_member] {
            let scanned = scanned_whole(&image, path, &whole_object_bytes(value));
            assert_eq!(
                scanned.names,
                EVERY_WHOLE_OBJECT_DETECTION,
                "{REQUIREMENT}: {value:?}, {}",
                path.display()
            );
            assert!(scanned.complete, "{REQUIREMENT}: {value:?}");
        }
    }
    let held = scanned_whole(&image, &as_the_file, &[]);
    let paged = scanned_whole(&image, &as_the_file, &whole_object_bytes(Some("0B")));
    assert!(
        paged.bytes_read_again > held.bytes_read_again,
        "{REQUIREMENT}: read {} bytes of the file again at 0B and {} at the default",
        paged.bytes_read_again,
        held.bytes_read_again
    );
    for path in [&as_the_file, &in_a_member, &in_an_xz_member] {
        the_scan_time_is_reached_alike(&image, path, REQUIREMENT);
    }
    a_decoded_object_paged_reaches_the_scan_time_sooner(&image, REQUIREMENT);
    a_backreference_across_pages_is_charged_and_never_silently_cut(REQUIREMENT);
    bytes_in_memory_are_matched_where_they_are(REQUIREMENT);
    recognition_spends_the_same_work_at_any_setting(REQUIREMENT);
    a_candidate_waiting_far_ahead_is_detected_at_any_value(REQUIREMENT);
}

fn a_candidate_waiting_far_ahead_is_detected_at_any_value(requirement: &str) {
    let mut builder = logical_builder(&[], &[]);
    waits_for_the_end(&mut builder);
    let image = builder.finish().unwrap();
    let object = found_at_the_end_after_waiting(b"");
    for value in [Some("0B"), Some("256KiB"), None] {
        let given: Vec<(&str, String)> = value
            .map(|value| ("memory.whole-object-bytes", value.to_owned()))
            .into_iter()
            .collect();
        let (found, limits, _) = found_and_limits(&image, &object, &given);
        assert_eq!(
            (found, limits),
            (vec![WAITS_FOR_THE_END.to_owned()], Vec::new()),
            "{requirement}: a candidate waiting far ahead at {value:?}"
        );
    }
    let waiting = Image::open(&image).unwrap();
    let nothing_waits = logical_builder(&[], &[("Test.NotHere", b"found nowhere")]);
    let nothing_waits = nothing_waits.finish().unwrap();
    let nothing_waits = Image::open(&nothing_waits).unwrap();
    let path = file_holding("whole-object-bytes-waiting-far-ahead", &object);
    for (value, read_again) in [("64KiB", true), ("512KiB", false)] {
        let given = whole_object_bytes(Some(value));
        let waited = scanned_whole(&waiting, &path, &given).bytes_read_again;
        let without = scanned_whole(&nothing_waits, &path, &given).bytes_read_again;
        assert_eq!(
            waited > without,
            read_again,
            "{requirement}: a candidate waiting across {WAITED_ACROSS_BYTES} bytes at {value} read {waited} bytes again, {without} with nothing waiting"
        );
    }
}

fn the_scan_time_is_reached_alike(image: &Image<'_>, path: &std::path::Path, requirement: &str) {
    let held = scanned_whole(image, path, &[]);
    for value in WHOLE_OBJECT_BYTES {
        assert_eq!(
            scanned_whole(image, path, &whole_object_bytes(value)).work_spent,
            held.work_spent,
            "{requirement}: the work charged at {value:?}, {}",
            path.display()
        );
    }
    let most_milliseconds = held
        .work_spent
        .div_ceil(WORK_IN_A_MILLISECOND_OF_SCAN_TIME)
        .saturating_add(1);
    let mut cut_by_the_scan_time = 0;
    for milliseconds in 1..=most_milliseconds {
        let held = scanned_whole(image, path, &with_scan_time(Vec::new(), milliseconds));
        for value in WHOLE_OBJECT_BYTES {
            let paged = scanned_whole(
                image,
                path,
                &with_scan_time(whole_object_bytes(value), milliseconds),
            );
            assert_eq!(
                (&paged.names, &paged.limits, paged.complete),
                (&held.names, &held.limits, held.complete),
                "{requirement}: {value:?} at {milliseconds}ms, {}",
                path.display()
            );
        }
        if held.limits.contains(&Limit::ScanTime) {
            cut_by_the_scan_time += 1;
        }
    }
    assert!(
        cut_by_the_scan_time > 0 && cut_by_the_scan_time < most_milliseconds,
        "{requirement}: the scan work limit cuts {cut_by_the_scan_time} of {most_milliseconds} scans of {}",
        path.display()
    );
}

fn recognition_that_spends_the_scan_time_names_it(object: &[u8], requirement: &str) {
    let setting = "limits.regular-expression-steps";
    let typed_as_a_kind_left_unmatched = recognising_image_typing_as(
        vec![(
            BACKTRACKED,
            triggered_by_the_mark(ExpressionForm::Backtracking(every_partition_of_a_run_of_a())),
        )],
        KindDescription {
            own_bytes: OwnBytes::NotMatched,
            ..matched_kind(ObjectKind::Text)
        },
    );
    let recognition_spent_the_scan_time = backtracked(
        &typed_as_a_kind_left_unmatched,
        object,
        &[
            (setting, "unbounded".to_owned()),
            ("limits.scan-work", "1ms".to_owned()),
        ],
    );
    assert_eq!(
        (
            recognition_spent_the_scan_time.limits,
            recognition_spent_the_scan_time.complete
        ),
        (vec![Limit::ScanTime], false),
        "{requirement}: recognition that spends the scan time names it, though the kind found matches nothing"
    );
}

fn recognition_spends_the_same_work_at_any_setting(requirement: &str) {
    for (recognising, object) in [
        (
            recognising_image(every_partition_of_a_run_of_a()),
            b"MARK aab".to_vec(),
        ),
        (
            recognising_image(every_partition_of_a_run_of_a()),
            marked(&[&[b'a'; 18], b"c aab"]),
        ),
    ] {
        let at_the_default = backtracked(&recognising, &object, &[]);
        for value in ["0B", "512B"] {
            let at = backtracked(
                &recognising,
                &object,
                &[("memory.whole-object-bytes", value.to_owned())],
            );
            assert_eq!(
                (at.work_spent, &at.limits, at.complete),
                (
                    at_the_default.work_spent,
                    &at_the_default.limits,
                    at_the_default.complete
                ),
                "{requirement}: recognising a type with a regular expression at {value}"
            );
        }
    }
}

const BACKREFERENCED: &str = "Test.Backreferenced";
const FOUND_EARLY: &str = "Test.FoundEarly";

fn a_bound_reached_before_the_scan_time_is_named_with_it(requirement: &str) {
    let key_then_dots_then_the_key_again = ExpressionTree::Concat(vec![
        ExpressionTree::literal(b"key="),
        captured(repeated(1, ExpressionTree::Byte(ByteSet::of(b'A'..=b'Z')))),
        repeated(0, byte(b'.')),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    let image = logical_image(&[
        (
            BACKTRACKED,
            leaf(1),
            triggered_by_the_mark(ExpressionForm::Backtracking(every_partition_of_a_run_of_a())),
        ),
        (
            BACKREFERENCED,
            leaf(1),
            triggered_by_the_mark(ExpressionForm::Backtracking(
                key_then_dots_then_the_key_again,
            )),
        ),
    ]);
    let image = Image::open(&image).unwrap();
    let after_the_mark = backreference_across_pages_contents();
    let path = file_holding(
        "regular-expression-steps-and-scan-time",
        &marked(&[&[b'a'; 18], b"c", &after_the_mark[MARK.len()..], b" b"]),
    );
    let paged = whole_object_bytes(Some("0B"));
    let whole = scanned_whole(&image, &path, &paged);
    assert_eq!(whole.names, [BACKREFERENCED], "{requirement}");
    assert_eq!(
        whole.limits,
        [Limit::RegularExpressionSteps],
        "{requirement}"
    );
    let most_milliseconds = whole
        .work_spent
        .div_ceil(WORK_IN_A_MILLISECOND_OF_SCAN_TIME)
        .saturating_add(1);
    let mut bound_named_from = None;
    let mut both_named = 0;
    for milliseconds in 1..=most_milliseconds {
        let within = scanned_whole(&image, &path, &with_scan_time(paged.clone(), milliseconds));
        let bound_named = within.limits.contains(&Limit::RegularExpressionSteps);
        if bound_named && bound_named_from.is_none() {
            bound_named_from = Some(milliseconds);
        }
        if bound_named_from.is_some() {
            assert!(
                bound_named,
                "{requirement}: at {milliseconds}ms the bound reached earlier is not named: {:?}",
                within.limits
            );
        }
        if bound_named && within.limits.contains(&Limit::ScanTime) {
            both_named += 1;
        }
    }
    assert!(
        both_named > 0,
        "{requirement}: no scan time names both the bound and scan-time"
    );
}

fn backreference_across_pages_image() -> Vec<u8> {
    let key_then_dots_then_the_key_again = ExpressionTree::Concat(vec![
        ExpressionTree::literal(b"key="),
        captured(repeated(1, ExpressionTree::Byte(ByteSet::of(b'A'..=b'Z')))),
        repeated(0, byte(b'.')),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    logical_image_and_bodies(
        &[(
            BACKREFERENCED,
            leaf(1),
            triggered_by_the_mark(ExpressionForm::Backtracking(
                key_then_dots_then_the_key_again,
            )),
        )],
        &[(FOUND_EARLY, b"EARLY")],
    )
}

fn backreference_across_pages_contents() -> Vec<u8> {
    const PAGE: usize = 128 * 1024;
    let key: Vec<u8> = (b'A'..=b'Z').cycle().take(1_000).collect();
    let early = b" EARLY ";
    let up_to_the_key = PAGE - MARK.len() - early.len() - b"key=".len() - key.len() - 16;
    let to_the_third_page = 2 * PAGE + 16 - (PAGE - 16);
    marked(&[
        early,
        &vec![b'.'; up_to_the_key],
        b"key=",
        &key,
        &vec![b'.'; to_the_third_page],
        &key,
    ])
}

struct InMemoryCountingReads<'b> {
    bytes: &'b [u8],
    read: std::cell::Cell<u64>,
}

impl ObjectBytes for InMemoryCountingReads<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read
            .set(self.read.get() + u64::try_from(into.len()).unwrap());
        self.bytes.read_at(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        Some(self.bytes)
    }
}

fn bytes_in_memory_are_matched_where_they_are(requirement: &str) {
    let image = backreference_across_pages_image();
    let image = Image::open(&image).unwrap();
    let contents = backreference_across_pages_contents();
    for (test, member) in [
        (
            "whole-object-bytes-kept-zip-member",
            zip_file_with_a_member_sized_only_in_its_central_directory("kept", &contents),
        ),
        ("whole-object-bytes-kept-gzip-member", gzip_file(&contents)),
        (
            "whole-object-bytes-kept-xz-member",
            xz_declaring_a_large_dictionary(&contents),
        ),
        (
            "whole-object-bytes-kept-pdf-stream",
            pdf_with_one_stream(&zlib(&contents), 1),
        ),
    ] {
        let member = file_holding(test, &member);
        let held = scanned_whole(&image, &member, &[]);
        let at_0b = scanned_whole(&image, &member, &whole_object_bytes(Some("0B")));
        assert_eq!(
            held.names,
            [BACKREFERENCED, FOUND_EARLY],
            "{requirement}: {test}"
        );
        assert_eq!(at_0b.names, held.names, "{requirement}: {test}");
        assert!(
            at_0b.work_spent > held.work_spent,
            "{requirement}: {test} kept in the byte store is paged at 0B and its reads again are charged: {} at 0B, {} held whole",
            at_0b.work_spent,
            held.work_spent
        );
    }
    let mut bytes_read = Vec::new();
    for value in [None, Some("0B")] {
        let object = InMemoryCountingReads {
            bytes: &contents,
            read: std::cell::Cell::new(0),
        };
        let report = scan(
            &image,
            &object,
            &settings(&whole_object_bytes(value)),
            &mut Unobserved,
        );
        assert!(
            matches!(report.completion, Completion::Complete),
            "{requirement}"
        );
        bytes_read.push(object.read.get());
    }
    let length = ObjectBytes::length(contents.as_slice());
    assert!(
        bytes_read[0] == bytes_read[1] && bytes_read[0] < 2 * length,
        "{requirement}: bytes in memory are never copied to be matched whole: {bytes_read:?} bytes read of {length}"
    );
}

fn a_backreference_across_pages_is_charged_and_never_silently_cut(requirement: &str) {
    let image = backreference_across_pages_image();
    let image = Image::open(&image).unwrap();
    let path = file_holding(
        "whole-object-bytes-backreference",
        &backreference_across_pages_contents(),
    );
    let held = scanned_whole(&image, &path, &[]);
    let paged = scanned_whole(&image, &path, &whole_object_bytes(Some("0B")));
    for scanned in [&held, &paged] {
        assert_eq!(
            scanned.names,
            [BACKREFERENCED, FOUND_EARLY],
            "{requirement}"
        );
        assert!(scanned.complete, "{requirement}");
    }
    assert!(
        paged.work_spent > held.work_spent,
        "{requirement}: reading the key's page again for its backreference is charged: {} at 0B, {} held",
        paged.work_spent,
        held.work_spent
    );
    let most_milliseconds = paged
        .work_spent
        .div_ceil(WORK_IN_A_MILLISECOND_OF_SCAN_TIME)
        .saturating_add(1);
    let mut cut_keeping_the_early_detection = 0;
    let mut cut_at_0b_where_held_completes = 0;
    for milliseconds in 1..=most_milliseconds {
        let paged = scanned_whole(
            &image,
            &path,
            &with_scan_time(whole_object_bytes(Some("0B")), milliseconds),
        );
        let held = scanned_whole(&image, &path, &with_scan_time(Vec::new(), milliseconds));
        let at = format!(
            "{requirement}: at {milliseconds}ms, {:?} with {:?} at 0B, {:?} with {:?} held",
            paged.names, paged.limits, held.names, held.limits
        );
        assert!(
            paged.names.iter().all(|name| held.names.contains(name)),
            "{at}"
        );
        if paged.complete {
            assert_eq!(paged.names, [BACKREFERENCED, FOUND_EARLY], "{at}");
            assert!(held.complete, "{at}");
            continue;
        }
        assert!(paged.limits.contains(&Limit::ScanTime), "{at}");
        if held.complete {
            assert!(paged.names.iter().any(|name| name == FOUND_EARLY), "{at}");
            cut_at_0b_where_held_completes += 1;
        } else {
            assert_eq!(paged.names, held.names, "{at}");
        }
        if paged.names.iter().any(|name| name == FOUND_EARLY) {
            cut_keeping_the_early_detection += 1;
        }
    }
    assert!(
        cut_at_0b_where_held_completes > 0,
        "{requirement}: no scan time completes held and reaches the scan work limit at 0B: {} at 0B, {} held",
        paged.work_spent,
        held.work_spent
    );
    assert!(
        cut_keeping_the_early_detection > 0,
        "{requirement}: no scan cut by the scan work limit at 0B reported the earlier detection"
    );
}

fn a_decoded_object_paged_reaches_the_scan_time_sooner(image: &Image<'_>, requirement: &str) {
    let filler = vec![b'.'; 8 * 1024 * 1024];
    let contents = marked(&[&filler, b" x123y var abc=abc; CMP:\x02\x01 ", TAIL]);
    let decoded = file_holding(
        "whole-object-bytes-decoded-pdf-stream",
        &pdf_with_one_stream(&zlib(&contents), 1),
    );
    produced_again_reaches_the_scan_time_sooner(image, &decoded, requirement);
}

fn produced_again_reaches_the_scan_time_sooner(
    image: &Image<'_>,
    decoded: &std::path::Path,
    requirement: &str,
) {
    let produced_again = |value: &str| {
        vec![
            ("memory.produced-bytes", "1MiB".to_owned()),
            ("limits.scan-size", "unbounded".to_owned()),
            ("memory.whole-object-bytes", value.to_owned()),
        ]
    };
    let held = scanned_whole(image, decoded, &produced_again("unbounded"));
    let paged = scanned_whole(image, decoded, &produced_again("0B"));
    for scanned in [&held, &paged] {
        assert_eq!(
            scanned.names,
            EVERY_WHOLE_OBJECT_DETECTION,
            "{requirement}: {}",
            decoded.display()
        );
        assert!(scanned.complete, "{requirement}: {}", decoded.display());
    }
    let fewest = held.work_spent / WORK_IN_A_MILLISECOND_OF_SCAN_TIME;
    let most = held
        .work_spent
        .div_ceil(WORK_IN_A_MILLISECOND_OF_SCAN_TIME)
        .saturating_add(1);
    let mut last_limits = Vec::new();
    let completed_within = (fewest..=most).find_map(|milliseconds| {
        let held_within = scanned_whole(
            image,
            decoded,
            &with_scan_time(produced_again("unbounded"), milliseconds),
        );
        if held_within.complete {
            Some((milliseconds, held_within))
        } else {
            last_limits = held_within.limits;
            None
        }
    });
    assert!(
        completed_within.is_some(),
        "{requirement}: holding it whole did not complete within {most}ms, its full work {}, naming {last_limits:?}, {}",
        held.work_spent,
        decoded.display()
    );
    let (milliseconds, held_within) = completed_within.unwrap();
    assert_eq!(
        held_within.names,
        EVERY_WHOLE_OBJECT_DETECTION,
        "{requirement}: {}",
        decoded.display()
    );
    let paged_within = scanned_whole(
        image,
        decoded,
        &with_scan_time(produced_again("0B"), milliseconds),
    );
    assert!(
        paged_within.limits.contains(&Limit::ScanTime) && !paged_within.complete,
        "{requirement}: decoding the paged object again reaches {milliseconds}ms, which holding it whole does not; work {} paged and {} held, {}",
        paged.work_spent,
        held.work_spent,
        decoded.display()
    );
}

fn second_pass_route(
    image: &[u8],
    object: &[u8],
    given: &[(&str, String)],
) -> Option<SecondPassRoute> {
    let image = Image::open(image).unwrap();
    let settings = settings(given);
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &settings.limits.matching,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: u64::try_from(object.len()).unwrap(),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    scan_object(&image, request, || Ok(None), object)
        .unwrap()
        .second_pass
}

#[test]
fn memory_second_pass_programs_bounds_the_programs_the_second_pass_holds_and_leaves_detections_unchanged()
 {
    const REQUIREMENT: &str = "memory.second-pass-programs Bounds The Programs The Second Pass Holds And Leaves Detections Unchanged";
    let both = Expression::All(Box::new(leaf(0)), Box::new(leaf(1)));
    let image = logical_image(&[(
        IN_THE_SECOND_PASS,
        both,
        vec![content(b"RAREBODY"), content(b"OTHERBODY")],
    )]);
    let object = marked(&[b"....OTHERBODY....RAREBODY...."]);
    let setting = "memory.second-pass-programs";
    for (value, route) in [
        (None, SecondPassRoute::ThroughItsOwnIndex),
        (Some("1"), SecondPassRoute::ThroughItsOwnIndex),
        (Some("unbounded"), SecondPassRoute::ThroughItsOwnIndex),
        (Some("0"), SecondPassRoute::ThroughEveryAnchorTable),
    ] {
        let given: Vec<(&str, String)> = value
            .map(|value| (setting, value.to_owned()))
            .into_iter()
            .collect();
        assert_eq!(
            second_pass_route(&image, &object, &given),
            Some(route),
            "{REQUIREMENT}: {value:?}"
        );
        assert_eq!(
            detections(&image, &object, &given),
            [IN_THE_SECOND_PASS],
            "{REQUIREMENT}: {value:?}"
        );
    }
}

fn detected(report: &ScanReport) -> Vec<String> {
    let mut names: Vec<String> = report
        .reported
        .iter()
        .map(|reported| reported.name.to_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn a_pdf_in_a_zip_member_stops_on_scan_time_named(image: &Image<'_>, requirement: &str) {
    let file = pdf_of_scripts_after_a_decoy();
    let test = "object-streams-in-a-zip-member-scan-time";
    let held_nowhere = || ("memory.produced-bytes", "0B".to_owned());
    let unbounded = report_from_the_file(
        image,
        test,
        &file,
        &[held_nowhere(), ("limits.scan-work", "unbounded".to_owned())],
    )
    .report;
    let mut every_script: Vec<String> =
        (0..SCRIPTS_AFTER_THE_DECOY).map(script_signature).collect();
    every_script.sort();
    assert_eq!(detected(&unbounded), every_script, "{requirement}: {test}");
    assert!(
        matches!(unbounded.completion, Completion::Complete),
        "{requirement}: {test} {:?}",
        unbounded.completion
    );
    for quarters in 1..=3 {
        let scan_time = format!(
            "{}ms",
            (unbounded.work_spent * quarters / 4 / work_units_a_millisecond()).max(1)
        );
        let stopped = report_from_the_file(
            image,
            test,
            &file,
            &[held_nowhere(), ("limits.scan-work", scan_time.clone())],
        )
        .report;
        assert!(
            !matches!(stopped.completion, Completion::Complete)
                && stopped
                    .limits
                    .iter()
                    .any(|reached| reached.limit == Limit::ScanTime),
            "{requirement}: {test} at {scan_time} of {} work units: {:?} {:?}",
            unbounded.work_spent,
            stopped.completion,
            stopped.limits
        );
    }
}

fn a_pdf_in_a_zip_member_sees_alike_at_any_read_allowance(image: &Image<'_>, requirement: &str) {
    let file = pdf_of_scripts_after_a_decoy();
    let test = "object-streams-in-a-zip-member-reads";
    let scan_size = || ("limits.scan-size", "4MiB".to_owned());
    let held = report_from_the_file(image, test, &file, &[scan_size()]);
    assert!(
        matches!(held.report.completion, Completion::Complete),
        "{requirement}: {test} {:?}",
        held.report.completion
    );
    let mut read_holding_nothing = Vec::new();
    for reads in ["1", "2", "4", "8"] {
        let produced_again = report_from_the_file(
            image,
            test,
            &file,
            &[
                scan_size(),
                ("memory.produced-bytes", "0B".to_owned()),
                ("limits.reads-per-scanned-byte", reads.to_owned()),
            ],
        );
        read_holding_nothing.push(produced_again.bytes_read);
        let completion = &produced_again.report.completion;
        assert!(
            matches!(completion, Completion::Complete),
            "{requirement}: {test} at {reads} reads, read {} bytes against {} at the default: {completion:?} {:?}",
            produced_again.bytes_read,
            held.bytes_read,
            produced_again.report.limits
        );
        assert_eq!(
            detected(&produced_again.report),
            detected(&held.report),
            "{requirement}: {test} at {reads} reads"
        );
        assert_eq!(
            produced_again.report.verdict, held.report.verdict,
            "{requirement}: {test} at {reads} reads"
        );
    }
    assert!(
        read_holding_nothing
            .iter()
            .all(|read| *read <= held.bytes_read),
        "{requirement}: {test} read {} bytes at the default and {read_holding_nothing:?} at 0B",
        held.bytes_read
    );
}

const XZ_MAGIC: &[u8] = b"\xfd7zXZ\x00";
const XZ_NO_CHECK_FLAGS: [u8; 2] = [0, 0];
const XZ_LZMA2_FILTER: u8 = 0x21;
const XZ_X86_FILTER: u8 = 0x04;
const XZ_ARM_THUMB_FILTER: u8 = 0x08;
const FILTERED_TWICE: &[u8] = &[XZ_X86_FILTER, XZ_ARM_THUMB_FILTER];
const XZ_THIRTY_TWO_MIB_DICTIONARY: u8 = 26;
const ENCODED_WITH_DICTIONARY: u32 = 4 << 20;
const FAR_APART: usize = 1_536 * 1024;
const NEAR_TOGETHER: usize = 64 * 1024;
const WITHIN_ONE_MEBIBYTE: usize = 768 * 1024;
const PPMD_ORDER: u8 = 6;
const PPMD_MODEL_MEMORY: u32 = 2 << 20;
const CALLS_FAR_BACK: usize = 8192;

fn crc32(bytes: &[u8]) -> [u8; 4] {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum().to_le_bytes()
}

fn variable_length(into: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        into.push(u8::try_from(value & 0x7f).unwrap() | 0x80);
        value >>= 7;
    }
    into.push(u8::try_from(value).unwrap());
}

fn xz_declaring_a_large_dictionary(contents: &[u8]) -> Vec<u8> {
    xz_with_a_large_dictionary(contents, &[])
}

fn xz_with_a_large_dictionary(contents: &[u8], pre_filters: &[u8]) -> Vec<u8> {
    let mut options = Lzma2Options::with_preset(6);
    options.lzma_options.dict_size = ENCODED_WITH_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(contents).unwrap();
    let data = writer.finish().unwrap();
    let mut file = XZ_MAGIC.to_vec();
    file.extend_from_slice(&XZ_NO_CHECK_FLAGS);
    file.extend_from_slice(&crc32(&XZ_NO_CHECK_FLAGS));
    let mut header = vec![0u8, u8::try_from(pre_filters.len()).unwrap()];
    for id in pre_filters {
        header.extend_from_slice(&[*id, 0]);
    }
    header.extend_from_slice(&[XZ_LZMA2_FILTER, 1, XZ_THIRTY_TWO_MIB_DICTIONARY]);
    header.resize(header.len().next_multiple_of(4), 0);
    header[0] = u8::try_from(header.len() / 4).unwrap();
    let header_crc = crc32(&header);
    header.extend_from_slice(&header_crc);
    file.extend_from_slice(&header);
    file.extend_from_slice(&data);
    file.resize(file.len().next_multiple_of(4), 0);
    let mut index = vec![0u8];
    variable_length(&mut index, 1);
    variable_length(
        &mut index,
        u64::try_from(header.len() + data.len()).unwrap(),
    );
    variable_length(&mut index, u64::try_from(contents.len()).unwrap());
    index.resize(index.len().next_multiple_of(4), 0);
    let index_crc = crc32(&index);
    index.extend_from_slice(&index_crc);
    file.extend_from_slice(&index);
    let mut footer = u32::try_from(index.len() / 4 - 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    footer.extend_from_slice(&XZ_NO_CHECK_FLAGS);
    file.extend_from_slice(&crc32(&footer));
    file.extend_from_slice(&footer);
    file.extend_from_slice(b"YZ");
    file
}

fn xz_image() -> Vec<u8> {
    let mut builder = builder_typing(XZ_MAGIC, ObjectKind::Xz);
    for kind in [ObjectKind::Xz, ObjectKind::BinaryData, ObjectKind::Text] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    add_body(&mut builder, RAW, IN_A_MEMBER, b"MEMBER-END-MARK");
    builder.finish().unwrap()
}

fn repeated_far_apart(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    let random: Vec<u8> = (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b'a' + state.to_be_bytes()[0] % 26
        })
        .collect();
    [random.as_slice(), &random, b"MEMBER-END-MARK"].concat()
}

fn marked_before_a_far_reference() -> Vec<u8> {
    let repeated = repeated_far_apart(WITHIN_ONE_MEBIBYTE);
    let random = &repeated[..WITHIN_ONE_MEBIBYTE];
    let near: Vec<u8> = (b'a'..=b'w').cycle().take(WITHIN_ONE_MEBIBYTE).collect();
    [random, &near, b"MEMBER-END-MARK", random].concat()
}

const MSZIP_HISTORY_BYTES: u64 = 32 * 1024;
const MOST_DECODER_MEMORY_SEARCHED: u64 = 64 << 20;

fn scanned_with_decoder_memory(image: &Image, file: &[u8], decoder_bytes: u64) -> ScanReport {
    scan(
        image,
        &Held(file),
        &settings(&[("memory.decoder", format!("{decoder_bytes}B"))]),
        &mut Unobserved,
    )
}

fn decoder_reached(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .any(|reached| reached.limit == Limit::LargestDecoderHistory)
}

fn decoder_reached_within(image: &Image, file: &[u8], decoder_bytes: u64) -> bool {
    decoder_reached(&scanned_with_decoder_memory(image, file, decoder_bytes))
}

fn decodes_whole_within(image: &Image, file: &[u8], decoder_bytes: u64) -> Result<(), String> {
    let report = scanned_with_decoder_memory(image, file, decoder_bytes);
    if matches!(report.completion, Completion::Complete) && report.limits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "within {decoder_bytes} bytes of memory.decoder the scan ended {:?}, limits reached {:?}",
            report.completion, report.limits
        ))
    }
}

fn least_decoder_memory_decoding_whole(image: &Image, file: &[u8]) -> u64 {
    decodes_whole_within(image, file, MOST_DECODER_MEMORY_SEARCHED).unwrap();
    let (mut short, mut enough) = (0, MOST_DECODER_MEMORY_SEARCHED);
    while enough - short > 1 {
        let between = short + (enough - short) / 2;
        if decoder_reached_within(image, file, between) {
            short = between;
        } else {
            enough = between;
        }
    }
    decodes_whole_within(image, file, enough).unwrap();
    enough
}

fn nested_in_a_cabinet_decodes_within_what_its_history_leaves(
    requirement: &str,
    case: &str,
    file: &[u8],
) {
    let image = archives_image();
    let image = Image::open(&image).unwrap();
    let alone = least_decoder_memory_decoding_whole(&image, file);
    let cabinet = mszip_cabinet_with_one_file(file);

    let one_byte_short = decoder_reached_within(&image, &cabinet, alone + MSZIP_HISTORY_BYTES - 1);
    let beside_the_history = decodes_whole_within(&image, &cabinet, alone + MSZIP_HISTORY_BYTES);

    assert_eq!(
        (one_byte_short, beside_the_history),
        (true, Ok(())),
        "{requirement}: {case} in an MSZIP CAB needs the {alone} bytes it needs alone beside the folder's history"
    );
}

#[test]
fn memory_decoder_bounds_the_history_an_xz_block_with_more_than_one_filter_is_decoded_with() {
    const REQUIREMENT: &str =
        "memory.decoder Bounds The History An Xz Block With More Than One Filter Is Decoded With";
    let image = xz_image();
    let image = Image::open(&image).unwrap();
    let far = xz_with_a_large_dictionary(&repeated_far_apart(FAR_APART), FILTERED_TWICE);
    let near = xz_with_a_large_dictionary(&repeated_far_apart(NEAR_TOGETHER), FILTERED_TWICE);
    let scanned = |file: &[u8], given: &[(&str, String)]| {
        scan(&image, &Held(file), &settings(given), &mut Unobserved)
    };
    let one_mebibyte = [("memory.decoder", "1MiB".to_owned())];
    let two_mebibytes = [("memory.decoder", "2MiB".to_owned())];

    let cut = scanned(&far, &one_mebibyte);
    let cut_holding_none = scanned(
        &far,
        &[
            ("memory.decoder", "1MiB".to_owned()),
            ("memory.produced-bytes", "0B".to_owned()),
        ],
    );

    assert!(cut.reported.is_empty(), "{REQUIREMENT}: {:?}", cut.reported);
    assert!(
        cut.limits
            .iter()
            .any(|reached| reached.limit == Limit::LargestDecoderHistory),
        "{REQUIREMENT}: {:?}",
        cut.limits
    );
    assert_eq!(
        cut.verdict,
        Verdict::NotWhollyScanned,
        "{REQUIREMENT}: {:?}",
        cut.completion
    );
    assert_eq!(cut_holding_none.verdict, cut.verdict, "{REQUIREMENT}");
    let marked_then_cut = scanned(
        &xz_with_a_large_dictionary(&marked_before_a_far_reference(), FILTERED_TWICE),
        &one_mebibyte,
    );
    assert_eq!(
        marked_then_cut
            .reported
            .iter()
            .map(|reported| reported.name.as_str())
            .collect::<Vec<_>>(),
        [IN_A_MEMBER],
        "{REQUIREMENT}: content filtered before the refused reference is matched"
    );
    assert!(
        marked_then_cut
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::LargestDecoderHistory),
        "{REQUIREMENT}: {:?}",
        marked_then_cut.limits
    );
    assert_eq!(
        complete(scanned(&far, &two_mebibytes)),
        [IN_A_MEMBER],
        "{REQUIREMENT}"
    );
    assert_eq!(
        complete(scanned(&near, &one_mebibyte)),
        [IN_A_MEMBER],
        "{REQUIREMENT}: a large declared dictionary over little content"
    );
    for refused in ["unbounded", "2GiB"] {
        let given = GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![("memory.decoder".to_owned(), refused.to_owned())],
        };
        assert!(
            EffectiveSettings::from_given(&given).is_err(),
            "{REQUIREMENT}: {refused}"
        );
    }
    let largest = GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![("memory.decoder".to_owned(), "1GiB".to_owned())],
    };
    assert!(
        EffectiveSettings::from_given(&largest).is_ok(),
        "{REQUIREMENT}"
    );
    nested_in_a_cabinet_decodes_within_what_its_history_leaves(
        REQUIREMENT,
        "an xz block filtered twice",
        &far,
    );
}

const SEVEN_ZIP_MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
const SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY: u8 = 20;

fn seven_zip_number(into: &mut Vec<u8>, value: usize) {
    into.push(0xff);
    into.extend_from_slice(&u64::try_from(value).unwrap().to_le_bytes());
}

fn seven_zip_with_one_file(contents: &[u8], name_units: usize) -> Vec<u8> {
    let (packed, header) = seven_zip_one_file_and_its_header(contents, name_units);
    seven_zip_of(&packed, &header)
}

fn seven_zip_with_one_file_and_an_encoded_header(contents: &[u8], name_units: usize) -> Vec<u8> {
    let (mut packed, plain_header) = seven_zip_one_file_and_its_header(contents, name_units);
    let packed_header = lzma2_packed(&plain_header);
    let mut header = vec![0x17, 0x06];
    seven_zip_number(&mut header, packed.len());
    header.extend_from_slice(&[0x01, 0x09]);
    seven_zip_number(&mut header, packed_header.len());
    header.extend_from_slice(&[
        0x00,
        0x07,
        0x0b,
        0x01,
        0x00,
        0x01,
        0x21,
        0x21,
        0x01,
        SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY,
        0x0c,
    ]);
    seven_zip_number(&mut header, plain_header.len());
    header.extend_from_slice(&[0x00, 0x00]);
    packed.extend_from_slice(&packed_header);
    seven_zip_of(&packed, &header)
}

fn lzma2_packed(contents: &[u8]) -> Vec<u8> {
    let mut options = Lzma2Options::with_preset(6);
    options.lzma_options.dict_size = ENCODED_WITH_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(contents).unwrap();
    writer.finish().unwrap()
}

fn seven_zip_of(packed: &[u8], header: &[u8]) -> Vec<u8> {
    let mut fields = u64::try_from(packed.len()).unwrap().to_le_bytes().to_vec();
    fields.extend_from_slice(&u64::try_from(header.len()).unwrap().to_le_bytes());
    fields.extend_from_slice(&crc32(header));
    let mut archive = SEVEN_ZIP_MAGIC.to_vec();
    archive.extend_from_slice(&[0, 4]);
    archive.extend_from_slice(&crc32(&fields));
    archive.extend_from_slice(&fields);
    archive.extend_from_slice(packed);
    archive.extend_from_slice(header);
    archive
}

fn seven_zip_checked_with_one_file_and_an_unlisted_tail(contents: &[u8], tail: &[u8]) -> Vec<u8> {
    let whole = [contents, tail].concat();
    let lzma2 = [0x21, 0x21, 0x01, SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY];
    seven_zip_with_one_file_of_a_checked_folder(
        &lzma2_packed(&whole),
        &lzma2,
        &CheckedFolder {
            declared: whole.len(),
            check: crc32(&whole),
            listed: contents.len(),
        },
    )
}

struct CheckedFolder {
    declared: usize,
    check: [u8; 4],
    listed: usize,
}

fn seven_zip_with_one_file_of_a_checked_folder(
    packed: &[u8],
    coder: &[u8],
    folder: &CheckedFolder,
) -> Vec<u8> {
    let mut header = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09];
    seven_zip_number(&mut header, packed.len());
    header.extend_from_slice(&[0x00, 0x07, 0x0b, 0x01, 0x00, 0x01]);
    header.extend_from_slice(coder);
    header.push(0x0c);
    seven_zip_number(&mut header, folder.declared);
    header.extend_from_slice(&[0x0a, 0x01]);
    header.extend_from_slice(&folder.check);
    header.extend_from_slice(&[0x00, 0x08, 0x0d, 0x02, 0x09]);
    seven_zip_number(&mut header, folder.listed);
    header.extend_from_slice(&[0x00, 0x00, 0x05, 0x01, 0x11]);
    let names = [0u8, b'n', 0, 0, 0];
    seven_zip_number(&mut header, names.len());
    header.extend_from_slice(&names);
    header.extend_from_slice(&[0x00, 0x00]);
    seven_zip_of(packed, &header)
}

fn seven_zip_one_file_and_its_header(contents: &[u8], name_units: usize) -> (Vec<u8>, Vec<u8>) {
    let packed = lzma2_packed(contents);
    let mut header = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09];
    seven_zip_number(&mut header, packed.len());
    header.extend_from_slice(&[
        0x00,
        0x07,
        0x0b,
        0x01,
        0x00,
        0x01,
        0x21,
        0x21,
        0x01,
        SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY,
        0x0c,
    ]);
    seven_zip_number(&mut header, contents.len());
    header.extend_from_slice(&[0x00, 0x08, 0x00, 0x00, 0x05, 0x01, 0x11]);
    let mut names = vec![0u8];
    names.extend(std::iter::repeat_n([b'n', 0], name_units).flatten());
    names.extend_from_slice(&[0, 0]);
    seven_zip_number(&mut header, names.len());
    header.extend_from_slice(&names);
    header.extend_from_slice(&[0x00, 0x00]);
    (packed, header)
}

fn seven_zip_image() -> Vec<u8> {
    let mut builder = builder_typing(SEVEN_ZIP_MAGIC, ObjectKind::SevenZip);
    for kind in [
        ObjectKind::SevenZip,
        ObjectKind::BinaryData,
        ObjectKind::Text,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    add_body(&mut builder, RAW, IN_A_MEMBER, b"MEMBER-END-MARK");
    builder.finish().unwrap()
}

fn seven_zip_one_file_in_a_folder(
    pack_streams: &[Vec<u8>],
    folder: &[u8],
    unpack_sizes: &[usize],
) -> Vec<u8> {
    seven_zip_files_in_a_folder(pack_streams, folder, unpack_sizes, 1, &[])
}

fn seven_zip_files_in_a_folder(
    pack_streams: &[Vec<u8>],
    folder: &[u8],
    unpack_sizes: &[usize],
    files: usize,
    sizes_but_the_last: &[usize],
) -> Vec<u8> {
    let mut header = vec![
        0x01,
        0x04,
        0x06,
        0x00,
        u8::try_from(pack_streams.len()).unwrap(),
        0x09,
    ];
    for stream in pack_streams {
        seven_zip_number(&mut header, stream.len());
    }
    header.extend_from_slice(&[0x00, 0x07, 0x0b, 0x01, 0x00]);
    header.extend_from_slice(folder);
    header.push(0x0c);
    for size in unpack_sizes {
        seven_zip_number(&mut header, *size);
    }
    header.extend_from_slice(&[0x00, 0x08]);
    if files > 1 {
        header.push(0x0d);
        seven_zip_number(&mut header, files);
        header.push(0x09);
        for size in sizes_but_the_last {
            seven_zip_number(&mut header, *size);
        }
    }
    header.extend_from_slice(&[0x00, 0x00, 0x05]);
    seven_zip_number(&mut header, files);
    header.push(0x11);
    let mut names = vec![0];
    for _ in 0..files {
        names.extend_from_slice(&[b'n', 0, 0, 0]);
    }
    seven_zip_number(&mut header, names.len());
    header.extend_from_slice(&names);
    header.extend_from_slice(&[0x00, 0x00]);
    seven_zip_of(&pack_streams.concat(), &header)
}

fn seven_zip_ppmd_file(contents: &[u8]) -> Vec<u8> {
    let mut encoder =
        Ppmd7Encoder::new(Vec::new(), u32::from(PPMD_ORDER), PPMD_MODEL_MEMORY).unwrap();
    encoder.write_all(contents).unwrap();
    let packed = encoder.finish(false).unwrap();
    let mut folder = vec![0x01, 0x23, 0x03, 0x04, 0x01, 0x05, PPMD_ORDER];
    folder.extend_from_slice(&PPMD_MODEL_MEMORY.to_le_bytes());
    seven_zip_one_file_in_a_folder(&[packed], &folder, &[contents.len()])
}

fn seven_zip_bcj2_file_of_calls(declared: Option<usize>) -> Vec<u8> {
    seven_zip_bcj2_folder(
        &[&calls_far_back(CALLS_FAR_BACK)],
        declared,
        MainCoder::Stored,
    )
}

fn calls_far_back(calls: usize) -> Vec<u8> {
    [0xe8; 5].repeat(calls)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MainCoder {
    Stored,
    Lzma2,
    EveryStreamInPpmd,
    EveryStreamInPpmdMainDeclaringTwoGibibytes,
}

const TWO_GIBIBYTE_MODEL: u32 = 1 << 31;

fn ppmd_packed(contents: &[u8]) -> Vec<u8> {
    let mut encoder =
        Ppmd7Encoder::new(Vec::new(), u32::from(PPMD_ORDER), PPMD_MODEL_MEMORY).unwrap();
    encoder.write_all(contents).unwrap();
    encoder.finish(false).unwrap()
}

fn ppmd_coder() -> Vec<u8> {
    ppmd_coder_declaring(PPMD_MODEL_MEMORY)
}

fn ppmd_coder_declaring(model_memory: u32) -> Vec<u8> {
    let mut coder = vec![0x23, 0x03, 0x04, 0x01, 0x05, PPMD_ORDER];
    coder.extend_from_slice(&model_memory.to_le_bytes());
    coder
}

fn seven_zip_bcj2_folder(files: &[&[u8]], declared: Option<usize>, coder: MainCoder) -> Vec<u8> {
    seven_zip_bcj2_folder_of(files, declared, coder, RangeCoder::Whole)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RangeCoder {
    Whole,
    CutBeforeItStarts,
}

const RANGE_CODER_BYTES_BEFORE_ITS_START: usize = 2;

fn seven_zip_bcj2_folder_of(
    files: &[&[u8]],
    declared: Option<usize>,
    coder: MainCoder,
    kept_of_the_range_stream: RangeCoder,
) -> Vec<u8> {
    let contents = files.concat();
    let options = Bcj2Options {
        uncompressed_size: None,
        relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
    };
    let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
    writer.write_all(&contents).unwrap();
    let [main, calls, jumps, mut range_coded] = writer.finish().unwrap();
    if kept_of_the_range_stream == RangeCoder::CutBeforeItStarts {
        range_coded.truncate(RANGE_CODER_BYTES_BEFORE_ITS_START);
    }
    let stored = [0x01, 0x00];
    let mut folder = vec![0x04];
    let (calls_packed, jumps_packed) = if coder != MainCoder::Stored && coder != MainCoder::Lzma2 {
        folder.extend_from_slice(&ppmd_coder());
        folder.extend_from_slice(&ppmd_coder());
        (ppmd_packed(&calls), ppmd_packed(&jumps))
    } else {
        folder.extend_from_slice(&stored);
        folder.extend_from_slice(&stored);
        (calls.clone(), jumps.clone())
    };
    let main_packed = match coder {
        MainCoder::Stored => {
            folder.extend_from_slice(&stored);
            main.clone()
        }
        MainCoder::Lzma2 => {
            folder.extend_from_slice(&[0x21, 0x21, 0x01, SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY]);
            lzma2_packed(&main)
        }
        MainCoder::EveryStreamInPpmd => {
            folder.extend_from_slice(&ppmd_coder());
            ppmd_packed(&main)
        }
        MainCoder::EveryStreamInPpmdMainDeclaringTwoGibibytes => {
            folder.extend_from_slice(&ppmd_coder_declaring(TWO_GIBIBYTE_MODEL));
            ppmd_packed(&main)
        }
    };
    folder.extend_from_slice(&[0x14, 0x03, 0x03, 0x01, 0x1b, 0x04, 0x01]);
    folder.extend_from_slice(&[0x05, 0x00, 0x04, 0x01, 0x03, 0x02]);
    folder.extend_from_slice(&[0x02, 0x06, 0x01, 0x00]);
    let unpack_sizes = [
        jumps.len(),
        calls.len(),
        main.len(),
        declared.unwrap_or(contents.len()),
    ];
    let sizes_but_the_last: Vec<usize> = files[..files.len() - 1]
        .iter()
        .map(|file| file.len())
        .collect();
    seven_zip_files_in_a_folder(
        &[main_packed, range_coded, calls_packed, jumps_packed],
        &folder,
        &unpack_sizes,
        files.len(),
        &sizes_but_the_last,
    )
}

fn bcj2_ppmd_models(requirement: &str, image: &Image) {
    let scanned = |file: &[u8], given: &[(&str, String)]| {
        scan(image, &Held(file), &settings(given), &mut Unobserved)
    };
    let decoder_named = |report: &ScanReport| {
        report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::LargestDecoderHistory)
    };
    let calls_then_marked = [calls_far_back(CALLS_FAR_BACK), b"MEMBER-END-MARK".to_vec()].concat();
    let three_models =
        seven_zip_bcj2_folder(&[&calls_then_marked], None, MainCoder::EveryStreamInPpmd);
    let report = scanned(&three_models, &[("memory.decoder", "4MiB".to_owned())]);
    assert!(
        report.reported.is_empty()
            && report
                .limits
                .iter()
                .all(|reached| reached.limit == Limit::LargestDecoderHistory)
            && decoder_named(&report)
            && report.verdict == Verdict::NotWhollyScanned,
        "{requirement}: a BCJ2 folder whose three PPMd models together need more than the setting {report:?}"
    );
    assert_eq!(
        complete(scanned(
            &three_models,
            &[("memory.decoder", "8MiB".to_owned())]
        )),
        [IN_A_MEMBER],
        "{requirement}: a BCJ2 folder whose three PPMd models together fit the setting"
    );
    let report = scanned(
        &seven_zip_bcj2_folder(
            &[&calls_then_marked],
            None,
            MainCoder::EveryStreamInPpmdMainDeclaringTwoGibibytes,
        ),
        &[("memory.decoder", "8MiB".to_owned())],
    );
    assert!(
        report.reported.is_empty()
            && !decoder_named(&report)
            && report
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::DamagedStructure),
        "{requirement}: a BCJ2 folder declaring a PPMd model over 1 GiB fails to decode rather than reaching the setting {report:?}"
    );
}

fn ppmd_models_and_bcj2_conversions(requirement: &str, image: &Image) {
    let scanned = |file: &[u8], given: &[(&str, String)]| {
        scan(image, &Held(file), &settings(given), &mut Unobserved)
    };
    let decoder_named = |report: &ScanReport| {
        report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::LargestDecoderHistory)
    };
    let ppmd = seven_zip_ppmd_file(&repeated_far_apart(NEAR_TOGETHER));
    let report = scanned(&ppmd, &[("memory.decoder", "1MiB".to_owned())]);
    assert!(
        report.reported.is_empty()
            && report
                .limits
                .iter()
                .all(|reached| reached.limit == Limit::LargestDecoderHistory)
            && decoder_named(&report)
            && report.verdict == Verdict::NotWhollyScanned,
        "{requirement}: a PPMd model over the setting {report:?}"
    );
    assert_eq!(
        complete(scanned(&ppmd, &[("memory.decoder", "4MiB".to_owned())])),
        [IN_A_MEMBER],
        "{requirement}: a PPMd model within the setting"
    );

    let consistent = seven_zip_bcj2_file_of_calls(None);
    let report = scanned(&consistent, &[("memory.decoder", "8KiB".to_owned())]);
    assert!(
        !decoder_named(&report),
        "{requirement}: a BCJ2 folder that writes over none of its main stream {report:?}"
    );
    let writing_over_its_main_stream = seven_zip_bcj2_file_of_calls(Some(CALLS_FAR_BACK));
    let report = scanned(
        &writing_over_its_main_stream,
        &[("memory.decoder", "8KiB".to_owned())],
    );
    assert!(
        decoder_named(&report) && report.verdict == Verdict::NotWhollyScanned,
        "{requirement}: a BCJ2 folder that writes over more of its main stream than the setting {report:?}"
    );
    let report = scanned(
        &writing_over_its_main_stream,
        &[("memory.decoder", "1MiB".to_owned())],
    );
    assert!(
        !decoder_named(&report),
        "{requirement}: a BCJ2 folder that writes over less of its main stream than the setting {report:?}"
    );

    bcj2_ppmd_models(requirement, image);

    let marked = marked_before_a_far_reference();
    let (marked_file, far_file) = marked.split_at(marked.len() - WITHIN_ONE_MEBIBYTE);
    let report = scanned(
        &seven_zip_bcj2_folder(&[marked_file, far_file], None, MainCoder::Lzma2),
        &[("memory.decoder", "1MiB".to_owned())],
    );
    assert_eq!(
        report
            .reported
            .iter()
            .map(|reported| reported.name.as_str())
            .collect::<Vec<_>>(),
        [IN_A_MEMBER],
        "{requirement}: a file of a BCJ2 folder before its main stream's refused reference is scanned"
    );
    assert_eq!(
        report
            .limits
            .iter()
            .map(|reached| reached.limit)
            .collect::<Vec<_>>(),
        [Limit::LargestDecoderHistory],
        "{requirement}: a BCJ2 folder whose main stream refers back too far names only the decoder history"
    );

    let report = scanned(
        &seven_zip_bcj2_folder_of(
            &[marked_file, far_file],
            None,
            MainCoder::Lzma2,
            RangeCoder::CutBeforeItStarts,
        ),
        &[("memory.decoder", "1MiB".to_owned())],
    );
    let mut limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
    limits.sort_by_key(|limit| format!("{limit:?}"));
    limits.dedup();
    assert!(
        report.reported.is_empty()
            && limits == [Limit::DamagedStructure, Limit::LargestDecoderHistory]
            && report.verdict == Verdict::NotWhollyScanned,
        "{requirement}: a BCJ2 folder whose conversion fails and whose main stream then refers back too far scans no file and names both {report:?}"
    );
}

#[test]
fn memory_decoder_bounds_the_7z_header_read_and_the_memory_a_ppmd_or_bcj2_folder_is_decoded_with() {
    const REQUIREMENT: &str = "memory.decoder Bounds The 7z Header Read And The Memory A PPMd Or BCJ2 Folder Is Decoded With";
    let image = seven_zip_image();
    let image = Image::open(&image).unwrap();
    let scanned = |file: &[u8], given: &[(&str, String)]| {
        scan(&image, &Held(file), &settings(given), &mut Unobserved)
    };
    let cut_short = |report: &ScanReport| {
        report.reported.is_empty()
            && report
                .limits
                .iter()
                .all(|reached| reached.limit == Limit::LargestDecoderHistory)
            && !report.limits.is_empty()
            && report.verdict == Verdict::NotWhollyScanned
    };
    let long_named = seven_zip_with_one_file(&repeated_far_apart(NEAR_TOGETHER), 65_536);
    let report = scanned(&long_named, &[("memory.decoder", "100KiB".to_owned())]);
    assert!(cut_short(&report), "{REQUIREMENT}: {report:?}");
    let encoded_long_named =
        seven_zip_with_one_file_and_an_encoded_header(&repeated_far_apart(NEAR_TOGETHER), 65_536);
    assert!(
        encoded_long_named.len() < 100 * 1024,
        "{REQUIREMENT}: the encoded header is stored in fewer bytes than the setting"
    );
    let report = scanned(
        &encoded_long_named,
        &[("memory.decoder", "100KiB".to_owned())],
    );
    assert!(
        cut_short(&report),
        "{REQUIREMENT}: an encoded header {report:?}"
    );
    assert_eq!(
        complete(scanned(
            &encoded_long_named,
            &[("memory.decoder", "1MiB".to_owned())]
        )),
        [IN_A_MEMBER],
        "{REQUIREMENT}: an encoded header"
    );
    assert_eq!(
        complete(scanned(
            &long_named,
            &[("memory.decoder", "1MiB".to_owned())]
        )),
        [IN_A_MEMBER],
        "{REQUIREMENT}"
    );
    ppmd_models_and_bcj2_conversions(REQUIREMENT, &image);
    let calls_then_marked = [calls_far_back(CALLS_FAR_BACK), b"MEMBER-END-MARK".to_vec()].concat();
    for (case, file) in [
        (
            "a PPMd folder",
            seven_zip_ppmd_file(&repeated_far_apart(NEAR_TOGETHER)),
        ),
        (
            "a BCJ2 folder of three PPMd models",
            seven_zip_bcj2_folder(&[&calls_then_marked], None, MainCoder::EveryStreamInPpmd),
        ),
        (
            "a BCJ2 folder writing over its main stream",
            seven_zip_bcj2_file_of_calls(Some(CALLS_FAR_BACK)),
        ),
    ] {
        nested_in_a_cabinet_decodes_within_what_its_history_leaves(REQUIREMENT, case, &file);
    }
}

const ICON_RESOURCES_ADDRESS: u32 = 0x2000;
const ICON_RESOURCES_AT: usize = 0x400;
const SUBDIRECTORY_BIT: u32 = 0x8000_0000;
const LIKE_THE_LAST_ICON: &str = "Test.LikeTheLastIcon";

fn icon_bitmap(colour: [u8; 3]) -> Vec<u8> {
    let mut bitmap = Vec::new();
    bitmap.extend(40u32.to_le_bytes());
    bitmap.extend(16u32.to_le_bytes());
    bitmap.extend(32u32.to_le_bytes());
    bitmap.extend(1u16.to_le_bytes());
    bitmap.extend(24u16.to_le_bytes());
    bitmap.resize(40, 0);
    for y in 0..16 {
        for x in 0..16 {
            let inside = (4..12).contains(&x) && (4..12).contains(&y);
            bitmap.extend(if inside { colour } else { [0xff, 0xff, 0xff] });
        }
    }
    bitmap.resize(bitmap.len() + 16 * 4, 0);
    bitmap
}

fn icon_of_colours_no_other_icon_has(variant: u32) -> Vec<u8> {
    let mut bitmap = icon_bitmap([0xff, 0xff, 0xff]);
    for (index, pixel) in bitmap[40..40 + 16 * 16 * 3]
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .enumerate()
    {
        let colour = (variant << 8) | u32::try_from(index).unwrap();
        pixel.copy_from_slice(&colour.to_le_bytes()[..3]);
    }
    bitmap
}

fn resource_directory(bytes: &mut Vec<u8>, entries: &[(u32, u32)]) -> usize {
    let at = bytes.len();
    bytes.resize(at + 16, 0);
    bytes[at + 14..at + 16].copy_from_slice(&u16::try_from(entries.len()).unwrap().to_le_bytes());
    for (name, offset) in entries {
        bytes.extend(name.to_le_bytes());
        bytes.extend(offset.to_le_bytes());
    }
    at
}

fn resource_data(bytes: &mut Vec<u8>, contents: &[u8]) -> u32 {
    let entry = bytes.len();
    let contents_at = u32::try_from(entry + 16).unwrap();
    bytes.extend((ICON_RESOURCES_ADDRESS + contents_at).to_le_bytes());
    bytes.extend(u32::try_from(contents.len()).unwrap().to_le_bytes());
    bytes.resize(entry + 16, 0);
    bytes.extend_from_slice(contents);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    u32::try_from(entry).unwrap()
}

fn program_with_one_icon_group(icons: &[Option<Vec<u8>>]) -> Vec<u8> {
    let languages: Vec<Vec<Vec<u8>>> = icons
        .iter()
        .map(|icon| icon.iter().cloned().collect())
        .collect();
    program_with_one_icon_group_in_languages(&languages)
}

fn program_with_one_icon_group_in_languages(icons: &[Vec<Vec<u8>>]) -> Vec<u8> {
    let ids: Vec<u16> = (1..=u16::try_from(icons.len()).unwrap()).collect();
    let mut group = vec![0, 0, 1, 0];
    group.extend(u16::try_from(ids.len()).unwrap().to_le_bytes());
    for id in &ids {
        group.extend([16, 16, 0, 0, 1, 0, 24, 0, 0, 0, 0, 0]);
        group.extend(id.to_le_bytes());
    }
    let mut tree = Vec::new();
    resource_directory(&mut tree, &[(3, 0), (14, 0)]);
    let mut icon_names = Vec::new();
    for (id, languages) in ids.iter().zip(icons) {
        if languages.is_empty() {
            continue;
        }
        let in_each_language: Vec<(u32, u32)> = (0x409..)
            .zip(languages)
            .map(|(language, icon)| (language, resource_data(&mut tree, icon)))
            .collect();
        let language = resource_directory(&mut tree, &in_each_language);
        icon_names.push((
            u32::from(*id),
            SUBDIRECTORY_BIT | u32::try_from(language).unwrap(),
        ));
    }
    let group_data = resource_data(&mut tree, &group);
    let group_language = resource_directory(&mut tree, &[(0x409, group_data)]);
    let icon_types = resource_directory(&mut tree, &icon_names);
    let group_names = resource_directory(
        &mut tree,
        &[(1, SUBDIRECTORY_BIT | u32::try_from(group_language).unwrap())],
    );
    tree[20..24]
        .copy_from_slice(&(SUBDIRECTORY_BIT | u32::try_from(icon_types).unwrap()).to_le_bytes());
    tree[28..32]
        .copy_from_slice(&(SUBDIRECTORY_BIT | u32::try_from(group_names).unwrap()).to_le_bytes());
    let resources_length = u32::try_from(tree.len()).unwrap();
    let mut program = vec![0u8; ICON_RESOURCES_AT];
    let mut put = |at: usize, field: &[u8]| program[at..at + field.len()].copy_from_slice(field);
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x86, &2u16.to_le_bytes());
    put(0x94, &0xe0u16.to_le_bytes());
    put(0x98, &0x10bu16.to_le_bytes());
    put(0x98 + 16, &0x1000u32.to_le_bytes());
    put(0x98 + 32, &0x1000u32.to_le_bytes());
    put(0x98 + 36, &0x200u32.to_le_bytes());
    put(0x98 + 60, &0x200u32.to_le_bytes());
    put(0x98 + 92, &16u32.to_le_bytes());
    put(0x98 + 112, &ICON_RESOURCES_ADDRESS.to_le_bytes());
    put(0x98 + 116, &resources_length.to_le_bytes());
    for (index, (address, raw_pointer, raw_size)) in [
        (0x1000u32, 0x200u32, 0x200u32),
        (ICON_RESOURCES_ADDRESS, 0x400u32, resources_length),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x178 + index * 40;
        put(at + 8, &raw_size.to_le_bytes());
        put(at + 12, &address.to_le_bytes());
        put(at + 16, &raw_size.to_le_bytes());
        put(at + 20, &raw_pointer.to_le_bytes());
    }
    program.extend(tree);
    program
}

fn listed_points(points: [MeasuredPoint; 3]) -> [IconPoint; 3] {
    points.map(|point| IconPoint {
        average: u16::try_from(point.average).unwrap(),
        x: u8::try_from(point.x).unwrap(),
        y: u8::try_from(point.y).unwrap(),
    })
}

fn icon_signature_of(icon: &MeasuredIcon) -> IconSignature {
    IconSignature {
        name: "Test.Icon".to_owned(),
        first_group: 0,
        second_group: 0,
        metrics: IconMetrics {
            edge_length: u8::try_from(icon.side).unwrap(),
            colour: listed_points(icon.colour),
            gray: listed_points(icon.gray),
            bright: listed_points(icon.bright),
            dark: listed_points(icon.dark),
            edge: listed_points(icon.edge),
            no_edge: listed_points(icon.no_edge),
            red_sum: u8::try_from(icon.spread.red).unwrap(),
            green_sum: u8::try_from(icon.spread.green).unwrap(),
            blue_sum: u8::try_from(icon.spread.blue).unwrap(),
            colour_count: u8::try_from(icon.spread.coloured_share).unwrap(),
        },
    }
}

fn icon_image(signature: IconSignature) -> Vec<u8> {
    icon_image_naming(signature, b"G1", &[])
}

fn icon_image_naming(
    signature: IconSignature,
    first_group: &[u8],
    unconditional_after: &[&str],
) -> Vec<u8> {
    icon_image_with(
        signature,
        first_group,
        LogicalOutcome::Detection,
        None,
        unconditional_after,
    )
}

fn icon_image_with(
    signature: IconSignature,
    first_group: &[u8],
    icon_outcome: LogicalOutcome,
    rescanned_as: Option<ObjectKind>,
    unconditional_after: &[&str],
) -> Vec<u8> {
    let mut builder = builder_typing(b"MZ", ObjectKind::WindowsExecutable);
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            executable: true,
            ..matched_kind(ObjectKind::WindowsExecutable)
        },
    );
    builder.set_engine_features(&[EngineFeature::ExecutableIcons]);
    builder.set_icon_groups(IconGroups {
        first: vec![b"G1".to_vec()],
        second: vec![b"G2".to_vec()],
        signatures: vec![signature],
    });
    if let LogicalOutcome::RunProgram(_) = icon_outcome {
        add_the_program_an_icon_signature_triggers(&mut builder);
    }
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: icon_outcome,
            group: RAW,
            category: Category::Malware,
            name: LIKE_THE_LAST_ICON,
            indicator: Indicator::Strong,
            expression: &leaf(0),
            subsignatures: &[content(b"MZ")],
            conditions: &LogicalConditions {
                icon_groups: IconGroupNames {
                    first: Some(IconGroup::Named(first_group.to_vec())),
                    second: None,
                },
                ..LogicalConditions::default()
            },
        })
        .unwrap();
    if let Some(kind) = rescanned_as {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: RAW,
                category: Category::Malware,
                name: "Test.Rescanned",
                indicator: Indicator::Strong,
                expression: &leaf(0),
                subsignatures: &[content(b"MZ")],
                conditions: &LogicalConditions {
                    handler_type: Some(kind),
                    ..LogicalConditions::default()
                },
            })
            .unwrap();
    }
    for name in unconditional_after {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: RAW,
                category: Category::Malware,
                name,
                indicator: Indicator::Strong,
                expression: &leaf(0),
                subsignatures: &[content(b"MZ")],
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn icon_entries_scanned(
    image: &Image<'_>,
    program: &[u8],
    entries: &str,
) -> (Vec<String>, Vec<Limit>) {
    let report = scan(
        image,
        &Held(program),
        &settings(&[("limits.icon-group-entries", entries.to_owned())]),
        &mut Unobserved,
    );
    let limits = report.limits.iter().map(|reached| reached.limit).collect();
    let found = report
        .reported
        .into_iter()
        .map(|found| found.name.to_string())
        .collect();
    (found, limits)
}

fn icons_past_the_room_to_remember_them_are_not_compared(requirement: &str) {
    let first = icon_bitmap([0, 0, 0xff]);
    let second = icon_bitmap([0xff, 0xff, 0xff]);
    let alone = program_with_one_icon_group(&[Some(second.clone())]);
    let measured = executable_icons(
        &alone.as_slice(),
        &WorkMeter::unlimited(),
        1,
        &BoundedMemory::default(),
    )
    .unwrap();
    let image = icon_image(icon_signature_of(&measured.icons[0]));
    let image = Image::open(&image).unwrap();
    let both = program_with_one_icon_group(&[Some(first), Some(second)]);

    for (program, room, found, verdict) in [
        (&both, "1KiB", 0, Verdict::NotWhollyScanned),
        (&alone, "1KiB", 1, Verdict::StrongIndicator),
        (&both, "8KiB", 1, Verdict::StrongIndicator),
    ] {
        let report = scanned_reading_within(&image, program, &[("memory.container-reading", room)]);
        assert_eq!(
            (report.reported.len(), report.verdict),
            (found, verdict),
            "{requirement}: icons within {room}: {:?}",
            report.limits
        );
        assert_eq!(
            regenerated_reading_named(&report),
            room == "1KiB",
            "{requirement}: icons within {room}"
        );
    }
}

#[test]
fn limits_icon_group_entries_bounds_the_icon_group_entries_whose_icons_are_compared() {
    const REQUIREMENT: &str =
        "limits.icon-group-entries Bounds The Icon Group Entries Whose Icons Are Compared";
    let last_icon = icon_bitmap([0, 0, 0xff]);
    let alone = program_with_one_icon_group(&[Some(last_icon.clone())]);
    let measured = executable_icons(
        &alone.as_slice(),
        &WorkMeter::unlimited(),
        1,
        &BoundedMemory::default(),
    )
    .unwrap();
    let image = icon_image(icon_signature_of(&measured.icons[0]));
    let image = Image::open(&image).unwrap();
    let program = program_with_one_icon_group(&[
        Some(icon_bitmap([0xff, 0xff, 0xff])),
        None,
        Some(last_icon),
    ]);

    let (found, limits) = icon_entries_scanned(&image, &program, "3");
    assert_eq!(found, [LIKE_THE_LAST_ICON], "{REQUIREMENT}");
    assert!(
        !limits.contains(&Limit::IconGroupEntries),
        "{REQUIREMENT}: {limits:?}"
    );

    let (found, limits) = icon_entries_scanned(&image, &program, "2");
    assert!(found.is_empty(), "{REQUIREMENT}");
    assert_eq!(
        limits,
        [Limit::IconGroupEntries],
        "{REQUIREMENT}: {limits:?}"
    );

    measuring_icons_is_charged_to_the_scan_time(&image, REQUIREMENT);
    icons_are_measured_only_for_a_group_holding_an_icon_signature(&measured.icons[0], REQUIREMENT);
    a_time_out_on_icons_keeps_the_other_detections_of_the_pass(&measured.icons[0], REQUIREMENT);
    a_signature_program_trigger_has_its_icons_compared_like_a_detection(
        &measured.icons[0],
        &alone,
        REQUIREMENT,
    );
    a_signature_program_trigger_spends_nothing_on_icons_when_records_are_dropped(
        &measured.icons[0],
        REQUIREMENT,
    );
    a_likeness_settled_before_the_limit_still_counts_after_it(REQUIREMENT);
    a_rescan_refused_at_the_deepest_level_keeps_the_detections_of_the_pass(
        &measured.icons[0],
        REQUIREMENT,
    );

    for refused in ["unbounded", "0"] {
        let given = EffectiveSettings::from_given(&GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![("limits.icon-group-entries".to_owned(), refused.to_owned())],
        });
        assert!(given.is_err(), "{REQUIREMENT}: {refused}");
    }
}

const IMPORTING_SECTION_AT: usize = 0x200;
const NAMED_FUNCTION_AT: usize = IMPORTING_SECTION_AT + 0x50;

fn program_importing_named_functions(functions: usize) -> Vec<u8> {
    const SECTION_AT: usize = IMPORTING_SECTION_AT;
    const LIBRARY_AT: usize = 0x40;
    const FUNCTION_AT: usize = NAMED_FUNCTION_AT - IMPORTING_SECTION_AT;
    const LIST_AT: usize = 0x60;
    let section = (LIST_AT + 4 * (functions + 1) + 0x200).next_multiple_of(0x200);
    let address = |offset: usize| u32::try_from(0x1000 + offset).unwrap();
    let mut program = vec![0u8; SECTION_AT + section];
    let mut put = |at: usize, field: &[u8]| {
        program[at..at + field.len()].copy_from_slice(field);
    };
    put(0, b"MZ\x90");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x86, &1u16.to_le_bytes());
    put(0x94, &0xe0u16.to_le_bytes());
    put(0x98, &0x10bu16.to_le_bytes());
    let section_length = u32::try_from(section).unwrap();
    for (at, field) in [
        (0x98 + 16, address(0)),
        (0x98 + 32, 0x1000),
        (0x98 + 36, 0x200),
        (0x98 + 60, 0x200),
        (0x98 + 92, 16),
        (0x98 + 104, address(0)),
        (0x98 + 108, 40),
        (0x178 + 8, section_length),
        (0x178 + 12, address(0)),
        (0x178 + 16, section_length),
        (0x178 + 20, 0x200),
        (SECTION_AT + 12, address(LIBRARY_AT)),
        (SECTION_AT + 16, address(LIST_AT)),
    ] {
        put(at, &field.to_le_bytes());
    }
    put(SECTION_AT + LIBRARY_AT, b"a.dll");
    put(SECTION_AT + FUNCTION_AT + 2, b"f");
    for index in 0..functions {
        put(
            SECTION_AT + LIST_AT + 4 * index,
            &address(FUNCTION_AT).to_le_bytes(),
        );
    }
    program
}

const LISTED_IMPORTS: &str = "Test.Imports";

fn image_listing_the_imports_of(functions: usize) -> Vec<u8> {
    let text = vec!["a.f"; functions].join(",");
    let mut builder = builder_typing(b"MZ", ObjectKind::WindowsExecutable);
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            format_name: "WindowsExecutable".to_owned(),
            groups: vec![RAW],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: true,
        },
    );
    builder.set_engine_features(&[EngineFeature::ExecutableImportHashes]);
    let need = DigestNeed {
        md5: true,
        ..DigestNeed::default()
    };
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::ExecutableImportDetection,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(text.len()).unwrap()),
            digest: Digest::Md5(ObjectDigests::of(text.as_bytes(), need).md5.unwrap()),
            name: LISTED_IMPORTS,
            indicator: Indicator::Strong,
        })
        .unwrap();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: RAW,
            category: Category::Malware,
            name: "Test.Elsewhere",
            indicator: Indicator::Strong,
            expression: &leaf(0),
            subsignatures: &[content(b"a.dll")],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    builder.finish().unwrap()
}

#[test]
fn limits_executable_imports_bounds_the_functions_read_from_a_windows_programs_import_table() {
    const REQUIREMENT: &str =
        "limits.executable-imports Bounds The Functions Read From A Windows Program's Import Table";
    let scanned_program = |functions: usize, program: &[u8], given: &[(&str, String)]| {
        let image = image_listing_the_imports_of(functions);
        let report = scan(
            &Image::open(&image).unwrap(),
            &Held(program),
            &settings(given),
            &mut Unobserved,
        );
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        let found: Vec<String> = report
            .reported
            .into_iter()
            .map(|found| found.name.to_string())
            .collect();
        (found, limits)
    };
    let scanned = |functions: usize, given: &[(&str, String)]| {
        let program = program_importing_named_functions(functions);
        scanned_program(functions, &program, given)
    };
    let most = |most: &str| ("limits.executable-imports", most.to_owned());
    let both = || vec!["Test.Elsewhere".to_owned(), LISTED_IMPORTS.to_owned()];
    let elsewhere = || vec!["Test.Elsewhere".to_owned()];

    assert_eq!(scanned(3, &[most("3")]), (both(), vec![]), "{REQUIREMENT}");
    assert_eq!(
        scanned(3, &[most("2")]),
        (elsewhere(), vec![Limit::ExecutableImports]),
        "{REQUIREMENT}"
    );
    let whole = program_importing_named_functions(3);
    let names_too_near_the_end = &whole[..NAMED_FUNCTION_AT + 257];
    for (allowed, limits) in [("3", vec![]), ("2", vec![Limit::ExecutableImports])] {
        assert_eq!(
            scanned_program(3, names_too_near_the_end, &[most(allowed)]),
            (elsewhere(), limits),
            "{REQUIREMENT}: names left out"
        );
    }
    assert_eq!(
        scanned(100_000, &[]),
        (both(), vec![]),
        "{REQUIREMENT}: at the default"
    );
    assert_eq!(
        scanned(100_000, &[("limits.scan-work", "40ms".to_owned())]),
        (elsewhere(), vec![Limit::ScanTime]),
        "{REQUIREMENT}: past the scan work limit"
    );

    for refused in ["unbounded", "0"] {
        let given = EffectiveSettings::from_given(&GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![("limits.executable-imports".to_owned(), refused.to_owned())],
        });
        assert!(given.is_err(), "{REQUIREMENT}: {refused}");
    }
}

const LANGUAGES_OF_ONE_ENTRY: u32 = 16;
const ONE_COLOURS_MEASURING_UNITS: u64 = 1_772;

fn measuring_icons_is_charged_to_the_scan_time(image: &Image<'_>, requirement: &str) {
    let languages: Vec<Vec<u8>> = (1..=LANGUAGES_OF_ONE_ENTRY)
        .map(icon_of_colours_no_other_icon_has)
        .collect();
    let program = program_with_one_icon_group_in_languages(&[languages]);
    let scanned = |scan_time: &str| {
        scan(
            image,
            &Held(&program),
            &settings(&[("limits.scan-work", scan_time.to_owned())]),
            &mut Unobserved,
        )
    };
    let unbounded = scanned("unbounded");
    assert_eq!(unbounded.limits, [], "{requirement}");
    let within = scanned("1ms");
    assert!(
        unbounded.work_spent > work_units_a_millisecond() * u64::from(LANGUAGES_OF_ONE_ENTRY),
        "{requirement}: {}",
        unbounded.work_spent
    );
    assert_eq!(
        within
            .limits
            .iter()
            .map(|reached| reached.limit)
            .collect::<Vec<_>>(),
        [Limit::ScanTime],
        "{requirement}"
    );
    assert!(
        within.work_spent <= work_units_a_millisecond() + ONE_COLOURS_MEASURING_UNITS,
        "{requirement}: {}",
        within.work_spent
    );
}

const UNCONDITIONAL: &str = "Test.Unconditional";

fn program_of_many_colours() -> Vec<u8> {
    let languages: Vec<Vec<u8>> = (1..=LANGUAGES_OF_ONE_ENTRY)
        .map(icon_of_colours_no_other_icon_has)
        .collect();
    program_with_one_icon_group_in_languages(&[languages])
}

fn icons_are_measured_only_for_a_group_holding_an_icon_signature(
    icon: &MeasuredIcon,
    requirement: &str,
) {
    let program = program_of_many_colours();
    let spent = |first_group: &[u8]| {
        let image = icon_image_naming(icon_signature_of(icon), first_group, &[]);
        let image = Image::open(&image).unwrap();
        scan(
            &image,
            &Held(&program),
            &settings(&[("limits.scan-work", "unbounded".to_owned())]),
            &mut Unobserved,
        )
        .work_spent
    };
    let measured_for_a_signature = spent(b"G1");
    let spent_with_no_signature = spent(b"G2");
    assert!(
        measured_for_a_signature > work_units_a_millisecond() * u64::from(LANGUAGES_OF_ONE_ENTRY),
        "{requirement}: {measured_for_a_signature}"
    );
    assert!(
        spent_with_no_signature < work_units_a_millisecond(),
        "{requirement}: {spent_with_no_signature}"
    );
}

fn a_time_out_on_icons_keeps_the_other_detections_of_the_pass(
    icon: &MeasuredIcon,
    requirement: &str,
) {
    let program = program_of_many_colours();
    for (rescanned_as, every_match) in [
        (None, "false"),
        (Some(ObjectKind::WindowsExecutable), "true"),
    ] {
        let image = icon_image_with(
            icon_signature_of(icon),
            b"G1",
            LogicalOutcome::Detection,
            rescanned_as,
            &[UNCONDITIONAL],
        );
        let image = Image::open(&image).unwrap();
        let report = scan(
            &image,
            &Held(&program),
            &settings(&[
                ("limits.scan-work", "1ms".to_owned()),
                ("matching.every-match", every_match.to_owned()),
            ]),
            &mut Unobserved,
        );
        let found: Vec<String> = report
            .reported
            .into_iter()
            .map(|found| found.name.to_string())
            .collect();
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        assert_eq!(found, [UNCONDITIONAL], "{requirement}: {rescanned_as:?}");
        assert_eq!(limits, [Limit::ScanTime], "{requirement}: {rescanned_as:?}");
    }
}

const PROGRAM_BEHIND_AN_ICON: &str = "behind-an-icon.cbc";

fn add_the_program_an_icon_signature_triggers(builder: &mut ImageBuilder) {
    builder.set_program_rules(ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: 7,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    });
    let program = builder
        .add_signature_program(SignatureProgram {
            identifier: PROGRAM_BEHIND_AN_ICON.to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: None,
        })
        .unwrap();
    assert_eq!(program, SignatureProgramId(0));
}

fn programs_named_unrun(report: &ScanReport) -> Vec<String> {
    report
        .not_scanned
        .iter()
        .filter_map(|record| match &record.what {
            WhatWasNotScanned::SignatureProgram(program) => Some(program.clone()),
            WhatWasNotScanned::Content(_) | WhatWasNotScanned::Fact(_) => None,
        })
        .collect()
}

fn a_signature_program_trigger_has_its_icons_compared_like_a_detection(
    icon: &MeasuredIcon,
    alike: &[u8],
    requirement: &str,
) {
    let image = icon_image_with(
        icon_signature_of(icon),
        b"G1",
        LogicalOutcome::RunProgram(SignatureProgramId(0)),
        None,
        &[],
    );
    let image = Image::open(&image).unwrap();
    let scanned = |program: &[u8]| {
        scan(
            &image,
            &Held(program),
            &settings(&[("limits.scan-work", "unbounded".to_owned())]),
            &mut Unobserved,
        )
    };
    let alike = scanned(alike);
    assert_eq!(
        programs_named_unrun(&alike),
        [PROGRAM_BEHIND_AN_ICON],
        "{requirement}"
    );
    let unlike = scanned(&program_of_many_colours());
    assert_eq!(
        programs_named_unrun(&unlike),
        Vec::<String>::new(),
        "{requirement}"
    );
    assert!(
        unlike.work_spent > work_units_a_millisecond() * u64::from(LANGUAGES_OF_ONE_ENTRY),
        "{requirement}: {}",
        unlike.work_spent
    );
}

fn a_signature_program_trigger_spends_nothing_on_icons_when_records_are_dropped(
    icon: &MeasuredIcon,
    requirement: &str,
) {
    let image = icon_image_with(
        icon_signature_of(icon),
        b"G1",
        LogicalOutcome::RunProgram(SignatureProgramId(0)),
        None,
        &[UNCONDITIONAL],
    );
    let image = Image::open(&image).unwrap();
    let program = program_of_many_colours();
    let scanned = |records: NotScannedRecords| {
        let mut settings = settings(&[("limits.scan-work", "1ms".to_owned())]);
        settings.not_scanned = records;
        scan(&image, &Held(&program), &settings, &mut Unobserved)
    };
    let dropped = scanned(NotScannedRecords::Dropped);
    let found: Vec<String> = dropped
        .reported
        .iter()
        .map(|found| found.name.to_string())
        .collect();
    assert_eq!(found, [UNCONDITIONAL], "{requirement}");
    assert_eq!(dropped.limits, [], "{requirement}");
    assert!(
        dropped.work_spent < work_units_a_millisecond(),
        "{requirement}: {}",
        dropped.work_spent
    );
    let kept = scanned(NotScannedRecords::Kept);
    let limits: Vec<Limit> = kept.limits.iter().map(|reached| reached.limit).collect();
    assert_eq!(limits, [Limit::ScanTime], "{requirement}");
}

const PADDING_WHOSE_TRUST_DIGEST_RUNS_PAST_THE_LIMIT: usize = 32 * 1024 * 1024;
const FIRST_LIKE_THE_ICON: &str = "Test.LikeTheIcon.First";
const SECOND_LIKE_THE_ICON: &str = "Test.LikeTheIcon.Second";

fn image_of_two_signatures_like_one_icon(
    icon: &MeasuredIcon,
    trusted_size: Option<usize>,
    rescan_between: bool,
) -> Vec<u8> {
    let mut builder = builder_typing(b"MZ", ObjectKind::WindowsExecutable);
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            executable: true,
            ..matched_kind(ObjectKind::WindowsExecutable)
        },
    );
    builder.set_engine_features(&[EngineFeature::ExecutableIcons]);
    builder.set_icon_groups(IconGroups {
        first: vec![b"G1".to_vec()],
        second: vec![b"G2".to_vec()],
        signatures: vec![icon_signature_of(icon)],
    });
    let icon_conditions = LogicalConditions {
        icon_groups: IconGroupNames {
            first: Some(IconGroup::Named(b"G1".to_vec())),
            second: None,
        },
        ..LogicalConditions::default()
    };
    let rescan_conditions = LogicalConditions {
        handler_type: Some(ObjectKind::WindowsExecutable),
        ..LogicalConditions::default()
    };
    let mut signatures = vec![(FIRST_LIKE_THE_ICON, &icon_conditions)];
    if rescan_between {
        signatures.push(("Test.Rescanned", &rescan_conditions));
    }
    signatures.push((SECOND_LIKE_THE_ICON, &icon_conditions));
    for (name, conditions) in signatures {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: RAW,
                category: Category::Malware,
                name,
                indicator: Indicator::Strong,
                expression: &leaf(0),
                subsignatures: &[content(b"MZ")],
                conditions,
            })
            .unwrap();
    }
    if let Some(size) = trusted_size {
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(size).unwrap()),
                digest: Digest::Md5([0; 16]),
                name: "Test.TrustedNothing",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn a_likeness_settled_before_the_limit_still_counts_after_it(requirement: &str) {
    let icon_bytes = icon_bitmap([0, 0, 0xff]);
    let mut program = program_with_one_icon_group(&[Some(icon_bytes)]);
    let icon = executable_icons(
        &program.as_slice(),
        &WorkMeter::unlimited(),
        1,
        &BoundedMemory::default(),
    )
    .unwrap()
    .icons[0];
    program.resize(
        program.len() + PADDING_WHOSE_TRUST_DIGEST_RUNS_PAST_THE_LIMIT,
        0,
    );
    let scanned = |trusted_size: Option<usize>, rescan_between: bool, scan_time: &str| {
        let image = image_of_two_signatures_like_one_icon(&icon, trusted_size, rescan_between);
        let image = Image::open(&image).unwrap();
        scan(
            &image,
            &Held(&program),
            &settings(&[
                ("limits.scan-work", scan_time.to_owned()),
                ("matching.every-match", "true".to_owned()),
            ]),
            &mut Unobserved,
        )
    };
    let up_to_the_first_detection = scanned(None, false, "unbounded").work_spent;
    let scan_time_milliseconds = up_to_the_first_detection / work_units_a_millisecond() + 1;
    for rescan_between in [false, true] {
        let report = scanned(
            Some(program.len()),
            rescan_between,
            &format!("{scan_time_milliseconds}ms"),
        );
        assert!(
            report.work_spent > scan_time_milliseconds * work_units_a_millisecond(),
            "{requirement}: the trust digest ran past the limit, {}",
            report.work_spent
        );
        let mut found: Vec<String> = report
            .reported
            .into_iter()
            .map(|found| found.name.to_string())
            .collect();
        found.sort();
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        assert_eq!(
            found,
            [FIRST_LIKE_THE_ICON, SECOND_LIKE_THE_ICON],
            "{requirement}: a rescan between {rescan_between}"
        );
        if rescan_between {
            assert_eq!(limits, [Limit::ScanTime], "{requirement}");
        }
    }
}

fn a_rescan_refused_at_the_deepest_level_keeps_the_detections_of_the_pass(
    icon: &MeasuredIcon,
    requirement: &str,
) {
    let program = program_with_one_icon_group(&[Some(icon_bitmap([0, 0, 0xff]))]);
    let image = icon_image_with(
        icon_signature_of(icon),
        b"G1",
        LogicalOutcome::Detection,
        Some(ObjectKind::WindowsExecutable),
        &[UNCONDITIONAL],
    );
    let image = Image::open(&image).unwrap();
    let report = scan(
        &image,
        &Held(&program),
        &settings(&[
            ("limits.depth", "0".to_owned()),
            ("matching.every-match", "true".to_owned()),
        ]),
        &mut Unobserved,
    );
    let mut found: Vec<String> = report
        .reported
        .into_iter()
        .map(|found| found.name.to_string())
        .collect();
    found.sort();
    let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
    assert_eq!(found, [LIKE_THE_LAST_ICON, UNCONDITIONAL], "{requirement}");
    assert_eq!(limits, [Limit::DeepestLevel], "{requirement}");
}

const COPIED_MEBIBYTE: u64 = 1024 * 1024;

#[test]
fn image_largest_copied_bounds_the_image_copied_before_it_is_mapped() {
    const REQUIREMENT: &str = "image.largest-copied Bounds The Image Copied Before It Is Mapped";
    let copy_directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("largest-copied-absent");
    let command = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("image.largest-copied".to_owned(), "1MiB".to_owned()),
            (
                "image.copy-directory".to_owned(),
                copy_directory.display().to_string(),
            ),
        ],
    })
    .unwrap()
    .command_settings();

    let too_large = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("largest-copied-image");
    publish_read_only_file(
        &too_large,
        &vec![0; usize::try_from(2 * COPIED_MEBIBYTE).unwrap()],
    )
    .unwrap();
    let refused = MappedFile::open_copied(&too_large, &command.mapping_rules());
    assert!(
        matches!(
            &refused,
            Err(MappingError::NotCopied {
                refusal: CopyRefusal::TooLarge { length, largest },
                ..
            }) if *length == 2 * COPIED_MEBIBYTE && *largest == COPIED_MEBIBYTE
        ),
        "{REQUIREMENT}: {:?}",
        refused.as_ref().err()
    );
    let message = refused.err().unwrap().to_string();
    assert!(
        message.contains("2097152") && message.contains("1048576"),
        "{REQUIREMENT}: {message}"
    );
    assert!(
        regular_files_in(&copy_directory).is_err(),
        "{REQUIREMENT}: nothing is made in image.copy-directory"
    );

    for refused in ["unbounded", "2TiB"] {
        let given = GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![("image.largest-copied".to_owned(), refused.to_owned())],
        };
        assert!(
            EffectiveSettings::from_given(&given).is_err(),
            "{REQUIREMENT}: {refused}"
        );
    }
}

const IN_AN_RTF_OBJECT: &str = "Test.InAnRtfObject";
const RTF_TEST_GROUP: SignatureGroup = SignatureGroup(0);

fn rtf_image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"{\\rt", ObjectKind::RichText);
    builder.set_engine_features(&[EngineFeature::DocumentRtf]);
    for kind in [
        ObjectKind::Text,
        ObjectKind::BinaryData,
        ObjectKind::RichText,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RTF_TEST_GROUP],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    add_body(
        &mut builder,
        RTF_TEST_GROUP,
        IN_AN_RTF_OBJECT,
        b"PACKAGEDBODY",
    );
    builder.finish().unwrap()
}

fn ole1_object_hex(class_name: &[u8], native: &[u8]) -> String {
    let object = [
        [0x01, 0x05, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00].as_slice(),
        &u32::try_from(class_name.len()).unwrap().to_le_bytes(),
        class_name,
        &[0; 8],
        &u32::try_from(native.len()).unwrap().to_le_bytes(),
        native,
    ]
    .concat();
    object.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn rtf_with_object_data_groups_open(groups: usize) -> Vec<u8> {
    rtf_with_object_data_after(&"{\\objdata ".repeat(groups), &"}".repeat(groups))
}

fn rtf_with_object_data_after(opened: &str, closed: &str) -> Vec<u8> {
    let payload = b"a packaged file holding PACKAGEDBODY in its text";
    let package = [
        b"\x02\x00file.txt\x00C:\\file.txt\x00\x00\x00\x03\x00\x00\x00\x00\x00C:\\temp\\file.txt\x00"
            .as_slice(),
        &u32::try_from(payload.len()).unwrap().to_le_bytes(),
        payload,
    ]
    .concat();
    format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {opened}{}{closed}}}}}}}",
        ole1_object_hex(b"Package\0", &package),
    )
    .into_bytes()
}

fn rtf_object_data_scanned(
    image: &Image<'_>,
    groups: usize,
    depth: &str,
) -> (Vec<String>, Vec<Limit>) {
    rtf_scanned(image, &rtf_with_object_data_groups_open(groups), depth)
}

fn rtf_scanned(image: &Image<'_>, rtf: &[u8], depth: &str) -> (Vec<String>, Vec<Limit>) {
    let report = scan(
        image,
        &Held(rtf),
        &settings(&[("limits.rtf-object-data-depth", depth.to_owned())]),
        &mut Unobserved,
    );
    let limits = report.limits.iter().map(|reached| reached.limit).collect();
    let found = report
        .reported
        .into_iter()
        .map(|found| found.name.to_string())
        .collect();
    (found, limits)
}

#[test]
fn limits_rtf_object_data_depth_bounds_the_groups_open_inside_rtf_object_data() {
    const REQUIREMENT: &str =
        "limits.rtf-object-data-depth Bounds The Groups Open Inside RTF Object Data";
    let image = rtf_image();
    let image = Image::open(&image).unwrap();

    let (found, limits) = rtf_object_data_scanned(&image, 3, "3");
    assert_eq!(found, [IN_AN_RTF_OBJECT], "{REQUIREMENT}");
    assert!(limits.is_empty(), "{REQUIREMENT}: {limits:?}");

    let (found, limits) = rtf_object_data_scanned(&image, 3, "2");
    assert!(found.is_empty(), "{REQUIREMENT}: {found:?}");
    assert_eq!(limits, [Limit::RtfObjectDataDepth], "{REQUIREMENT}");

    let plain_group_inside = rtf_with_object_data_after("{{}}", "");
    let (found, limits) = rtf_scanned(&image, &plain_group_inside, "2");
    assert_eq!(found, [IN_AN_RTF_OBJECT], "{REQUIREMENT}");
    assert!(limits.is_empty(), "{REQUIREMENT}: {limits:?}");
    let (found, limits) = rtf_scanned(&image, &plain_group_inside, "1");
    assert!(found.is_empty(), "{REQUIREMENT}: {found:?}");
    assert_eq!(
        limits,
        [Limit::RtfObjectDataDepth],
        "{REQUIREMENT}: a plain group inside object data counts"
    );

    let (found, limits) = rtf_object_data_scanned(&image, 1_000, "65536");
    assert_eq!(found, [IN_AN_RTF_OBJECT], "{REQUIREMENT}");
    assert!(limits.is_empty(), "{REQUIREMENT}: {limits:?}");

    for refused in ["unbounded", "0"] {
        let given = EffectiveSettings::from_given(&GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![(
                "limits.rtf-object-data-depth".to_owned(),
                refused.to_owned(),
            )],
        });
        assert!(given.is_err(), "{REQUIREMENT}: {refused}");
    }
    let defaults = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: Vec::new(),
    })
    .unwrap()
    .scan_settings();
    assert_eq!(
        defaults.limits.deepest_rtf_object_data, 65_536,
        "{REQUIREMENT}"
    );
}

const WAITS_FOR_THE_END: &str = "Test.WaitsForTheEnd";
const FOUND_AT_THE_END: &[u8] = b"AxB";
const WAITED_ACROSS_BYTES: u32 = 256 * 1024;
const MORE_THAN_THE_DEFAULT_WAIT: u64 = DEFAULT_WAITING_CANDIDATES + 1;

fn waits_for_the_end(builder: &mut ImageBuilder) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: RAW,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: 0,
                shift: WAITED_ACROSS_BYTES,
            },
            report_rank: 0,
            pattern: &exact(FOUND_AT_THE_END),
            outcome: PatternOutcome::Detection {
                name: WAITS_FOR_THE_END,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
}

fn found_at_the_end_after_waiting(before_the_wait: &[u8]) -> Vec<u8> {
    let mut object = marked(&[before_the_wait]);
    let waited = usize::try_from(WAITED_ACROSS_BYTES).unwrap();
    object.resize(waited.saturating_sub(FOUND_AT_THE_END.len()), b'z');
    object.extend_from_slice(FOUND_AT_THE_END);
    object
}

const ACROSS_A_LONG_GAP: &str = "Test.AcrossALongGap";
const SHORT_PATTERN: &str = "Test.ShortPattern";
const LONG_GAP_BYTES: u32 = 10_000;

fn a_long_gap_waits_where_a_short_pattern_does_not(requirement: &str) {
    let across_a_long_gap = Pattern {
        before: None,
        elements: b"ABCD"
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .chain([
                PatternElement::Gap {
                    minimum: LONG_GAP_BYTES,
                    maximum: Some(LONG_GAP_BYTES),
                },
                PatternElement::Byte(MaskedByte::exactly(b'Z')),
            ])
            .collect(),
        after: None,
    };
    let mut object = b"ABCD".to_vec();
    object.resize(
        object
            .len()
            .saturating_add(usize::try_from(LONG_GAP_BYTES).unwrap()),
        b'z',
    );
    object.push(b'Z');
    let zero = [("memory.waiting-candidates", "0".to_owned())];
    for (name, pattern, waits) in [
        (ACROSS_A_LONG_GAP, across_a_long_gap, true),
        (SHORT_PATTERN, exact(b"ABCD"), false),
    ] {
        let mut builder = logical_builder(&[], &[]);
        builder
            .add_pattern_signature(&PatternSignature {
                group: RAW,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &pattern,
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
        let image = builder.finish().unwrap();
        let (found, limits, completion) = found_and_limits(&image, &object, &zero);
        if waits {
            assert_eq!(
                (found, limits),
                (Vec::<String>::new(), vec![Limit::WaitingCandidates]),
                "{requirement}: an anchor followed by a gap of {LONG_GAP_BYTES} bytes waits and is given up at 0"
            );
            assert!(
                matches!(completion, Completion::LimitReached),
                "{requirement}: {completion:?}"
            );
        } else {
            assert_eq!(
                (found, limits),
                (vec![name.to_owned()], Vec::new()),
                "{requirement}: a short anchored pattern does not wait at 0"
            );
            assert!(
                matches!(completion, Completion::Complete),
                "{requirement}: {completion:?}"
            );
        }
    }
}

const ABSENT_AT_THE_END: &str = "Test.AbsentAtTheEnd";
const LOST_NOTHING: &str = "Test.LostNothing";

fn a_given_up_subsignature_is_not_counted_as_absent(requirement: &str) {
    let waits_for_the_end = Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::FromStart {
            distance: 0,
            shift: WAITED_ACROSS_BYTES,
        },
        patterns: vec![exact(FOUND_AT_THE_END)],
    });
    let absent_and_other = Expression::All(Box::new(found_exactly(0, 0)), Box::new(leaf(1)));
    let image = logical_image(&[
        (
            ABSENT_AT_THE_END,
            absent_and_other,
            vec![waits_for_the_end, content(b"OTHERBODY")],
        ),
        (LOST_NOTHING, leaf(0), vec![content(b"OTHERBODY")]),
    ]);
    let object = found_at_the_end_after_waiting(b"....OTHERBODY....");
    let setting = "memory.waiting-candidates";
    for (value, limits) in [
        (Some("0"), vec![Limit::WaitingCandidates]),
        (None, Vec::new()),
    ] {
        let given: Vec<(&str, String)> = value
            .map(|value| (setting, value.to_owned()))
            .into_iter()
            .collect();
        let (found, named, _) = found_and_limits(&image, &object, &given);
        assert_eq!(
            (found, named),
            (vec![LOST_NOTHING.to_owned()], limits),
            "{requirement}: at {value:?}, a logical signature whose subsignature was given up is not evaluated as if it were absent"
        );
    }
}

#[test]
fn memory_waiting_candidates_bounds_the_candidates_kept_waiting_for_bytes_far_ahead() {
    const REQUIREMENT: &str =
        "memory.waiting-candidates Bounds The Candidates Kept Waiting For Bytes Far Ahead";
    let mut builder = logical_builder(&[], &[]);
    waits_for_the_end(&mut builder);
    let image = builder.finish().unwrap();
    let object = found_at_the_end_after_waiting(b"");
    let setting = "memory.waiting-candidates";
    let (found, limits, completion) =
        found_and_limits(&image, &object, &[(setting, "0".to_owned())]);
    assert_eq!(
        (found, limits),
        (Vec::<String>::new(), vec![Limit::WaitingCandidates]),
        "{REQUIREMENT}: a candidate waiting past the bound is given up and the bound named"
    );
    assert!(
        matches!(completion, Completion::LimitReached),
        "{REQUIREMENT}: the scan that reached the bound is not complete: {completion:?}"
    );
    a_long_gap_waits_where_a_short_pattern_does_not(REQUIREMENT);
    a_given_up_subsignature_is_not_counted_as_absent(REQUIREMENT);
    for allowed in [None, Some("1"), Some("unbounded")] {
        let given: Vec<(&str, String)> = allowed
            .map(|value| (setting, value.to_owned()))
            .into_iter()
            .collect();
        let (found, limits, completion) = found_and_limits(&image, &object, &given);
        assert_eq!(
            (found, limits),
            (vec![WAITS_FOR_THE_END.to_owned()], Vec::new()),
            "{REQUIREMENT}: allowed more ({allowed:?}), the waiting signature is detected"
        );
        assert!(
            matches!(completion, Completion::Complete),
            "{REQUIREMENT}: allowed more ({allowed:?}), the scan is complete: {completion:?}"
        );
    }

    let names: Vec<String> = (0..MORE_THAN_THE_DEFAULT_WAIT)
        .map(|index| format!("Test.WaitsInTurn{index}"))
        .collect();
    let mut builder = logical_builder(&[], &[]);
    for name in &names {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RAW,
                category: Category::Malware,
                placement: Placement::FromStart {
                    distance: 0,
                    shift: WAITED_ACROSS_BYTES,
                },
                report_rank: 0,
                pattern: &exact(FOUND_AT_THE_END),
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    let many_waiting = builder.finish().unwrap();
    let (_, limits, completion) = found_and_limits(&many_waiting, &object, &[]);
    assert_eq!(
        limits,
        vec![Limit::WaitingCandidates],
        "{REQUIREMENT}: more candidates waiting at once than the default name the bound"
    );
    assert!(
        matches!(completion, Completion::LimitReached),
        "{REQUIREMENT}: past the default the scan is not complete: {completion:?}"
    );

    let both = Expression::All(Box::new(leaf(0)), Box::new(leaf(1)));
    let mut builder = logical_builder(
        &[(
            IN_THE_SECOND_PASS,
            both,
            vec![content(b"RAREBODY"), content(b"OTHERBODY")],
        )],
        &[],
    );
    waits_for_the_end(&mut builder);
    let image = builder.finish().unwrap();
    let object = found_at_the_end_after_waiting(b"....OTHERBODY....RAREBODY....");
    let given = [(setting, "0".to_owned())];
    assert!(
        second_pass_route(&image, &object, &given).is_some(),
        "{REQUIREMENT}: the object takes a second pass"
    );
    let (found, limits, completion) = found_and_limits(&image, &object, &given);
    assert_eq!(
        (found, limits),
        (
            vec![IN_THE_SECOND_PASS.to_owned()],
            vec![Limit::WaitingCandidates]
        ),
        "{REQUIREMENT}: the bound reached in the first pass stays named after the second"
    );
    assert!(
        matches!(completion, Completion::LimitReached),
        "{REQUIREMENT}: after a second pass the scan is still not complete: {completion:?}"
    );
}

fn produced_and_spilling_nothing(memory: &str) -> ScanSettings<'static> {
    settings(&[
        ("memory.produced-bytes", memory.to_owned()),
        ("spill.space", "0B".to_owned()),
    ])
}

fn padded_to(length: usize, ending: &[u8]) -> Vec<u8> {
    let mut contents = Vec::with_capacity(length);
    let mut line = 0u32;
    while contents.len() + ending.len() < length {
        contents.extend_from_slice(format!("pad {line} of a member\n").as_bytes());
        line += 1;
    }
    contents.extend_from_slice(ending);
    contents
}

#[test]
fn a_gzip_member_within_memory_produced_bytes_is_scanned_whole_with_no_spill_space() {
    let image = compressed_image();
    let image = Image::open(&image).unwrap();
    let file = gzip_file(&padded_to(768 * 1024, b"MEMBER-END-MARK\n"));

    let report = scan(
        &image,
        &Held(&file),
        &produced_and_spilling_nothing("1MiB"),
        &mut Unobserved,
    );

    assert_eq!(complete(report), [IN_A_MEMBER]);
}

#[test]
fn a_page_in_a_zip_member_is_normalised_within_memory_produced_bytes_with_no_spill_space() {
    let mut builder = compressed_image_builder();
    builder.add_type_magic(MagicTable::Files, 0, b"<html>", ObjectKind::Html);
    describe(&mut builder, ObjectKind::Html, vec![RAW]);
    add_body(&mut builder, RAW, WITHOUT_TAGS, b"alpha beta");
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut page = b"<html>".to_vec();
    page.extend_from_slice(&padded_to(1536 * 1024, PAGE));
    let file = zip_file_with_a_member_sized_only_in_its_central_directory("page.html", &page);

    let report = scan(
        &image,
        &Held(&file),
        &produced_and_spilling_nothing("4MiB"),
        &mut Unobserved,
    );

    assert_eq!(complete(report), [WITHOUT_TAGS]);
}

const TYPE_RECOGNITION: SignatureGroup = SignatureGroup(7);
const ACTED_ON_MARK: &[u8] = b"QSFXMARK";
const BINARY_MAGIC: &[u8] = b"BIN!";
const BEFORE_THE_MARKS: &str = "Test.BeforeTheMarks";
const AFTER_THE_MARKS: &str = "Test.AfterTheMarks";

fn marks_acted_on_at_offsets_image() -> Vec<u8> {
    marks_acted_on_at_offsets_builder().finish().unwrap()
}

fn marks_acted_on_at_offsets_builder() -> ImageBuilder {
    marks_recorded_at_offsets_builder(OffsetsRecorded::UpToTheTypingRulesCount)
}

fn marks_ending_a_gzip_file_of(length: u16) -> Vec<u8> {
    let mut builder = marks_opening(
        ObjectKind::Gzip,
        length,
        OffsetsRecorded::UpToTheTypingRulesCount,
    );
    builder.describe_object_kind(ObjectKind::Gzip, matched_kind(ObjectKind::Gzip));
    builder.finish().unwrap()
}

fn marks_recorded_at_offsets_builder(recorded: OffsetsRecorded) -> ImageBuilder {
    marks_opening(ObjectKind::MicrosoftCabinet, 0, recorded)
}

fn marks_opening(
    scanned_as: ObjectKind,
    starts_before_the_match: u16,
    recorded: OffsetsRecorded,
) -> ImageBuilder {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 32,
        recognition_group: Some(TYPE_RECOGNITION),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 1,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.add_type_magic(MagicTable::Files, 0, BINARY_MAGIC, ObjectKind::BinaryData);
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            ..matched_kind(ObjectKind::BinaryData)
        },
    );
    builder.describe_object_kind(
        ObjectKind::CabinetSelfExtracting,
        KindDescription {
            recognition: RecognitionRank {
                priority: 567,
                always_replaces: true,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::NotMatched,
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as,
                    starts_before_the_match,
                    recorded,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::Any,
            }),
            ..matched_kind(ObjectKind::CabinetSelfExtracting)
        },
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: TYPE_RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(ACTED_ON_MARK),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::CabinetSelfExtracting,
                required: None,
            }),
        })
        .unwrap();
    add_body(&mut builder, RAW, BEFORE_THE_MARKS, b"BEFORETHEMARKS");
    add_body(&mut builder, RAW, AFTER_THE_MARKS, b"AFTERTHEMARKS");
    builder
}

fn detected_in(report: &ScanReport) -> Vec<String> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.to_string())
        .collect()
}

fn result_line_of(report: ScanReport) -> serde_json::Value {
    let provenance = Provenance {
        image: String::new(),
        image_from_a_shared_folder: false,
        settings: String::new(),
        confinement: ConfinementInForce::Confined,
        newer_image_refused: None,
        signatures_left_out: None,
    };
    let result = file_result(PathBuf::from("archive"), report);
    serde_json::from_str(&json_line(&result, &provenance)).unwrap()
}

fn names_the_results_bound(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .any(|reached| reached.limit == Limit::ResultsMemory)
}

const ICONS_OF_THE_PROGRAM: usize = 60;
const ROOM_FOR_THE_DETECTIONS_AND_NOT_THE_ICONS: &str = "8KiB";

#[test]
fn memory_results_bounds_what_one_scan_lists_and_never_turns_a_detection_into_clean() {
    const REQUIREMENT: &str =
        "memory.results Bounds What One Scan Lists And Never Turns A Detection Into Clean";
    const SIGNATURES: usize = 30;
    const MEMBERS: usize = 8;
    const ROOM_FOR_EVERY_NAME: &str = "40KiB";
    let bodies: Vec<(String, String)> = (0..SIGNATURES)
        .map(|number| {
            (
                format!("Test.Listed-{number:02}"),
                format!("BODY{number:02}LISTED"),
            )
        })
        .collect();
    let signatures: Vec<(&str, &[u8])> = bodies
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_bytes()))
        .collect();
    let image = logical_image_and_bodies(&[], &signatures);
    let image = Image::open(&image).unwrap();
    let every_body: String = bodies
        .iter()
        .flat_map(|(_, body)| [body.as_str(), " "])
        .collect();
    let member = [MARK, every_body.as_bytes()].concat();
    let archive = zip_archive::zip_archive(
        &(0..MEMBERS)
            .map(|_| zip_archive::Member::stored("member", &member))
            .collect::<Vec<_>>(),
    );
    let scanned = |room: &str| {
        scan(
            &image,
            &Held(&archive),
            &settings(&[
                ("matching.every-match", "true".to_owned()),
                ("memory.results", room.to_owned()),
            ]),
            &mut Unobserved,
        )
    };

    let unbounded = scanned("unbounded");
    let at_the_default = scanned("16MiB");
    assert!(
        unbounded.reported.len() >= SIGNATURES * MEMBERS,
        "{REQUIREMENT}: {}",
        unbounded.reported.len()
    );
    assert_eq!(
        at_the_default.reported, unbounded.reported,
        "{REQUIREMENT}: what fits is listed the same, in the same order"
    );
    assert!(!names_the_results_bound(&at_the_default), "{REQUIREMENT}");
    for room in ["0B", "1B", "1KiB", "16KiB", ROOM_FOR_EVERY_NAME] {
        let bounded = scanned(room);
        assert_eq!(
            bounded.verdict, unbounded.verdict,
            "{REQUIREMENT}: the verdict within {room}"
        );
        assert!(
            names_the_results_bound(&bounded),
            "{REQUIREMENT}: within {room}, what is not listed is named"
        );
        let result = result_line_of(bounded);
        assert_eq!(
            result["verdict"], "detected",
            "{REQUIREMENT}: within {room}: {result}"
        );
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!({
                    "kind": "not-listed",
                    "limit": "results",
                    "setting": "memory.results",
                })),
            "{REQUIREMENT}: within {room}: {result}"
        );
    }
    let mut names = detected_in(&scanned(ROOM_FOR_EVERY_NAME));
    names.sort();
    names.dedup();
    assert_eq!(
        names.len(),
        SIGNATURES,
        "{REQUIREMENT}: names listed already leave room for others"
    );
    what_signatures_ask_for_past_the_room_is_named(REQUIREMENT);
    icons_no_room_keeps_while_a_program_is_scanned_again_are_measured_again(REQUIREMENT);
}

fn icons_no_room_keeps_while_a_program_is_scanned_again_are_measured_again(requirement: &str) {
    let program =
        program_with_one_icon_group(&vec![Some(icon_bitmap([0, 0, 0xff])); ICONS_OF_THE_PROGRAM]);
    let icon = executable_icons(
        &program.as_slice(),
        &WorkMeter::unlimited(),
        1,
        &BoundedMemory::default(),
    )
    .unwrap()
    .icons[0];
    let image = image_of_two_signatures_like_one_icon(&icon, None, true);
    let image = Image::open(&image).unwrap();
    let within = |room: &str| {
        scan(
            &image,
            &Held(&program),
            &settings(&[
                ("matching.every-match", "true".to_owned()),
                ("memory.results", room.to_owned()),
            ]),
            &mut Unobserved,
        )
    };
    let kept = within("16MiB");
    let measured_again = within(ROOM_FOR_THE_DETECTIONS_AND_NOT_THE_ICONS);

    assert_eq!(
        detected_in(&measured_again),
        detected_in(&kept),
        "{requirement}"
    );
    assert!(
        measured_again.work_spent > kept.work_spent,
        "{requirement}: {} and {}",
        measured_again.work_spent,
        kept.work_spent
    );
}

fn what_signatures_ask_for_past_the_room_is_named(requirement: &str) {
    let program = program_with_one_icon_group(&[Some(icon_bitmap([200, 30, 30]))]);
    let icon = executable_icons(
        &program.as_slice(),
        &WorkMeter::unlimited(),
        1,
        &BoundedMemory::default(),
    )
    .unwrap()
    .icons
    .swap_remove(0);
    for (outcome, verdict_with_room) in [
        (LogicalOutcome::Detection, Verdict::StrongIndicator),
        (
            LogicalOutcome::RunProgram(SignatureProgramId(0)),
            Verdict::NotWhollyScanned,
        ),
    ] {
        let image = icon_image_with(icon_signature_of(&icon), b"G1", outcome, None, &[]);
        let image = Image::open(&image).unwrap();
        let within = |room: &str| {
            scan(
                &image,
                &Held(&program),
                &settings(&[("memory.results", room.to_owned())]),
                &mut Unobserved,
            )
        };
        let named = |report: &ScanReport| {
            report.not_scanned.iter().any(|record| {
                record.what == WhatWasNotScanned::Content("what-signatures-asked-for")
            })
        };
        let without_room = within("0B");
        let with_room = within("16MiB");

        assert!(named(&without_room), "{requirement}: {without_room:?}");
        assert!(
            names_the_results_bound(&without_room),
            "{requirement}: {without_room:?}"
        );
        assert_eq!(
            without_room.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}"
        );
        assert_eq!(with_room.verdict, verdict_with_room, "{requirement}");
        assert!(!named(&with_room), "{requirement}: {with_room:?}");
        assert!(!names_the_results_bound(&with_room), "{requirement}");
    }
}

#[test]
fn memory_type_finds_bounds_the_type_finds_held_at_offsets_and_keeps_every_detection() {
    const REQUIREMENT: &str =
        "memory.type-finds Bounds The Type Finds Held At Offsets And Keeps Every Detection";
    let image = marks_acted_on_at_offsets_image();
    let mut object = b"BIN!\x00\x01binary BEFORETHEMARKS ".to_vec();
    for _ in 0..12 {
        object.extend_from_slice(b"\x00\x01");
        object.extend_from_slice(ACTED_ON_MARK);
    }
    object.extend_from_slice(b"\x00\x01 AFTERTHEMARKS");
    let setting = "memory.type-finds";
    let both = vec![AFTER_THE_MARKS.to_owned(), BEFORE_THE_MARKS.to_owned()];

    for bound in ["0", "2"] {
        let (found, limits, completion) =
            found_and_limits(&image, &object, &[(setting, bound.to_owned())]);
        assert_eq!(
            (found, limits),
            (both.clone(), vec![Limit::HeldTypeFinds]),
            "{REQUIREMENT}: at {bound}, the detections before and after the bound are kept and the bound named"
        );
        assert!(
            matches!(completion, Completion::LimitReached),
            "{REQUIREMENT}: at {bound}, the scan is not complete: {completion:?}"
        );
    }
    for allowed in [None, Some("64"), Some("unbounded")] {
        let given: Vec<(&str, String)> = allowed
            .map(|value| (setting, value.to_owned()))
            .into_iter()
            .collect();
        let (found, limits, _) = found_and_limits(&image, &object, &given);
        assert_eq!(
            (found, limits),
            (both.clone(), Vec::new()),
            "{REQUIREMENT}: allowed more ({allowed:?}), no limit is named"
        );
    }
    finds_within_the_count_count_only_while_the_files_are_unbounded(REQUIREMENT, &object);
    a_listed_file_reaching_the_bound_is_trusted(REQUIREMENT);
    the_bound_reached_while_typing_is_named(REQUIREMENT);
    the_recognised_type_is_the_same_whatever_the_bound_holds(REQUIREMENT);
    the_objects_open_together_keep_no_more_than_the_bound(REQUIREMENT);
}

fn the_objects_open_together_keep_no_more_than_the_bound(requirement: &str) {
    const PAST_THE_COUNT_IN_EACH: usize = 12;
    let marks = |ending: &[u8]| {
        let mut object = Vec::new();
        for _ in 0..=PAST_THE_COUNT_IN_EACH {
            object.extend_from_slice(ACTED_ON_MARK);
            object.extend_from_slice(b"\x00\x01");
        }
        object.extend_from_slice(ending);
        object
    };
    let compressed = gzip_file(
        &[
            b"BIN!\x00\x01binary BEFORETHEMARKS ".as_slice(),
            &marks(b""),
        ]
        .concat(),
    );
    let object = [
        b"BIN!\x00\x01binary ".as_slice(),
        &compressed,
        &marks(b"AFTERTHEMARKS"),
    ]
    .concat();
    let image = marks_ending_a_gzip_file_of(u16::try_from(compressed.len()).unwrap());
    let named_at = |bound: usize| {
        let (found, limits, _) =
            found_and_limits(&image, &object, &[("memory.type-finds", bound.to_string())]);
        assert_eq!(
            found,
            [AFTER_THE_MARKS, BEFORE_THE_MARKS],
            "{requirement}: at {bound}, a detection was lost"
        );
        limits.contains(&Limit::HeldTypeFinds)
    };

    assert!(
        named_at(PAST_THE_COUNT_IN_EACH),
        "{requirement}: an object keeping as many finds as the bound leaves no room to one in it"
    );
    assert!(
        !named_at(2 * PAST_THE_COUNT_IN_EACH),
        "{requirement}: with room for the finds of both, no limit is named"
    );
}

fn finds_within_the_count_count_only_while_the_files_are_unbounded(
    requirement: &str,
    object: &[u8],
) {
    let image = marks_recorded_at_offsets_builder(OffsetsRecorded::UpToTheFileCount)
        .finish()
        .unwrap();
    let held_type_finds_named = |bound: &str, files: &str| {
        let given = [
            ("memory.type-finds", bound.to_owned()),
            ("limits.objects", files.to_owned()),
        ];
        found_and_limits(&image, object, &given)
            .1
            .contains(&Limit::HeldTypeFinds)
    };

    assert!(
        !held_type_finds_named("0", "64"),
        "{requirement}: finds within limits.objects never count against it"
    );
    assert!(
        held_type_finds_named("2", "unbounded"),
        "{requirement}: with limits.objects unbounded, finds within the count count against it"
    );
    assert!(
        !held_type_finds_named("64", "unbounded"),
        "{requirement}: with limits.objects unbounded and room for every find, no limit is named"
    );
    let marks = object
        .windows(ACTED_ON_MARK.len())
        .filter(|window| *window == ACTED_ON_MARK)
        .count();
    assert!(
        !held_type_finds_named(&marks.to_string(), "unbounded"),
        "{requirement}: with limits.objects unbounded, as many finds within the count as the bound are held"
    );
    assert!(
        held_type_finds_named(&(marks - 1).to_string(), "unbounded"),
        "{requirement}: with limits.objects unbounded, the first find within the count beyond the bound names it"
    );
}

#[test]
fn settling_keeps_thousands_of_marks_past_the_count_within_a_bound_above_the_first_settling() {
    const MARKS: usize = 3_000;
    const ABOVE_THE_FIRST_SETTLING: &str = "300";
    let image = marks_acted_on_at_offsets_image();
    let mut object = b"BIN!\x00\x01binary BEFORETHEMARKS ".to_vec();
    for _ in 0..MARKS {
        object.extend_from_slice(b"\x00\x01");
        object.extend_from_slice(ACTED_ON_MARK);
    }
    object.extend_from_slice(b"\x00\x01 AFTERTHEMARKS");

    let (found, limits, completion) = found_and_limits(
        &image,
        &object,
        &[("memory.type-finds", ABOVE_THE_FIRST_SETTLING.to_owned())],
    );

    assert_eq!(
        (found, limits),
        (
            vec![AFTER_THE_MARKS.to_owned(), BEFORE_THE_MARKS.to_owned()],
            Vec::new()
        )
    );
    assert!(matches!(completion, Completion::Complete), "{completion:?}");
}

const MARK_OF_BINARY_DATA: &[u8] = b"BINMARK!";
const TYPED_AS_BINARY_DATA: &str = "Test.TypedAsBinaryData";

fn recognised_last_by_a_kind_that_always_replaces_image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 32,
        recognition_group: Some(TYPE_RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 1,
    });
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            recognition: RecognitionRank {
                priority: 600,
                ..RecognitionRank::default()
            },
            ..matched_kind(ObjectKind::BinaryData)
        },
    );
    builder.describe_object_kind(
        ObjectKind::CabinetSelfExtracting,
        KindDescription {
            recognition: RecognitionRank {
                priority: 567,
                always_replaces: true,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::NotMatched,
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::MicrosoftCabinet,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::Any,
            }),
            ..matched_kind(ObjectKind::CabinetSelfExtracting)
        },
    );
    for (mark, found) in [
        (ACTED_ON_MARK, ObjectKind::CabinetSelfExtracting),
        (MARK_OF_BINARY_DATA, ObjectKind::BinaryData),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: TYPE_RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(mark),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    add_body(
        &mut builder,
        RAW,
        TYPED_AS_BINARY_DATA,
        b"TYPEDASBINARYDATA",
    );
    builder.finish().unwrap()
}

fn the_recognised_type_is_the_same_whatever_the_bound_holds(requirement: &str) {
    let image = recognised_last_by_a_kind_that_always_replaces_image();
    let mut object = Vec::new();
    for mark in [ACTED_ON_MARK, MARK_OF_BINARY_DATA, ACTED_ON_MARK] {
        object.extend_from_slice(b"\x00\x01");
        object.extend_from_slice(mark);
    }
    object.extend_from_slice(b" TYPEDASBINARYDATA");
    let setting = "memory.type-finds";

    let (unbounded, _, _) = found_and_limits(&image, &object, &[(setting, "unbounded".to_owned())]);
    let (bounded, limits, _) = found_and_limits(&image, &object, &[(setting, "0".to_owned())]);

    assert_eq!(
        unbounded,
        Vec::<String>::new(),
        "{requirement}: recognised as the kind found last that always replaces, the object is not matched as binary data"
    );
    assert!(
        bounded.is_empty(),
        "{requirement}: at every bound, `0` included, the last find of each kind is held, even past the count: {bounded:?}"
    );
    assert_eq!(
        (bounded, limits),
        (unbounded, vec![Limit::HeldTypeFinds]),
        "{requirement}: the type an object is recognised as is the same whatever this bound holds"
    );
}

fn the_bound_reached_while_typing_is_named(requirement: &str) {
    let image = marks_acted_on_at_offsets_image();
    let mut typed_by_its_marks = Vec::new();
    for _ in 0..2 {
        typed_by_its_marks.extend_from_slice(b"\x00\x01");
        typed_by_its_marks.extend_from_slice(ACTED_ON_MARK);
    }
    let setting = "memory.type-finds";

    let (_, limits, completion) =
        found_and_limits(&image, &typed_by_its_marks, &[(setting, "0".to_owned())]);
    assert!(
        limits.contains(&Limit::HeldTypeFinds),
        "{requirement}: the bound reached while typing the object is named: {limits:?}"
    );
    assert!(
        !matches!(completion, Completion::Complete),
        "{requirement}: the bound reached while typing the object leaves the scan not complete"
    );

    let (_, limits, completion) = found_and_limits(
        &image,
        &typed_by_its_marks,
        &[(setting, "unbounded".to_owned())],
    );
    assert!(
        !limits.contains(&Limit::HeldTypeFinds),
        "{requirement}: allowed every find while typing, the bound is not named: {limits:?}"
    );
    assert!(
        matches!(completion, Completion::Complete),
        "{requirement}: allowed every find while typing, the scan is complete: {completion:?}"
    );
}

fn a_listed_file_reaching_the_bound_is_trusted(requirement: &str) {
    use sha2::{Digest as _, Sha256};
    let mut marks_only = BINARY_MAGIC.to_vec();
    for _ in 0..12 {
        marks_only.extend_from_slice(b"\x00\x01");
        marks_only.extend_from_slice(ACTED_ON_MARK);
    }
    let bound = [("memory.type-finds", "0".to_owned())];
    let verdict_and_limits = |image: &[u8]| {
        let image = Image::open(image).unwrap();
        let report = scan(
            &image,
            &Held(&marks_only),
            &settings(&bound),
            &mut Unobserved,
        );
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        (report.verdict, limits)
    };
    assert_eq!(
        verdict_and_limits(&marks_acted_on_at_offsets_image()),
        (Verdict::NotWhollyScanned, vec![Limit::HeldTypeFinds]),
        "{requirement}: an unlisted file reaching the bound is not clean"
    );
    let mut listed = marks_acted_on_at_offsets_builder();
    listed
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(marks_only.len()).unwrap()),
            digest: Digest::Sha256(Sha256::digest(&marks_only).into()),
            name: "Test.ListedMarks",
            indicator: Indicator::Strong,
        })
        .unwrap();
    assert_eq!(
        verdict_and_limits(&listed.finish().unwrap()).0,
        Verdict::Trusted,
        "{requirement}: a file listed as a false positive that reaches the bound is trusted"
    );
}

#[test]
fn an_x86_filtered_xz_block_is_charged_for_every_byte_its_checkpoints_observe() {
    const BYTES_OBSERVED_FOR_A_UNIT: u64 = 16;
    let image = xz_image();
    let image = Image::open(&image).unwrap();
    let contents = repeated_far_apart(NEAR_TOGETHER);
    let spent = |pre_filters: &[u8]| {
        let file = xz_with_a_large_dictionary(&contents, pre_filters);
        scan(&image, &Held(&file), &settings(&[]), &mut Unobserved).work_spent
    };
    let unfiltered = spent(&[]);
    let filtered = spent(&[XZ_X86_FILTER]);
    let observed = u64::try_from(contents.len()).unwrap();
    assert!(
        filtered >= unfiltered + observed / BYTES_OBSERVED_FOR_A_UNIT,
        "{filtered} spent filtered, {unfiltered} unfiltered, {observed} bytes observed"
    );
}

#[test]
fn an_x86_filtered_7z_folder_is_charged_for_every_byte_its_checkpoints_observe() {
    const BYTES_OBSERVED_FOR_A_UNIT: u64 = 16;
    let image = seven_zip_image();
    let image = Image::open(&image).unwrap();
    let contents = repeated_far_apart(NEAR_TOGETHER);
    let spent =
        |archive: &[u8]| scan(&image, &Held(archive), &settings(&[]), &mut Unobserved).work_spent;
    let unfiltered = spent(&seven_zip_with_one_file(&contents, 1));
    let filtered = spent(&seven_zip_with_one_x86_filtered_file(&contents));
    let observed = u64::try_from(contents.len()).unwrap();
    assert!(
        filtered >= unfiltered + observed / BYTES_OBSERVED_FOR_A_UNIT,
        "{filtered} spent filtered, {unfiltered} unfiltered, {observed} bytes observed"
    );
}

fn seven_zip_with_one_x86_filtered_file(contents: &[u8]) -> Vec<u8> {
    const X86_CODER: [u8; 5] = [0x04, 0x03, 0x03, 0x01, 0x03];
    let mut filter = BcjWriter::new_x86(Vec::new(), 0);
    filter.write_all(contents).unwrap();
    let packed = lzma2_packed(&filter.finish().unwrap());
    let mut header = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09];
    seven_zip_number(&mut header, packed.len());
    header.extend_from_slice(&[
        0x00,
        0x07,
        0x0b,
        0x01,
        0x00,
        0x02,
        0x21,
        0x21,
        0x01,
        SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY,
    ]);
    header.extend_from_slice(&X86_CODER);
    header.extend_from_slice(&[0x01, 0x00, 0x0c]);
    seven_zip_number(&mut header, contents.len());
    seven_zip_number(&mut header, contents.len());
    header.extend_from_slice(&[0x00, 0x08, 0x00, 0x00, 0x05, 0x01, 0x11]);
    let names = [0u8, b'n', 0, 0, 0];
    seven_zip_number(&mut header, names.len());
    header.extend_from_slice(&names);
    header.extend_from_slice(&[0x00, 0x00]);
    seven_zip_of(&packed, &header)
}

#[test]
fn a_7z_folder_whose_history_reaches_past_its_last_file_is_still_checked_against_its_crc() {
    let image = archives_image();
    let image = Image::open(&image).unwrap();
    let contents = member_contents();
    let near_tail: Vec<u8> = (0..4096)
        .flat_map(|line| format!("line {line} after the last file\n").into_bytes())
        .collect();
    let far_tail = repeated_far_apart(FAR_APART);
    let outcome = |tail: &[u8], damaged: bool| {
        let whole = [contents.as_slice(), tail].concat();
        let mut check = crc32(&whole);
        if damaged {
            check[0] ^= 0xff;
        }
        let archive = seven_zip_with_one_file_of_a_checked_folder(
            &lzma2_packed(&whole),
            &[0x21, 0x21, 0x01, SEVEN_ZIP_LZMA2_DICTIONARY_PROPERTY],
            &CheckedFolder {
                declared: whole.len(),
                check,
                listed: contents.len(),
            },
        );
        let report = scan(&image, &Held(&archive), &settings(&[]), &mut Unobserved);
        let mut limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        limits.sort_unstable_by_key(|limit| format!("{limit:?}"));
        limits.dedup();
        let names: Vec<String> = report
            .reported
            .into_iter()
            .map(|reported| reported.name.to_string())
            .collect();
        (report.verdict, names, limits)
    };
    for damaged in [false, true] {
        assert_eq!(
            outcome(&far_tail, damaged),
            outcome(&near_tail, damaged),
            "damaged {damaged}: a tail referring back past the last file is checked as a near one is"
        );
    }
}

fn checked_folders_ending_past(contents: &[u8]) -> [Vec<u8>; 2] {
    const UNLISTED_TAIL_LINES: usize = 4096;
    const DECLARED_BY_THE_UNSUPPORTED_FOLDER: usize = 512 * 1024 * 1024;
    const DEFLATE_CODER: [u8; 4] = [0x03, 0x04, 0x01, 0x08];
    let tail: Vec<u8> = (0..UNLISTED_TAIL_LINES)
        .flat_map(|line| format!("line {line} after the last file\n").into_bytes())
        .collect();
    [
        seven_zip_checked_with_one_file_and_an_unlisted_tail(contents, &tail),
        seven_zip_with_one_file_of_a_checked_folder(
            &[0u8; 16],
            &DEFLATE_CODER,
            &CheckedFolder {
                declared: DECLARED_BY_THE_UNSUPPORTED_FOLDER,
                check: [0; 4],
                listed: contents.len(),
            },
        ),
    ]
}

fn solid_blocks_kept_left_at_its_default(requirement: &str) {
    assert_eq!(
        DEFAULT_LARGEST_SOLID_BLOCKS,
        2 * 1024 * 1024 * 1024,
        "{requirement}"
    );
    assert_eq!(
        largest_solid_blocks(&[]),
        Some(DEFAULT_LARGEST_SOLID_BLOCKS),
        "{requirement}"
    );
    assert_eq!(
        largest_solid_blocks(&[("limits.scan-size", "unbounded")]),
        Some(DEFAULT_LARGEST_SOLID_BLOCKS),
        "{requirement}: the default stands whatever the scan size"
    );
    assert_eq!(
        largest_solid_blocks(&[
            ("limits.scan-size", "unbounded"),
            ("limits.decoded-solid-archive-size", "1MiB"),
        ]),
        Some(1024 * 1024),
        "{requirement}: a value given stands whatever the scan size"
    );
    assert_eq!(
        largest_solid_blocks(&[("limits.decoded-solid-archive-size", "unbounded")]),
        None,
        "{requirement}"
    );
}

fn largest_solid_blocks(given: &[(&str, &str)]) -> Option<u64> {
    EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    })
    .unwrap()
    .scan_settings()
    .limits
    .largest_solid_blocks
}

#[test]
fn limits_decoded_solid_archive_size_bounds_the_decoded_solid_blocks_a_scan_keeps_together() {
    const REQUIREMENT: &str =
        "limits.decoded-solid-archive-size Bounds The Decoded Solid Blocks A Scan Keeps Together";
    let image = archives_image();
    let image = Image::open(&image).unwrap();
    let contents = member_contents();
    let archive = seven_zip_with_one_file(&contents, 1);
    let nested = seven_zip_with_one_file(&archive, 1);
    let [with_a_tail, unsupported_declaring_much_more] = checked_folders_ending_past(&contents);
    let scanned = |file: &[u8], solid_block_size: String| {
        scan(
            &image,
            &Held(file),
            &settings(&[("limits.decoded-solid-archive-size", solid_block_size)]),
            &mut Unobserved,
        )
    };
    let refused = |report: &ScanReport, test: &str| {
        assert!(
            report.reported.is_empty(),
            "{REQUIREMENT}: {test} {:?}",
            report.reported
        );
        assert!(
            report
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::LargestSolidBlocks),
            "{REQUIREMENT}: {test} {:?}",
            report.limits
        );
        assert_eq!(
            report.verdict,
            Verdict::NotWhollyScanned,
            "{REQUIREMENT}: {test}"
        );
    };

    let fits_alone = bytes(contents.len());
    let one_byte_short = bytes(contents.len() - 1);
    assert!(archive.len() < contents.len(), "{REQUIREMENT}");

    assert_eq!(
        complete(scanned(&archive, fits_alone.clone())),
        [IN_A_MEMBER],
        "{REQUIREMENT}: a folder that fits alone"
    );
    refused(
        &scanned(&archive, one_byte_short.clone()),
        "a folder one byte larger than the setting",
    );
    assert_eq!(
        complete(scanned(&with_a_tail, fits_alone.clone())),
        [IN_A_MEMBER],
        "{REQUIREMENT}: a checked folder kept to the end of its last file, short of its own end"
    );
    let zeros_kept = scanned(&unsupported_declaring_much_more, fits_alone.clone());
    assert!(
        !zeros_kept
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::LargestSolidBlocks),
        "{REQUIREMENT}: a checked folder of an unsupported method keeps its zeros only to the end of its last file {:?}",
        zeros_kept.limits
    );
    refused(
        &scanned(&with_a_tail, one_byte_short),
        "a checked folder whose last file is one byte larger than the setting",
    );
    refused(
        &scanned(&nested, fits_alone),
        "a nested folder that fits alone but not beside the folder that holds it",
    );
    assert_eq!(
        complete(scanned(&nested, bytes(contents.len() + archive.len()))),
        [IN_A_MEMBER],
        "{REQUIREMENT}: nested folders that fit together"
    );
    assert_eq!(
        complete(scanned(&nested, "unbounded".to_owned())),
        [IN_A_MEMBER],
        "{REQUIREMENT}: unbounded"
    );

    solid_blocks_kept_left_at_its_default(REQUIREMENT);
}

const MEBIBYTE: u64 = 1024 * 1024;
const WRITTEN_PAST_A_LIMIT_AT_EACH_LEVEL: u64 = MEBIBYTE;

#[derive(Debug)]
enum Generated {
    Text(usize),
    Data(usize),
    VbaProject(usize),
    Gzip(Box<Generated>),
    GzipDeclaringOneByte(Box<Generated>),
    Xz(Box<Generated>),
    Bzip2(Box<Generated>),
    Zip(Vec<Generated>),
    SevenZip(Vec<Generated>),
    Cabinet(CabinetCompression, Vec<Generated>),
    Rar5(Vec<Generated>),
    Mail(Vec<(TransferEncoding, Generated)>),
    Ole2(Vec<(Ole2Stream, Generated)>),
}

impl Generated {
    fn holds_a_gzip_declaring_one_byte(&self) -> bool {
        match self {
            Self::GzipDeclaringOneByte(_) => true,
            Self::Text(_) | Self::Data(_) | Self::VbaProject(_) => false,
            Self::Gzip(inner) | Self::Xz(inner) | Self::Bzip2(inner) => {
                inner.holds_a_gzip_declaring_one_byte()
            }
            Self::Zip(members)
            | Self::SevenZip(members)
            | Self::Cabinet(_, members)
            | Self::Rar5(members) => members.iter().any(Self::holds_a_gzip_declaring_one_byte),
            Self::Mail(parts) => parts
                .iter()
                .any(|(_, part)| part.holds_a_gzip_declaring_one_byte()),
            Self::Ole2(streams) => streams
                .iter()
                .any(|(_, stream)| stream.holds_a_gzip_declaring_one_byte()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum TransferEncoding {
    Base64,
    QuotedPrintable,
}

#[derive(Clone, Copy, Debug)]
enum Ole2Stream {
    AsStored,
    Inflated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RootFormat {
    Gzip,
    GzipDeclaringOneByte,
    Xz,
    Bzip2,
    Zip,
    SevenZip,
    MszipCabinet,
    LzxCabinet,
    QuantumCabinet,
    Base64Mail,
    QuotedPrintableMail,
    StoredOle2Streams,
    InflatedOle2Streams,
    VbaProjectOle2,
    Rar5,
}

const EVERY_ROOT_FORMAT: [RootFormat; 15] = [
    RootFormat::Gzip,
    RootFormat::GzipDeclaringOneByte,
    RootFormat::Xz,
    RootFormat::Bzip2,
    RootFormat::Zip,
    RootFormat::SevenZip,
    RootFormat::MszipCabinet,
    RootFormat::LzxCabinet,
    RootFormat::QuantumCabinet,
    RootFormat::Base64Mail,
    RootFormat::QuotedPrintableMail,
    RootFormat::StoredOle2Streams,
    RootFormat::InflatedOle2Streams,
    RootFormat::VbaProjectOle2,
    RootFormat::Rar5,
];

const NESTED_FORMATS: [RootFormat; 17] = [
    RootFormat::Gzip,
    RootFormat::Gzip,
    RootFormat::GzipDeclaringOneByte,
    RootFormat::Xz,
    RootFormat::Bzip2,
    RootFormat::Bzip2,
    RootFormat::Zip,
    RootFormat::Zip,
    RootFormat::SevenZip,
    RootFormat::MszipCabinet,
    RootFormat::LzxCabinet,
    RootFormat::QuantumCabinet,
    RootFormat::Base64Mail,
    RootFormat::QuotedPrintableMail,
    RootFormat::StoredOle2Streams,
    RootFormat::InflatedOle2Streams,
    RootFormat::Rar5,
];

impl RootFormat {
    const fn kind(self) -> ObjectKind {
        match self {
            Self::Gzip | Self::GzipDeclaringOneByte => ObjectKind::Gzip,
            Self::Xz => ObjectKind::Xz,
            Self::Bzip2 => ObjectKind::Bzip2,
            Self::Zip => ObjectKind::Zip,
            Self::SevenZip => ObjectKind::SevenZip,
            Self::MszipCabinet | Self::LzxCabinet | Self::QuantumCabinet => {
                ObjectKind::MicrosoftCabinet
            }
            Self::Base64Mail | Self::QuotedPrintableMail => ObjectKind::Mail,
            Self::StoredOle2Streams | Self::InflatedOle2Streams | Self::VbaProjectOle2 => {
                ObjectKind::Ole2
            }
            Self::Rar5 => ObjectKind::Rar,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Understating {
    GzipDeclaringOneByte,
    Bzip2,
    Ole2InflatedStream,
}

const EVERY_UNDERSTATING: [Understating; 3] = [
    Understating::GzipDeclaringOneByte,
    Understating::Bzip2,
    Understating::Ole2InflatedStream,
];

impl Understating {
    const fn format(self) -> RootFormat {
        match self {
            Self::GzipDeclaringOneByte => RootFormat::GzipDeclaringOneByte,
            Self::Bzip2 => RootFormat::Bzip2,
            Self::Ole2InflatedStream => RootFormat::InflatedOle2Streams,
        }
    }
}

#[derive(Clone, Copy)]
enum FileShape {
    Mixed,
    LargeLeavesUnderstatedBy(Understating),
}

const CHAINED_FORMATS: [RootFormat; 11] = [
    RootFormat::Gzip,
    RootFormat::Zip,
    RootFormat::Bzip2,
    RootFormat::Xz,
    RootFormat::SevenZip,
    RootFormat::MszipCabinet,
    RootFormat::Base64Mail,
    RootFormat::InflatedOle2Streams,
    RootFormat::Rar5,
    RootFormat::QuantumCabinet,
    RootFormat::LzxCabinet,
];

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn file(
        &mut self,
        levels_left: u32,
        largest_leaf: u64,
        shape: FileShape,
        leaves_left: &mut u32,
    ) -> Generated {
        let a_leaf_here = match shape {
            FileShape::Mixed => self.below(5) == 0,
            FileShape::LargeLeavesUnderstatedBy(_) => false,
        };
        if levels_left == 0 || *leaves_left <= 1 || a_leaf_here {
            *leaves_left = leaves_left.saturating_sub(1);
            return match shape {
                FileShape::LargeLeavesUnderstatedBy(_) => Generated::Text(
                    usize::try_from(largest_leaf / 2 + self.below(largest_leaf / 2) + 1).unwrap(),
                ),
                FileShape::Mixed => self.mixed_leaf(largest_leaf),
            };
        }
        let format = match shape {
            FileShape::LargeLeavesUnderstatedBy(understating) => understating.format(),
            FileShape::Mixed => {
                let at = self.below(u64::try_from(NESTED_FORMATS.len()).unwrap());
                NESTED_FORMATS[usize::try_from(at).unwrap()]
            }
        };
        self.file_of(format, levels_left, largest_leaf, shape, leaves_left)
    }

    fn file_of(
        &mut self,
        format: RootFormat,
        levels_left: u32,
        largest_leaf: u64,
        shape: FileShape,
        leaves_left: &mut u32,
    ) -> Generated {
        let mut inner = |generator: &mut Self| {
            generator.file(levels_left - 1, largest_leaf, shape, leaves_left)
        };
        let members = match format {
            RootFormat::Gzip
            | RootFormat::GzipDeclaringOneByte
            | RootFormat::Xz
            | RootFormat::Bzip2 => vec![inner(self)],
            RootFormat::VbaProjectOle2 => vec![Generated::VbaProject(
                usize::try_from(largest_leaf / 2 + self.below(largest_leaf / 2) + 1).unwrap(),
            )],
            RootFormat::Zip
            | RootFormat::SevenZip
            | RootFormat::MszipCabinet
            | RootFormat::LzxCabinet
            | RootFormat::QuantumCabinet
            | RootFormat::Base64Mail
            | RootFormat::QuotedPrintableMail
            | RootFormat::StoredOle2Streams
            | RootFormat::InflatedOle2Streams
            | RootFormat::Rar5 => {
                let count = self.below(3) + 1;
                (0..count).map(|_| inner(self)).collect()
            }
        };
        generated_of(format, members)
    }

    fn chain(links: u32, leaf_length: usize) -> Generated {
        (0..links).fold(Generated::Text(leaf_length), |inner, link| {
            let at = usize::try_from(link).unwrap() % CHAINED_FORMATS.len();
            generated_of(CHAINED_FORMATS[at], vec![inner])
        })
    }

    fn mixed_leaf(&mut self, largest_leaf: u64) -> Generated {
        let length = usize::try_from(self.below(largest_leaf) + 1).unwrap();
        match self.below(6) {
            0..=1 => Generated::Data(length),
            2 => Generated::VbaProject(length),
            _ => Generated::Text(length),
        }
    }
}

fn generated_of(format: RootFormat, members: Vec<Generated>) -> Generated {
    let single = |members: Vec<Generated>| {
        let mut members = members.into_iter();
        let (Some(only), None) = (members.next(), members.next()) else {
            panic!("{format:?} holds exactly one member");
        };
        only
    };
    let parts = |encoding: TransferEncoding, members: Vec<Generated>| {
        members
            .into_iter()
            .map(|part| (encoding, part))
            .collect::<Vec<_>>()
    };
    let streams = |held_as: Ole2Stream, members: Vec<Generated>| {
        members
            .into_iter()
            .map(|stream| (held_as, stream))
            .collect::<Vec<_>>()
    };
    match format {
        RootFormat::Gzip => Generated::Gzip(Box::new(single(members))),
        RootFormat::GzipDeclaringOneByte => {
            Generated::GzipDeclaringOneByte(Box::new(single(members)))
        }
        RootFormat::Xz => Generated::Xz(Box::new(single(members))),
        RootFormat::Bzip2 => Generated::Bzip2(Box::new(single(members))),
        RootFormat::Zip => Generated::Zip(members),
        RootFormat::SevenZip => Generated::SevenZip(members),
        RootFormat::MszipCabinet => Generated::Cabinet(CabinetCompression::Mszip, members),
        RootFormat::LzxCabinet => Generated::Cabinet(CabinetCompression::Lzx, members),
        RootFormat::QuantumCabinet => Generated::Cabinet(CabinetCompression::Quantum, members),
        RootFormat::Base64Mail => Generated::Mail(parts(TransferEncoding::Base64, members)),
        RootFormat::QuotedPrintableMail => {
            Generated::Mail(parts(TransferEncoding::QuotedPrintable, members))
        }
        RootFormat::StoredOle2Streams => Generated::Ole2(streams(Ole2Stream::AsStored, members)),
        RootFormat::InflatedOle2Streams => Generated::Ole2(streams(Ole2Stream::Inflated, members)),
        RootFormat::VbaProjectOle2 => single(members),
        RootFormat::Rar5 => Generated::Rar5(members),
    }
}

const IN_THE_START_OF_GENERATED_TEXT: &str = "Test.StartOfGeneratedText";
const IN_THE_LATER_PART_OF_GENERATED_TEXT: &str = "Test.LaterPartOfGeneratedText";
const LINE_IN_THE_THIRD_VBA_CHUNK: u32 = 320;
const SOURCE_REACHING_THE_THIRD_VBA_CHUNK: usize = 9000;

fn generated_line(number: u32) -> String {
    format!("line {number} of generated text\n")
}

fn generated_text(length: usize) -> Vec<u8> {
    let mut text = Vec::with_capacity(length + 64);
    let mut line = 0u32;
    while text.len() < length {
        text.extend_from_slice(generated_line(line).as_bytes());
        line += 1;
    }
    text.truncate(length);
    text
}

struct Noted {
    level: u32,
    description: String,
    vba_source_length: Option<usize>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Notes {
    noting: bool,
    level: u32,
    nodes: Vec<Noted>,
}

impl Notes {
    fn of_every_node() -> Self {
        Self {
            noting: true,
            level: 0,
            nodes: Vec::new(),
        }
    }
}

fn generated_bytes(file: &Generated, seed: &mut Generator) -> Vec<u8> {
    generated_bytes_noting(file, seed, &mut Notes::default())
}

fn generated_child_bytes(child: &Generated, seed: &mut Generator, notes: &mut Notes) -> Vec<u8> {
    notes.level += 1;
    let level = notes.level;
    let bytes = generated_bytes_noting(child, seed, notes);
    notes.level -= 1;
    if notes.noting {
        notes.nodes.push(Noted {
            level,
            description: format!("{child:?}"),
            vba_source_length: match child {
                Generated::VbaProject(length) => Some(*length),
                _ => None,
            },
            bytes: bytes.clone(),
        });
    }
    bytes
}

fn generated_bytes_noting(file: &Generated, seed: &mut Generator, notes: &mut Notes) -> Vec<u8> {
    let each = |members: &[Generated], seed: &mut Generator, notes: &mut Notes| -> Vec<Vec<u8>> {
        members
            .iter()
            .map(|member| generated_child_bytes(member, seed, notes))
            .collect()
    };
    match file {
        Generated::Text(length) => generated_text(*length),
        Generated::Data(length) => (0..*length)
            .map(|_| u8::try_from(seed.next() & 0xff).unwrap())
            .collect(),
        Generated::VbaProject(length) => vba_project_document(&vba_source(*length)),
        Generated::Gzip(inner) => gzip_file(&generated_child_bytes(inner, seed, notes)),
        Generated::GzipDeclaringOneByte(inner) => {
            let mut file = gzip_file(&generated_child_bytes(inner, seed, notes));
            let declared_size_at = file.len() - 4;
            file[declared_size_at..].copy_from_slice(&1u32.to_le_bytes());
            file
        }
        Generated::Xz(inner) => {
            xz_declaring_a_large_dictionary(&generated_child_bytes(inner, seed, notes))
        }
        Generated::Bzip2(inner) => bzip2_file(&generated_child_bytes(inner, seed, notes)),
        Generated::SevenZip(members) => {
            let contents = each(members, seed, notes);
            let sizes: Vec<usize> = contents.iter().map(Vec::len).collect();
            let stored = [0x01, 0x01, 0x00];
            seven_zip_files_in_a_folder(
                &[contents.concat()],
                &stored,
                &[sizes.iter().sum()],
                sizes.len(),
                sizes.get(..sizes.len() - 1).unwrap_or_default(),
            )
        }
        Generated::Zip(members) => deflated_zip_archive(&each(members, seed, notes)),
        Generated::Cabinet(compression, members) => {
            cabinet_of(*compression, &each(members, seed, notes))
        }
        Generated::Rar5(members) => {
            let entries: Vec<rar_archive::Entry> = each(members, seed, notes)
                .iter()
                .enumerate()
                .map(|(index, contents)| {
                    rar_archive::Entry::file(&format!("member{index}"), contents)
                        .packed_as(rar5_compression::compressed(contents))
                })
                .collect();
            rar_archive::Archive::new(rar_archive::Format::Rar5, &entries).bytes()
        }
        Generated::Mail(parts) => {
            let boundary = format!("kept-bound-{:016x}", seed.next());
            let encoded: Vec<(TransferEncoding, Vec<u8>)> = parts
                .iter()
                .map(|(encoding, part)| (*encoding, generated_child_bytes(part, seed, notes)))
                .collect();
            multipart_mail(&boundary, &encoded)
        }
        Generated::Ole2(streams) => ole2_document(
            streams
                .iter()
                .enumerate()
                .map(|(index, (held_as, stream))| {
                    let contents = generated_child_bytes(stream, seed, notes);
                    let contents = match held_as {
                        Ole2Stream::AsStored => contents,
                        Ole2Stream::Inflated => ole2_compressed_stream(&contents),
                    };
                    Ole2Node::Stream(format!("s{index}"), contents)
                })
                .collect(),
        ),
    }
}

fn deflated_zip_archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central_directory = Vec::new();
    for (index, contents) in members.iter().enumerate() {
        let name = format!("member{index}");
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(contents).unwrap();
        let deflated = encoder.finish().unwrap();
        let mut crc = Crc::new();
        crc.update(contents);
        let mut header = Vec::new();
        header.extend_from_slice(&20u16.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&8u16.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&crc.sum().to_le_bytes());
        header.extend_from_slice(&u32::try_from(deflated.len()).unwrap().to_le_bytes());
        header.extend_from_slice(&u32::try_from(contents.len()).unwrap().to_le_bytes());
        header.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        let at = u32::try_from(archive.len()).unwrap();
        archive.extend_from_slice(b"PK\x03\x04");
        archive.extend_from_slice(&header);
        archive.extend_from_slice(name.as_bytes());
        archive.extend_from_slice(&deflated);
        central_directory.extend_from_slice(b"PK\x01\x02");
        central_directory.extend_from_slice(&20u16.to_le_bytes());
        central_directory.extend_from_slice(&header);
        central_directory.extend_from_slice(&[0; 10]);
        central_directory.extend_from_slice(&at.to_le_bytes());
        central_directory.extend_from_slice(name.as_bytes());
    }
    let central_directory_at = u32::try_from(archive.len()).unwrap();
    let entries = u16::try_from(members.len()).unwrap();
    archive.extend_from_slice(&central_directory);
    archive.extend_from_slice(b"PK\x05\x06");
    archive.extend_from_slice(&[0, 0, 0, 0]);
    archive.extend_from_slice(&entries.to_le_bytes());
    archive.extend_from_slice(&entries.to_le_bytes());
    archive.extend_from_slice(
        &u32::try_from(central_directory.len())
            .unwrap()
            .to_le_bytes(),
    );
    archive.extend_from_slice(&central_directory_at.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

const BZIP2_MAGIC: &[u8] = b"BZh";
const BZIP2_STREAM_HEADER: &[u8] = b"BZh1";
const BZIP2_BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const BZIP2_END_OF_STREAM_MAGIC: u64 = 0x1772_4538_5090;
const BZIP2_MAGIC_BITS: u32 = 48;
const BZIP2_LARGEST_RUN_LENGTH_CODED_BLOCK: usize = 100_000 - 19;
const BZIP2_SHORTEST_CODED_RUN: usize = 4;
const BZIP2_LONGEST_CODED_RUN: usize = BZIP2_SHORTEST_CODED_RUN + 251;
const BZIP2_CODING_TABLES: u64 = 2;
const BZIP2_SYMBOLS_PER_SELECTOR: usize = 50;
const BZIP2_RUN_A: u16 = 0;
const BZIP2_RUN_B: u16 = 1;
const BZIP2_CRC_POLYNOMIAL: u32 = 0x04c1_1db7;

#[derive(Default)]
struct HighBitsFirst {
    bytes: Vec<u8>,
    held: u64,
    held_count: u32,
}

impl HighBitsFirst {
    fn bits(&mut self, value: u64, count: u32) {
        self.held = (self.held << count) | (value & ((1u64 << count) - 1));
        self.held_count += count;
        while self.held_count >= 8 {
            self.held_count -= 8;
            self.bytes
                .push(u8::try_from(self.held >> self.held_count & 0xff).unwrap());
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.held_count > 0 {
            self.bits(0, 8 - self.held_count);
        }
        self.bytes
    }
}

fn bzip2_file(contents: &[u8]) -> Vec<u8> {
    let crc_table = bzip2_crc_table();
    let mut out = HighBitsFirst::default();
    for byte in BZIP2_STREAM_HEADER {
        out.bits(u64::from(*byte), 8);
    }
    let mut combined_crc = 0u32;
    let mut rest = contents;
    while !rest.is_empty() {
        let (taken, run_length_coded) = bzip2_run_length_coded_block(rest);
        let (block, after) = rest.split_at(taken);
        let crc = bzip2_block_crc(&crc_table, block);
        combined_crc = combined_crc.rotate_left(1) ^ crc;
        bzip2_block(&mut out, &run_length_coded, crc);
        rest = after;
    }
    out.bits(BZIP2_END_OF_STREAM_MAGIC, BZIP2_MAGIC_BITS);
    out.bits(u64::from(combined_crc), 32);
    out.finish()
}

fn bzip2_run_length_coded_block(contents: &[u8]) -> (usize, Vec<u8>) {
    let mut coded = Vec::with_capacity(BZIP2_LARGEST_RUN_LENGTH_CODED_BLOCK + 8);
    let mut taken = 0;
    while taken < contents.len() && coded.len() < BZIP2_LARGEST_RUN_LENGTH_CODED_BLOCK {
        let byte = contents[taken];
        let run = contents[taken..]
            .iter()
            .take(BZIP2_LONGEST_CODED_RUN)
            .take_while(|next| **next == byte)
            .count();
        if run >= BZIP2_SHORTEST_CODED_RUN {
            coded.extend(std::iter::repeat_n(byte, BZIP2_SHORTEST_CODED_RUN));
            coded.push(u8::try_from(run - BZIP2_SHORTEST_CODED_RUN).unwrap());
        } else {
            coded.extend(std::iter::repeat_n(byte, run));
        }
        taken += run;
    }
    (taken, coded)
}

fn bzip2_block(out: &mut HighBitsFirst, block: &[u8], crc: u32) {
    let (origin, last_column) = burrows_wheeler(block);
    let mut present = [false; 256];
    for byte in &last_column {
        present[usize::from(*byte)] = true;
    }
    let used: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| present[usize::from(*byte)])
        .collect();
    let symbols = bzip2_move_to_front_symbols(&last_column, &used);
    let (lengths, codes) = complete_prefix_code(used.len() + 2);
    out.bits(BZIP2_BLOCK_MAGIC, BZIP2_MAGIC_BITS);
    out.bits(u64::from(crc), 32);
    out.bits(0, 1);
    out.bits(u64::try_from(origin).unwrap(), 24);
    let in_range = |range: u8| used.iter().any(|byte| byte / 16 == range);
    for range in 0..16u8 {
        out.bits(u64::from(in_range(range)), 1);
    }
    for range in (0..16u8).filter(|range| in_range(*range)) {
        for low in 0..16u8 {
            out.bits(u64::from(present[usize::from((range * 16) | low)]), 1);
        }
    }
    out.bits(BZIP2_CODING_TABLES, 3);
    let selectors = symbols.len().div_ceil(BZIP2_SYMBOLS_PER_SELECTOR);
    out.bits(u64::try_from(selectors).unwrap(), 15);
    for _ in 0..selectors {
        out.bits(0, 1);
    }
    for _ in 0..BZIP2_CODING_TABLES {
        let mut current = lengths[0];
        out.bits(u64::from(current), 5);
        for length in &lengths {
            while current < *length {
                out.bits(0b10, 2);
                current += 1;
            }
            while current > *length {
                out.bits(0b11, 2);
                current -= 1;
            }
            out.bits(0, 1);
        }
    }
    for symbol in symbols {
        let symbol = usize::from(symbol);
        out.bits(codes[symbol], lengths[symbol]);
    }
}

fn complete_prefix_code(alphabet: usize) -> (Vec<u32>, Vec<u64>) {
    let longest = alphabet.next_power_of_two().trailing_zeros();
    let shorter = alphabet.next_power_of_two() - alphabet;
    let lengths: Vec<u32> = (0..alphabet)
        .map(|symbol| {
            if symbol < shorter {
                longest - 1
            } else {
                longest
            }
        })
        .collect();
    let mut codes = vec![0u64; alphabet];
    let mut code = 0u64;
    for length in longest - 1..=longest {
        for symbol in (0..alphabet).filter(|symbol| lengths[*symbol] == length) {
            codes[symbol] = code;
            code += 1;
        }
        code <<= 1;
    }
    (lengths, codes)
}

fn burrows_wheeler(block: &[u8]) -> (usize, Vec<u8>) {
    let length = block.len();
    let doubled = [block, block].concat();
    let mut sorted: Vec<usize> = (0..length).collect();
    sorted.sort_unstable_by(|first, second| {
        doubled[*first..*first + length].cmp(&doubled[*second..*second + length])
    });
    let origin = sorted.iter().position(|start| *start == 0).unwrap();
    let last_column = sorted
        .iter()
        .map(|start| doubled[start + length - 1])
        .collect();
    (origin, last_column)
}

fn bzip2_move_to_front_symbols(last_column: &[u8], used: &[u8]) -> Vec<u16> {
    let end_of_block = u16::try_from(used.len() + 1).unwrap();
    let mut order = used.to_vec();
    let mut symbols = Vec::with_capacity(last_column.len() + 1);
    let mut zeros = 0usize;
    for byte in last_column {
        let at = order.iter().position(|held| held == byte).unwrap();
        if at == 0 {
            zeros += 1;
            continue;
        }
        bzip2_zero_run(&mut symbols, zeros);
        zeros = 0;
        order.copy_within(..at, 1);
        order[0] = *byte;
        symbols.push(u16::try_from(at + 1).unwrap());
    }
    bzip2_zero_run(&mut symbols, zeros);
    symbols.push(end_of_block);
    symbols
}

fn bzip2_zero_run(symbols: &mut Vec<u16>, mut run: usize) {
    while run > 0 {
        if run % 2 == 1 {
            symbols.push(BZIP2_RUN_A);
            run = (run - 1) / 2;
        } else {
            symbols.push(BZIP2_RUN_B);
            run = (run - 2) / 2;
        }
    }
}

fn bzip2_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (index, entry) in (0u32..).zip(table.iter_mut()) {
        *entry = (0..8).fold(index << 24, |crc, _| {
            if crc & 0x8000_0000 == 0 {
                crc << 1
            } else {
                (crc << 1) ^ BZIP2_CRC_POLYNOMIAL
            }
        });
    }
    table
}

fn bzip2_block_crc(table: &[u32; 256], block: &[u8]) -> u32 {
    !block.iter().fold(u32::MAX, |crc, byte| {
        (crc << 8) ^ table[usize::from(u8::try_from(crc >> 24).unwrap() ^ *byte)]
    })
}

const MAIL_MAGIC: &[u8] = b"From: ";
const RAR5_MAGIC: &[u8] = b"Rar!\x1a\x07\x01\x00";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_BYTES_PER_LINE: usize = 57;
const QUOTED_PRINTABLE_LINE_LENGTH: usize = 72;
const HEXADECIMAL_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

fn multipart_mail(boundary: &str, parts: &[(TransferEncoding, Vec<u8>)]) -> Vec<u8> {
    let mut message = format!(
        "From: a@example.com\nTo: b@example.com\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\n\n"
    )
    .into_bytes();
    for (encoding, contents) in parts {
        let (name, encoded) = match encoding {
            TransferEncoding::Base64 => ("base64", base64_lines(contents)),
            TransferEncoding::QuotedPrintable => (
                "quoted-printable",
                quoted_printable_closed_by_a_soft_line_break(contents),
            ),
        };
        message.extend_from_slice(
            format!(
                "--{boundary}\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: {name}\n\n"
            )
            .as_bytes(),
        );
        message.extend_from_slice(&encoded);
        message.push(b'\n');
    }
    message.extend_from_slice(format!("--{boundary}--\n").as_bytes());
    message
}

fn base64_lines(contents: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(contents.len() / 3 * 4 + contents.len() / 57 + 8);
    for line in contents.chunks(BASE64_BYTES_PER_LINE) {
        for group in line.chunks(3) {
            let value = group
                .iter()
                .zip([16, 8, 0])
                .fold(0u32, |value, (byte, shift)| {
                    value | u32::from(*byte) << shift
                });
            for at in 0..4 {
                if at <= group.len() {
                    let digit = usize::try_from(value >> (18 - 6 * at) & 0x3f).unwrap();
                    encoded.push(BASE64_ALPHABET[digit]);
                } else {
                    encoded.push(b'=');
                }
            }
        }
        encoded.push(b'\n');
    }
    encoded
}

fn quoted_printable_closed_by_a_soft_line_break(contents: &[u8]) -> Vec<u8> {
    let mut encoded = quoted_printable(contents);
    encoded.push(b'=');
    encoded
}

fn quoted_printable(contents: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(contents.len() * 2);
    let mut line_length = 0;
    for byte in contents {
        let literal = (b'!'..=b'~').contains(byte) && !matches!(byte, b'=' | b'-');
        let width = if literal { 1 } else { 3 };
        if line_length + width > QUOTED_PRINTABLE_LINE_LENGTH {
            encoded.extend_from_slice(b"=\n");
            line_length = 0;
        }
        if literal {
            encoded.push(*byte);
        } else {
            encoded.push(b'=');
            encoded.push(HEXADECIMAL_DIGITS[usize::from(byte >> 4)]);
            encoded.push(HEXADECIMAL_DIGITS[usize::from(byte & 0x0f)]);
        }
        line_length += width;
    }
    encoded
}

const OLE2_MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const OLE2_SECTOR_BYTES: usize = 512;
const OLE2_DIRECTORY_ENTRY_BYTES: usize = 128;
const OLE2_ENTRIES_PER_SECTOR: usize = OLE2_SECTOR_BYTES / OLE2_DIRECTORY_ENTRY_BYTES;
const OLE2_FAT_ENTRIES_PER_SECTOR: usize = OLE2_SECTOR_BYTES / 4;
const OLE2_FAT_SECTORS_IN_THE_HEADER: usize = 109;
const OLE2_FAT_SECTORS_PER_DIFAT_SECTOR: usize = OLE2_FAT_ENTRIES_PER_SECTOR - 1;
const OLE2_FREE: u32 = 0xffff_ffff;
const OLE2_END_OF_CHAIN: u32 = 0xffff_fffe;
const OLE2_FAT_SECTOR: u32 = 0xffff_fffd;
const OLE2_DIFAT_SECTOR: u32 = 0xffff_fffc;
const OLE2_NO_ENTRY: u32 = 0xffff_ffff;
const OLE2_STORAGE: u8 = 1;
const OLE2_STREAM: u8 = 2;
const OLE2_ROOT: u8 = 5;
const OLE2_BLACK: u8 = 1;
const MINIMAL_VBA_PROJECT_STREAM: [u8; 7] = [0xcc, 0x61, 0xff, 0xff, 0x00, 0x00, 0x00];
const VBA_COMPRESSED_CONTAINER: u8 = 0x01;
const VBA_COMPRESSED_CHUNK: u16 = 0b1011 << 12;
const VBA_CHUNK_BYTES: usize = 4096;
const VBA_CHUNK_HEADER_BYTES: usize = 2;
const VBA_LARGEST_CHUNK_SIZE_LESS_THREE: u16 = 0x0fff;
const VBA_TOKENS_PER_FLAG_BYTE: usize = 8;
const VBA_SHORTEST_COPY: usize = 3;
const VBA_LEAST_OFFSET_BITS: usize = 4;

enum Ole2Node {
    Stream(String, Vec<u8>),
    Storage(String, Vec<Ole2Node>),
}

struct Ole2Entry {
    name: String,
    kind: u8,
    right: u32,
    child: u32,
    start: u32,
    contents: Vec<u8>,
}

impl Ole2Entry {
    fn new(name: String, kind: u8, contents: Vec<u8>) -> Self {
        Self {
            name,
            kind,
            right: OLE2_NO_ENTRY,
            child: OLE2_NO_ENTRY,
            start: OLE2_END_OF_CHAIN,
            contents,
        }
    }
}

fn ole2_compressed_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    let mut stream = u32::try_from(contents.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    stream.extend_from_slice(&encoder.finish().unwrap());
    stream
}

fn vba_source(length: usize) -> Vec<u8> {
    let ends_a_whole_chunk = length.is_multiple_of(VBA_CHUNK_BYTES);
    generated_text(length + usize::from(ends_a_whole_chunk))
}

fn vba_project_document(module_source: &[u8]) -> Vec<u8> {
    ole2_document(vec![Ole2Node::Storage(
        "VBA".to_owned(),
        vec![
            Ole2Node::Stream(
                "_VBA_PROJECT".to_owned(),
                MINIMAL_VBA_PROJECT_STREAM.to_vec(),
            ),
            Ole2Node::Stream(
                "dir".to_owned(),
                vba_compressed(&vba_dir_stream_of_one_module("Module1")),
            ),
            Ole2Node::Stream("Module1".to_owned(), vba_compressed(module_source)),
        ],
    )])
}

fn vba_compressed(source: &[u8]) -> Vec<u8> {
    let mut container = vec![VBA_COMPRESSED_CONTAINER];
    for chunk in source.chunks(VBA_CHUNK_BYTES) {
        let body = vba_compressed_chunk(chunk);
        let size_less_three = u16::try_from(body.len() + VBA_CHUNK_HEADER_BYTES - 3).unwrap();
        assert!(
            size_less_three <= VBA_LARGEST_CHUNK_SIZE_LESS_THREE,
            "a compressed VBA chunk of {} bytes does not fit its header's size",
            body.len() + VBA_CHUNK_HEADER_BYTES
        );
        container.extend_from_slice(&(VBA_COMPRESSED_CHUNK | size_less_three).to_le_bytes());
        container.extend_from_slice(&body);
    }
    container
}

fn vba_compressed_chunk(chunk: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(chunk.len());
    let mut latest_start_of = BTreeMap::<&[u8], usize>::new();
    let mut at = 0;
    while at < chunk.len() {
        let flags_at = body.len();
        body.push(0u8);
        for token in 0..VBA_TOKENS_PER_FLAG_BYTE {
            if at == chunk.len() {
                break;
            }
            let offset_bits = at
                .checked_sub(1)
                .map_or(0, |last| usize::try_from(last.bit_width()).unwrap())
                .max(VBA_LEAST_OFFSET_BITS);
            let longest = (0xffff_usize >> offset_bits) + VBA_SHORTEST_COPY;
            let copied = chunk
                .get(at..at + VBA_SHORTEST_COPY)
                .and_then(|start| latest_start_of.get(start))
                .map(|from| {
                    let length = (0..longest.min(chunk.len() - at))
                        .take_while(|step| chunk[from + step] == chunk[at + step])
                        .count();
                    (at - from, length)
                })
                .filter(|(_, length)| *length >= VBA_SHORTEST_COPY);
            let consumed = if let Some((distance, length)) = copied {
                body[flags_at] |= 1 << token;
                let token_bits = (u16::try_from(distance - 1).unwrap() << (16 - offset_bits))
                    | u16::try_from(length - VBA_SHORTEST_COPY).unwrap();
                body.extend_from_slice(&token_bits.to_le_bytes());
                length
            } else {
                body.push(chunk[at]);
                1
            };
            for start in at..at + consumed {
                if let Some(key) = chunk.get(start..start + VBA_SHORTEST_COPY) {
                    latest_start_of.insert(key, start);
                }
            }
            at += consumed;
        }
    }
    body
}

fn vba_record(into: &mut Vec<u8>, id: u16, data: &[u8]) {
    into.extend_from_slice(&id.to_le_bytes());
    into.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    into.extend_from_slice(data);
}

fn vba_dir_stream_of_one_module(module: &str) -> Vec<u8> {
    let unicode: Vec<u8> = module.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut records = Vec::new();
    vba_record(&mut records, 0x0001, &1u32.to_le_bytes());
    vba_record(&mut records, 0x0002, &0x409u32.to_le_bytes());
    vba_record(&mut records, 0x0014, &0x409u32.to_le_bytes());
    vba_record(&mut records, 0x0003, &1252u16.to_le_bytes());
    vba_record(&mut records, 0x0004, b"VBAProject");
    vba_record(&mut records, 0x0005, b"");
    vba_record(&mut records, 0x0040, b"");
    vba_record(&mut records, 0x0006, b"");
    vba_record(&mut records, 0x003d, b"");
    vba_record(&mut records, 0x0007, &0u32.to_le_bytes());
    vba_record(&mut records, 0x0008, &0u32.to_le_bytes());
    vba_record(&mut records, 0x0009, &0x5c1a_3d2bu32.to_le_bytes());
    records.extend_from_slice(&0x0012u16.to_le_bytes());
    vba_record(&mut records, 0x000f, &1u16.to_le_bytes());
    vba_record(&mut records, 0x0013, &0xffffu16.to_le_bytes());
    vba_record(&mut records, 0x0019, module.as_bytes());
    vba_record(&mut records, 0x0047, &unicode);
    vba_record(&mut records, 0x001a, module.as_bytes());
    vba_record(&mut records, 0x0032, &unicode);
    vba_record(&mut records, 0x001c, b"");
    vba_record(&mut records, 0x0048, b"");
    vba_record(&mut records, 0x0031, &0u32.to_le_bytes());
    vba_record(&mut records, 0x001e, &0u32.to_le_bytes());
    vba_record(&mut records, 0x002c, &0xffffu16.to_le_bytes());
    vba_record(&mut records, 0x0021, b"");
    vba_record(&mut records, 0x002b, b"");
    vba_record(&mut records, 0x0010, b"");
    records
}

fn ole2_entries_of(children: Vec<Ole2Node>, entries: &mut Vec<Ole2Entry>) -> u32 {
    let mut first = OLE2_NO_ENTRY;
    let mut previous: Option<usize> = None;
    for node in children {
        let index = entries.len();
        match node {
            Ole2Node::Stream(name, contents) => {
                entries.push(Ole2Entry::new(name, OLE2_STREAM, contents));
            }
            Ole2Node::Storage(name, children) => {
                entries.push(Ole2Entry::new(name, OLE2_STORAGE, Vec::new()));
                entries[index].child = ole2_entries_of(children, entries);
            }
        }
        let number = u32::try_from(index).unwrap();
        match previous {
            None => first = number,
            Some(previous) => entries[previous].right = number,
        }
        previous = Some(index);
    }
    first
}

fn ole2_chain(fat: &mut Vec<u32>, sectors: usize) -> u32 {
    let start = u32::try_from(fat.len()).unwrap();
    for _ in 1..sectors {
        fat.push(u32::try_from(fat.len() + 1).unwrap());
    }
    fat.push(OLE2_END_OF_CHAIN);
    start
}

fn ole2_document(children: Vec<Ole2Node>) -> Vec<u8> {
    let mut entries = vec![Ole2Entry::new(
        "Root Entry".to_owned(),
        OLE2_ROOT,
        Vec::new(),
    )];
    entries[0].child = ole2_entries_of(children, &mut entries);
    let directory_sectors = entries.len().div_ceil(OLE2_ENTRIES_PER_SECTOR);
    let stream_sectors: usize = entries
        .iter()
        .map(|entry| entry.contents.len().div_ceil(OLE2_SECTOR_BYTES))
        .sum();
    let mut fat_sectors = 1;
    let mut difat_sectors = 0;
    while fat_sectors * OLE2_FAT_ENTRIES_PER_SECTOR
        < fat_sectors + difat_sectors + directory_sectors + stream_sectors
    {
        fat_sectors += 1;
        difat_sectors = fat_sectors
            .saturating_sub(OLE2_FAT_SECTORS_IN_THE_HEADER)
            .div_ceil(OLE2_FAT_SECTORS_PER_DIFAT_SECTOR);
    }
    let mut fat = vec![OLE2_FAT_SECTOR; fat_sectors];
    fat.extend(std::iter::repeat_n(OLE2_DIFAT_SECTOR, difat_sectors));
    let first_directory_sector = ole2_chain(&mut fat, directory_sectors);
    for entry in &mut entries {
        if entry.kind == OLE2_STREAM && !entry.contents.is_empty() {
            entry.start = ole2_chain(&mut fat, entry.contents.len().div_ceil(OLE2_SECTOR_BYTES));
        }
    }
    fat.resize(fat_sectors * OLE2_FAT_ENTRIES_PER_SECTOR, OLE2_FREE);
    let fat_sector_numbers: Vec<u32> = (0..fat_sectors)
        .map(|sector| u32::try_from(sector).unwrap())
        .collect();
    let (in_the_header, in_difat_sectors) =
        fat_sector_numbers.split_at(fat_sectors.min(OLE2_FAT_SECTORS_IN_THE_HEADER));
    let mut document = vec![0u8; OLE2_SECTOR_BYTES];
    let mut put = |at: usize, value: &[u8]| {
        document[at..at + value.len()].copy_from_slice(value);
    };
    put(0, OLE2_MAGIC);
    put(24, &0x003e_u16.to_le_bytes());
    put(26, &3_u16.to_le_bytes());
    put(28, &0xfffe_u16.to_le_bytes());
    put(30, &9_u16.to_le_bytes());
    put(32, &6_u16.to_le_bytes());
    put(44, &u32::try_from(fat_sectors).unwrap().to_le_bytes());
    put(48, &first_directory_sector.to_le_bytes());
    put(56, &0u32.to_le_bytes());
    put(60, &OLE2_END_OF_CHAIN.to_le_bytes());
    let first_difat_sector = if difat_sectors == 0 {
        OLE2_END_OF_CHAIN
    } else {
        u32::try_from(fat_sectors).unwrap()
    };
    put(68, &first_difat_sector.to_le_bytes());
    put(72, &u32::try_from(difat_sectors).unwrap().to_le_bytes());
    for slot in 0..OLE2_FAT_SECTORS_IN_THE_HEADER {
        let sector = in_the_header.get(slot).copied().unwrap_or(OLE2_FREE);
        put(76 + slot * 4, &sector.to_le_bytes());
    }
    document.extend(fat.iter().flat_map(|entry| entry.to_le_bytes()));
    let difat_chunks: Vec<&[u32]> = in_difat_sectors
        .chunks(OLE2_FAT_SECTORS_PER_DIFAT_SECTOR)
        .collect();
    for (index, listed) in difat_chunks.iter().enumerate() {
        let mut difat = listed.to_vec();
        difat.resize(OLE2_FAT_SECTORS_PER_DIFAT_SECTOR, OLE2_FREE);
        difat.push(if index + 1 < difat_chunks.len() {
            u32::try_from(fat_sectors + index + 1).unwrap()
        } else {
            OLE2_END_OF_CHAIN
        });
        document.extend(difat.iter().flat_map(|entry| entry.to_le_bytes()));
    }
    for entry in &entries {
        document.extend_from_slice(&ole2_directory_entry(entry));
    }
    for _ in entries.len()..directory_sectors * OLE2_ENTRIES_PER_SECTOR {
        document.extend_from_slice(&ole2_unused_directory_entry());
    }
    for entry in &entries {
        if entry.kind == OLE2_STREAM {
            document.extend_from_slice(&entry.contents);
            document.resize(
                document.len().div_ceil(OLE2_SECTOR_BYTES) * OLE2_SECTOR_BYTES,
                0,
            );
        }
    }
    document
}

fn ole2_directory_entry(entry: &Ole2Entry) -> [u8; OLE2_DIRECTORY_ENTRY_BYTES] {
    let mut bytes = [0u8; OLE2_DIRECTORY_ENTRY_BYTES];
    let mut put = |at: usize, value: &[u8]| {
        bytes[at..at + value.len()].copy_from_slice(value);
    };
    let name: Vec<u8> = entry
        .name
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    put(0, &name);
    put(64, &u16::try_from(name.len()).unwrap().to_le_bytes());
    put(66, &[entry.kind, OLE2_BLACK]);
    put(68, &OLE2_NO_ENTRY.to_le_bytes());
    put(72, &entry.right.to_le_bytes());
    put(76, &entry.child.to_le_bytes());
    put(116, &entry.start.to_le_bytes());
    put(
        120,
        &u64::try_from(entry.contents.len()).unwrap().to_le_bytes(),
    );
    bytes
}

fn ole2_unused_directory_entry() -> [u8; OLE2_DIRECTORY_ENTRY_BYTES] {
    let mut bytes = [0u8; OLE2_DIRECTORY_ENTRY_BYTES];
    for at in [68, 72, 76] {
        bytes[at..at + 4].copy_from_slice(&OLE2_NO_ENTRY.to_le_bytes());
    }
    bytes
}

fn kept_bound_image() -> Vec<u8> {
    let mut builder = compressed_image_builder();
    builder.add_type_magic(MagicTable::Files, 0, XZ_MAGIC, ObjectKind::Xz);
    builder.add_type_magic(MagicTable::Files, 0, SEVEN_ZIP_MAGIC, ObjectKind::SevenZip);
    builder.add_type_magic(MagicTable::Files, 0, BZIP2_MAGIC, ObjectKind::Bzip2);
    builder.add_type_magic(
        MagicTable::Files,
        0,
        CABINET_MAGIC,
        ObjectKind::MicrosoftCabinet,
    );
    builder.add_type_magic(MagicTable::Files, 0, MAIL_MAGIC, ObjectKind::Mail);
    builder.add_type_magic(MagicTable::Files, 0, OLE2_MAGIC, ObjectKind::Ole2);
    builder.add_type_magic(MagicTable::Files, 0, RAR5_MAGIC, ObjectKind::Rar);
    builder.add_type_magic(MagicTable::Files, 0, PDF_MAGIC, ObjectKind::Pdf);
    builder.add_type_magic(MagicTable::Files, 0, b"<html>", ObjectKind::Html);
    for kind in ObjectKind::ALL {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: 131_072,
        of_texts_found_to_be_pages: false,
        trusted: NormalisedTextTrusted::ByItsOwnHashToo,
    });
    builder.match_group_against_normalised_text(NORMALISED);
    add_body(
        &mut builder,
        NORMALISED,
        IN_NORMALISED_TEXT,
        b"text hello world",
    );
    add_body(
        &mut builder,
        RAW,
        IN_THE_START_OF_GENERATED_TEXT,
        generated_line(0).as_bytes(),
    );
    add_body(
        &mut builder,
        RAW,
        IN_THE_LATER_PART_OF_GENERATED_TEXT,
        generated_line(LINE_IN_THE_THIRD_VBA_CHUNK).as_bytes(),
    );
    builder.finish().unwrap()
}

const KEPT_BOUND_REQUIREMENT: &str = "A Scan Never Keeps More Produced Bytes Than Its Limits Bound";
const MOST_LEAVES_IN_A_FILE: u32 = 8;
const LEAVES_A_FILE_USUALLY_HOLDS: u64 = 4;
const LEAF_OF_A_CHAIN_BYTES: usize = 2000;
const LINKS_PAST_THE_DEPTH: u32 = 2;
const KEPT_PAST_A_LIMIT_BY_A_FILE_THAT_REACHES_IT: u64 = 90;
const FILES_PER_NESTED_CASE: usize = 2;
const SCANS_EVERY_ROOT_FORMAT_MUST_BE_READ_IN: u32 = 2;
const VBA_PROJECTS_WHOSE_TEXT_MUST_BE_FOUND: u32 = 1;
const PRODUCED_BYTES_THAT_HOLD_A_WHOLE_SCAN: &str = "1GiB";

struct ObjectReached {
    layer: LayerId,
    parent: Option<LayerId>,
    depth: u32,
    kind: Option<ObjectKind>,
    length: u64,
    checksum: Option<u32>,
}

struct ObjectsReached {
    reading_content: bool,
    objects: Vec<ObjectReached>,
}

impl ObjectsReached {
    fn counting() -> Self {
        Self {
            reading_content: false,
            objects: Vec::new(),
        }
    }

    fn reading_content() -> Self {
        Self {
            reading_content: true,
            objects: Vec::new(),
        }
    }

    fn root(&self) -> Option<&ObjectReached> {
        self.objects.iter().find(|object| object.parent.is_none())
    }

    fn children_of_the_root(&self) -> usize {
        let Some(root) = self.root() else {
            return 0;
        };
        self.objects
            .iter()
            .filter(|object| object.parent == Some(root.layer))
            .count()
    }

    fn deepest(&self) -> u32 {
        self.objects
            .iter()
            .map(|object| object.depth)
            .max()
            .unwrap_or(0)
    }

    fn layer_holding(&self, bytes: &[u8]) -> Option<LayerId> {
        let length = u64::try_from(bytes.len()).unwrap();
        let mut crc = Crc::new();
        crc.update(bytes);
        self.objects
            .iter()
            .find(|object| object.length == length && object.checksum == Some(crc.sum()))
            .map(|object| object.layer)
    }
}

impl ObjectObserver for ObjectsReached {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let length = object.bytes.length();
        let checksum = self.reading_content.then(|| {
            let mut crc = Crc::new();
            let mut buffer = vec![0u8; 64 * 1024];
            let mut at = 0u64;
            while at < length {
                let taken = usize::try_from((length - at).min(64 * 1024)).unwrap();
                object.bytes.read_at(at, &mut buffer[..taken]).unwrap();
                crc.update(&buffer[..taken]);
                at += u64::try_from(taken).unwrap();
            }
            crc.sum()
        });
        self.objects.push(ObjectReached {
            layer: object.layer,
            parent: object.parent,
            depth: object.depth,
            kind: object.kind,
            length,
            checksum,
        });
    }
}

fn the_scan_ended_without_failing(
    requirement: &str,
    report: &ScanReport,
    what: &dyn std::fmt::Debug,
) {
    if let Completion::Incomplete(failure) = &report.completion {
        panic!(
            "{requirement}: the scan failed, a scan of these files must not: {failure} for {what:?}"
        );
    }
}

fn limit_named(report: &ScanReport, limit: Limit) -> bool {
    report.limits.iter().any(|event| event.limit == limit)
}

fn a_size_limit_explains_no_content(report: &ScanReport) -> bool {
    limit_named(report, Limit::LargestFile) || limit_named(report, Limit::LargestScan)
}

fn project_text_detected_in(report: &ScanReport, object: LayerId, name: &str) -> bool {
    report
        .reported
        .iter()
        .any(|reported| reported.object == object && reported.name == name)
}

#[derive(Clone, Copy)]
enum CaseFiles {
    NestedFromEveryRootFormat,
    LargeLeavesUnderstated,
    ChainedPastTheDepth,
}

struct LimitReachedAlone {
    named: Limit,
    not_named: &'static [Limit],
}

struct KeptBoundCase {
    lowered_file_size: Option<u64>,
    lowered_scan_size: Option<u64>,
    lowered_depth: Option<u32>,
    lowered_produced_bytes: Option<&'static str>,
    files: CaseFiles,
    largest_leaf: u64,
    reaches_alone: Option<LimitReachedAlone>,
}

struct CaseFile {
    root_format: Option<RootFormat>,
    generated: Generated,
    first_member: Option<Vec<u8>>,
    bytes: Vec<u8>,
}

impl KeptBoundCase {
    fn file_size(&self) -> u64 {
        self.lowered_file_size.unwrap_or(DEFAULT_LARGEST_FILE)
    }

    fn scan_size(&self) -> u64 {
        self.lowered_scan_size.unwrap_or(DEFAULT_LARGEST_SCAN)
    }

    fn depth(&self) -> u32 {
        self.lowered_depth
            .unwrap_or_else(|| DEFAULT_DEEPEST_LEVEL.level())
    }

    fn kept_bound(&self) -> u64 {
        let levels = u64::from(self.depth()) + 1;
        let views = u64::from(self.depth() / 2) + 1;
        self.scan_size() + views * self.file_size() + levels * WRITTEN_PAST_A_LIMIT_AT_EACH_LEVEL
    }

    fn given(&self) -> Vec<(&'static str, String)> {
        let mut given = vec![("limits.scan-work", "unbounded".to_owned())];
        if let Some(bytes) = self.lowered_file_size {
            given.push(("limits.file-size", format!("{bytes}B")));
        }
        if let Some(bytes) = self.lowered_scan_size {
            given.push(("limits.scan-size", format!("{bytes}B")));
        }
        if let Some(depth) = self.lowered_depth {
            given.push(("limits.depth", depth.to_string()));
        }
        if let Some(produced_bytes) = self.lowered_produced_bytes {
            given.push(("memory.produced-bytes", produced_bytes.to_owned()));
        }
        given
    }

    fn files(&self, seed: &mut Generator, roots_so_far: &mut usize) -> Vec<CaseFile> {
        match self.files {
            CaseFiles::NestedFromEveryRootFormat => (0..FILES_PER_NESTED_CASE)
                .map(|_| {
                    let root = EVERY_ROOT_FORMAT[*roots_so_far % EVERY_ROOT_FORMAT.len()];
                    *roots_so_far += 1;
                    let largest_leaf = self.largest_leaf.min(
                        self.largest_file_leaving_room_to_read_it() / LEAVES_A_FILE_USUALLY_HOLDS,
                    );
                    let (generated, bytes, first_member) = self.file_leaving_room_to_read_it(
                        seed,
                        largest_leaf,
                        |seed, largest_leaf| {
                            let mut leaves_left = MOST_LEAVES_IN_A_FILE;
                            seed.file_of(
                                root,
                                self.depth() + LINKS_PAST_THE_DEPTH,
                                largest_leaf,
                                FileShape::Mixed,
                                &mut leaves_left,
                            )
                        },
                    );
                    CaseFile {
                        root_format: Some(root),
                        generated,
                        first_member,
                        bytes,
                    }
                })
                .collect(),
            CaseFiles::LargeLeavesUnderstated => EVERY_UNDERSTATING
                .iter()
                .map(|understating| {
                    let (generated, bytes, first_member) = self.file_leaving_room_to_read_it(
                        seed,
                        self.largest_leaf,
                        |seed, largest_leaf| {
                            let mut leaves_left = MOST_LEAVES_IN_A_FILE;
                            seed.file(
                                self.depth(),
                                largest_leaf,
                                FileShape::LargeLeavesUnderstatedBy(*understating),
                                &mut leaves_left,
                            )
                        },
                    );
                    CaseFile {
                        root_format: Some(understating.format()),
                        generated,
                        first_member,
                        bytes,
                    }
                })
                .collect(),
            CaseFiles::ChainedPastTheDepth => {
                let generated =
                    Generator::chain(self.depth() + LINKS_PAST_THE_DEPTH, LEAF_OF_A_CHAIN_BYTES);
                let bytes = generated_bytes(&generated, seed);
                vec![CaseFile {
                    root_format: None,
                    generated,
                    first_member: None,
                    bytes,
                }]
            }
        }
    }

    fn largest_file_leaving_room_to_read_it(&self) -> u64 {
        self.file_size().min(self.scan_size()) / 2
    }

    fn file_leaving_room_to_read_it(
        &self,
        seed: &mut Generator,
        mut largest_leaf: u64,
        generate: impl Fn(&mut Generator, u64) -> Generated,
    ) -> (Generated, Vec<u8>, Option<Vec<u8>>) {
        loop {
            let generated = generate(seed, largest_leaf);
            let mut notes = Notes::of_every_node();
            let bytes = generated_bytes_noting(&generated, seed, &mut notes);
            if u64::try_from(bytes.len()).unwrap() <= self.largest_file_leaving_room_to_read_it() {
                let first_member = notes
                    .nodes
                    .into_iter()
                    .find(|noted| noted.level == 1)
                    .map(|noted| noted.bytes);
                return (generated, bytes, first_member);
            }
            assert!(
                largest_leaf > 1,
                "no file fits the {} bytes that leave room to read it: {generated:?}",
                self.largest_file_leaving_room_to_read_it()
            );
            largest_leaf -= largest_leaf / 3;
        }
    }
}

#[derive(Default)]
struct ReachedInFormat {
    scans: u32,
    typed_with_content_kept: u32,
    project_text_found: u32,
}

#[derive(Default)]
struct FormatsReached(BTreeMap<RootFormat, ReachedInFormat>);

impl FormatsReached {
    fn note(
        &mut self,
        format: RootFormat,
        root: &ObjectReached,
        report: &ScanReport,
        reached: &ObjectsReached,
    ) {
        let in_format = self.0.entry(format).or_default();
        in_format.scans += 1;
        if reached.children_of_the_root() > 0 {
            in_format.typed_with_content_kept += 1;
        }
        if format == RootFormat::VbaProjectOle2
            && project_text_detected_in(report, root.layer, IN_THE_START_OF_GENERATED_TEXT)
        {
            in_format.project_text_found += 1;
        }
    }

    fn every_format_was_read(&self) {
        for format in EVERY_ROOT_FORMAT {
            let in_format = self.0.get(&format).unwrap_or_else(|| {
                panic!("{KEPT_BOUND_REQUIREMENT}: no file of {format:?} was scanned")
            });
            assert!(
                in_format.typed_with_content_kept >= SCANS_EVERY_ROOT_FORMAT_MUST_BE_READ_IN,
                "{KEPT_BOUND_REQUIREMENT}: only {} of {} scans of a {format:?} were typed and yielded content",
                in_format.typed_with_content_kept,
                in_format.scans
            );
            if format == RootFormat::VbaProjectOle2 {
                assert!(
                    in_format.project_text_found >= VBA_PROJECTS_WHOSE_TEXT_MUST_BE_FOUND,
                    "{KEPT_BOUND_REQUIREMENT}: the project text of only {} VBA projects was found",
                    in_format.project_text_found
                );
            }
        }
    }
}

struct ScanOfACaseFile<'a> {
    case: &'a KeptBoundCase,
    file: &'a CaseFile,
    report: &'a ScanReport,
    reached: &'a ObjectsReached,
}

impl ScanOfACaseFile<'_> {
    fn at(&self) -> (Vec<(&'static str, String)>, &Generated) {
        (self.case.given(), &self.file.generated)
    }

    fn ended_without_failing(&self) {
        the_scan_ended_without_failing(KEPT_BOUND_REQUIREMENT, self.report, &self.at());
    }

    fn stayed_within_its_bound(&self) {
        let bound = self.case.kept_bound();
        assert!(
            self.report.most_bytes_kept <= bound,
            "{KEPT_BOUND_REQUIREMENT}: kept {} bytes past its bound of {bound} at {:?}",
            self.report.most_bytes_kept,
            self.at()
        );
    }

    fn was_typed_and_yielded(&self, formats: &mut FormatsReached) {
        let at = self.at();
        let root = self.reached.root().unwrap_or_else(|| {
            panic!(
                "{KEPT_BOUND_REQUIREMENT}: no object was reached at {at:?}: the file was not typed"
            )
        });
        let Some(format) = self.file.root_format else {
            return;
        };
        assert_eq!(
            root.kind,
            Some(format.kind()),
            "{KEPT_BOUND_REQUIREMENT}: the root was not typed as {format:?} at {at:?}"
        );
        let leaves_room_to_read_its_content = matches!(
            self.case.files,
            CaseFiles::NestedFromEveryRootFormat | CaseFiles::ChainedPastTheDepth
        );
        assert!(
            self.reached.children_of_the_root() > 0
                || (!leaves_room_to_read_its_content
                    && a_size_limit_explains_no_content(self.report)),
            "{KEPT_BOUND_REQUIREMENT}: a {format:?} yielded no content at {at:?}: {:?}",
            self.report.limits
        );
        formats.note(format, root, self.report, self.reached);
    }

    fn yielded_its_first_member_whole_where_there_was_room(&self) {
        let CaseFiles::NestedFromEveryRootFormat = self.case.files else {
            return;
        };
        let Some(member) = &self.file.first_member else {
            return;
        };
        let room = self.case.largest_file_leaving_room_to_read_it();
        if u64::try_from(member.len()).unwrap() > room {
            return;
        }
        assert!(
            self.reached.layer_holding(member).is_some(),
            "{KEPT_BOUND_REQUIREMENT}: the {} bytes of the first member, with room for it, were not yielded whole at {:?}",
            member.len(),
            self.at()
        );
    }

    fn approached_what_its_case_names(&self) {
        let at = self.at();
        match self.case.files {
            CaseFiles::NestedFromEveryRootFormat => {}
            CaseFiles::LargeLeavesUnderstated => {
                assert!(
                    a_size_limit_explains_no_content(self.report),
                    "{KEPT_BOUND_REQUIREMENT}: content went past no size limit, so the bound was not approached, at {at:?}: {:?}",
                    self.report.limits
                );
                let room_left = self
                    .case
                    .scan_size()
                    .saturating_sub(u64::try_from(self.file.bytes.len()).unwrap());
                let kept_at_least = self.case.file_size().min(room_left) / 100
                    * KEPT_PAST_A_LIMIT_BY_A_FILE_THAT_REACHES_IT;
                assert!(
                    self.report.most_bytes_kept >= kept_at_least,
                    "{KEPT_BOUND_REQUIREMENT}: kept {} bytes, short of the {kept_at_least} the limits let it keep, at {at:?}",
                    self.report.most_bytes_kept
                );
            }
            CaseFiles::ChainedPastTheDepth => {
                assert_eq!(
                    self.reached.deepest(),
                    self.case.depth(),
                    "{KEPT_BOUND_REQUIREMENT}: the chain was not read down to the depth limit at {at:?}"
                );
                assert!(
                    self.reached
                        .objects
                        .iter()
                        .all(|object| object.kind != Some(ObjectKind::Text)),
                    "{KEPT_BOUND_REQUIREMENT}: the chain's leaf was reached, so the chain is not deeper than the depth limit allows, at {at:?}"
                );
            }
        }
    }

    fn reached_the_limit_it_isolates(&self) {
        let Some(alone) = &self.case.reaches_alone else {
            return;
        };
        let at = self.at();
        assert!(
            limit_named(self.report, alone.named),
            "{KEPT_BOUND_REQUIREMENT}: {:?} was not reached at {at:?}: {:?}",
            alone.named,
            self.report.limits
        );
        for other in alone.not_named {
            assert!(
                !limit_named(self.report, *other),
                "{KEPT_BOUND_REQUIREMENT}: {other:?} was reached beside {:?}, so each is not tested alone, at {at:?}: {:?}",
                alone.named,
                self.report.limits
            );
        }
    }

    fn share_of_its_bound(&self) -> f64 {
        #[allow(clippy::cast_precision_loss, clippy::as_conversions)]
        let share = self.report.most_bytes_kept as f64 / self.case.kept_bound() as f64;
        share
    }
}

fn kept_bound_cases() -> Vec<KeptBoundCase> {
    let nested =
        |file_size: Option<u64>, scan_size: Option<u64>, depth, produced_bytes| KeptBoundCase {
            lowered_file_size: file_size,
            lowered_scan_size: scan_size,
            lowered_depth: depth,
            lowered_produced_bytes: produced_bytes,
            files: CaseFiles::NestedFromEveryRootFormat,
            largest_leaf: file_size.unwrap_or(MEBIBYTE).min(MEBIBYTE) * 3 / 2,
            reaches_alone: None,
        };
    let understated = |file_size, scan_size, largest_leaf, reaches_alone| KeptBoundCase {
        lowered_file_size: file_size,
        lowered_scan_size: scan_size,
        lowered_depth: Some(1),
        lowered_produced_bytes: Some("0B"),
        files: CaseFiles::LargeLeavesUnderstated,
        largest_leaf,
        reaches_alone,
    };
    let chained = |depth, produced_bytes| KeptBoundCase {
        lowered_file_size: None,
        lowered_scan_size: None,
        lowered_depth: depth,
        lowered_produced_bytes: produced_bytes,
        files: CaseFiles::ChainedPastTheDepth,
        largest_leaf: 0,
        reaches_alone: Some(LimitReachedAlone {
            named: Limit::DeepestLevel,
            not_named: &[Limit::LargestFile, Limit::LargestScan],
        }),
    };
    let mut cases = vec![
        nested(None, None, None, None),
        understated(Some(512 * 1024), Some(MEBIBYTE), 4 * MEBIBYTE, None),
        understated(Some(8 * MEBIBYTE), Some(8 * MEBIBYTE), 18 * MEBIBYTE, None),
        understated(
            Some(512 * 1024),
            None,
            4 * MEBIBYTE,
            Some(LimitReachedAlone {
                named: Limit::LargestFile,
                not_named: &[Limit::LargestScan],
            }),
        ),
        understated(
            None,
            Some(MEBIBYTE),
            4 * MEBIBYTE,
            Some(LimitReachedAlone {
                named: Limit::LargestScan,
                not_named: &[Limit::LargestFile],
            }),
        ),
        chained(None, None),
        chained(Some(3), Some("0B")),
    ];
    for file_size in [64 * 1024, MEBIBYTE] {
        for scan_size in [128 * 1024, 3 * MEBIBYTE] {
            for (depth, produced_bytes) in [(1, "0B"), (3, "16MiB"), (4, "0B"), (6, "256KiB")] {
                cases.push(nested(
                    Some(file_size),
                    Some(scan_size),
                    Some(depth),
                    Some(produced_bytes),
                ));
            }
        }
    }
    cases
}

#[test]
fn a_scan_never_keeps_more_produced_bytes_than_its_limits_bound() {
    let image = kept_bound_image();
    let image = Image::open(&image).unwrap();
    let mut seed = Generator(0x9e37_79b9_7f4a_7c15);
    let mut roots_so_far = 0;
    let mut formats = FormatsReached::default();
    let mut nearest = 0.0f64;
    for case in &kept_bound_cases() {
        let settings = settings(&case.given());
        for file in case.files(&mut seed, &mut roots_so_far) {
            let mut reached = if matches!(case.files, CaseFiles::NestedFromEveryRootFormat) {
                ObjectsReached::reading_content()
            } else {
                ObjectsReached::counting()
            };
            let report = scan(&image, &file.bytes.as_slice(), &settings, &mut reached);
            let scanned = ScanOfACaseFile {
                case,
                file: &file,
                report: &report,
                reached: &reached,
            };
            scanned.ended_without_failing();
            scanned.stayed_within_its_bound();
            scanned.was_typed_and_yielded(&mut formats);
            scanned.yielded_its_first_member_whole_where_there_was_room();
            scanned.approached_what_its_case_names();
            scanned.reached_the_limit_it_isolates();
            nearest = nearest.max(scanned.share_of_its_bound());
            println!(
                "{KEPT_BOUND_REQUIREMENT}: kept {:.3} of the bound, {} children of the root, limits {:?}, at {:?}",
                scanned.share_of_its_bound(),
                reached.children_of_the_root(),
                report
                    .limits
                    .iter()
                    .map(|event| event.limit)
                    .collect::<Vec<_>>(),
                scanned.at()
            );
        }
    }
    println!("{KEPT_BOUND_REQUIREMENT}: the most kept was {nearest:.3} of its bound");
    formats.every_format_was_read();
}

#[test]
fn generated_files_are_read_back_to_the_bytes_they_were_built_from() {
    let image = kept_bound_image();
    let image = Image::open(&image).unwrap();
    let settings = settings(&[("limits.scan-work", "unbounded".to_owned())]);
    let mut seed = Generator(0x2545_f491_4f6c_dd1d);
    let leaves = || {
        vec![
            Generated::Text(5000),
            Generated::Data(3000),
            Generated::VbaProject(12_000),
        ]
    };
    let mut files = Vec::new();
    for format in EVERY_ROOT_FORMAT {
        match format {
            RootFormat::Gzip
            | RootFormat::GzipDeclaringOneByte
            | RootFormat::Xz
            | RootFormat::Bzip2 => {
                for leaf in leaves() {
                    files.push((format, generated_of(format, vec![leaf])));
                }
            }
            RootFormat::VbaProjectOle2 => {
                for length in [100, 4095, 4097, 8191, 9000, 12_000] {
                    files.push((format, Generated::VbaProject(length)));
                }
            }
            _ => files.push((format, generated_of(format, leaves()))),
        }
    }
    let every_format_nested = (0..u32::try_from(CHAINED_FORMATS.len()).unwrap())
        .fold(Generated::Text(2000), |inner, link| {
            generated_of(CHAINED_FORMATS[usize::try_from(link).unwrap()], vec![inner])
        });
    files.push((RootFormat::LzxCabinet, every_format_nested));
    for (format, generated) in files {
        let mut notes = Notes::of_every_node();
        let bytes = generated_bytes_noting(&generated, &mut seed, &mut notes);
        let mut reached = ObjectsReached::reading_content();
        let report = scan(&image, &bytes.as_slice(), &settings, &mut reached);
        the_scan_ended_without_failing(KEPT_BOUND_REQUIREMENT, &report, &generated);
        let damage_is_intended = generated.holds_a_gzip_declaring_one_byte();
        assert!(
            report
                .limits
                .iter()
                .all(|event| damage_is_intended && event.limit == Limit::DamagedStructure),
            "{KEPT_BOUND_REQUIREMENT}: a limit was reached by a {format:?} of default size: {:?} for {generated:?}",
            report.limits
        );
        assert_eq!(
            limit_named(&report, Limit::DamagedStructure),
            damage_is_intended,
            "{KEPT_BOUND_REQUIREMENT}: damage was reported exactly where it was built in, for {generated:?}: {:?}",
            report.limits
        );
        let root = reached.root().unwrap();
        assert_eq!(
            root.kind,
            Some(format.kind()),
            "{KEPT_BOUND_REQUIREMENT}: not typed as {format:?}: {generated:?}"
        );
        for noted in &notes.nodes {
            assert!(
                reached.layer_holding(&noted.bytes).is_some(),
                "{KEPT_BOUND_REQUIREMENT}: the {} bytes of {} in a {format:?} were not read back from it",
                noted.bytes.len(),
                noted.description
            );
        }
        let projects: Vec<(LayerId, usize)> = match &generated {
            Generated::VbaProject(length) => vec![(root.layer, *length)],
            _ => notes
                .nodes
                .iter()
                .filter_map(|noted| {
                    let length = noted.vba_source_length?;
                    Some((reached.layer_holding(&noted.bytes)?, length))
                })
                .collect(),
        };
        for (layer, length) in projects {
            assert!(
                project_text_detected_in(&report, layer, IN_THE_START_OF_GENERATED_TEXT),
                "{KEPT_BOUND_REQUIREMENT}: the project text of a {length}-byte VBA project in a {format:?} was not found"
            );
            if length >= SOURCE_REACHING_THE_THIRD_VBA_CHUNK {
                assert!(
                    project_text_detected_in(&report, layer, IN_THE_LATER_PART_OF_GENERATED_TEXT),
                    "{KEPT_BOUND_REQUIREMENT}: the project text of a {length}-byte VBA project in a {format:?} stopped before its third chunk"
                );
            }
        }
    }
}

fn scanned_at_the_default_limits(
    image: &Image<'_>,
    file: &[u8],
    produced_bytes: Option<&str>,
) -> (ScanReport, ObjectsReached) {
    let mut given = vec![("limits.scan-work", "unbounded".to_owned())];
    if let Some(produced_bytes) = produced_bytes {
        given.push(("memory.produced-bytes", produced_bytes.to_owned()));
    }
    let settings = settings(&given);
    let mut reached = ObjectsReached::counting();
    let report = scan(image, &file, &settings, &mut reached);
    (report, reached)
}

fn kept_bound_at_the_default_limits() -> u64 {
    let levels = u64::from(DEFAULT_DEEPEST_LEVEL.level()) + 1;
    let views = u64::from(DEFAULT_DEEPEST_LEVEL.level() / 2) + 1;
    DEFAULT_LARGEST_SCAN
        + views * DEFAULT_LARGEST_FILE
        + levels * WRITTEN_PAST_A_LIMIT_AT_EACH_LEVEL
}

#[test]
fn a_scan_at_the_default_limits_keeps_a_file_decoding_past_the_file_size_to_the_file_size() {
    let image = kept_bound_image();
    let image = Image::open(&image).unwrap();
    let past_the_file_size = Generated::GzipDeclaringOneByte(Box::new(Generated::Text(
        usize::try_from(DEFAULT_LARGEST_FILE + 3 * MEBIBYTE).unwrap(),
    )));
    let file = generated_bytes(&past_the_file_size, &mut Generator(1));
    let (report, reached) = scanned_at_the_default_limits(&image, &file, None);
    the_scan_ended_without_failing(KEPT_BOUND_REQUIREMENT, &report, &"gzip declaring one byte");
    println!(
        "{KEPT_BOUND_REQUIREMENT}: at the default limits kept {} of {}, limits {:?}",
        report.most_bytes_kept,
        kept_bound_at_the_default_limits(),
        report.limits
    );
    assert!(
        limit_named(&report, Limit::LargestFile) && !limit_named(&report, Limit::LargestScan),
        "{KEPT_BOUND_REQUIREMENT}: the file size alone was not reached: {:?}",
        report.limits
    );
    assert_eq!(
        reached.root().map(|root| root.kind),
        Some(Some(ObjectKind::Gzip))
    );
    assert!(
        report.most_bytes_kept >= DEFAULT_LARGEST_FILE,
        "{KEPT_BOUND_REQUIREMENT}: kept {} bytes, short of the file size of {DEFAULT_LARGEST_FILE}",
        report.most_bytes_kept
    );
    assert!(
        report.most_bytes_kept <= kept_bound_at_the_default_limits(),
        "{KEPT_BOUND_REQUIREMENT}: kept {} bytes past its bound of {}",
        report.most_bytes_kept,
        kept_bound_at_the_default_limits()
    );
}

fn gzip_file_storing_its_contents(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_scan_at_the_default_limits_keeps_nested_files_decoding_past_the_scan_size_to_the_scan_size() {
    const NESTED_GZIP_FILES: usize = 4;
    let image = kept_bound_image();
    let image = Image::open(&image).unwrap();
    let mut file = generated_text(usize::try_from(90 * MEBIBYTE).unwrap());
    for _ in 0..NESTED_GZIP_FILES {
        file = gzip_file_storing_its_contents(&file);
    }
    let (report, reached) =
        scanned_at_the_default_limits(&image, &file, Some(PRODUCED_BYTES_THAT_HOLD_A_WHOLE_SCAN));
    the_scan_ended_without_failing(
        KEPT_BOUND_REQUIREMENT,
        &report,
        &"four gzip files of 90 MiB nested",
    );
    println!(
        "{KEPT_BOUND_REQUIREMENT}: at the default limits kept {} of {}, limits {:?}",
        report.most_bytes_kept,
        kept_bound_at_the_default_limits(),
        report.limits
    );
    assert!(
        limit_named(&report, Limit::LargestScan) && !limit_named(&report, Limit::LargestFile),
        "{KEPT_BOUND_REQUIREMENT}: the scan size alone was not reached: {:?}",
        report.limits
    );
    assert_eq!(
        reached.root().map(|root| root.kind),
        Some(Some(ObjectKind::Gzip))
    );
    let kept_at_least = DEFAULT_LARGEST_SCAN.saturating_sub(u64::try_from(file.len()).unwrap())
        / 100
        * KEPT_PAST_A_LIMIT_BY_A_FILE_THAT_REACHES_IT;
    assert!(
        report.most_bytes_kept >= kept_at_least,
        "{KEPT_BOUND_REQUIREMENT}: kept {} bytes, short of the {kept_at_least} the scan size lets it keep",
        report.most_bytes_kept
    );
    assert!(
        report.most_bytes_kept <= kept_bound_at_the_default_limits(),
        "{KEPT_BOUND_REQUIREMENT}: kept {} bytes past its bound of {}",
        report.most_bytes_kept,
        kept_bound_at_the_default_limits()
    );
}

const REGENERATED_STREAM_BYTES: usize = 5000;
const OLE2_MINI_STREAM_CUTOFF_AT: usize = 56;
const OLE2_MINI_STREAM_CUTOFF_OF_THE_FORMAT: u32 = 4096;

fn ole2_document_with_a_stream_ending(mark: &[u8]) -> Vec<u8> {
    let mut contents = vec![b' '; REGENERATED_STREAM_BYTES - mark.len()];
    contents.extend_from_slice(mark);
    let mut document = ole2_document(vec![Ole2Node::Stream("Contents".to_owned(), contents)]);
    document[OLE2_MINI_STREAM_CUTOFF_AT..][..4]
        .copy_from_slice(&OLE2_MINI_STREAM_CUTOFF_OF_THE_FORMAT.to_le_bytes());
    document
}

fn scanned_reading_within(image: &Image, document: &[u8], given: &[(&str, &str)]) -> ScanReport {
    let given: Vec<(&str, String)> = given
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect();
    scan(image, &Held(document), &settings(&given), &mut Unobserved)
}

fn regenerated_reading_named(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .any(|reached| reached.limit == Limit::RegeneratedReadingMemory)
}

fn detected_inside(report: &ScanReport) -> bool {
    report
        .reported
        .iter()
        .any(|reported| reported.name == IN_A_MEMBER && reported.layer != LayerId(0))
}

#[test]
fn memory_container_reading_bounds_the_memory_held_to_read_content_decoded_again_instead_of_kept() {
    const REQUIREMENT: &str = "memory.container-reading Bounds The Memory Held To Read Content Decoded Again Instead Of Kept";
    let image = kept_bound_image();
    let image = Image::open(&image).unwrap();
    let clean = ole2_document_with_a_stream_ending(b"nothing to see");
    let marked = ole2_document_with_a_stream_ending(b"MEMBER-END-MARK");
    let no_reading = [("memory.container-reading", "0B")];
    let nothing_produced = [("memory.produced-bytes", "0B")];

    let clean_without_reading = scanned_reading_within(&image, &clean, &no_reading);
    let clean_by_default = scanned_reading_within(&image, &clean, &[]);
    let clean_with_nothing_produced = scanned_reading_within(&image, &clean, &nothing_produced);
    let marked_without_reading = scanned_reading_within(&image, &marked, &no_reading);
    let marked_by_default = scanned_reading_within(&image, &marked, &[]);
    let marked_with_nothing_produced = scanned_reading_within(&image, &marked, &nothing_produced);

    assert_eq!(
        (
            regenerated_reading_named(&clean_without_reading),
            clean_without_reading.verdict
        ),
        (true, Verdict::NotWhollyScanned),
        "{REQUIREMENT}: a stream whose reading does not fit: {:?}",
        clean_without_reading.limits
    );
    assert!(
        !detected_inside(&marked_without_reading)
            && marked_without_reading.verdict == Verdict::StrongIndicator,
        "{REQUIREMENT}: the stream is not scanned, the document holding it is: {:?}",
        marked_without_reading.reported
    );
    for (setting, clean, marked) in [
        ("the default", &clean_by_default, &marked_by_default),
        (
            "memory.produced-bytes at 0B",
            &clean_with_nothing_produced,
            &marked_with_nothing_produced,
        ),
    ] {
        assert_eq!(
            (clean.limits.is_empty(), clean.verdict),
            (true, Verdict::NothingFound),
            "{REQUIREMENT}: {setting}: {:?}",
            clean.limits
        );
        assert!(
            detected_inside(marked),
            "{REQUIREMENT}: {setting}: the stream is scanned: {:?}",
            marked.reported
        );
    }
}

#[test]
fn memory_decoder_bounds_the_input_a_retried_pdf_filter_holds_to_read_again() {
    const REQUIREMENT: &str =
        "memory.decoder Bounds The Input A Retried PDF Filter Holds To Read Again";
    const FAILED_ATTEMPT_BYTES: usize = 256 * 1024;
    const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let mut retried = vec![0x78, 0x9c];
    while retried.len() < FAILED_ATTEMPT_BYTES {
        retried.extend_from_slice(EMPTY_STORED_BLOCK);
    }
    retried.push(b'\r');
    retried.extend_from_slice(&zlib(b"what follows the retry"));
    let document = pdf_with_one_stream(&zlib(&retried), 2);
    let test = "decoder-retried-pdf-filter";
    let scanned = |decoder: &str, produced_bytes: &str| {
        report_from_the_file(
            &image,
            test,
            &document,
            &[
                ("memory.decoder", decoder.to_owned()),
                ("memory.produced-bytes", produced_bytes.to_owned()),
            ],
        )
    };

    let held = scanned("1MiB", "unbounded");
    let let_go = scanned("128KiB", "unbounded");

    for (decoder, scanned) in [("1MiB", &held), ("128KiB", &let_go)] {
        assert!(
            matches!(scanned.report.completion, Completion::Complete)
                && scanned.report.limits.is_empty(),
            "{REQUIREMENT}: at {decoder}, {:?} naming {:?}",
            scanned.report.completion,
            scanned.report.limits
        );
    }
    assert_eq!(
        held.bytes_read_again,
        searched_for_an_end_record(&document),
        "{REQUIREMENT}: input held within the setting is read again from where it is held"
    );
    let failed_attempt = u64::try_from(FAILED_ATTEMPT_BYTES).unwrap();
    assert!(
        let_go.bytes_read_again > 0
            && let_go.report.work_spent > held.report.work_spent + failed_attempt / 256,
        "{REQUIREMENT}: input past the setting decodes the filters before it again, charged: read {} again, work {} against {}",
        let_go.bytes_read_again,
        let_go.report.work_spent,
        held.report.work_spent
    );
    for decoder in ["1MiB", "128KiB"] {
        let unbounded = scanned(decoder, "unbounded");
        let none_held = scanned(decoder, "0B");
        assert_eq!(
            none_held.report.work_spent, unbounded.report.work_spent,
            "{REQUIREMENT}: at {decoder}, work holding no produced bytes and holding them without bound"
        );
    }
}

fn zip_file_of_deflated_members(members: &[Vec<u8>]) -> Vec<u8> {
    const VERSION: u16 = 20;
    const DEFLATED: u16 = 8;
    let mut locals = Vec::new();
    let mut centrals = Vec::new();
    for (number, contents) in members.iter().enumerate() {
        let name = format!("m{number}");
        let mut crc = Crc::new();
        crc.update(contents);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(contents).unwrap();
        let deflated = encoder.finish().unwrap();
        let length = u32::try_from(contents.len()).unwrap();
        let deflated_length = u32::try_from(deflated.len()).unwrap();
        let header = |into: &mut Vec<u8>| {
            into.extend_from_slice(&VERSION.to_le_bytes());
            into.extend_from_slice(&0u16.to_le_bytes());
            into.extend_from_slice(&DEFLATED.to_le_bytes());
            into.extend_from_slice(&0u32.to_le_bytes());
            into.extend_from_slice(&crc.sum().to_le_bytes());
            into.extend_from_slice(&deflated_length.to_le_bytes());
            into.extend_from_slice(&length.to_le_bytes());
            into.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            into.extend_from_slice(&0u16.to_le_bytes());
        };
        let local_at = u32::try_from(locals.len()).unwrap();
        locals.extend_from_slice(b"PK\x03\x04");
        header(&mut locals);
        locals.extend_from_slice(name.as_bytes());
        locals.extend_from_slice(&deflated);
        centrals.extend_from_slice(b"PK\x01\x02");
        centrals.extend_from_slice(&VERSION.to_le_bytes());
        header(&mut centrals);
        centrals.extend_from_slice(&[0; 10]);
        centrals.extend_from_slice(&local_at.to_le_bytes());
        centrals.extend_from_slice(name.as_bytes());
    }
    let count = u16::try_from(members.len()).unwrap();
    let mut file = locals;
    let central_directory_at = u32::try_from(file.len()).unwrap();
    let central_directory_size = u32::try_from(centrals.len()).unwrap();
    file.extend_from_slice(&centrals);
    file.extend_from_slice(b"PK\x05\x06");
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&central_directory_size.to_le_bytes());
    file.extend_from_slice(&central_directory_at.to_le_bytes());
    file.extend_from_slice(&[0; 2]);
    file
}

fn page_of_data_files(files: usize, last: &[u8]) -> Vec<u8> {
    [
        b"<html><a ".as_slice(),
        &b"src=\"data:,nothing\" ".repeat(files.saturating_sub(1)),
        b"src=\"data:,",
        last,
        b"\">a page</a>",
    ]
    .concat()
}

fn page_whose_script_tag_names(arguments: usize) -> Vec<u8> {
    format!(
        "<html><script language=jscript.encode {}>MEMBER-END-MARK</script>",
        "defer ".repeat(arguments)
    )
    .into_bytes()
}

const LITTLE_READING: [(&str, &str); 1] = [("memory.container-reading", "1KiB")];

fn what_a_pdf_keeps_is_held(image: &Image, pdf: &[u8], requirement: &str) {
    let pdf_pages_refused = scanned_reading_within(image, pdf, &LITTLE_READING);
    assert!(
        regenerated_reading_named(&pdf_pages_refused)
            && pdf_pages_refused
                .reported
                .iter()
                .all(|reported| reported.layer == LayerId(0)),
        "{requirement}: a PDF of which not even one page fits: {:?} {:?}",
        pdf_pages_refused.limits,
        pdf_pages_refused.reported
    );
    let one_page_and_little_of_its_table =
        format!("{}B", pdf.len().min(16 * 1024).saturating_add(1024));
    let pdf_cut = scanned_reading_within(
        image,
        pdf,
        &[(
            "memory.container-reading",
            one_page_and_little_of_its_table.as_str(),
        )],
    );
    let first_object_detected = pdf_cut.reported.iter().any(|reported| {
        reported.name == IN_THE_START_OF_GENERATED_TEXT && reported.layer != LayerId(0)
    });
    assert!(
        regenerated_reading_named(&pdf_cut) && first_object_detected && !detected_inside(&pdf_cut),
        "{requirement}: a PDF whose table does not fit scans the objects found before it stopped fitting and not its later ones: {:?} {:?}",
        pdf_cut.limits,
        pdf_cut.reported
    );
}

fn a_pdf_is_scanned_whole_without_room_to_keep_an_inflater(image: &Image, requirement: &str) {
    let packed = xar_archive::zlib(b"an inflated stream MEMBER-END-MARK").unwrap();
    let pdf = [
        format!(
            "%PDF-1.4\n1 0 obj<</Filter/FlateDecode/Length {}>>stream\n",
            packed.len()
        )
        .into_bytes(),
        packed,
        b"\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n".to_vec(),
    ]
    .concat();
    let report = scanned_reading_within(image, &pdf, &[("memory.container-reading", "40KiB")]);
    assert!(
        !regenerated_reading_named(&report) && detected_inside(&report),
        "{requirement}: a PDF whose inflater finds no room to be kept: {:?} {:?}",
        report.limits,
        report.reported
    );
}

fn what_an_rtf_document_keeps_is_held(requirement: &str) {
    const OPEN_GROUPS: usize = 100;
    let rtf_image = rtf_image();
    let rtf_image = Image::open(&rtf_image).unwrap();
    let rtf = rtf_with_object_data_groups_open(OPEN_GROUPS);
    let packaged_file_detected = |report: &ScanReport| {
        report
            .reported
            .iter()
            .any(|reported| reported.name == IN_AN_RTF_OBJECT)
    };
    let rtf_cut = scanned_reading_within(&rtf_image, &rtf, &LITTLE_READING);
    assert!(
        regenerated_reading_named(&rtf_cut)
            && rtf_cut.verdict == Verdict::NotWhollyScanned
            && !packaged_file_detected(&rtf_cut),
        "{requirement}: an RTF document whose records do not fit: {:?} {:?}",
        rtf_cut.limits,
        rtf_cut.reported
    );
    let rtf_whole = scanned_reading_within(&rtf_image, &rtf, &[]);
    assert!(
        !regenerated_reading_named(&rtf_whole) && packaged_file_detected(&rtf_whole),
        "{requirement}: an RTF document whose records fit: {:?} {:?}",
        rtf_whole.limits,
        rtf_whole.reported
    );
}

fn what_a_web_page_keeps_is_held(image: &Image, page: &[u8], requirement: &str) {
    const SCRIPT_ARGUMENTS: usize = 100;
    let tagged = page_whose_script_tag_names(SCRIPT_ARGUMENTS);
    let page_cut = scanned_reading_within(image, page, &LITTLE_READING);
    assert!(
        regenerated_reading_named(&page_cut) && !detected_inside(&page_cut),
        "{requirement}: a web page whose list of data files does not fit: {:?} {:?}",
        page_cut.limits,
        page_cut.reported
    );
    let tag_cut = scanned_reading_within(image, &tagged, &LITTLE_READING);
    let own_bytes_detected = |report: &ScanReport| {
        report
            .reported
            .iter()
            .any(|reported| reported.name == IN_A_MEMBER && reported.layer == LayerId(0))
    };
    assert!(
        regenerated_reading_named(&tag_cut) && own_bytes_detected(&tag_cut),
        "{requirement}: a page whose script's tag does not fit: {:?} {:?}",
        tag_cut.limits,
        tag_cut.reported
    );
    let tag_kept = scanned_reading_within(image, &tagged, &[]);
    assert!(
        !regenerated_reading_named(&tag_kept) && own_bytes_detected(&tag_kept),
        "{requirement}: a page whose script's tag fits: {:?} {:?}",
        tag_kept.limits,
        tag_kept.reported
    );
}

#[test]
fn memory_container_reading_holds_what_a_container_keeps_to_find_its_parts() {
    const REQUIREMENT: &str =
        "memory.container-reading Holds What A Container Keeps To Find Its Parts";
    const MEMBERS: usize = 200;
    const MAIL_PARTS: usize = 2000;
    const OBJECTS: usize = 2000;
    const DATA_FILES: usize = 100;
    let image = kept_bound_image();
    let image = Image::open(&image).unwrap();
    let mut members = vec![b"nothing to see here".to_vec(); MEMBERS - 1];
    members.push(b"the last member MEMBER-END-MARK".to_vec());
    let archive = zip_file_of_deflated_members(&members);
    members[0] = generated_line(0).into_bytes();
    let archive_marked_first = zip_file_of_deflated_members(&members);
    let document = ole2_document_with_a_stream_ending(b"MEMBER-END-MARK");
    let list_too_large = [("memory.container-reading", "1KiB")];
    let no_reading = [("memory.container-reading", "0B")];
    let nothing_produced = [("memory.produced-bytes", "0B")];

    let archive_cut = scanned_reading_within(&image, &archive, &list_too_large);
    assert!(
        regenerated_reading_named(&archive_cut)
            && archive_cut.verdict == Verdict::NotWhollyScanned
            && !detected_inside(&archive_cut),
        "{REQUIREMENT}: a ZIP whose list does not fit: {:?} {:?}",
        archive_cut.limits,
        archive_cut.reported
    );
    let marked_first_cut = scanned_reading_within(&image, &archive_marked_first, &list_too_large);
    let first_member_detected = marked_first_cut.reported.iter().any(|reported| {
        reported.name == IN_THE_START_OF_GENERATED_TEXT && reported.layer != LayerId(0)
    });
    assert!(
        regenerated_reading_named(&marked_first_cut)
            && first_member_detected
            && !detected_inside(&marked_first_cut),
        "{REQUIREMENT}: a ZIP whose list does not fit lists the members that fit and not its later ones: {:?} {:?}",
        marked_first_cut.limits,
        marked_first_cut.reported
    );
    let mut parts = vec![(TransferEncoding::Base64, generated_line(0).into_bytes())];
    parts.extend(vec![
        (
            TransferEncoding::Base64,
            b"nothing to see here".to_vec()
        );
        MAIL_PARTS - 2
    ]);
    parts.push((
        TransferEncoding::Base64,
        b"the last part MEMBER-END-MARK".to_vec(),
    ));
    let mail = multipart_mail("plan-of-parts", &parts);
    let pdf = pdf_of_streams(OBJECTS);
    what_a_pdf_keeps_is_held(&image, &pdf, REQUIREMENT);
    a_pdf_is_scanned_whole_without_room_to_keep_an_inflater(&image, REQUIREMENT);
    let mail_cut = scanned_reading_within(&image, &mail, &list_too_large);
    let first_part_detected = mail_cut.reported.iter().any(|reported| {
        reported.name == IN_THE_START_OF_GENERATED_TEXT && reported.layer != LayerId(0)
    });
    assert!(
        regenerated_reading_named(&mail_cut) && first_part_detected && detected_inside(&mail_cut),
        "{REQUIREMENT}: a multipart mail whose plan does not fit scans the parts that fit, and the others as extra content: {:?} {:?}",
        mail_cut.limits,
        mail_cut.reported
    );
    let document_without_reading = scanned_reading_within(&image, &document, &no_reading);
    assert!(
        regenerated_reading_named(&document_without_reading)
            && !detected_inside(&document_without_reading),
        "{REQUIREMENT}: an OLE2 document whose walk stops before its first stream scans no stream: {:?}",
        document_without_reading.limits
    );
    let page = page_of_data_files(DATA_FILES, b"the last file MEMBER-END-MARK");
    what_an_rtf_document_keeps_is_held(REQUIREMENT);
    what_a_web_page_keeps_is_held(&image, &page, REQUIREMENT);
    archives_nested_as_deep_as_the_defaults_scan_find_room(&image, REQUIREMENT);
    a_cabinets_catalogue_is_scanned_as_far_as_it_fits(&image, REQUIREMENT);
    an_archive_whose_decoder_finds_no_room_is_scanned_without_it(&image, REQUIREMENT);
    containers_in_little_room::what_volumes_documents_and_archives_keep_is_held(REQUIREMENT);
    icons_past_the_room_to_remember_them_are_not_compared(REQUIREMENT);
    for (setting, given) in [
        ("the default", &[][..]),
        ("memory.produced-bytes at 0B", &nothing_produced[..]),
    ] {
        for (container, file) in [
            ("page of data files", &page),
            ("ZIP", &archive),
            ("OLE2", &document),
            ("mail", &mail),
            ("PDF", &pdf),
        ] {
            let report = scanned_reading_within(&image, file, given);
            assert!(
                !regenerated_reading_named(&report) && detected_inside(&report),
                "{REQUIREMENT}: {setting}: every part of the {container} is scanned: {:?} {:?}",
                report.limits,
                report.reported
            );
        }
    }
}

const CABINET_FILES: usize = 5000;

fn a_cabinets_catalogue_is_scanned_as_far_as_it_fits(image: &Image, requirement: &str) {
    let mut listed = vec![b"nothing to see here".to_vec(); CABINET_FILES - 1];
    listed.push(b"the last file MEMBER-END-MARK".to_vec());
    let cabinet = cabinet_of(CabinetCompression::Mszip, &listed);
    listed[0] = b"the first file MEMBER-END-MARK".to_vec();
    listed[CABINET_FILES - 1] = b"nothing to see here".to_vec();
    let cabinet_marked_first = cabinet_of(CabinetCompression::Mszip, &listed);
    let part_of_the_catalogue = [("memory.container-reading", "176KiB")];
    let catalogue_cut = scanned_reading_within(image, &cabinet, &part_of_the_catalogue);
    let marked_first_cut =
        scanned_reading_within(image, &cabinet_marked_first, &part_of_the_catalogue);
    assert!(
        regenerated_reading_named(&catalogue_cut)
            && !detected_inside(&catalogue_cut)
            && regenerated_reading_named(&marked_first_cut)
            && detected_inside(&marked_first_cut),
        "{requirement}: a CAB whose catalogue does not fit scans the files that fit and not its later ones: {:?} {:?} {:?}",
        catalogue_cut.limits,
        catalogue_cut.reported,
        marked_first_cut.reported
    );
    let whole = scanned_reading_within(image, &cabinet, &[]);
    assert!(
        !regenerated_reading_named(&whole) && detected_inside(&whole),
        "{requirement}: every file of the CAB is scanned at the default: {:?} {:?}",
        whole.limits,
        whole.reported
    );
}

fn an_archive_whose_decoder_finds_no_room_is_scanned_without_it(image: &Image, requirement: &str) {
    let marked = b"in an archive MEMBER-END-MARK";
    let seven_zip = seven_zip_with_one_file(marked, 1);
    let packed_rar = |marked_entry: &[u8], stored: &[u8]| {
        rar_archive::rar_archive(
            rar_archive::Format::Rar5,
            &[
                rar_archive::Entry::file("packed", marked_entry)
                    .packed_as(rar5_compression::compressed(marked_entry)),
                rar_archive::Entry::file("stored", stored),
            ],
        )
    };
    let rar = packed_rar(marked, b"nothing to see here");
    let no_room_to_decode = [("memory.container-reading", "16KiB")];
    let small_cabinet = cabinet_of(CabinetCompression::Mszip, &[marked.to_vec()]);
    for (container, file) in [("7z", &seven_zip), ("RAR", &rar), ("CAB", &small_cabinet)] {
        let undecoded = scanned_reading_within(image, file, &no_room_to_decode);
        assert!(
            regenerated_reading_named(&undecoded) && !detected_inside(&undecoded),
            "{requirement}: a {container} whose decoder's state does not fit: {:?} {:?}",
            undecoded.limits,
            undecoded.reported
        );
    }
    let plain = b"nothing to see here";
    for (container, file) in [
        ("7z", seven_zip_with_one_file(plain, 1)),
        ("RAR", packed_rar(plain, plain)),
        (
            "CAB",
            cabinet_of(CabinetCompression::Mszip, &[plain.to_vec()]),
        ),
    ] {
        let undecoded = scanned_reading_within(image, &file, &no_room_to_decode);
        assert_eq!(
            undecoded.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}: a {container} whose decoder's state does not fit"
        );
    }
    let stored_after = scanned_reading_within(
        image,
        &packed_rar(b"nothing to see here", marked),
        &no_room_to_decode,
    );
    assert!(
        regenerated_reading_named(&stored_after) && detected_inside(&stored_after),
        "{requirement}: a stored file after one whose decoder does not fit is scanned: {:?} {:?}",
        stored_after.limits,
        stored_after.reported
    );
    for (container, file) in [("7z", &seven_zip), ("RAR", &rar)] {
        let whole = scanned_reading_within(image, file, &[]);
        assert!(
            !regenerated_reading_named(&whole) && detected_inside(&whole),
            "{requirement}: every file of the {container} is scanned at the default: {:?} {:?}",
            whole.limits,
            whole.reported
        );
    }
}

const ARCHIVES_NESTED_TO_THE_DEFAULT_DEPTH: usize = 16;

fn bytes_that_do_not_compress(length: usize) -> Vec<u8> {
    let mut state = 7u64;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[3]
        })
        .collect()
}

fn archives_nested_as_deep_as_the_defaults_scan_find_room(image: &Image, requirement: &str) {
    let mut innermost = bytes_that_do_not_compress(1_200_000);
    innermost.extend_from_slice(b"MEMBER-END-MARK");
    let nested = (0..ARCHIVES_NESTED_TO_THE_DEFAULT_DEPTH).fold(innermost, |inner, _| {
        seven_zip_with_one_x86_filtered_file(&inner)
    });
    let report = scanned_reading_within(image, &nested, &[]);
    assert!(
        !regenerated_reading_named(&report) && detected_inside(&report),
        "{requirement}: 7z archives nested as deep as the defaults scan: {:?} {:?}",
        report.limits,
        report.reported
    );
}

const COUNTED_TWICE: &str = "Test.CountedTwice";
const FOUND_BY_A_TRIGGER: &str = "Test.FoundByATrigger";
const PLAIN_BODY: &str = "Test.PlainBody";

fn image_whose_kinds_need_every_count() -> Vec<u8> {
    let triggered = vec![
        content(MARK),
        regular_expression(
            Placement::Anywhere,
            ExpressionForm::Backtracking(ExpressionTree::Concat(vec![
                byte(b'T'),
                byte(b'R'),
                byte(b'I'),
                byte(b'G'),
            ])),
        ),
    ];
    let counted_by_a_macro = vec![
        content(b"BEFORE-A-MACRO"),
        Subsignature::Macro(MacroSubsignature {
            group: MacroGroup::numbered(0).unwrap(),
            minimum: 0,
            maximum: 8,
        }),
    ];
    logical_image_and_bodies(
        &[
            (
                COUNTED_TWICE,
                found_exactly(0, 2),
                vec![content(b"COUNTED")],
            ),
            (
                FOUND_BY_A_TRIGGER,
                Expression::All(Box::new(leaf(0)), Box::new(leaf(1))),
                triggered,
            ),
            (
                "Test.CountedByAMacro",
                Expression::All(Box::new(leaf(0)), Box::new(leaf(1))),
                counted_by_a_macro,
            ),
        ],
        &[(PLAIN_BODY, b"PLAINBODY")],
    )
}

fn declared_counts_bytes(counts: MatchingCounts) -> Vec<u8> {
    counted_fields(counts)
        .iter()
        .flat_map(|count| count.to_le_bytes())
        .collect()
}

const fn counted_fields(counts: MatchingCounts) -> [u64; 17] {
    [
        counts.pattern_signatures,
        counts.programs_at_one_position,
        counts.positional_programs,
        counts.subsignatures,
        counts.logical_signatures,
        counts.counted_subsignatures,
        counts.counted_matches_at_most,
        counts.program_trigger_subsignatures,
        counts.armed_programs,
        counts.armed_at_one_position,
        counts.macro_subsignatures,
        counts.parts_before_macros,
        counts.macro_matches_at_one_start,
        counts.macro_match_reach,
        counts.window_overlap,
        counts.part_ends_in_reach,
        counts.program_trigger_place_bytes,
    ]
}

fn with_every_kind_declaring(compiled: &[u8], forged: MatchingCounts) -> Vec<u8> {
    with_every_kind_declaring_instead_of(compiled, ObjectKind::BinaryData, forged)
}

fn with_every_kind_declaring_instead_of(
    compiled: &[u8],
    declared_by: ObjectKind,
    forged: MatchingCounts,
) -> Vec<u8> {
    let image = Image::open(compiled).unwrap();
    let kinds = image.object_kinds().unwrap().unwrap();
    let declared = kinds
        .describe(declared_by)
        .unwrap()
        .unwrap()
        .matching_counts();
    let section = image
        .sections()
        .iter()
        .find(|extent| extent.kind == SectionKind::ObjectKinds)
        .unwrap()
        .range
        .clone();
    let wanted = declared_counts_bytes(declared);
    let replacement = declared_counts_bytes(forged);
    let mut bytes = compiled.to_vec();
    let mut forged_kinds = 0;
    let mut at = section.start;
    while at + wanted.len() <= section.end {
        if bytes[at..at + wanted.len()] == wanted[..] {
            bytes[at..at + wanted.len()].copy_from_slice(&replacement);
            forged_kinds += 1;
            at += wanted.len();
        } else {
            at += 1;
        }
    }
    let described = kinds.described().count();
    assert_eq!(forged_kinds, described, "every described kind is forged");
    bytes
}

#[test]
fn memory_matching_state_is_never_passed_by_an_image_understating_what_its_kinds_need() {
    const REQUIREMENT: &str =
        "memory.matching-state Is Never Passed By An Image Understating What Its Kinds Need";
    let compiled = image_whose_kinds_need_every_count();
    let object = [MARK, b" COUNTED COUNTED TRIG PLAINBODY ".as_slice()].concat();
    let found_in_the_compiled = vec![
        COUNTED_TWICE.to_owned(),
        FOUND_BY_A_TRIGGER.to_owned(),
        PLAIN_BODY.to_owned(),
    ];
    let (found, limits, completion) = found_and_limits(&compiled, &object, &[]);
    assert_eq!(
        (found, limits),
        (found_in_the_compiled, Vec::new()),
        "{REQUIREMENT}: the image as compiled detects its signatures"
    );
    assert!(
        matches!(completion, Completion::Complete),
        "{REQUIREMENT}: the image as compiled scans complete: {completion:?}"
    );

    let declared = {
        let image = Image::open(&compiled).unwrap();
        image
            .object_kinds()
            .unwrap()
            .unwrap()
            .describe(ObjectKind::BinaryData)
            .unwrap()
            .unwrap()
            .matching_counts()
    };
    let truly_needed = largest_matching_state_bytes(&Image::open(&compiled).unwrap()).unwrap();
    let mut understated_counts = 0;
    for (field, count) in counted_fields(declared).into_iter().enumerate() {
        let Some(understated) = count.checked_sub(1) else {
            continue;
        };
        understated_counts += 1;
        let mut fields = counted_fields(declared);
        fields[field] = understated;
        let forged = with_every_kind_declaring(&compiled, counts_of_fields(fields));
        let opened = Image::open(&forged).unwrap();
        assert!(
            largest_matching_state_bytes(&opened).unwrap() <= truly_needed,
            "{REQUIREMENT}: count {field} understated declares no more than the truth"
        );
        let report = scan(&opened, &Held(&object), &settings(&[]), &mut Unobserved);
        assert!(
            report.reported.is_empty(),
            "{REQUIREMENT}: count {field} understated detects nothing: {:?}",
            report.reported
        );
        assert!(
            matches!(
                report.completion,
                Completion::Incomplete(ScanFailure::Patterns(PatternScanError::Kinds(
                    KindsMalformed::MatchingCountsUnderstated
                )))
            ),
            "{REQUIREMENT}: count {field} understated fails as a malformed image: {:?}",
            report.completion
        );
    }
    assert!(
        understated_counts >= 6,
        "{REQUIREMENT}: the image needs most counts, so most can be understated: {declared:?}"
    );
    let zeroed = with_every_kind_declaring(&compiled, MatchingCounts::default());
    let opened = Image::open(&zeroed).unwrap();
    assert!(
        largest_matching_state_bytes(&opened).unwrap() < truly_needed,
        "{REQUIREMENT}: every count understated declares less than the truth"
    );
    let report = scan(&opened, &Held(&object), &settings(&[]), &mut Unobserved);
    assert!(
        report.reported.is_empty()
            && matches!(
                report.completion,
                Completion::Incomplete(ScanFailure::Patterns(PatternScanError::Kinds(
                    KindsMalformed::MatchingCountsUnderstated
                )))
            ),
        "{REQUIREMENT}: every count understated fails as a malformed image: {report:?}"
    );
    a_group_understating_what_it_holds_fails_once_a_position_passes_it(REQUIREMENT);
    type_recognition_of_an_undescribed_kind_is_checked_against_the_described_kinds(REQUIREMENT);
}

const fn counts_of_fields(fields: [u64; 17]) -> MatchingCounts {
    MatchingCounts {
        pattern_signatures: fields[0],
        programs_at_one_position: fields[1],
        positional_programs: fields[2],
        subsignatures: fields[3],
        logical_signatures: fields[4],
        counted_subsignatures: fields[5],
        counted_matches_at_most: fields[6],
        program_trigger_subsignatures: fields[7],
        armed_programs: fields[8],
        armed_at_one_position: fields[9],
        macro_subsignatures: fields[10],
        parts_before_macros: fields[11],
        macro_matches_at_one_start: fields[12],
        macro_match_reach: fields[13],
        window_overlap: fields[14],
        part_ends_in_reach: fields[15],
        program_trigger_place_bytes: fields[16],
    }
}

const SIGNATURES_PAST_ONE_PASS: u32 = 40_000;
const SHARED_LONG_ANCHOR: &[u8] = b"HITS";
const ARMED_ANCHOR: &[u8] = b"BB";
const PROGRAMS_AT_ONE_POSITION_IN_THE_HEADER: usize = 52;
const ARMED_PROGRAMS_IN_THE_HEADER: usize = 56;
const ARMED_AT_ONE_POSITION_IN_THE_HEADER: usize = 60;
const PART_ENDS_IN_REACH_IN_THE_HEADER: usize = 64;
const PROGRAMS_AT_ONE_POSITION_FIELD: usize = 1;
const ARMED_PROGRAMS_FIELD: usize = 8;
const ARMED_AT_ONE_POSITION_FIELD: usize = 9;
const PART_ENDS_IN_REACH_FIELD: usize = 15;

fn first_anchor_of(index: u32) -> [u8; 4] {
    (index | 0x8000_0000).to_be_bytes()
}

fn exact_bytes(bytes: &[u8]) -> impl Iterator<Item = PatternElement> + '_ {
    bytes
        .iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
}

fn image_whose_positions_pass_one_pass(armed: bool) -> Vec<u8> {
    let mut builder = logical_builder(&[], &[]);
    for index in 0..SIGNATURES_PAST_ONE_PASS {
        let pattern = if armed {
            Pattern {
                before: None,
                elements: exact_bytes(&first_anchor_of(index))
                    .chain([PatternElement::PartBreak {
                        minimum: 0,
                        maximum: Some(8 * SIGNATURES_PAST_ONE_PASS),
                    }])
                    .chain(exact_bytes(ARMED_ANCHOR))
                    .collect(),
                after: None,
            }
        } else {
            exact(SHARED_LONG_ANCHOR)
        };
        let name = format!("Test.PastOnePass.{index}");
        builder
            .add_pattern_signature(&PatternSignature {
                group: RAW,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &pattern,
                outcome: PatternOutcome::Detection {
                    name: &name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn with_the_group_declaring(compiled: &[u8], in_the_header: usize, field: usize) -> Vec<u8> {
    let image = Image::open(compiled).unwrap();
    let declared = image
        .object_kinds()
        .unwrap()
        .unwrap()
        .describe(ObjectKind::BinaryData)
        .unwrap()
        .unwrap()
        .matching_counts();
    let at = image
        .sections()
        .iter()
        .find(|extent| extent.kind == SectionKind::PatternGroup && extent.qualifier == RAW.0)
        .unwrap()
        .range
        .start
        + in_the_header;
    let held = u64::from(u32::from_le_bytes(compiled[at..at + 4].try_into().unwrap()));
    let mut fields = counted_fields(declared);
    fields[field] -= held;
    let mut forged = with_every_kind_declaring(compiled, counts_of_fields(fields));
    forged[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
    forged
}

fn a_group_understating_what_it_holds_fails_once_a_position_passes_it(requirement: &str) {
    let unbounded_state = [
        ("memory.matching-state", "unbounded".to_owned()),
        ("memory.results", "unbounded".to_owned()),
    ];
    let shared = image_whose_positions_pass_one_pass(false);
    let armed = image_whose_positions_pass_one_pass(true);
    let shared_object = marked(&[b"..", SHARED_LONG_ANCHOR, b".."]);
    let anchors: Vec<u8> = (0..SIGNATURES_PAST_ONE_PASS)
        .flat_map(first_anchor_of)
        .collect();
    let armed_object = marked(&[&anchors, ARMED_ANCHOR]);
    for (name, compiled, object) in [
        ("signatures sharing a long anchor", &shared, &shared_object),
        ("parts armed on one short anchor", &armed, &armed_object),
    ] {
        let (found, limits, completion) = found_and_limits(compiled, object, &unbounded_state);
        assert!(
            found.len() == usize::try_from(SIGNATURES_PAST_ONE_PASS).unwrap()
                && limits.is_empty()
                && matches!(completion, Completion::Complete),
            "{requirement}: {name} as compiled detect every signature: {} found, {limits:?}, {completion:?}",
            found.len()
        );
    }
    for (name, compiled, object, in_the_header, field) in [
        (
            "the most programs at one position",
            &shared,
            &shared_object,
            PROGRAMS_AT_ONE_POSITION_IN_THE_HEADER,
            PROGRAMS_AT_ONE_POSITION_FIELD,
        ),
        (
            "the parts armed by their predecessor",
            &armed,
            &armed_object,
            ARMED_PROGRAMS_IN_THE_HEADER,
            ARMED_PROGRAMS_FIELD,
        ),
        (
            "the most armed parts at one position",
            &armed,
            &armed_object,
            ARMED_AT_ONE_POSITION_IN_THE_HEADER,
            ARMED_AT_ONE_POSITION_FIELD,
        ),
        (
            "the part ends a later part can reach",
            &armed,
            &armed_object,
            PART_ENDS_IN_REACH_IN_THE_HEADER,
            PART_ENDS_IN_REACH_FIELD,
        ),
    ] {
        let forged = with_the_group_declaring(compiled, in_the_header, field);
        let (found, _, completion) = found_and_limits(&forged, object, &unbounded_state);
        assert!(
            found.is_empty()
                && matches!(
                    completion,
                    Completion::Incomplete(ScanFailure::Patterns(PatternScanError::Group(
                        GroupMalformed::HeldPastItsHeader
                    )))
                ),
            "{requirement}: a group declaring none of {name} fails as a malformed image once a position passes it: {} found, {completion:?}",
            found.len()
        );
    }
}

const RECOGNISED_ONLY_BY_ITS_MARK: &[u8] = b"RECOGNISEDBYITSMARK";

fn image_recognising_types(describing_a_kind: bool) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 32,
        recognition_group: Some(TYPE_RECOGNITION),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 1,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    if describing_a_kind {
        describe(&mut builder, ObjectKind::Html, Vec::new());
    }
    builder
        .add_pattern_signature(&PatternSignature {
            group: TYPE_RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(RECOGNISED_ONLY_BY_ITS_MARK),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Html,
                required: None,
            }),
        })
        .unwrap();
    builder.finish().unwrap()
}

fn type_recognition_of_an_undescribed_kind_is_checked_against_the_described_kinds(
    requirement: &str,
) {
    let object = b"\x00\x01 bytes of a kind the image does not describe";
    let compiled = image_recognising_types(true);
    let report = scan(
        &Image::open(&compiled).unwrap(),
        &Held(object),
        &settings(&[]),
        &mut Unobserved,
    );
    assert!(
        matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::KindNotDescribed(_))
        ),
        "{requirement}: an image whose described kinds hold its type recognition passes it and fails only on the undescribed kind: {:?}",
        report.completion
    );
    let forged = with_every_kind_declaring_instead_of(
        &compiled,
        ObjectKind::Html,
        MatchingCounts::default(),
    );
    let describing_none = image_recognising_types(false);
    for (name, image) in [
        ("whose described kinds declare no type recognition", &forged),
        ("describing no kind", &describing_none),
    ] {
        let report = scan(
            &Image::open(image).unwrap(),
            &Held(object),
            &settings(&[]),
            &mut Unobserved,
        );
        assert!(
            report.reported.is_empty()
                && matches!(
                    report.completion,
                    Completion::Incomplete(ScanFailure::Typing(TypingError::Patterns(
                        PatternScanError::Kinds(KindsMalformed::MatchingCountsUnderstated)
                    )))
                ),
            "{requirement}: an image {name} fails as a malformed image before type recognition matches an undescribed kind: {report:?}"
        );
    }
}

fn pdf_of_streams(objects: usize) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    for number in 1..=objects {
        let body = match number {
            1 => generated_line(0),
            last if last == objects => "the last object MEMBER-END-MARK".to_owned(),
            _ => "nothing to see here".to_owned(),
        };
        pdf.extend_from_slice(
            format!(
                "{number} 0 obj<</Length {}>>stream\n{body}\nendstream endobj\n",
                body.len()
            )
            .as_bytes(),
        );
    }
    pdf.extend_from_slice(b"trailer<</Root 1 0 R>>\n%%EOF\n");
    pdf
}
