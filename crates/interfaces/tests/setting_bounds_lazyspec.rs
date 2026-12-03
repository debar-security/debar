#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::alloc::System;
use std::io::Write as _;
use std::path::PathBuf;

use cap::Cap;

use debar_formats::{
    Fact, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, PartSource, Stage,
};
use debar_image::{
    ByteSet, Category, Digest, EngineFeature, HashPurpose, HashSignature, HashedSize, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TextNormalisation, TypingRules,
};
use debar_interfaces::{EffectiveSettings, GivenSettings};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::filesystem::write_file_atomically;
use debar_platform::input::{InputError, ScannedFile};
use debar_scan::{
    Completion, FormatModules, Limit, ObjectBytes, ScanFailure, ScanReport, ScanSettings,
    Unobserved, Verdict, scan, scan_with_modules,
};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::{Compression, Crc};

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
const PDF_MAGIC: &[u8] = b"%PDF-";
const IN_AN_OBJECT_STREAM: &str = "Test.InAnObjectStream";
const OBJECT_STREAM_BYTES: usize = 1024 * 1024;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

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
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
    });
    builder.add_type_magic(MagicTable::Files, 0, magic, kind);
    builder
}

fn page_image() -> Vec<u8> {
    let mut builder = builder_typing(b"<html>", ObjectKind::Html);
    describe(&mut builder, ObjectKind::Html, vec![RAW]);
    add_body(&mut builder, RAW, WITHOUT_COMMENTS, b"alpha <b>beta");
    add_body(&mut builder, RAW, WITHOUT_TAGS, b"alpha beta");
    builder.finish().unwrap()
}

fn text_image() -> Vec<u8> {
    let mut builder = builder_typing(b"Text", ObjectKind::Text);
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: 131_072,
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

fn settings(given: &[(&str, String)]) -> ScanSettings<'static> {
    let mut command_line = vec![("matching.every-match".to_owned(), "true".to_owned())];
    command_line.extend(
        given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone())),
    );
    EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    })
    .unwrap()
    .scan_settings()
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
        .map(|reported| reported.name)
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

#[test]
fn limits_normalised_page_size_bounds_the_web_pages_that_are_normalised() {
    const REQUIREMENT: &str =
        "limits.normalised-page-size Bounds The Web Pages That Are Normalised";
    let image = page_image();
    let setting = "limits.normalised-page-size";
    for (value, expected) in [
        (bytes(PAGE.len()), vec![WITHOUT_COMMENTS, WITHOUT_TAGS]),
        (bytes(PAGE.len() - 1), vec![]),
        ("unbounded".to_owned(), vec![WITHOUT_COMMENTS, WITHOUT_TAGS]),
    ] {
        assert_eq!(
            detections(&image, PAGE, &[(setting, value.clone())]),
            expected,
            "{REQUIREMENT}: {value}"
        );
    }
    assert_eq!(
        detections(
            &image,
            PAGE,
            &[
                (setting, bytes(PAGE.len())),
                ("limits.page-without-tags-size", bytes(PAGE.len() - 1)),
            ]
        ),
        vec![WITHOUT_COMMENTS],
        "{REQUIREMENT}: a page of exactly it, past limits.page-without-tags-size"
    );
}

#[test]
fn limits_page_without_tags_size_bounds_the_web_pages_matched_through_their_page_without_tags() {
    const REQUIREMENT: &str = "limits.page-without-tags-size Bounds The Web Pages Matched Through Their Page Without Tags";
    let image = page_image();
    let setting = "limits.page-without-tags-size";
    for (value, expected) in [
        (bytes(PAGE.len()), vec![WITHOUT_COMMENTS, WITHOUT_TAGS]),
        (bytes(PAGE.len() - 1), vec![WITHOUT_COMMENTS]),
    ] {
        assert_eq!(
            detections(&image, PAGE, &[(setting, value.clone())]),
            expected,
            "{REQUIREMENT}: {value}"
        );
    }
    for value in [bytes(PAGE.len()), bytes(PAGE.len() - 1)] {
        assert_eq!(
            detections(
                &image,
                PAGE,
                &[
                    (setting, value.clone()),
                    ("limits.normalised-page-size", bytes(PAGE.len() - 1)),
                ]
            ),
            Vec::<&str>::new(),
            "{REQUIREMENT}: {value}, past limits.normalised-page-size"
        );
    }
}

#[test]
fn limits_normalised_text_size_bounds_the_text_matched_through_its_normalised_text() {
    const REQUIREMENT: &str =
        "limits.normalised-text-size Bounds The Text Matched Through Its Normalised Text";
    let image = text_image();
    let setting = "limits.normalised-text-size";
    for (value, expected) in [
        (bytes(TEXT.len()), vec![IN_NORMALISED_TEXT, IN_OWN_BYTES]),
        (bytes(TEXT.len() - 1), vec![IN_OWN_BYTES]),
    ] {
        assert_eq!(
            detections(&image, TEXT, &[(setting, value.clone())]),
            expected,
            "{REQUIREMENT}: {value}"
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
fn limits_module_outputs_bounds_the_views_entries_and_facts_format_modules_hand_one_scan() {
    const REQUIREMENT: &str =
        "limits.module-outputs Bounds The Views, Entries And Facts Format Modules Hand One Scan";
    let image = outputs_image();
    let image = Image::open(&image).unwrap();
    let object = b"TOYC and some bytes";
    let modules: [&dyn FormatModule; 1] = [&FACTS_BEYOND_ONE_PER_BYTE];
    let scanned = |most: u64| {
        scan_with_modules(
            &image,
            &Held(object),
            &settings(&[("limits.module-outputs", most.to_string())]),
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
}

fn compressed_image() -> Vec<u8> {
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
    builder.finish().unwrap()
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
}

fn scanned_from_the_file(
    image: &Image<'_>,
    test: &str,
    contents: &[u8],
    produced_bytes: Option<&str>,
) -> ScannedFromTheFile {
    scanned_with_the_memory_setting(
        image,
        test,
        contents,
        "memory.produced-bytes",
        produced_bytes,
    )
}

fn scanned_with_the_memory_setting(
    image: &Image<'_>,
    test: &str,
    contents: &[u8],
    setting: &str,
    value: Option<&str>,
) -> ScannedFromTheFile {
    let path = file_holding(test, contents);
    let given: Vec<(&str, String)> = value
        .map(|value| (setting, value.to_owned()))
        .into_iter()
        .collect();
    let settings = settings(&given);
    let file = ScannedFile::open(&path, settings.read_allowance()).unwrap();
    let report = scan(image, &file, &settings, &mut Unobserved);
    let verdict = report.verdict;
    let limits_reached = report.limits.len();
    ScannedFromTheFile {
        verdict,
        limits_reached,
        detections: complete(report),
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
        let produced_again = scanned_from_the_file(&image, test, &file, Some("0B"));
        assert_eq!(held.detections, [IN_A_MEMBER], "{REQUIREMENT}: {test}");
        assert_eq!(
            produced_again.detections, held.detections,
            "{REQUIREMENT}: {test}"
        );
        assert_eq!(
            produced_again.verdict, held.verdict,
            "{REQUIREMENT}: {test}"
        );
        assert!(
            produced_again.bytes_read > held.bytes_read,
            "{REQUIREMENT}: {test} read {} bytes of the file at 0B and {} at the default",
            produced_again.bytes_read,
            held.bytes_read
        );
    }
}

fn pdf_image() -> Vec<u8> {
    let mut builder = builder_typing(PDF_MAGIC, ObjectKind::Pdf);
    describe(&mut builder, ObjectKind::Pdf, vec![RAW]);
    for kind in [ObjectKind::Text, ObjectKind::BinaryData] {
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
        b"SCRIPT-IN-AN-OBJECT-STREAM",
    );
    builder.finish().unwrap()
}

#[derive(Clone, Copy)]
enum Padding {
    Spaces,
    Incompressible,
}

fn padded(decoded: &mut Vec<u8>, padding: Padding) {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    while decoded.len() < OBJECT_STREAM_BYTES {
        decoded.push(match padding {
            Padding::Spaces => b' ',
            Padding::Incompressible => {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                b'a' + u8::try_from(state % 26).unwrap()
            }
        });
    }
}

fn pdf_with_object_streams(streams: usize, padding: Padding) -> Vec<u8> {
    let mut document = b"%PDF-1.5\n".to_vec();
    for stream in 1..=streams {
        let header = format!("{} 0 ", 1000 + stream);
        let mut decoded = header.clone().into_bytes();
        decoded
            .extend_from_slice(b"<< /S /JavaScript /JS (var x = 'SCRIPT-IN-AN-OBJECT-STREAM';) >>");
        padded(&mut decoded, padding);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let data = encoder.finish().unwrap();
        document.extend_from_slice(
            format!(
                "{stream} 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
                header.len(),
                data.len()
            )
            .as_bytes(),
        );
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

fn peak_heap_growth_scanning(image: &Image<'_>, test: &str, contents: &[u8], held: &str) -> u64 {
    let before = ALLOCATOR.max_allocated();
    let scanned = scanned_with_the_memory_setting(
        image,
        test,
        contents,
        "memory.pdf-object-stream-bytes",
        Some(held),
    );
    assert_eq!(scanned.detections, [IN_AN_OBJECT_STREAM], "{test}");
    u64::try_from(ALLOCATOR.max_allocated().saturating_sub(before)).unwrap()
}

#[test]
fn memory_pdf_object_stream_bytes_bounds_the_memory_a_pdf_holds_for_its_object_streams() {
    const REQUIREMENT: &str =
        "memory.pdf-object-stream-bytes Bounds The Memory A PDF Holds For Its Object Streams";
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let few = pdf_with_object_streams(4, Padding::Incompressible);
    let many = pdf_with_object_streams(40, Padding::Spaces);

    let held = scanned_with_the_memory_setting(
        &image,
        "object-streams-held",
        &few,
        "memory.pdf-object-stream-bytes",
        None,
    );
    let decoded_again = scanned_with_the_memory_setting(
        &image,
        "object-streams-decoded-again",
        &few,
        "memory.pdf-object-stream-bytes",
        Some("0B"),
    );
    assert_eq!(held.detections, [IN_AN_OBJECT_STREAM], "{REQUIREMENT}");
    assert_eq!(decoded_again.detections, held.detections, "{REQUIREMENT}");
    assert_eq!(decoded_again.verdict, held.verdict, "{REQUIREMENT}");
    assert_eq!(decoded_again.limits_reached, 0, "{REQUIREMENT}");
    assert!(
        decoded_again.bytes_read_again > held.bytes_read_again,
        "{REQUIREMENT}: read {} bytes of the file again at 0B and {} at the default",
        decoded_again.bytes_read_again,
        held.bytes_read_again
    );

    let after_few = peak_heap_growth_scanning(&image, "object-streams-few", &few, "2MiB");
    let after_many = peak_heap_growth_scanning(&image, "object-streams-many", &many, "2MiB");
    assert!(
        after_many < u64::try_from(4 * OBJECT_STREAM_BYTES).unwrap(),
        "{REQUIREMENT}: the peak heap grew by {after_many} bytes more scanning 40 object streams of {OBJECT_STREAM_BYTES} bytes than the {after_few} scanning 4 grew it by"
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
        describe(&mut builder, ObjectKind::WindowsExecutable, vec![RAW]);
        describe(&mut builder, ObjectKind::Gzip, vec![RAW]);
        builder.set_engine_features(&[EngineFeature::ExecutableSectionHashes]);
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

#[test]
fn limits_section_hash_bytes_per_object_byte_bounds_the_bytes_hashed_for_one_windows_programs_sections()
 {
    const REQUIREMENT: &str = "limits.section-hash-bytes-per-object-byte Bounds The Bytes Hashed For One Windows Program's Sections";
    let program = OVERLAPPING.program();
    let image = OVERLAPPING.image(&program, OVERLAPPING.sections);
    let image = Image::open(&image).unwrap();
    let every_section = usize::try_from(OVERLAPPING.sections).unwrap();
    let scanned = |per_object_byte: &str| {
        scan(
            &image,
            &Held(&program),
            &settings(&[(
                "limits.section-hash-bytes-per-object-byte",
                per_object_byte.to_owned(),
            )]),
            &mut Unobserved,
        )
    };

    for (per_object_byte, most_hashed) in [("1", 1usize), ("4", 4)] {
        let report = scanned(per_object_byte);
        assert!(
            matches!(report.completion, Completion::LimitReached)
                && report
                    .limits
                    .iter()
                    .any(|reached| reached.limit == Limit::SectionHashBytesPerObjectByte),
            "{REQUIREMENT}: {:?} {:?}",
            report.completion,
            report.limits
        );
        let found: Vec<String> = report
            .reported
            .into_iter()
            .map(|found| found.name)
            .collect();
        let hashed: usize = (1..=OVERLAPPING.sections)
            .filter(|index| found.contains(&section_name(*index)))
            .map(|index| usize::try_from(OVERLAPPING.section_length(index)).unwrap())
            .sum();
        assert!(
            !found.is_empty()
                && found.len() < every_section
                && hashed <= most_hashed * usize::try_from(OVERLAPPING.length).unwrap(),
            "{REQUIREMENT}: {found:?}"
        );
    }

    assert_eq!(
        complete(scanned("unbounded")).len(),
        every_section,
        "{REQUIREMENT}"
    );

    a_section_over_one_gibibyte_is_still_skipped_and_named(&image, REQUIREMENT);

    let path = file_holding("section-hash-bytes-per-object-byte", &program);
    let low_allowance = settings(&[
        (
            "limits.section-hash-bytes-per-object-byte",
            "unbounded".to_owned(),
        ),
        (
            "limits.scan-size",
            bytes(usize::try_from(OVERLAPPING.length).unwrap()),
        ),
        ("limits.reads-per-scanned-byte", "4".to_owned()),
    ]);
    let file = ScannedFile::open(&path, low_allowance.read_allowance()).unwrap();
    let report = scan(&image, &file, &low_allowance, &mut Unobserved);
    assert_eq!(complete(report).len(), every_section, "{REQUIREMENT}");

    let spread = SPREAD.program();
    let compressed = gzip_file(&spread);
    let gzip = file_holding("section-hashes-in-one-pass", &compressed);
    let produced_again = settings(&[
        ("memory.produced-bytes", "0B".to_owned()),
        (
            "limits.section-hash-bytes-per-object-byte",
            "unbounded".to_owned(),
        ),
    ]);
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
            (
                "limits.section-hash-bytes-per-object-byte",
                "unbounded".to_owned(),
            ),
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
fn section_hashing_of_a_program_produced_again_from_a_gzip_member_spends_no_scan_time() {
    let program = OVERLAPPING.program();
    let image = OVERLAPPING.image(&program, OVERLAPPING.sections);
    let image = Image::open(&image).unwrap();
    let gzip = gzip_file(&program);
    let settings = settings(&[
        ("memory.produced-bytes", "0B".to_owned()),
        ("limits.scan-time", "1ms".to_owned()),
        (
            "limits.section-hash-bytes-per-object-byte",
            "unbounded".to_owned(),
        ),
    ]);

    let report = scan(&image, &Held(&gzip), &settings, &mut Unobserved);

    assert_eq!(
        complete(report).len(),
        usize::try_from(OVERLAPPING.sections).unwrap()
    );
}
