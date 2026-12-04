#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;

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
    a_pdf_whose_streams_are_read_again_keeps_its_allowance(REQUIREMENT);
}

fn a_pdf_whose_streams_are_read_again_keeps_its_allowance(requirement: &str) {
    let image = pdf_image();
    let image = Image::open(&image).unwrap();
    let document = pdf_with_scripts_in_one_object_stream(8, 0);
    let test = "reads-per-scanned-byte-pdf-streams-read-again";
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
    let file_length = u64::try_from(document.len()).unwrap();
    assert!(
        read_again.bytes_read_again > held.bytes_read_again + file_length,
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
    work_spent: u64,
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
    ScannedFromTheFile {
        work_spent,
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

const PDF_MAGIC: &[u8] = b"%PDF-";
const IN_AN_OBJECT_STREAM: &str = "Test.InAnObjectStream";
const SCRIPT_IN_AN_OBJECT_STREAM: &[u8] = b"SCRIPT-IN-AN-OBJECT-STREAM";
const SCRIPT_BYTES: usize = 64 * 1024;
const MOST_SCRIPTS: usize = 32;
const LENGTH_OBJECT: u32 = 999;
const WIDE_DICTIONARIES: usize = 12;
const WIDE_DICTIONARY_BYTES: usize = 400 * 1024;
const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;

fn work_to_decode(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap() / BYTES_DECODED_FOR_A_WORK_UNIT
}

fn pdf_image() -> Vec<u8> {
    let mut builder = builder_typing(PDF_MAGIC, ObjectKind::Pdf);
    builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
    describe(&mut builder, ObjectKind::Pdf, vec![RAW]);
    for kind in [ObjectKind::Gzip, ObjectKind::Text, ObjectKind::BinaryData] {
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

fn pdf_with_a_script_after_wide_dictionaries() -> (Vec<u8>, usize) {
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
    (document, data.len())
}

fn pdf_with_scripts_in_one_object_stream(scripts: usize, indirect_lengths: usize) -> Vec<u8> {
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
    document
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
        let one_decoding = work_to_decode(scripts * SCRIPT_BYTES);
        let charged_beyond_holding = objects_only.work_spent - whole.work_spent;
        assert!(
            charged_beyond_holding >= one_decoding,
            "{REQUIREMENT}: {test} charged {charged_beyond_holding} more work units holding each object than holding the stream, for {one_decoding} a decoding"
        );
        let stream_and_lengths = u64::try_from(document.len()).unwrap();
        assert!(
            objects_only.bytes_read_again > whole.bytes_read_again
                && objects_only.bytes_read_again <= 5 * stream_and_lengths,
            "{REQUIREMENT}: {test} read {} bytes of a {stream_and_lengths}-byte file again holding each object, and {} holding the whole stream",
            objects_only.bytes_read_again,
            whole.bytes_read_again
        );
    }

    let (document, stream_length) = pdf_with_a_script_after_wide_dictionaries();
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
    let one_decoding = work_to_decode((WIDE_DICTIONARIES + 1) * WIDE_DICTIONARY_BYTES);
    let charged_beyond_holding = objects_only.work_spent - whole.work_spent;
    assert!(
        charged_beyond_holding > 2 * one_decoding + one_decoding / 2,
        "{REQUIREMENT}: {test} charged {charged_beyond_holding} more work units holding each object than holding the stream, for {one_decoding} a decoding"
    );
    assert!(
        objects_only.bytes_read_again > u64::try_from(stream_length).unwrap(),
        "{REQUIREMENT}: {test} read {} bytes of its {stream_length}-byte stream again",
        objects_only.bytes_read_again
    );

    a_pdf_in_a_member_produced_again_stops_on_scan_time_named(&image, REQUIREMENT);
    a_pdf_in_a_member_produced_again_sees_alike_or_stops_on_the_read_allowance_named(
        &image,
        REQUIREMENT,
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

const WIDE: Layout = Layout {
    length: 0x40_0000,
    sections: 64,
    spacing: 0x200,
};
const WORK_UNITS_A_MILLISECOND: u64 = 31_590;
const PARTS_OF_A_UNIT: u64 = 1024;
const THREE_DIGESTS_PARTS_A_BYTE: u64 = 3 * 4;
const ONE_READ_PARTS_A_BYTE: u64 = 1;

fn scan_time_reached_after_matching(program: &[u8]) -> String {
    let unlisted = WIDE.image(program, 0);
    let unlisted = Image::open(&unlisted).unwrap();
    let report = scan(
        &unlisted,
        &Held(program),
        &settings(&[("limits.scan-time", "unbounded".to_owned())]),
        &mut Unobserved,
    );
    format!("{}ms", report.work_spent / WORK_UNITS_A_MILLISECOND + 1)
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
                    ("limits.scan-time", scan_time.to_owned()),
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
                "{requirement}: {scan_time} {found:?}"
            );
        }
    }
}

type SectionsHashed = (Vec<String>, Vec<Limit>, u64);

fn spends_at_most_the_limit_and_its_room(
    scanned: &dyn Fn(&str) -> SectionsHashed,
    scan_time: &str,
    length: u64,
    requirement: &str,
) {
    let allowed: u64 =
        scan_time.trim_end_matches("ms").parse::<u64>().unwrap() * WORK_UNITS_A_MILLISECOND;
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
                ("limits.scan-time", scan_time.clone()),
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
            .map(|found| found.name)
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
fn section_hashing_of_a_program_produced_again_from_a_gzip_member_counts_its_decode() {
    let program = SPREAD.program();
    let gzip = gzip_file(&program);
    let settings = settings(&[("memory.produced-bytes", "0B".to_owned())]);
    let work_with = |scanned: &[u8], listed: u32| {
        let image = SPREAD.image(&program, listed);
        let image = Image::open(&image).unwrap();
        let report = scan(&image, &Held(scanned), &settings, &mut Unobserved);
        report.work_spent
    };
    let hashing_work = |scanned: &[u8]| work_with(scanned, SPREAD.sections) - work_with(scanned, 0);

    let hashing_the_program_itself = hashing_work(&program);
    let hashing_it_produced_again = hashing_work(&gzip);

    let decoded_window = 64 * 1024;
    let one_decode_past_its_first_window =
        (u64::try_from(program.len()).unwrap() - decoded_window) / 256;
    assert!(
        hashing_it_produced_again >= hashing_the_program_itself + one_decode_past_its_first_window,
        "{hashing_the_program_itself} hashing the program itself, {hashing_it_produced_again} hashing it produced again"
    );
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
    gzip_file(&document)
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

fn detected(report: &ScanReport) -> Vec<String> {
    let mut names: Vec<String> = report
        .reported
        .iter()
        .map(|reported| reported.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn a_pdf_in_a_member_produced_again_stops_on_scan_time_named(image: &Image<'_>, requirement: &str) {
    let file = pdf_of_scripts_after_a_decoy();
    let test = "object-streams-in-a-gzip-member-scan-time";
    let held_nowhere = || ("memory.produced-bytes", "0B".to_owned());
    let unbounded = report_from_the_file(
        image,
        test,
        &file,
        &[held_nowhere(), ("limits.scan-time", "unbounded".to_owned())],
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
            (unbounded.work_spent * quarters / 4 / WORK_UNITS_A_MILLISECOND).max(1)
        );
        let stopped = report_from_the_file(
            image,
            test,
            &file,
            &[held_nowhere(), ("limits.scan-time", scan_time.clone())],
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

fn a_pdf_in_a_member_produced_again_sees_alike_or_stops_on_the_read_allowance_named(
    image: &Image<'_>,
    requirement: &str,
) {
    let file = pdf_of_scripts_after_a_decoy();
    let test = "object-streams-in-a-gzip-member-reads";
    let scan_size = || ("limits.scan-size", "4MiB".to_owned());
    let held = report_from_the_file(image, test, &file, &[scan_size()]);
    assert!(
        matches!(held.report.completion, Completion::Complete),
        "{requirement}: {test} {:?}",
        held.report.completion
    );
    let mut stops = 0;
    let mut alike = 0;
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
        let complete = matches!(completion, Completion::Complete);
        let stopped_on_the_allowance = matches!(
            completion,
            Completion::Incomplete(ScanFailure::Input(InputError::AllowanceSpent { .. }))
        );
        assert!(
            complete || stopped_on_the_allowance,
            "{requirement}: {test} at {reads} reads, read {} bytes against {} at the default: {completion:?} {:?}",
            produced_again.bytes_read,
            held.bytes_read,
            produced_again.report.limits
        );
        if complete {
            alike += 1;
            assert_eq!(
                detected(&produced_again.report),
                detected(&held.report),
                "{requirement}: {test} at {reads} reads"
            );
            assert_eq!(
                produced_again.report.verdict, held.report.verdict,
                "{requirement}: {test} at {reads} reads"
            );
        } else {
            stops += 1;
        }
    }
    assert!(
        stops > 0 && alike > 0,
        "{requirement}: {test} stopped {stops} times and saw alike {alike} times, reading {} bytes at the default and {read_holding_nothing:?} at 0B",
        held.bytes_read
    );
}

const XZ_MAGIC: &[u8] = b"\xfd7zXZ\x00";
const XZ_NO_CHECK_FLAGS: [u8; 2] = [0, 0];
const XZ_LZMA2_FILTER: u8 = 0x21;
const XZ_X86_FILTER: u8 = 0x04;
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
    xz_with_a_large_dictionary(contents, false)
}

fn xz_with_a_large_dictionary(contents: &[u8], x86_filtered: bool) -> Vec<u8> {
    let mut options = Lzma2Options::with_preset(6);
    options.lzma_options.dict_size = ENCODED_WITH_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(contents).unwrap();
    let data = writer.finish().unwrap();
    let mut file = XZ_MAGIC.to_vec();
    file.extend_from_slice(&XZ_NO_CHECK_FLAGS);
    file.extend_from_slice(&crc32(&XZ_NO_CHECK_FLAGS));
    let mut header = if x86_filtered {
        vec![
            2u8,
            0x01,
            XZ_X86_FILTER,
            0,
            XZ_LZMA2_FILTER,
            1,
            XZ_THIRTY_TWO_MIB_DICTIONARY,
            0,
        ]
    } else {
        vec![
            2u8,
            0x00,
            XZ_LZMA2_FILTER,
            1,
            XZ_THIRTY_TWO_MIB_DICTIONARY,
            0,
            0,
            0,
        ]
    };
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

#[test]
fn memory_decoder_bounds_the_history_an_xz_block_is_decoded_with() {
    const REQUIREMENT: &str = "memory.decoder Bounds The History An Xz Block Is Decoded With";
    let image = xz_image();
    let image = Image::open(&image).unwrap();
    let far = xz_declaring_a_large_dictionary(&repeated_far_apart(FAR_APART));
    let near = xz_declaring_a_large_dictionary(&repeated_far_apart(NEAR_TOGETHER));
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
        &xz_with_a_large_dictionary(&marked_before_a_far_reference(), true),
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

fn seven_zip_solid_x86_folder(files: &[&[u8]]) -> Vec<u8> {
    let contents = files.concat();
    let mut options = Lzma2Options::with_preset(6);
    options.lzma_options.dict_size = ENCODED_WITH_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(&contents).unwrap();
    let packed = writer.finish().unwrap();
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
        0x04,
        0x03,
        0x03,
        0x01,
        0x03,
        0x01,
        0x00,
        0x0c,
    ]);
    seven_zip_number(&mut header, contents.len());
    seven_zip_number(&mut header, contents.len());
    header.extend_from_slice(&[0x00, 0x08, 0x0d]);
    seven_zip_number(&mut header, files.len());
    header.push(0x09);
    for file in &files[..files.len() - 1] {
        seven_zip_number(&mut header, file.len());
    }
    header.extend_from_slice(&[0x00, 0x00, 0x05]);
    seven_zip_number(&mut header, files.len());
    header.push(0x11);
    let mut names = vec![0u8];
    for _ in files {
        names.extend_from_slice(&[b'n', 0, 0, 0]);
    }
    seven_zip_number(&mut header, names.len());
    header.extend_from_slice(&names);
    header.extend_from_slice(&[0x00, 0x00]);
    seven_zip_of(&packed, &header)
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
    let report = scanned(&consistent, &[("memory.decoder", "1KiB".to_owned())]);
    assert!(
        !decoder_named(&report),
        "{requirement}: a BCJ2 folder that writes over none of its main stream {report:?}"
    );
    let writing_over_its_main_stream = seven_zip_bcj2_file_of_calls(Some(CALLS_FAR_BACK));
    let report = scanned(
        &writing_over_its_main_stream,
        &[("memory.decoder", "1KiB".to_owned())],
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
fn memory_decoder_bounds_the_history_a_7z_folder_is_decoded_with_and_the_7z_header_read() {
    const REQUIREMENT: &str =
        "memory.decoder Bounds The History A 7z Folder Is Decoded With And The 7z Header Read";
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
    let far = seven_zip_with_one_file(&repeated_far_apart(FAR_APART), 1);
    let near = seven_zip_with_one_file(&repeated_far_apart(NEAR_TOGETHER), 1);
    let long_named = seven_zip_with_one_file(&repeated_far_apart(NEAR_TOGETHER), 65_536);
    let marked = marked_before_a_far_reference();
    let (marked_file, far_file) = marked.split_at(marked.len() - WITHIN_ONE_MEBIBYTE);
    let marked_then_cut = scanned(
        &seven_zip_solid_x86_folder(&[marked_file, far_file]),
        &[("memory.decoder", "1MiB".to_owned())],
    );
    assert_eq!(
        marked_then_cut
            .reported
            .iter()
            .map(|reported| reported.name.as_str())
            .collect::<Vec<_>>(),
        [IN_A_MEMBER],
        "{REQUIREMENT}: a file filtered before the refused reference is scanned"
    );
    assert_eq!(
        marked_then_cut
            .limits
            .iter()
            .map(|reached| reached.limit)
            .collect::<Vec<_>>(),
        [Limit::LargestDecoderHistory],
        "{REQUIREMENT}: only the decoder history is named"
    );

    for holding in ["0B", "16MiB"] {
        let report = scanned(
            &far,
            &[
                ("memory.decoder", "1MiB".to_owned()),
                ("memory.produced-bytes", holding.to_owned()),
            ],
        );
        assert!(cut_short(&report), "{REQUIREMENT}: {holding} {report:?}");
    }
    assert_eq!(
        complete(scanned(&far, &[("memory.decoder", "4MiB".to_owned())])),
        [IN_A_MEMBER],
        "{REQUIREMENT}"
    );
    assert_eq!(
        complete(scanned(&near, &[("memory.decoder", "1MiB".to_owned())])),
        [IN_A_MEMBER],
        "{REQUIREMENT}"
    );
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
}
