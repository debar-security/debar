#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/encrypted_pdf.rs"]
#[allow(dead_code)]
mod encrypted_pdf;

use std::io::Write as _;

use debar_formats::{
    AccountsForItself, FormatModule, GZIP_FILES, Limit, ModuleContext, ModuleError, ModuleOutput,
    Object, PDF_DOCUMENTS, PartSource, Stage,
};
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    FinishedObject, FormatModules, Matching, NotScannedRecords, ObjectObserver, ScanReport,
    ScanSettings, scan_with_modules,
};
use encrypted_pdf::{
    Ending, Handler, HandlerWritten, Part, Stored, enciphered_for_a_crypt_filter,
    pdf_whose_security_handler_is_written,
};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use md5::{Digest as _, Md5};

const NUMBER_OF_THE_STREAM: u32 = 4;
const CONTENT: &[u8] = b"words of a stream that names a crypt filter";
const PAGE: &[u8] = b"BT /F1 12 Tf (words of a page) Tj ET";
const MEMBERS: &[u8] = b"9 0 << /S /JavaScript /JS (var words = 'of a script';) >>";
const SCRIPT_IN_AN_OBJECT_STREAM: &[u8] = b"var words = 'of a script';";
const NUMBER_OF_THE_MEMBER: u32 = 9;
const DETECTED: [&str; 4] = ["words", "cut short", "/JavaScript", "%PDF-"];
const GIVEN_BY_EVERY_OTHER_READING: &str =
    include_str!("pdf_read_again_by_its_crypt_filters/given_by_every_other_reading.txt");
const FAST: &str = "/CF << /Fast << /CFM /V2 /Length 16 >> ";

struct WithoutTheFurtherReading;

struct AllButTheFurtherReading<'o>(Box<dyn PartSource<'o> + 'o>);

impl<'o> PartSource<'o> for AllButTheFurtherReading<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match self.0.next(context)? {
            Some(ModuleOutput::ReadAgainAfterAllElse(_)) => {
                assert!(self.0.next(context)?.is_none(), "it is the last output");
                Ok(None)
            }
            output => Ok(output),
        }
    }
}

impl FormatModule for WithoutTheFurtherReading {
    fn kinds(&self) -> &[ObjectKind] {
        PDF_DOCUMENTS.kinds()
    }

    fn stage(&self) -> Stage {
        PDF_DOCUMENTS.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        PDF_DOCUMENTS.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let parts = PDF_DOCUMENTS.open(object, context)?;
        Ok(Box::new(AllButTheFurtherReading(parts)))
    }
}

#[derive(Default)]
struct ObjectsInADocument(Vec<Vec<u8>>);

impl ObjectObserver for ObjectsInADocument {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if !matches!(object.kind, Some(ObjectKind::Pdf | ObjectKind::Gzip)) {
            let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
            object.bytes.read_at(0, &mut bytes).unwrap();
            self.0.push(bytes);
        }
    }
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"%PDF-", ObjectKind::Pdf);
    builder.add_type_magic(MagicTable::Files, 0, &[0x1f, 0x8b], ObjectKind::Gzip);
    for text in DETECTED {
        let elements = text
            .bytes()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(byte)))
            .collect();
        builder
            .add_pattern_signature(&PatternSignature {
                group: SignatureGroup(0),
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &Pattern {
                    before: None,
                    elements,
                    after: None,
                },
                outcome: PatternOutcome::Detection {
                    name: text,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    for kind in [
        ObjectKind::Pdf,
        ObjectKind::Gzip,
        ObjectKind::Text,
        ObjectKind::Script,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![SignatureGroup(0)],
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
    builder.finish().unwrap()
}

fn scanned_by(module: &dyn FormatModule, document: &[u8]) -> Scanned {
    let image = image();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    let mut objects = ObjectsInADocument::default();
    let report = scan_with_modules(
        &image,
        &document,
        &settings,
        FormatModules::new(&[module, &GZIP_FILES]),
        &mut objects,
    );
    (objects.0, report)
}

fn zlib(plain: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(plain).unwrap();
    encoder.finish().unwrap()
}

struct Shape<'k> {
    keys: &'k str,
    method: Option<Handler>,
    plain: Vec<u8>,
    named_without_the_further_reading: &'static [Limit],
    only_found_when_read_again: Option<&'static [u8]>,
}

fn member_whose_script_is_enciphered() -> Vec<u8> {
    let script = enciphered_for_a_crypt_filter(
        Handler::AesOfRevision4,
        Handler::AesOfRevision4,
        NUMBER_OF_THE_MEMBER,
        SCRIPT_IN_AN_OBJECT_STREAM,
    );
    [b"9 0 << /S /JavaScript /JS (", script.as_slice(), b") >>"].concat()
}

fn shapes() -> Vec<Shape<'static>> {
    let aes = Some(Handler::AesOfRevision4);
    let fast = Some(Handler::Rc4OfRevision3);
    let shape = |keys, method, plain: Vec<u8>, named, found| Shape {
        keys,
        method,
        plain,
        named_without_the_further_reading: named,
        only_found_when_read_again: found,
    };
    vec![
        shape(
            "/Filter /Crypt",
            aes,
            PAGE.to_vec(),
            &[Limit::NotBuilt],
            None,
        ),
        shape(
            "/Filter /Crypt /DecodeParms << /Name /Identity >>",
            aes,
            PAGE.to_vec(),
            &[Limit::NotBuilt],
            None,
        ),
        shape(
            "/Type/ObjStm /N 1 /First 4 /Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /Identity >> null]",
            None,
            zlib(MEMBERS),
            &[Limit::NotBuilt],
            None,
        ),
        shape(
            "/Type/ObjStm /N 1 /First 4 /Filter [/FlateDecode /Crypt] /DecodeParms << /Name /Identity >>",
            None,
            zlib(MEMBERS),
            &[Limit::NotBuilt],
            None,
        ),
        shape(
            "/Type/ObjStm /N 1 /First 4 /Filter /Crypt /DecodeParms <</Name/Fast>>",
            fast,
            member_whose_script_is_enciphered(),
            &[Limit::NotBuilt],
            Some(SCRIPT_IN_AN_OBJECT_STREAM),
        ),
        shape(
            "/Type /EmbeddedFile /F#69lter /#43rypt /DecodeParms << /Name /Fast >>",
            fast,
            CONTENT.to_vec(),
            &[Limit::NotBuilt],
            Some(CONTENT),
        ),
        shape(
            "/Type /EmbeddedFile /Filter /Crypt /DecodeParms << /Name /Fast >>",
            fast,
            CONTENT.to_vec(),
            &[Limit::NotBuilt],
            Some(CONTENT),
        ),
        shape(
            "/Type /EmbeddedFile /Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /StdCF >> null]",
            aes,
            zlib(CONTENT),
            &[Limit::NotBuilt],
            Some(CONTENT),
        ),
        shape(
            "/Type /EmbeddedFile /Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /None >> null]",
            None,
            zlib(CONTENT),
            &[Limit::NotBuilt],
            Some(CONTENT),
        ),
        shape(
            "/Type /EmbeddedFile /Filter /FlateDecode",
            aes,
            zlib(CONTENT),
            &[],
            None,
        ),
    ]
}

fn document(shape: &Shape<'_>) -> Vec<u8> {
    document_with(shape, None)
}

fn document_with(shape: &Shape<'_>, beside_it: Option<Part<'_>>) -> Vec<u8> {
    let data = shape.method.map_or_else(
        || shape.plain.clone(),
        |method| {
            enciphered_for_a_crypt_filter(
                Handler::AesOfRevision4,
                method,
                NUMBER_OF_THE_STREAM,
                &shape.plain,
            )
        },
    );
    let stream = [
        format!("<< {} /Length {} >>\nstream\n", shape.keys, data.len()).as_bytes(),
        &data,
        b"\nendstream",
    ]
    .concat();
    let mut parts = vec![
        Part::Plain(b"<< /Type /Catalog /Pages 2 0 R >>".as_slice()),
        Part::Plain(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        Part::Plain(b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
        Part::Plain(&stream),
    ];
    parts.extend(beside_it);
    pdf_whose_security_handler_is_written(
        Handler::AesOfRevision4,
        HandlerWritten::Changed("/CF << ", FAST),
        b"",
        &parts,
        Stored::Enciphered,
        Ending::StartOfTheCrossReferenceAndEndOfFile,
    )
}

fn names(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|event| event.limit).collect()
}

type Scanned = (Vec<Vec<u8>>, ScanReport);

fn detected(report: &ScanReport) -> Vec<&str> {
    let names = report.reported.iter();
    names.map(|reported| reported.name.as_ref()).collect()
}

fn only_adds((with, report_with): &Scanned, (without, report_without): &Scanned, keys: &str) {
    assert!(
        names(report_with).starts_with(&names(report_without)),
        "{keys}: {:?}",
        names(report_with)
    );
    assert!(
        with.starts_with(without),
        "{keys}: {with:?} does not start with {without:?}"
    );
    for not_scanned in &report_without.not_scanned {
        assert!(
            report_with.not_scanned.contains(not_scanned),
            "{keys}: {not_scanned:?}"
        );
    }
    let detected_with = detected(report_with);
    for name in detected(report_without) {
        assert!(detected_with.contains(&name), "{keys}: {name}");
    }
}

#[test]
fn a_pdf_read_again_by_its_crypt_filters_gives_all_it_gives_without_that_and_then_more() {
    for shape in shapes() {
        let document = document(&shape);
        let without = scanned_by(&WithoutTheFurtherReading, &document);
        let with = scanned_by(&PDF_DOCUMENTS, &document);

        assert_eq!(
            names(&without.1),
            shape.named_without_the_further_reading,
            "{}",
            shape.keys
        );
        only_adds(&with, &without, shape.keys);
        if let Some(found) = shape.only_found_when_read_again {
            let is_found =
                |(objects, _): &Scanned| objects.iter().any(|object| object.starts_with(found));
            assert!(!is_found(&without), "{}: {:?}", shape.keys, without.0);
            assert!(is_found(&with), "{}: {:?}", shape.keys, with.0);
        }
    }
}

#[test]
fn a_pdf_is_read_again_only_for_a_stream_named_for_a_crypt_filter() {
    for (keys, named) in [
        ("/Type /EmbeddedFile /Filter /FlateDecode", [].as_slice()),
        (
            "/Type /EmbeddedFile /Filter /FlateDecode /DecodeParms << /Predictor 99 >>",
            &[Limit::NotBuilt],
        ),
    ] {
        let document = document(&Shape {
            keys,
            method: Some(Handler::AesOfRevision4),
            plain: zlib(CONTENT),
            named_without_the_further_reading: named,
            only_found_when_read_again: None,
        });
        let (without, report_without) = scanned_by(&WithoutTheFurtherReading, &document);
        let (with, report_with) = scanned_by(&PDF_DOCUMENTS, &document);

        assert_eq!(names(&report_without), named, "{keys}");
        assert_eq!(names(&report_with), named, "{keys}");
        assert_eq!(with, without, "{keys}");
        assert_eq!(report_with.work_spent, report_without.work_spent, "{keys}");
    }
}

#[test]
fn a_pdf_in_another_file_is_read_again_with_all_that_tells_how_to_decipher_it() {
    let mut documents = Vec::new();
    for (keys, told_elsewhere) in [
        (
            "/Type /EmbeddedFile /Filter /Crypt /DecodeParms 9 0 R",
            "<< /Name /Fast >>",
        ),
        (
            "/Type /EmbeddedFile /Filter 9 0 R /DecodeParms << /Name /Fast >>",
            "/Crypt",
        ),
    ] {
        let in_an_object_stream = format!("{NUMBER_OF_THE_MEMBER} 0 {told_elsewhere}");
        let shape = Shape {
            keys,
            method: Some(Handler::Rc4OfRevision3),
            plain: CONTENT.to_vec(),
            named_without_the_further_reading: &[Limit::NotBuilt],
            only_found_when_read_again: Some(CONTENT),
        };
        let beside_it = Part::Stream {
            dictionary: "/Type/ObjStm /N 1 /First 4",
            data: in_an_object_stream.as_bytes(),
        };
        documents.push((keys, document_with(&shape, Some(beside_it)), CONTENT));
    }
    let shapes = shapes();
    documents.extend(shapes.iter().filter_map(|shape| {
        let found = shape.only_found_when_read_again?;
        Some((shape.keys, document(shape), found))
    }));

    for (keys, document, found) in documents {
        for file in [gzipped(&document), document] {
            let without = scanned_by(&WithoutTheFurtherReading, &file);
            let with = scanned_by(&PDF_DOCUMENTS, &file);
            only_adds(&with, &without, keys);
            assert!(!gives(&without, found), "{keys}: {:?}", without.0);
            assert!(gives(&with, found), "{keys}: {:?}", with.0);
        }
    }
}

fn gzipped(document: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(document).unwrap();
    encoder.finish().unwrap()
}

fn gives(scanned: &Scanned, content: &[u8]) -> bool {
    scanned.0.iter().any(|object| object == content)
}

#[test]
fn a_pdf_in_another_file_waits_as_a_copy_of_what_is_deciphered_and_keeps_nothing_else() {
    const MOST_BYTES_COPIED: usize = 1 << 20;
    let beside_it: Vec<u8> = (0..300_000u32).flat_map(u32::to_le_bytes).collect();
    let attached = |length: usize| CONTENT.iter().copied().cycle().take(length).collect();
    for (content, is_deciphered) in [
        (attached(CONTENT.len()), true),
        (attached(MOST_BYTES_COPIED / 2), true),
        (attached(MOST_BYTES_COPIED), false),
    ] {
        let content: Vec<u8> = content;
        let case = format!("{} bytes attached", content.len());
        let document = document_with(
            &Shape {
                keys: "/Type /EmbeddedFile /Filter /Crypt /DecodeParms <</Name/Fast>>",
                method: Some(Handler::Rc4OfRevision3),
                plain: content.clone(),
                named_without_the_further_reading: &[Limit::NotBuilt],
                only_found_when_read_again: None,
            },
            Some(Part::Stream {
                dictionary: "/Type /EmbeddedFile",
                data: &beside_it,
            }),
        );
        assert!(
            gives(&scanned_by(&PDF_DOCUMENTS, &document), &content),
            "{case}: on its own"
        );

        let packed = gzipped(&document);
        let without = scanned_by(&WithoutTheFurtherReading, &packed);
        let with = scanned_by(&PDF_DOCUMENTS, &packed);
        only_adds(&with, &without, &case);
        assert_eq!(gives(&with, &content), is_deciphered, "{case}: packed");
        assert_eq!(with.1.most_bytes_kept, without.1.most_bytes_kept, "{case}");
        let work_of_the_rest =
            |(_, report): &Scanned| report.work_spent - report.work_spent_on_extra_content;
        assert_eq!(
            work_of_the_rest(&with),
            work_of_the_rest(&without),
            "{case}"
        );
        if !is_deciphered {
            assert_eq!(names(&with.1), names(&without.1), "{case}");
        }
    }
}

const KINDS_OF_STREAMS: [&str; 4] = [
    "",
    "/Type /EmbeddedFile",
    "/Type/ObjStm /N 1 /First 4",
    "/Type /Metadata /Subtype /XML",
];

const FILTERS: [&str; 14] = [
    "/Filter /Crypt",
    "/Filter [/Crypt] /DecodeParms << /Name /Gone >>",
    "/Filter /Crypt /DecodeParms <</Name/Fast>>",
    "/Filter /Crypt /DecodeParms << /Name /Identity >>",
    "/Filter [/Crypt /FlateDecode]",
    "/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /Identity >> null]",
    "/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /StdCF >> null]",
    "/Filter [/FlateDecode /Crypt]",
    "/Filter [/FlateDecode /Crypt] /DecodeParms <</Name/Fast>>",
    "/Filter [/FlateDecode /Crypt] /DecodeParms [null << /Name /Identity >>]",
    "/Filter [/Crypt /Crypt /FlateDecode] /DecodeParms [<</Name/Fast>> <</Name/StdCF>> null]",
    "/Filter [/FlateDecode /ASCIIHexDecode /Crypt]",
    "/F#69lter /#43rypt /DecodeParms <</Name/Fast>>",
    "/Filter /FlateDecode",
];

fn data_of_streams(kind: &str) -> [(&'static str, Vec<u8>); 7] {
    let plain = match kind {
        "" => PAGE,
        "/Type/ObjStm /N 1 /First 4" => MEMBERS,
        _ => CONTENT,
    };
    let enciphered = |method, data: &[u8]| {
        let document = Handler::AesOfRevision4;
        enciphered_for_a_crypt_filter(document, method, NUMBER_OF_THE_STREAM, data)
    };
    let mut cut = zlib(&plain.repeat(3));
    cut.truncate(cut.len() - 9);
    [
        ("plain", plain.to_vec()),
        ("flated", zlib(plain)),
        ("enciphered", enciphered(Handler::AesOfRevision4, plain)),
        (
            "flated and enciphered",
            enciphered(Handler::AesOfRevision4, &zlib(plain)),
        ),
        (
            "flated and enciphered otherwise",
            enciphered(Handler::Rc4OfRevision3, &zlib(plain)),
        ),
        ("flated and cut short", cut),
        ("nothing", Vec::new()),
    ]
}

fn told((objects, report): &Scanned) -> String {
    let mut digest = Md5::new();
    for object in objects {
        digest.update(object.len().to_le_bytes());
        digest.update(object);
    }
    let digest = u64::from_be_bytes(*digest.finalize().first_chunk().unwrap()) >> 16;
    format!(
        "names {:?}, detects {:?}, {} objects {digest:012x}",
        names(report),
        detected(report),
        objects.len()
    )
}

#[test]
fn every_other_reading_of_streams_with_a_crypt_filter_gives_what_is_written_down() {
    let mut written_down = GIVEN_BY_EVERY_OTHER_READING.lines();
    let mut otherwise = Vec::new();
    for kind in KINDS_OF_STREAMS {
        for filters in FILTERS {
            for (data, plain) in data_of_streams(kind) {
                let keys = format!("{kind} {filters}");
                let document = document(&Shape {
                    keys: &keys,
                    method: None,
                    plain,
                    named_without_the_further_reading: &[],
                    only_found_when_read_again: None,
                });
                let without = scanned_by(&WithoutTheFurtherReading, &document);
                only_adds(&scanned_by(&PDF_DOCUMENTS, &document), &without, &keys);
                let given = told(&without);
                let line = format!("{} | {data} | {given}", keys.trim());
                if written_down.next() != Some(line.as_str()) {
                    otherwise.push(line);
                }
            }
        }
    }
    assert_eq!(written_down.next(), None);
    assert!(
        otherwise.is_empty(),
        "given otherwise:\n{}",
        otherwise.join("\n")
    );
}
