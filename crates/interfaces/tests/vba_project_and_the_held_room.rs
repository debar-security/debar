#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_matching::UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL;
use debar_platform::input::InputError;
use debar_scan::{
    Completion, Limit, ObjectBytes, ProcessSpill, ScanFailure, ScanReport, ScanSettings,
    SpillOfTheProcess, Unobserved, Verdict, scan,
};

const SIGNATURES: SignatureGroup = SignatureGroup(0);
const OLE2_SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const IN_THE_PROJECT_TEXT: &str = "Test.ProjectText";
const MODULE_SOURCE: &[u8] =
    b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox  \"Hello World\"\r\nEnd Sub\r\n";
const MATCHED_IN_THE_PROJECT_TEXT: &[u8] = b"msgbox \"Hello World\"";
const MINIMAL_VBA_PROJECT_STREAM: [u8; 7] = [0xcc, 0x61, 0xff, 0xff, 0x00, 0x00, 0x00];

const SECTOR_BYTES: usize = 512;
const DIRECTORY_ENTRY_BYTES: usize = 128;
const ENTRIES_PER_SECTOR: usize = SECTOR_BYTES / DIRECTORY_ENTRY_BYTES;
const HEADER_FAT_SLOTS: usize = 109;
const FREE: u32 = 0xffff_ffff;
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FAT_SECTOR: u32 = 0xffff_fffd;
const NO_ENTRY: u32 = 0xffff_ffff;
const STORAGE: u8 = 1;
const STREAM: u8 = 2;
const ROOT: u8 = 5;
const BLACK: u8 = 1;

const COMPRESSED_CONTAINER: u8 = 0x01;
const COMPRESSED_CHUNK: u16 = 0b1011 << 12;
const CHUNK_BYTES: usize = 4096;
const LITERALS_PER_FLAG_BYTE: usize = 8;
const LONG_DOCSTRING_BYTES: usize = 1500;
const COMMENT_PAST_THE_CHUNKS_IN_MEMORY: usize = 600 * 1024;
const FILE_SIZE_UNDER_THE_PROJECT_TEXT: &str = "300KiB";
const PRODUCED_BYTES_UNDER_THE_MODULE: &str = "16KiB";
const NO_SUCH_DIRECTORY: &str = "/no-such-directory/for-the-spill";

fn image() -> Vec<u8> {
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
    builder.add_type_magic(MagicTable::Files, 0, &OLE2_SIGNATURE, ObjectKind::Ole2);
    for kind in [
        ObjectKind::Ole2,
        ObjectKind::Script,
        ObjectKind::Text,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SIGNATURES],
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
    builder
        .add_pattern_signature(&PatternSignature {
            group: SIGNATURES,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: MATCHED_IN_THE_PROJECT_TEXT
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::Detection {
                name: IN_THE_PROJECT_TEXT,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

fn compressed(source: &[u8]) -> Vec<u8> {
    let mut container = vec![COMPRESSED_CONTAINER];
    for chunk in source.chunks(CHUNK_BYTES) {
        let mut body = Vec::new();
        for literals in chunk.chunks(LITERALS_PER_FLAG_BYTE) {
            body.push(0);
            body.extend_from_slice(literals);
        }
        let size_less_three = u16::try_from(body.len() + 2 - 3).unwrap();
        container.extend_from_slice(&(COMPRESSED_CHUNK | size_less_three).to_le_bytes());
        container.extend_from_slice(&body);
    }
    container
}

fn compressed_with_runs_copied(source: &[u8]) -> Vec<u8> {
    const SHORTEST_COPY: usize = 3;
    let mut container = vec![COMPRESSED_CONTAINER];
    for chunk in source.chunks(CHUNK_BYTES) {
        let mut body = Vec::new();
        let mut at = 0;
        while at < chunk.len() {
            let flags_at = body.len();
            body.push(0u8);
            for token in 0..LITERALS_PER_FLAG_BYTE {
                if at == chunk.len() {
                    break;
                }
                let bit_count = (at.max(1) - 1).bit_width().max(4);
                let longest = (0xffff_usize >> bit_count) + SHORTEST_COPY;
                let run = chunk[at..]
                    .iter()
                    .take(longest)
                    .take_while(|byte| at > 0 && **byte == chunk[at - 1])
                    .count();
                if run >= SHORTEST_COPY {
                    body[flags_at] |= 1 << token;
                    body.extend_from_slice(
                        &u16::try_from(run - SHORTEST_COPY).unwrap().to_le_bytes(),
                    );
                    at += run;
                } else {
                    body.push(chunk[at]);
                    at += 1;
                }
            }
        }
        let size_less_three = u16::try_from(body.len() + 2 - 3).unwrap();
        container.extend_from_slice(&(COMPRESSED_CHUNK | size_less_three).to_le_bytes());
        container.extend_from_slice(&body);
    }
    container
}

fn record(into: &mut Vec<u8>, id: u16, data: &[u8]) {
    into.extend_from_slice(&id.to_le_bytes());
    into.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    into.extend_from_slice(data);
}

fn dir_stream_of_one_module(module: &str, docstring: &[u8]) -> Vec<u8> {
    let unicode: Vec<u8> = module.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut records = Vec::new();
    record(&mut records, 0x0001, &1u32.to_le_bytes());
    record(&mut records, 0x0002, &0x409u32.to_le_bytes());
    record(&mut records, 0x0014, &0x409u32.to_le_bytes());
    record(&mut records, 0x0003, &1252u16.to_le_bytes());
    record(&mut records, 0x0004, b"VBAProject");
    record(&mut records, 0x0005, docstring);
    record(&mut records, 0x0040, b"");
    record(&mut records, 0x0006, b"");
    record(&mut records, 0x003d, b"");
    record(&mut records, 0x0007, &0u32.to_le_bytes());
    record(&mut records, 0x0008, &0u32.to_le_bytes());
    record(&mut records, 0x0009, &0x5c1a_3d2bu32.to_le_bytes());
    records.extend_from_slice(&0x0012u16.to_le_bytes());
    record(&mut records, 0x000f, &1u16.to_le_bytes());
    record(&mut records, 0x0013, &0xffffu16.to_le_bytes());
    record(&mut records, 0x0019, module.as_bytes());
    record(&mut records, 0x0047, &unicode);
    record(&mut records, 0x001a, module.as_bytes());
    record(&mut records, 0x0032, &unicode);
    record(&mut records, 0x001c, b"");
    record(&mut records, 0x0048, b"");
    record(&mut records, 0x0031, &0u32.to_le_bytes());
    record(&mut records, 0x001e, &0u32.to_le_bytes());
    record(&mut records, 0x002c, &0xffffu16.to_le_bytes());
    record(&mut records, 0x0021, b"");
    record(&mut records, 0x002b, b"");
    record(&mut records, 0x0010, b"");
    records
}

struct Entry {
    name: &'static str,
    kind: u8,
    right: u32,
    child: u32,
    contents: Vec<u8>,
}

fn put(into: &mut [u8], at: usize, value: &[u8]) {
    into[at..at + value.len()].copy_from_slice(value);
}

fn directory_entry(entry: &Entry, start: u32) -> [u8; DIRECTORY_ENTRY_BYTES] {
    let mut bytes = [0u8; DIRECTORY_ENTRY_BYTES];
    let name: Vec<u8> = entry
        .name
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    put(&mut bytes, 0, &name);
    put(
        &mut bytes,
        64,
        &u16::try_from(name.len()).unwrap().to_le_bytes(),
    );
    put(&mut bytes, 66, &[entry.kind, BLACK]);
    put(&mut bytes, 68, &NO_ENTRY.to_le_bytes());
    put(&mut bytes, 72, &entry.right.to_le_bytes());
    put(&mut bytes, 76, &entry.child.to_le_bytes());
    put(&mut bytes, 116, &start.to_le_bytes());
    put(
        &mut bytes,
        120,
        &u64::try_from(entry.contents.len()).unwrap().to_le_bytes(),
    );
    bytes
}

fn unused_directory_entry() -> [u8; DIRECTORY_ENTRY_BYTES] {
    let mut bytes = [0u8; DIRECTORY_ENTRY_BYTES];
    for at in [68, 72, 76] {
        put(&mut bytes, at, &NO_ENTRY.to_le_bytes());
    }
    bytes
}

fn word_macro_document() -> Vec<u8> {
    word_macro_document_with_a_dir_of(compressed(&dir_stream_of_one_module("Module1", b"")))
}

fn word_macro_document_with_a_dir_of(compressed_dir: Vec<u8>) -> Vec<u8> {
    word_macro_document_of(compressed_dir, MODULE_SOURCE)
}

fn word_macro_document_of(compressed_dir: Vec<u8>, module_source: &[u8]) -> Vec<u8> {
    word_macro_document_of_a_compressed_module(compressed_dir, compressed(module_source))
}

fn word_macro_document_of_a_compressed_module(
    compressed_dir: Vec<u8>,
    compressed_module: Vec<u8>,
) -> Vec<u8> {
    let entries = [
        Entry {
            name: "Root Entry",
            kind: ROOT,
            right: NO_ENTRY,
            child: 1,
            contents: Vec::new(),
        },
        Entry {
            name: "VBA",
            kind: STORAGE,
            right: NO_ENTRY,
            child: 2,
            contents: Vec::new(),
        },
        Entry {
            name: "_VBA_PROJECT",
            kind: STREAM,
            right: 3,
            child: NO_ENTRY,
            contents: MINIMAL_VBA_PROJECT_STREAM.to_vec(),
        },
        Entry {
            name: "dir",
            kind: STREAM,
            right: 4,
            child: NO_ENTRY,
            contents: compressed_dir,
        },
        Entry {
            name: "Module1",
            kind: STREAM,
            right: NO_ENTRY,
            child: NO_ENTRY,
            contents: compressed_module,
        },
    ];
    let directory_sectors = entries.len().div_ceil(ENTRIES_PER_SECTOR);
    let mut fat: Vec<u32> = vec![FAT_SECTOR];
    for sector in 1..directory_sectors {
        fat.push(u32::try_from(sector + 1).unwrap());
    }
    fat.push(END_OF_CHAIN);
    let mut stream_sectors = Vec::new();
    let mut starts = Vec::new();
    for entry in &entries {
        if entry.kind != STREAM {
            starts.push(END_OF_CHAIN);
            continue;
        }
        starts.push(u32::try_from(fat.len()).unwrap());
        let sectors = entry.contents.len().div_ceil(SECTOR_BYTES);
        for _ in 1..sectors {
            fat.push(u32::try_from(fat.len() + 1).unwrap());
        }
        fat.push(END_OF_CHAIN);
        let mut padded = entry.contents.clone();
        padded.resize(sectors * SECTOR_BYTES, 0);
        stream_sectors.extend_from_slice(&padded);
    }
    assert!(fat.len() <= SECTOR_BYTES / 4);
    fat.resize(SECTOR_BYTES / 4, FREE);

    let mut header = vec![0u8; SECTOR_BYTES];
    put(&mut header, 0, &OLE2_SIGNATURE);
    put(&mut header, 24, &0x003e_u16.to_le_bytes());
    put(&mut header, 26, &3_u16.to_le_bytes());
    put(&mut header, 28, &0xfffe_u16.to_le_bytes());
    put(&mut header, 30, &9_u16.to_le_bytes());
    put(&mut header, 32, &6_u16.to_le_bytes());
    put(&mut header, 44, &1u32.to_le_bytes());
    put(&mut header, 48, &1u32.to_le_bytes());
    put(&mut header, 56, &0u32.to_le_bytes());
    put(&mut header, 60, &END_OF_CHAIN.to_le_bytes());
    put(&mut header, 68, &END_OF_CHAIN.to_le_bytes());
    for slot in 0..HEADER_FAT_SLOTS {
        let sector = if slot == 0 { 0 } else { FREE };
        put(&mut header, 76 + slot * 4, &u32::to_le_bytes(sector));
    }

    let mut document = header;
    document.extend(fat.iter().flat_map(|entry| entry.to_le_bytes()));
    for (entry, start) in entries.iter().zip(&starts) {
        document.extend_from_slice(&directory_entry(entry, *start));
    }
    for _ in entries.len()..directory_sectors * ENTRIES_PER_SECTOR {
        document.extend_from_slice(&unused_directory_entry());
    }
    document.extend_from_slice(&stream_sectors);
    document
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

fn settings(produced_bytes: Option<&str>) -> ScanSettings<'static> {
    let mut command_line = vec![("matching.every-match".to_owned(), "true".to_owned())];
    command_line
        .extend(produced_bytes.map(|value| ("memory.produced-bytes".to_owned(), value.to_owned())));
    EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    })
    .unwrap()
    .scan_settings()
}

fn scanned(produced_bytes: Option<&str>) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    scan(
        &image,
        &Held(&word_macro_document()),
        &settings(produced_bytes),
        &mut Unobserved,
    )
}

fn detections(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

#[test]
fn a_vba_project_scanned_holding_no_produced_bytes_is_left_out_and_names_held_bytes() {
    let held = scanned(None);
    assert!(
        detections(&held).contains(&IN_THE_PROJECT_TEXT),
        "the project text is matched when its produced bytes are held: {:?}, {:?}",
        held.reported,
        held.completion
    );
    assert!(
        held.limits.is_empty(),
        "no limit is reached when its produced bytes are held: {:?}",
        held.limits
    );

    let holding_none = scanned(Some("0B"));
    assert!(
        !detections(&holding_none).contains(&IN_THE_PROJECT_TEXT),
        "#92: at memory.produced-bytes = 0B a VBA project's dir stream does not fit, so its project text is left out; when #92 makes the dir stream regenerable this flips, and the equality joins \"memory.produced-bytes Leaves Detections Unchanged In A Decompressed Gzip Or ZIP Member\": {:?}",
        holding_none.reported
    );
    assert!(
        holding_none
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::MostProducedBytesHeld),
        "#92: the project text left out names held-bytes among the limits reached: {:?}",
        holding_none.limits
    );
}

fn scanned_within_the_scan_size(document: &[u8], largest_scan: usize) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("limits.scan-size".to_owned(), format!("{largest_scan}B")),
        ],
    })
    .unwrap()
    .scan_settings();
    scan(&image, &Held(document), &settings, &mut Unobserved)
}

#[test]
fn a_dir_stream_larger_than_the_scan_size_left_still_gives_the_project_text() {
    let dir = dir_stream_of_one_module("Module1", &[b'd'; LONG_DOCSTRING_BYTES]);
    let compressed_dir = compressed_with_runs_copied(&dir);
    let streams =
        compressed_dir.len() + compressed(MODULE_SOURCE).len() + MINIMAL_VBA_PROJECT_STREAM.len();
    let document = word_macro_document_with_a_dir_of(compressed_dir);
    let room_for_every_stream_and_the_dir_twice = streams + 2 * dir.len();
    let mut detected = false;

    for left in (0..=room_for_every_stream_and_the_dir_twice).step_by(64) {
        let report = scanned_within_the_scan_size(&document, document.len() + left);
        detected = detections(&report).contains(&IN_THE_PROJECT_TEXT);
        let named = |limit: Limit| report.limits.iter().any(|reached| reached.limit == limit);
        assert!(
            !named(Limit::MostProducedBytesHeld),
            "{left} bytes of scan size left beyond the file name held-bytes: {:?}",
            report.limits
        );
        assert!(
            detected || named(Limit::LargestScan),
            "{left} bytes of scan size left beyond the file neither give the project text nor name scan-size: {:?}, {:?}",
            report.reported,
            report.limits
        );
    }

    assert!(
        detected,
        "the project text is given once the scan size leaves room for every stream"
    );
}

const MODULE_PRODUCTIONS: u64 = 2;
const STORE_CHUNK_BYTES: u64 = 128 * 1024;
const CHUNKS_THE_STORE_KEEPS_IN_MEMORY: u64 = 2;
const SPILL_PAGE_BYTES: u64 = 4096;

fn pages_spilled_of_one_production() -> u64 {
    u64::try_from(long_module_source().len())
        .unwrap()
        .div_ceil(STORE_CHUNK_BYTES)
        .saturating_sub(CHUNKS_THE_STORE_KEEPS_IN_MEMORY)
        * (STORE_CHUNK_BYTES / SPILL_PAGE_BYTES)
}

fn long_module_source() -> Vec<u8> {
    let mut source = MODULE_SOURCE.to_vec();
    source.extend_from_slice(b"' ");
    source.extend(std::iter::repeat_n(b'x', COMMENT_PAST_THE_CHUNKS_IN_MEMORY));
    source.extend_from_slice(b"\r\n");
    source
}

fn long_module_document() -> Vec<u8> {
    word_macro_document_of_a_compressed_module(
        compressed(&dir_stream_of_one_module("Module1", b"")),
        compressed_with_runs_copied(&long_module_source()),
    )
}

fn scanned_long_module(
    produced_bytes: Option<&str>,
    file_size: Option<&str>,
    spill: Option<&std::sync::Arc<ProcessSpill>>,
) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    let document = long_module_document();
    let mut command_line = vec![("matching.every-match".to_owned(), "true".to_owned())];
    command_line
        .extend(produced_bytes.map(|value| ("memory.produced-bytes".to_owned(), value.to_owned())));
    command_line.extend(file_size.map(|value| ("limits.file-size".to_owned(), value.to_owned())));
    let given = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    })
    .unwrap()
    .scan_settings();
    let settings = match spill {
        Some(spill) => ScanSettings {
            spill: SpillOfTheProcess(spill),
            ..given
        },
        None => given,
    };
    scan(&image, &Held(&document), &settings, &mut Unobserved)
}

#[test]
fn a_vba_project_costs_the_same_work_but_for_the_pages_it_opens_from_the_spill_and_gives_the_same_result_at_any_produced_bytes()
 {
    let held = scanned_long_module(None, None, None);
    let spilled = scanned_long_module(Some(PRODUCED_BYTES_UNDER_THE_MODULE), None, None);
    let unspillable = ProcessSpill::in_directory(
        std::path::Path::new(NO_SUCH_DIRECTORY),
        debar_platform::threads::ThreadCount::ONE,
    );
    let needing_the_spill = scanned_long_module(
        Some(PRODUCED_BYTES_UNDER_THE_MODULE),
        None,
        Some(&unspillable),
    );

    assert!(
        detections(&held).contains(&IN_THE_PROJECT_TEXT),
        "the project text is matched: {:?}, {:?}",
        held.reported,
        held.completion
    );
    assert_eq!(held.pages_opened_from_the_spill, 0);
    assert_eq!(
        spilled.pages_opened_from_the_spill,
        MODULE_PRODUCTIONS * pages_spilled_of_one_production(),
        "each page the module's two productions spill is opened once"
    );
    assert_eq!(
        spilled.work_spent - held.work_spent,
        spilled.pages_opened_from_the_spill * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL,
        "the work charged, but for one opening of each page its two productions of the module spill: {} held, {} spilled",
        held.work_spent,
        spilled.work_spent
    );
    assert_eq!(held.verdict, spilled.verdict, "the verdict");
    assert_eq!(detections(&held), detections(&spilled), "the detections");
    assert_eq!(
        held.limits.len(),
        spilled.limits.len(),
        "{:?}",
        spilled.limits
    );
    assert!(
        matches!(
            needing_the_spill.completion,
            Completion::Incomplete(ScanFailure::Store(_))
        ),
        "the scan at {PRODUCED_BYTES_UNDER_THE_MODULE} spills its project text: with no spill directory it ends {:?}",
        needing_the_spill.completion
    );
}

#[test]
fn a_vba_project_text_past_the_file_size_names_the_file_size_even_when_nothing_can_be_spilled() {
    let unspillable = ProcessSpill::in_directory(
        std::path::Path::new(NO_SUCH_DIRECTORY),
        debar_platform::threads::ThreadCount::ONE,
    );

    let report = scanned_long_module(
        Some(PRODUCED_BYTES_UNDER_THE_MODULE),
        Some(FILE_SIZE_UNDER_THE_PROJECT_TEXT),
        Some(&unspillable),
    );

    assert!(
        report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::LargestFile),
        "the project text past {FILE_SIZE_UNDER_THE_PROJECT_TEXT} names the file-size limit: {:?}, {:?}",
        report.limits,
        report.completion
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "no spill is needed to refuse it: {:?}",
        report.completion
    );
}

#[test]
fn a_vba_project_that_cannot_be_spilled_under_a_small_produced_bytes_is_never_a_clean_result() {
    let unspillable = ProcessSpill::in_directory(
        std::path::Path::new(NO_SUCH_DIRECTORY),
        debar_platform::threads::ThreadCount::ONE,
    );

    let report = scanned_long_module(
        Some(PRODUCED_BYTES_UNDER_THE_MODULE),
        None,
        Some(&unspillable),
    );

    assert!(
        detections(&report).contains(&IN_THE_PROJECT_TEXT)
            || (report.verdict != Verdict::NothingFound
                && !matches!(report.completion, Completion::Complete)),
        "the project text is either matched or the scan says it could not finish: {:?}, {:?}, {:?}",
        report.verdict,
        report.reported,
        report.completion
    );
}
