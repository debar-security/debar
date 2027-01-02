#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::io::Write;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::bzip2_files::bzip2_blocks_without_checksums;
use debar_fuzz::nullsoft_installers::{Entry, Pointers, patches, script};
use debar_fuzz::{
    ObjectsWithinTheLimits, SettingsForFewObjects, seen_alike_however_many_produced_bytes_are_held,
};
use debar_image::{
    ByteSet, Category, EmbeddedObject, EngineFeature, FoundAtAnOffset, HeldStarts, Hosts, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    Completion, DeepestLevel, ExtraContentLimits, Facts, FinishedObject, FormatModules, Limit,
    LimitEvent, Limits, Matching, ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 48 * 1024 * 1024;
const LARGEST_DECODER_HISTORY: u64 = 8 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 8;
const MARK_AT: u16 = 4;
const INSTALLER_MARK: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const CHECKSUM: &[u8] = b"\x99\x88\x77\x66";
const FIRST_HEADER_BYTES: usize = 28;
const COMPRESSED: u32 = 1 << 31;
const LARGEST_CODED_BLOCK: usize = 90_000;
const LARGEST_STORED_BLOCK: usize = 60_000;
const LZMA_PRESET: u32 = 1;
const LZMA_PROPERTIES: u8 = 0x5d;
const USUAL_DICTIONARY: u32 = 1 << 23;
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MOST_BUILT_FILES: usize = 8;
const STRETCHED_BYTES: usize = 70_000;
const LARGEST_OBJECT_LEFT_UNSCANNED: usize = 5;
const PROGRAM_MAGIC: &[u8] = b"MZ";
const PROGRAM_START: &[u8] = b"MZ, which starts a program";
const PATCHED_AT: u32 = 4;
const PATCHED_AT_BYTE: usize = 4;
const PATCH: &[u8] = b"WHICH";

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

fn describe(
    builder: &mut ImageBuilder,
    kind: ObjectKind,
    found_at_an_offset: Option<FoundAtAnOffset>,
) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset,
            executable: false,
        },
    );
}

#[expect(clippy::unwrap_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let mut builder = ImageBuilder::new();
        builder.set_engine_features(&[EngineFeature::ArchiveNsis]);
        builder.set_typing(TypingRules {
            prefix_length: 1024,
            recognition_group: Some(RECOGNITION),
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        for (at, magic, kind) in [
            (
                MARK_AT.into(),
                INSTALLER_MARK,
                ObjectKind::NullsoftInstaller,
            ),
            (0, PROGRAM_MAGIC, ObjectKind::WindowsExecutable),
        ] {
            builder.add_type_magic(MagicTable::Files, at, magic, kind);
        }
        for kind in [
            ObjectKind::Untyped,
            ObjectKind::Text,
            ObjectKind::TextUtf8,
            ObjectKind::TextUtf16LittleEndian,
            ObjectKind::TextUtf16BigEndian,
            ObjectKind::BinaryData,
            ObjectKind::WindowsExecutable,
        ] {
            describe(&mut builder, kind, None);
        }
        let behind_a_program = FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: ObjectKind::NullsoftInstaller,
                starts_before_the_match: MARK_AT,
                recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: Hosts::OnlyIn(vec![ObjectKind::WindowsExecutable]),
        };
        let kind = ObjectKind::NullsoftInstaller;
        describe(&mut builder, kind, Some(behind_a_program));
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(INSTALLER_MARK),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::NullsoftInstaller,
                    required: None,
                }),
            })
            .unwrap();
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(b"BODY"),
                outcome: PatternOutcome::Detection {
                    name: "Test.Body",
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
        builder.finish().unwrap()
    })
}

#[derive(Clone, Copy)]
struct Shape {
    form: u8,
    method: u8,
    layout: u8,
    damage: u8,
}

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Stored,
    Deflate,
    DeflateStoredByLengthsAlone,
    DeflateStoredWithComplements,
    Bzip2,
    Lzma { dictionary: u32 },
    LzmaBehindAFilterByte { is_filtered: bool },
}

fn method_numbered(number: u8) -> Method {
    match number % 10 {
        0 => Method::Stored,
        1 => Method::Deflate,
        2 => Method::DeflateStoredByLengthsAlone,
        3 => Method::DeflateStoredWithComplements,
        4 => Method::Bzip2,
        5 => Method::Lzma {
            dictionary: USUAL_DICTIONARY,
        },
        6 => Method::Lzma {
            dictionary: 1 << 16,
        },
        7 => Method::Lzma {
            dictionary: 1 << 30,
        },
        8 => Method::LzmaBehindAFilterByte { is_filtered: false },
        _ => Method::LzmaBehindAFilterByte { is_filtered: true },
    }
}

fn deflated(contents: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(contents)
        .and_then(|()| encoder.finish())
        .unwrap_or_default()
}

fn in_stored_blocks(contents: &[u8], with_complements: bool) -> Vec<u8> {
    let mut packed = Vec::new();
    let mut blocks = contents.chunks(LARGEST_STORED_BLOCK).peekable();
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).unwrap_or(u16::MAX);
        packed.push(u8::from(blocks.peek().is_none()));
        packed.extend_from_slice(&length.to_le_bytes());
        if with_complements {
            packed.extend_from_slice(&(!length).to_le_bytes());
        }
        packed.extend_from_slice(block);
    }
    packed
}

fn lzma(contents: &[u8], dictionary: u32) -> Vec<u8> {
    let mut options = lzma_rust2::LzmaOptions::with_preset(LZMA_PRESET);
    options.dict_size = dictionary.min(USUAL_DICTIONARY);
    let stream = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true)
        .and_then(|mut writer| {
            writer.write_all(contents)?;
            writer.finish()
        })
        .unwrap_or_default();
    let mut packed = vec![LZMA_PROPERTIES];
    packed.extend_from_slice(&dictionary.to_le_bytes());
    packed.extend(stream);
    packed
}

fn filtered(contents: &[u8]) -> Vec<u8> {
    let mut filter = lzma_rust2::filter::bcj::BcjWriter::new_x86(Vec::new(), 0);
    filter
        .write_all(contents)
        .and_then(|()| filter.finish())
        .unwrap_or_default()
}

fn encoded(method: Method, contents: &[u8]) -> Vec<u8> {
    match method {
        Method::Stored => contents.to_vec(),
        Method::Deflate => deflated(contents),
        Method::DeflateStoredByLengthsAlone => in_stored_blocks(contents, false),
        Method::DeflateStoredWithComplements => in_stored_blocks(contents, true),
        Method::Bzip2 => bzip2_blocks_without_checksums(contents, LARGEST_CODED_BLOCK),
        Method::Lzma { dictionary } => lzma(contents, dictionary),
        Method::LzmaBehindAFilterByte { is_filtered } => {
            let stream = if is_filtered {
                lzma(&filtered(contents), USUAL_DICTIONARY)
            } else {
                lzma(contents, USUAL_DICTIONARY)
            };
            [&[u8::from(is_filtered)], stream.as_slice()].concat()
        }
    }
}

fn as_word(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

fn framed(contents: &[u8], method: Method) -> Vec<u8> {
    let packed = encoded(method, contents);
    let word = if method == Method::Stored || contents.is_empty() {
        as_word(contents.len())
    } else {
        as_word(packed.len()) | COMPRESSED
    };
    let held = if word & COMPRESSED == 0 {
        contents
    } else {
        packed.as_slice()
    };
    [&word.to_le_bytes(), held].concat()
}

fn files_of(shape: Shape, contents: &[u8]) -> Vec<Vec<u8>> {
    let count = usize::from(shape.layout % 8)
        .saturating_add(1)
        .min(MOST_BUILT_FILES);
    let each = contents.len().div_ceil(count).max(1);
    let mut files: Vec<Vec<u8>> = contents.chunks(each).map(<[u8]>::to_vec).collect();
    files.resize(count, Vec::new());
    if shape.layout & 0x80 != 0
        && let Some(last) = files.last_mut()
        && !last.is_empty()
    {
        *last = last.iter().copied().cycle().take(STRETCHED_BYTES).collect();
    }
    files
}

fn block_by_block(shape: Shape, files: &[Vec<u8>]) -> Vec<u8> {
    let mut blocks = Vec::new();
    for (at, file) in files.iter().enumerate() {
        let is_stored = shape.layout & 0x40 != 0 && at % 2 == 1;
        let method = if is_stored {
            Method::Stored
        } else {
            method_numbered(shape.method)
        };
        blocks.extend(framed(file, method));
    }
    around(shape, &blocks, files.first().map_or(0, Vec::len))
}

fn solid(shape: Shape, files: &[Vec<u8>]) -> Vec<u8> {
    let mut run = Vec::new();
    for file in files {
        run.extend_from_slice(&as_word(file.len()).to_le_bytes());
        run.extend_from_slice(file);
    }
    let blocks = encoded(method_numbered(shape.method), &run);
    around(shape, &blocks, files.first().map_or(0, Vec::len))
}

fn around(shape: Shape, blocks: &[u8], header_length: usize) -> Vec<u8> {
    let checksum: &[u8] = if shape.layout & 0x20 == 0 {
        CHECKSUM
    } else {
        &[]
    };
    let flags = u32::from(shape.layout >> 3 & 7);
    let whole = FIRST_HEADER_BYTES
        .saturating_add(blocks.len())
        .saturating_add(checksum.len());
    [
        &flags.to_le_bytes(),
        INSTALLER_MARK,
        &as_word(header_length).to_le_bytes(),
        &as_word(whole).to_le_bytes(),
        blocks,
        checksum,
    ]
    .concat()
}

fn damaged(shape: Shape, at: u16, mut installer: Vec<u8>) -> Vec<u8> {
    let at = usize::from(at)
        .checked_rem(installer.len())
        .unwrap_or_default();
    match shape.damage % 4 {
        1 => {
            if let Some(byte) = installer.get_mut(at) {
                *byte ^= shape.damage | 1;
            }
        }
        2 => installer.truncate(at),
        3 if at < installer.len() => {
            installer.remove(at);
        }
        _ => {}
    }
    installer
}

struct Fuzzed {
    object: Vec<u8>,
    planted: Vec<Vec<u8>>,
}

impl Fuzzed {
    fn holding_nothing_planted(object: Vec<u8>) -> Self {
        Self {
            object,
            planted: Vec::new(),
        }
    }
}

fn object_of(shape: Shape, damage_at: u16, rest: &[u8]) -> Fuzzed {
    let built = match shape.form % 6 {
        0 => return Fuzzed::holding_nothing_planted(rest.to_vec()),
        1 => {
            let object = around(shape, rest, usize::from(damage_at));
            return Fuzzed::holding_nothing_planted(object);
        }
        2 => block_by_block(shape, &files_of(shape, rest)),
        3 => solid(shape, &files_of(shape, rest)),
        4 => return led_by_a_script(shape, damage_at, rest, false),
        _ => return led_by_a_script(shape, damage_at, rest, true),
    };
    Fuzzed::holding_nothing_planted(damaged(shape, damage_at, built))
}

fn led_by_a_script(shape: Shape, damage_at: u16, rest: &[u8], is_solid: bool) -> Fuzzed {
    let mut quarters = rest.chunks(rest.len().div_ceil(4).max(1));
    let [of_the_program, around_the_hidden, hidden, own] =
        [(); 4].map(|()| quarters.next().unwrap_or_default());
    let of_each = if is_solid {
        Method::Stored
    } else {
        method_numbered(shape.method)
    };
    let program = [PROGRAM_START, of_the_program].concat();
    let own_shape = Shape { layout: 0, ..shape };
    let own_data = block_by_block(own_shape, &[around_the_hidden.to_vec(), own.to_vec()]);
    let list = patches(&[(PATCHED_AT, PATCH)]);
    let holding = [around_the_hidden, &framed(hidden, of_each)].concat();
    let holding = framed(&holding, Method::Stored);
    let entries = [
        Entry::Extracts {
            file_at: as_word(around_the_hidden.len().saturating_add(4)),
        },
        Entry::WritesAnUninstaller {
            patches_at: as_word(holding.len()),
            patch_bytes: as_word(list.len()),
        },
    ];
    let pointers = if shape.layout & 0x80 == 0 {
        Pointers::Of32Bits
    } else {
        Pointers::Of64Bits
    };
    let header = script(&entries, pointers);
    let blocks = [
        framed(&header, of_each),
        holding,
        framed(&list, of_each),
        framed(&own_data, of_each),
    ]
    .concat();
    let blocks = if is_solid {
        encoded(method_numbered(shape.method), &blocks)
    } else {
        blocks
    };
    let installer = damaged(shape, damage_at, around(shape, &blocks, header.len()));
    let mut uninstaller = [program.as_slice(), &own_data].concat();
    let patched = uninstaller.iter_mut().skip(PATCHED_AT_BYTE);
    for (byte, patch) in patched.zip(PATCH) {
        *byte = *patch;
    }
    let planted = if shape.damage.is_multiple_of(4) {
        let mut planted = vec![uninstaller];
        planted.extend((hidden.len() > LARGEST_OBJECT_LEFT_UNSCANNED).then(|| hidden.to_vec()));
        planted
    } else {
        Vec::new()
    };
    Fuzzed {
        object: [program, installer].concat(),
        planted,
    }
}

fn holds(object: &FinishedObject<'_>, planted: &[u8]) -> bool {
    let mut bytes = vec![0; planted.len()];
    u64::try_from(planted.len()) == Ok(object.bytes.length())
        && object.bytes.read_again_at(0, &mut bytes).is_ok()
        && bytes == planted
}

struct WithinTheLimits {
    planted_and_not_seen: Vec<Vec<u8>>,
    of_the_files: ObjectsWithinTheLimits,
    most_headers: u64,
    headers_finished: u64,
}

impl ObjectObserver for WithinTheLimits {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.planted_and_not_seen
            .retain(|planted| !holds(object, planted));
        if object.kind != Some(ObjectKind::Untyped) {
            self.of_the_files.object_finished(object);
            return;
        }
        self.headers_finished = self.headers_finished.saturating_add(1);
        assert!(
            self.headers_finished <= self.most_headers,
            "{} headers finished where {} installers are allowed",
            self.headers_finished,
            self.most_headers
        );
    }
}

#[expect(clippy::unwrap_used)]
fn deepest_level(level: u32) -> DeepestLevel {
    DeepestLevel::new(level).unwrap()
}

#[expect(clippy::unwrap_used)]
fn opened_image() -> Image<'static> {
    Image::open(compiled_image()).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, rest)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [
        flags,
        file_steps,
        scan_steps,
        files,
        form,
        method,
        layout,
        damage,
    ] = *chosen;
    let shape = Shape {
        form,
        method,
        layout,
        damage,
    };
    let (damage_at, rest) = rest
        .split_first_chunk::<2>()
        .map_or((0, rest), |(at, rest)| (u16::from_le_bytes(*at), rest));
    let Fuzzed { object, planted } = object_of(shape, damage_at, rest);
    let most_files = u64::from(files % 64).saturating_add(1);
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(
            u64::from(files).saturating_add(1),
        )),
        largest_file: Some(FILE_SIZE_STEP.saturating_mul(u64::from(file_steps) + 1)),
        largest_scan: Some(SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps) + 1)),
        most_files: Some(most_files),
        deepest_level: deepest_level(u32::from(flags >> 5)),
        largest_decoder_history: LARGEST_DECODER_HISTORY,
        extra_content: ExtraContentLimits {
            most_bytes_held: SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps)),
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    };
    let settings = SettingsForFewObjects::of(ScanSettings {
        matching: if flags & 1 == 1 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        alert_on_limits: flags & 2 == 2,
        facts: Facts::Gathered,
        limits,
        ..ScanSettings::default()
    });
    let image = opened_image();
    let mut bounds = WithinTheLimits {
        planted_and_not_seen: planted,
        of_the_files: ObjectsWithinTheLimits::of(&settings.limits),
        most_headers: most_files,
        headers_finished: 0,
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &object.as_slice(),
        &settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    let left_out_nothing = |reached: &LimitEvent| reached.limit == Limit::DamagedStructure;
    let scanned_what_the_limits_leave = !matches!(report.completion, Completion::Incomplete(_))
        && settings.matching == Matching::EveryMatch
        && report.limits.iter().all(left_out_nothing);
    drop(report);
    assert!(
        !scanned_what_the_limits_leave || bounds.planted_and_not_seen.is_empty(),
        "{} parts only the script leads to were neither scanned nor named",
        bounds.planted_and_not_seen.len()
    );
    seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
        scan_with_modules(
            &image,
            &object.as_slice(),
            settings,
            FormatModules::built_in(),
            observer,
        )
    });
    set_memory_limit(usize::MAX);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
