use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::bzip2_files::bzip2_file;
use crate::rar_archives::Format;
use crate::seven_zip_archive::{Archive, Entry, Folder, Method, seven_zip_archive};
use crate::slices_of_composed_files::{
    jpeg_pictures, ole2_office_document, ooxml_document, png_pictures, rar_of_members,
    zip_of_members,
};
use crate::windows_executable::{WindowsExecutable, WindowsSection};
use crate::xz_files::{Check, compressed_xz_file};
use crate::{
    Failure, Outcome, exclusively_across_processes, instructions_to_measure_scan, lowercase_hex,
    release_binaries, target_directory, workspace_root,
};

pub const BYTES_PER_MEBIBYTE: f64 = 1_048_576.0;
pub const NANOSECONDS_PER_SECOND: f64 = 1e9;
pub const TIMES_THE_REFERENCE_REQUIRED: f64 = 2.0;
pub const TIMES_THE_REFERENCE_AIMED_FOR: f64 = 50.0;
pub const KINDS_NOT_YET_FAST_ENOUGH: [&str; 1] = ["jpeg"];
pub const BEST_MEASURED_TOLERANCE: f64 = 0.02;
pub const BEST_MEASURED_RECORD: &str = "acceptance/best-scan-speed.json";

pub struct Calibration {
    pub kind: &'static str,
    x86_64: RunnerRates,
    aarch64: RunnerRates,
}

#[derive(Clone, Copy)]
struct RunnerRates {
    reference_mebibytes_per_second: f64,
    instructions_per_nanosecond: f64,
}

pub const CALIBRATIONS: [Calibration; 17] = [
    Calibration {
        kind: "system",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 5.62,
            instructions_per_nanosecond: 10.7,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 13.8,
            instructions_per_nanosecond: 8.4,
        },
    },
    Calibration {
        kind: "text",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 6.37,
            instructions_per_nanosecond: 12.5,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 6.79,
            instructions_per_nanosecond: 8.67,
        },
    },
    Calibration {
        kind: "html",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 5.19,
            instructions_per_nanosecond: 11.7,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 4.84,
            instructions_per_nanosecond: 9.44,
        },
    },
    Calibration {
        kind: "binary",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 7.4,
            instructions_per_nanosecond: 9.22,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 8.14,
            instructions_per_nanosecond: 6.46,
        },
    },
    Calibration {
        kind: "pdf",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.484,
            instructions_per_nanosecond: 9.6,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.498,
            instructions_per_nanosecond: 6.53,
        },
    },
    Calibration {
        kind: "ole2",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 8.51,
            instructions_per_nanosecond: 13.5,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 10.1,
            instructions_per_nanosecond: 7.26,
        },
    },
    Calibration {
        kind: "tar",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.852,
            instructions_per_nanosecond: 11.0,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.898,
            instructions_per_nanosecond: 7.35,
        },
    },
    Calibration {
        kind: "pe",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.413,
            instructions_per_nanosecond: 6.44,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.457,
            instructions_per_nanosecond: 6.79,
        },
    },
    Calibration {
        kind: "bzip2",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.629,
            instructions_per_nanosecond: 11.7,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.604,
            instructions_per_nanosecond: 10.7,
        },
    },
    Calibration {
        kind: "xz",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 1.10,
            instructions_per_nanosecond: 11.2,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.517,
            instructions_per_nanosecond: 5.9,
        },
    },
    Calibration {
        kind: "7z",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 1.10,
            instructions_per_nanosecond: 11.4,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.521,
            instructions_per_nanosecond: 6.02,
        },
    },
    Calibration {
        kind: "png",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 7.06,
            instructions_per_nanosecond: 12.1,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 7.11,
            instructions_per_nanosecond: 8.06,
        },
    },
    Calibration {
        kind: "jpeg",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 10.8,
            instructions_per_nanosecond: 14.0,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 11.8,
            instructions_per_nanosecond: 9.48,
        },
    },
    Calibration {
        kind: "zip",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.0696,
            instructions_per_nanosecond: 7.96,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.0747,
            instructions_per_nanosecond: 7.09,
        },
    },
    Calibration {
        kind: "rar",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.0915,
            instructions_per_nanosecond: 7.88,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.0982,
            instructions_per_nanosecond: 6.94,
        },
    },
    Calibration {
        kind: "ooxml",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 0.506,
            instructions_per_nanosecond: 10.3,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 0.516,
            instructions_per_nanosecond: 7.63,
        },
    },
    Calibration {
        kind: "ole2-office",
        x86_64: RunnerRates {
            reference_mebibytes_per_second: 1.28,
            instructions_per_nanosecond: 9.7,
        },
        aarch64: RunnerRates {
            reference_mebibytes_per_second: 1.21,
            instructions_per_nanosecond: 6.46,
        },
    },
];

impl Calibration {
    #[must_use]
    pub fn of(kind: &str) -> Option<&'static Self> {
        CALIBRATIONS
            .iter()
            .find(|calibration| calibration.kind == kind)
    }

    #[must_use]
    pub fn instructions_per_mebibyte_at(&self, times_the_reference: f64) -> f64 {
        let rates = self.on_this_architecture();
        let nanoseconds_per_mebibyte =
            NANOSECONDS_PER_SECOND / (times_the_reference * rates.reference_mebibytes_per_second);
        nanoseconds_per_mebibyte * rates.instructions_per_nanosecond
    }

    const fn on_this_architecture(&self) -> &RunnerRates {
        if cfg!(target_arch = "x86_64") {
            &self.x86_64
        } else {
            &self.aarch64
        }
    }
}

pub struct KindMeasured {
    pub kind: String,
    pub bytes: u64,
    pub instructions_per_mebibyte: f64,
}

pub fn measured_scan_speed(image: &Path) -> Outcome<Vec<KindMeasured>> {
    exclusively_across_processes("scan-speed", || measure_scan_speed(image))
}

fn measure_scan_speed(image: &Path) -> Outcome<Vec<KindMeasured>> {
    let directory = target_directory().join("acceptance").join("scan-speed");
    let record = directory.join(format!(
        "measured-{}.json",
        measurement_key(image, include_bytes!("scan_speed.rs"))?
    ));
    if let Ok(text) = fs::read(&record) {
        return measured_from_json(&serde_json::from_slice(&text)?);
    }
    if directory.exists() {
        fs::remove_dir_all(&directory)?;
    }
    fs::create_dir_all(&directory)?;
    let empty = directory.join("empty");
    fs::create_dir(&empty)?;
    let starting = instructions_to_measure_scan(image, &[empty], &directory)?;
    let mut measured = Vec::new();
    for (kind, files) in benchmark_slices(&directory.join("slices"))? {
        let bytes = files.iter().try_fold(0u64, |total, file| {
            Ok::<u64, Failure>(total.saturating_add(fs::metadata(file)?.len()))
        })?;
        let instructions = instructions_to_measure_scan(image, &files, &directory)?;
        measured.push(KindMeasured {
            kind,
            bytes,
            instructions_per_mebibyte: per_mebibyte(instructions.saturating_sub(starting), bytes),
        });
    }
    fs::write(&record, serde_json::to_vec(&measured_to_json(&measured))?)?;
    Ok(measured)
}

#[must_use]
pub fn per_mebibyte(instructions: u64, bytes: u64) -> f64 {
    as_float(instructions) * BYTES_PER_MEBIBYTE / as_float(bytes).max(1.0)
}

const LOW_HALF: u64 = 0xffff_ffff;
const HALF_SCALE: f64 = 4_294_967_296.0;

#[must_use]
pub fn as_float(count: u64) -> f64 {
    let high = u32::try_from(count >> 32).map_or(0.0, f64::from);
    let low = u32::try_from(count & LOW_HALF).map_or(0.0, f64::from);
    high * HALF_SCALE + low
}

pub(crate) fn measurement_key(image: &Path, measuring_source: &[u8]) -> Outcome<String> {
    let mut hasher = Sha256::new();
    hasher.update(fs::read(&release_binaries()?.debar)?);
    hasher.update(include_bytes!("scan_speed.rs"));
    hasher.update(include_bytes!("windows_executable.rs"));
    hasher.update(include_bytes!("bzip2_files.rs"));
    hasher.update(include_bytes!("xz_files.rs"));
    hasher.update(include_bytes!("seven_zip_archive.rs"));
    hasher.update(include_bytes!("slices_of_composed_files.rs"));
    hasher.update(include_bytes!("ole2_document.rs"));
    hasher.update(include_bytes!("vba_project.rs"));
    hasher.update(include_bytes!("zip_archive.rs"));
    hasher.update(include_bytes!("../tests/builders/jpegs.rs"));
    hasher.update(include_bytes!("../tests/builders/rar3_compression.rs"));
    hasher.update(include_bytes!("../tests/builders/rar5_compression.rs"));
    hasher.update(include_bytes!("../tests/builders/rar_archive.rs"));
    hasher.update(measuring_source);
    hasher.update(crate::STRING_ROUTINES_FIXED_ON_X86_64);
    hasher.update(crate::SEARCH_PATH_OF_A_COUNTED_RUN);
    hasher.update(image.as_os_str().as_encoded_bytes());
    Ok(lowercase_hex(
        hasher.finalize().get(..8).unwrap_or_default(),
    ))
}

fn measured_to_json(measured: &[KindMeasured]) -> Value {
    Value::Array(
        measured
            .iter()
            .map(|kind| {
                serde_json::json!({
                    "kind": kind.kind,
                    "bytes": kind.bytes,
                    "instructions_per_mebibyte": kind.instructions_per_mebibyte,
                })
            })
            .collect(),
    )
}

fn measured_from_json(value: &Value) -> Outcome<Vec<KindMeasured>> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|kind| {
            Ok(KindMeasured {
                kind: kind["kind"]
                    .as_str()
                    .ok_or_else(|| Failure("a measurement names no kind".to_owned()))?
                    .to_owned(),
                bytes: kind["bytes"]
                    .as_u64()
                    .ok_or_else(|| Failure("a measurement holds no byte count".to_owned()))?,
                instructions_per_mebibyte: kind["instructions_per_mebibyte"]
                    .as_f64()
                    .ok_or_else(|| Failure("a measurement holds no rate".to_owned()))?,
            })
        })
        .collect()
}

#[must_use]
pub const fn this_architecture() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "aarch64"
    }
}

pub fn best_measured(kind: &str) -> Outcome<u64> {
    best_recorded(BEST_MEASURED_RECORD, kind)
}

pub(crate) fn best_recorded(record: &str, kind: &str) -> Outcome<u64> {
    let path = workspace_root().join(record);
    let record: Value = serde_json::from_slice(&fs::read(&path)?)?;
    record
        .get(this_architecture())
        .and_then(|figures| figures.get(kind))
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            Failure(format!(
                "{} records no best figure for {kind} on {}",
                path.display(),
                this_architecture()
            ))
        })
}

pub(crate) struct SliceRandom(pub(crate) u64);

impl SliceRandom {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0.wrapping_shl(13);
        self.0 ^= self.0.wrapping_shr(7);
        self.0 ^= self.0.wrapping_shl(17);
        self.0
    }

    pub(crate) fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(1);
        usize::try_from(self.next().checked_rem(bound).unwrap_or(0)).unwrap_or(0)
    }

    pub(crate) fn byte(&mut self) -> u8 {
        self.next().to_le_bytes().first().copied().unwrap_or(0)
    }

    pub(crate) fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.byte()).collect()
    }
}

const SYLLABLES: [&str; 24] = [
    "ka", "lo", "mi", "ten", "ar", "su", "pe", "rin", "do", "vel", "qu", "ish", "or", "an", "the",
    "se", "ti", "on", "ex", "um", "bra", "co", "ne", "ly",
];
const VOCABULARY_WORDS: usize = 4000;

pub(crate) fn vocabulary(random: &mut SliceRandom) -> Vec<String> {
    (0..VOCABULARY_WORDS)
        .map(|_| {
            (0..=random.below(3))
                .map(|_| {
                    SYLLABLES
                        .get(random.below(SYLLABLES.len()))
                        .copied()
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect()
}

pub(crate) fn prose(random: &mut SliceRandom, words: &[String], length: usize) -> Vec<u8> {
    let mut text = Vec::with_capacity(length.saturating_add(128));
    while text.len() < length {
        for index in 0..random.below(10).saturating_add(6) {
            if index > 0 {
                text.push(b' ');
            }
            if let Some(word) = words.get(random.below(words.len())) {
                text.extend_from_slice(word.as_bytes());
            }
        }
        text.extend_from_slice(b".\n");
    }
    text.truncate(length);
    text
}

pub(crate) fn web_page(random: &mut SliceRandom, words: &[String], length: usize) -> Vec<u8> {
    let mut page = b"<!DOCTYPE html>\n<html><head><title>page</title></head>\n<body>\n".to_vec();
    while page.len() < length {
        page.extend_from_slice(b"<p class=\"c\">");
        page.extend(prose(random, words, 200));
        page.extend_from_slice(
            b"</p>\n<script>var total = 0; for (var i = 0; i < 9; i++) { total += i; }</script>\n",
        );
    }
    page.truncate(length);
    page
}

const PDF_STREAM_LENGTH: usize = 4096;
const PDF_TRAILER: &[u8] = b"%%EOF\n";

fn pdf_document(random: &mut SliceRandom, length: usize) -> Vec<u8> {
    let mut document = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut object = 1u32;
    while document.len() < length {
        let stream = random.bytes(PDF_STREAM_LENGTH);
        document.extend_from_slice(
            format!(
                "{object} 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
                stream.len()
            )
            .as_bytes(),
        );
        document.extend(stream);
        document.extend_from_slice(b"\nendstream\nendobj\n");
        object = object.saturating_add(1);
    }
    document.truncate(length.saturating_sub(PDF_TRAILER.len()));
    document.extend_from_slice(PDF_TRAILER);
    document
}

const OLE2_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const OLE2_HEADER_LENGTH: usize = 512;

fn compound_document(random: &mut SliceRandom, length: usize) -> Vec<u8> {
    let mut compound = OLE2_MAGIC.to_vec();
    compound.resize(OLE2_HEADER_LENGTH, 0);
    compound.extend(random.bytes(length.saturating_sub(OLE2_HEADER_LENGTH)));
    compound
}

const TAR_BLOCK: usize = 512;
const TAR_MEMBER_LENGTH: usize = 8192;

fn tar_archive(random: &mut SliceRandom, words: &[String], length: usize) -> Vec<u8> {
    let mut archive = Vec::with_capacity(length);
    let mut member = 0u32;
    while archive.len().saturating_add(2 * TAR_BLOCK) < length {
        let contents = if member.is_multiple_of(2) {
            prose(random, words, TAR_MEMBER_LENGTH)
        } else {
            random.bytes(TAR_MEMBER_LENGTH)
        };
        archive.extend_from_slice(&tar_header(&format!("member-{member}.dat"), contents.len()));
        archive.extend(contents);
        member = member.saturating_add(1);
    }
    archive.resize(length, 0);
    archive
}

fn tar_header(name: &str, length: usize) -> [u8; TAR_BLOCK] {
    let mut header = [0u8; TAR_BLOCK];
    let mut put = |at: usize, field: &[u8]| {
        if let Some(slot) = header.get_mut(at..at.saturating_add(field.len())) {
            slot.copy_from_slice(field);
        }
    };
    put(0, name.as_bytes());
    put(100, b"0000644");
    put(124, format!("{length:011o}").as_bytes());
    put(257, b"ustar\0");
    put(263, b"00");
    put(148, b"        ");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    if let Some(slot) = header.get_mut(148..155) {
        slot.copy_from_slice(format!("{sum:06o}\0").as_bytes());
    }
    header
}

const PROGRAM_HEADERS_LENGTH: u32 = 0x200;
const PROGRAM_FILE_ALIGNMENT: u32 = 0x200;
const PROGRAM_SECTION_ALIGNMENT: u32 = 0x1000;
const PROGRAM_SECTIONS: u32 = 3;

pub(crate) fn windows_program(random: &mut SliceRandom, length: usize) -> Vec<u8> {
    let blocks = u32::try_from(length)
        .unwrap_or(u32::MAX)
        .saturating_sub(PROGRAM_HEADERS_LENGTH)
        / PROGRAM_FILE_ALIGNMENT;
    let section_count = PROGRAM_SECTIONS.min(blocks);
    let blocks_per_section = blocks.checked_div(section_count).unwrap_or(0);
    let mut sections = Vec::new();
    let mut raw_pointer = PROGRAM_HEADERS_LENGTH;
    let mut virtual_address = PROGRAM_SECTION_ALIGNMENT;
    for index in 1..=section_count {
        let section_blocks = if index == section_count {
            blocks.saturating_sub(blocks_per_section.saturating_mul(index.saturating_sub(1)))
        } else {
            blocks_per_section
        };
        let raw_size = section_blocks.saturating_mul(PROGRAM_FILE_ALIGNMENT);
        sections.push(WindowsSection {
            virtual_address,
            virtual_size: raw_size,
            raw_pointer,
            raw_size,
        });
        raw_pointer = raw_pointer.saturating_add(raw_size);
        virtual_address =
            virtual_address.saturating_add(raw_size.next_multiple_of(PROGRAM_SECTION_ALIGNMENT));
    }
    let program = WindowsExecutable {
        entry_point_address: PROGRAM_SECTION_ALIGNMENT,
        section_alignment: PROGRAM_SECTION_ALIGNMENT,
        file_alignment: PROGRAM_FILE_ALIGNMENT,
        headers_size: PROGRAM_HEADERS_LENGTH,
        sections,
        length,
    };
    let mut bytes = program.bytes();
    let headers_length = usize::try_from(PROGRAM_HEADERS_LENGTH).unwrap_or(usize::MAX);
    if let Some(contents) = bytes.get_mut(headers_length.min(length)..) {
        contents.copy_from_slice(&random.bytes(contents.len()));
    }
    bytes
}

pub(crate) fn slice_file(
    kind: &str,
    random: &mut SliceRandom,
    words: &[String],
    length: usize,
) -> Vec<u8> {
    match kind {
        "text" => prose(random, words, length),
        "html" => web_page(random, words, length),
        "pdf" => pdf_document(random, length),
        "ole2" => compound_document(random, length),
        "tar" => tar_archive(random, words, length),
        PE_SLICE => windows_program(random, length),
        _ => random.bytes(length),
    }
}

const SLICE_FILE_LENGTHS: [usize; 6] = [1 << 10, 1 << 14, 1 << 16, 1 << 18, 1 << 20, 1 << 21];
const SLICE_FILES_PER_LENGTH: [usize; 6] = [16, 8, 4, 2, 1, 1];
const PE_SLICE: &str = "pe";
pub(crate) const GENERATED_SLICES: [&str; 7] =
    ["text", "html", "binary", "pdf", "ole2", "tar", PE_SLICE];
pub const BZIP2_SLICE: &str = "bzip2";
pub const BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM: usize = 17 << 20;
pub const XZ_SLICE: &str = "xz";
pub const SEVEN_ZIP_SLICE: &str = "7z";
const SEVEN_ZIP_METHODS: [Method; 2] = [Method::Lzma, Method::Lzma2];
const SLICE_SEED: u64 = 0x6465_6261_725f_736c;
pub(crate) const SYSTEM_FILES: &str = "/usr/bin";
const SYSTEM_SLICE_BYTES: u64 = 4 << 20;

pub fn benchmark_slices(into: &Path) -> Outcome<Vec<(String, Vec<PathBuf>)>> {
    let mut random = SliceRandom(SLICE_SEED);
    let words = vocabulary(&mut random);
    let mut slices = Vec::new();
    for kind in GENERATED_SLICES
        .into_iter()
        .filter(|kind| *kind != PE_SLICE)
    {
        slices.push(generated_slice(into, kind, &mut random, &words)?);
    }
    slices.push((
        BZIP2_SLICE.to_owned(),
        bzip2_slice(&into.join(BZIP2_SLICE), &mut random, &words)?,
    ));
    slices.push(generated_slice(into, PE_SLICE, &mut random, &words)?);
    slices.push(("system".to_owned(), system_files()?));
    slices.push((
        XZ_SLICE.to_owned(),
        tar_archives_written_as(
            &into.join(XZ_SLICE),
            XZ_SLICE,
            &mut random,
            &words,
            |tar, _| Ok(compressed_xz_file(tar, Check::Crc64)?),
        )?,
    ));
    slices.push((
        SEVEN_ZIP_SLICE.to_owned(),
        tar_archives_written_as(
            &into.join(SEVEN_ZIP_SLICE),
            SEVEN_ZIP_SLICE,
            &mut random,
            &words,
            seven_zip_holding,
        )?,
    ));
    for (kind, pictures) in [
        ("png", png_pictures(&mut random)?),
        ("jpeg", jpeg_pictures()),
    ] {
        slices.push(slice_of(into, kind, &pictures)?);
    }
    let composed: [(&str, ComposedFile); 4] = [
        ("zip", |random, words, length, _| {
            zip_of_members(random, words, length)
        }),
        ("rar", |random, words, length, index| {
            let format = if index.is_multiple_of(2) {
                Format::Rar5
            } else {
                Format::Rar4
            };
            rar_of_members(random, words, length, format)
        }),
        ("ooxml", |random, words, length, _| {
            ooxml_document(random, words, length)
        }),
        ("ole2-office", |random, words, length, _| {
            ole2_office_document(random, words, length)
        }),
    ];
    for (kind, file) in composed {
        let files: Vec<Vec<u8>> = COMPOSED_FILE_LENGTHS
            .into_iter()
            .zip(0..)
            .map(|(length, index)| file(&mut random, &words, length, index))
            .collect();
        slices.push(slice_of(into, kind, &files)?);
    }
    Ok(slices)
}

const COMPOSED_FILE_LENGTHS: [usize; 8] = [
    1 << 13,
    1 << 13,
    1 << 15,
    1 << 15,
    1 << 17,
    1 << 17,
    1 << 18,
    1 << 18,
];

type ComposedFile = fn(&mut SliceRandom, &[String], usize, usize) -> Vec<u8>;

fn slice_of(into: &Path, kind: &str, files: &[Vec<u8>]) -> Outcome<(String, Vec<PathBuf>)> {
    let directory = into.join(kind);
    fs::create_dir_all(&directory)?;
    let mut paths = Vec::new();
    for (index, contents) in files.iter().enumerate() {
        let path = directory.join(format!("{kind}-{:08}-{index:02}", contents.len()));
        fs::write(&path, contents)?;
        paths.push(path);
    }
    Ok((kind.to_owned(), paths))
}

fn generated_slice(
    into: &Path,
    kind: &str,
    random: &mut SliceRandom,
    words: &[String],
) -> Outcome<(String, Vec<PathBuf>)> {
    let directory = into.join(kind);
    fs::create_dir_all(&directory)?;
    let mut files = Vec::new();
    for (length, count) in SLICE_FILE_LENGTHS.iter().zip(SLICE_FILES_PER_LENGTH) {
        for index in 0..count {
            let path = directory.join(format!("{kind}-{length:08}-{index}"));
            fs::write(&path, slice_file(kind, random, words, *length))?;
            files.push(path);
        }
    }
    Ok((kind.to_owned(), files))
}

fn bzip2_slice(
    directory: &Path,
    random: &mut SliceRandom,
    words: &[String],
) -> Outcome<Vec<PathBuf>> {
    fs::create_dir_all(directory)?;
    let mut files = Vec::new();
    let decoded_lengths = SLICE_FILE_LENGTHS
        .iter()
        .zip(SLICE_FILES_PER_LENGTH)
        .flat_map(|(length, count)| std::iter::repeat_n(*length, count))
        .chain([BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM]);
    for (index, length) in decoded_lengths.enumerate() {
        let path = directory.join(format!("{BZIP2_SLICE}-{length:08}-{index:02}"));
        fs::write(&path, bzip2_file(&tar_archive(random, words, length)))?;
        files.push(path);
    }
    Ok(files)
}

fn tar_archives_written_as(
    directory: &Path,
    kind: &str,
    random: &mut SliceRandom,
    words: &[String],
    written: impl Fn(&[u8], usize) -> Outcome<Vec<u8>>,
) -> Outcome<Vec<PathBuf>> {
    fs::create_dir_all(directory)?;
    let mut files = Vec::new();
    let decoded_lengths = SLICE_FILE_LENGTHS
        .iter()
        .zip(SLICE_FILES_PER_LENGTH)
        .flat_map(|(length, count)| std::iter::repeat_n(*length, count));
    for (index, length) in decoded_lengths.enumerate() {
        let path = directory.join(format!("{kind}-{length:08}-{index:02}"));
        fs::write(&path, written(&tar_archive(random, words, length), index)?)?;
        files.push(path);
    }
    Ok(files)
}

fn seven_zip_holding(tar: &[u8], index: usize) -> Outcome<Vec<u8>> {
    let method = SEVEN_ZIP_METHODS
        .get(index.checked_rem(SEVEN_ZIP_METHODS.len()).unwrap_or(0))
        .copied()
        .unwrap_or(Method::Lzma2);
    let archive = Archive::new(
        &[Folder::of(method)],
        vec![Entry::file("member.tar", tar, 0)],
    );
    Ok(seven_zip_archive(&archive)?.bytes)
}

fn system_files() -> Outcome<Vec<PathBuf>> {
    let mut system: Vec<PathBuf> = fs::read_dir(SYSTEM_FILES)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .collect();
    system.sort();
    let mut chosen = Vec::new();
    let mut bytes = 0u64;
    for path in system {
        if bytes >= SYSTEM_SLICE_BYTES {
            break;
        }
        bytes = bytes.saturating_add(fs::metadata(&path)?.len());
        chosen.push(path);
    }
    Ok(chosen)
}
