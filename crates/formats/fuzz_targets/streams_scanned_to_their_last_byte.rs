#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::io::Write;
use std::ops::{Range, RangeInclusive};
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::bzip2_files::bzip2_file;
use debar_fuzz::nullsoft_installers::{Method, installer};
use debar_fuzz::ole2_document::{Node, ole2_document};
use debar_image::{
    ByteSet, EngineFeature, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    FinishedObject, FormatModules, ObjectBytes, ObjectObserver, ScanSettings, scan_with_modules,
};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const CHOICE_BYTES: usize = 5;
const STEP_BYTES: usize = 4;
const WINDOW: usize = 32 * 1024;
const WHOLE_WINDOWS: RangeInclusive<usize> = 0..=3;
const BYTES_PAST_A_WINDOW: Range<usize> = 0..600;
const SHORTEST_CONTENT: usize = 16;
const COMPARED_AT_ONCE: usize = 4096;
const LEVELS: u32 = 10;
const LEVEL_OF_THE_MARK_IN_AN_OLE2_DOCUMENT: u32 = 6;
const GZIP_TRAILER_BYTES: usize = 8;
const ZLIB_CHECKSUM_BYTES: usize = 4;
const DEFLATED: u16 = 8;
const BYTES_BEFORE_A_FLASH_BODY: usize = 8;
const HEADER_BLOCK_OF_AN_INSTALLER: &[u8] = b"the header block, the header block";
const MAGICS: [(u32, &[u8], ObjectKind); 7] = [
    (0, b"PK\x03\x04", ObjectKind::Zip),
    (0, b"\x1f\x8b\x08", ObjectKind::Gzip),
    (0, b"BZh", ObjectKind::Bzip2),
    (0, b"%PDF-", ObjectKind::Pdf),
    (0, b"CWS", ObjectKind::Flash),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ObjectKind::Ole2),
    (
        4,
        b"\xef\xbe\xad\xdeNullsoftInst",
        ObjectKind::NullsoftInstaller,
    ),
];
const KINDS_WITHOUT_A_MAGIC: [ObjectKind; 3] = [
    ObjectKind::Untyped,
    ObjectKind::Text,
    ObjectKind::BinaryData,
];
const CARRIERS: [Carrier; 12] = [
    Carrier::Zip,
    Carrier::Gzip,
    Carrier::GzipWithoutItsTrailer,
    Carrier::Ole2,
    Carrier::Ole2WithoutTheChecksum,
    Carrier::Pdf,
    Carrier::PdfWithoutTheChecksum,
    Carrier::Flash,
    Carrier::Bzip2,
    Carrier::Installer(Method::Deflate),
    Carrier::Installer(Method::Bzip2),
    Carrier::Installer(Method::USUAL_LZMA),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carrier {
    Zip,
    Gzip,
    GzipWithoutItsTrailer,
    Ole2,
    Ole2WithoutTheChecksum,
    Pdf,
    PdfWithoutTheChecksum,
    Flash,
    Bzip2,
    Installer(Method),
}

struct Packed {
    file: Vec<u8>,
    scanned_as: Vec<u8>,
}

fn describe(builder: &mut ImageBuilder, kind: ObjectKind) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![SignatureGroup(0)],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                ..RecognitionRank::default()
            },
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

#[expect(clippy::unwrap_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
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
        builder.set_engine_features(&EngineFeature::ALL);
        for (offset, magic, kind) in MAGICS {
            builder.add_type_magic(MagicTable::Files, offset, magic, kind);
            describe(&mut builder, kind);
        }
        for kind in KINDS_WITHOUT_A_MAGIC {
            describe(&mut builder, kind);
        }
        builder.finish().unwrap()
    })
}

#[expect(clippy::unwrap_used)]
fn opened_image() -> Image<'static> {
    Image::open(compiled_image()).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

#[expect(clippy::unwrap_used)]
fn raw(content: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), level);
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}

#[expect(clippy::unwrap_used)]
fn zlib(content: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), level);
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}

#[expect(clippy::unwrap_used)]
fn gzip(content: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), level);
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}

#[expect(clippy::unwrap_used)]
fn installer_of(content: &[u8], method: Method) -> Vec<u8> {
    installer(&[HEADER_BLOCK_OF_AN_INSTALLER, content], method).unwrap()
}

fn without_the_last(bytes: usize, mut stream: Vec<u8>) -> Vec<u8> {
    stream.truncate(stream.len().saturating_sub(bytes));
    stream
}

fn as_word(length: usize) -> [u8; 4] {
    u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes()
}

fn halves(values: &[u16]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn zip_of(content: &[u8], level: Compression) -> Vec<u8> {
    let data = raw(content, level);
    let sizes = [[0; 4], as_word(data.len()), as_word(content.len())].concat();
    let local = [
        b"PK\x03\x04",
        halves(&[20, 0, DEFLATED, 0, 0]).as_slice(),
        &sizes,
        &halves(&[1, 0]),
        b"m",
        &data,
    ]
    .concat();
    let central = [
        b"PK\x01\x02",
        halves(&[20, 20, 0, DEFLATED, 0, 0]).as_slice(),
        &sizes,
        &halves(&[1, 0, 0, 0, 0]),
        &[0; 8],
        b"m",
    ]
    .concat();
    let end = [
        b"PK\x05\x06",
        halves(&[0, 0, 1, 1]).as_slice(),
        &as_word(central.len()),
        &as_word(local.len()),
        &[0; 2],
    ]
    .concat();
    [local, central, end].concat()
}

fn ole2_of(content: &[u8], stream: &[u8]) -> Vec<u8> {
    let behind_its_size = [&as_word(content.len()), stream].concat();
    ole2_document(&[Node::stream("Packed", &behind_its_size)])
}

fn pdf_of(stream: &[u8]) -> Vec<u8> {
    let object = format!(
        "%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
        stream.len()
    );
    [
        object.as_bytes(),
        stream,
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    ]
    .concat()
}

fn flash_header(magic: &[u8], content: &[u8]) -> Vec<u8> {
    let length = content.len().saturating_add(BYTES_BEFORE_A_FLASH_BODY);
    [magic, &[10], &as_word(length)].concat()
}

fn packed(carrier: Carrier, level: Compression, content: &[u8]) -> Packed {
    let marked = Compression::new(LEVEL_OF_THE_MARK_IN_AN_OLE2_DOCUMENT);
    let file = match carrier {
        Carrier::Zip => zip_of(content, level),
        Carrier::Gzip => gzip(content, level),
        Carrier::GzipWithoutItsTrailer => {
            without_the_last(GZIP_TRAILER_BYTES, gzip(content, level))
        }
        Carrier::Ole2 => ole2_of(content, &zlib(content, marked)),
        Carrier::Ole2WithoutTheChecksum => ole2_of(
            content,
            &without_the_last(ZLIB_CHECKSUM_BYTES, zlib(content, marked)),
        ),
        Carrier::Pdf => pdf_of(&zlib(content, level)),
        Carrier::PdfWithoutTheChecksum => {
            pdf_of(&without_the_last(ZLIB_CHECKSUM_BYTES, zlib(content, level)))
        }
        Carrier::Flash => {
            return Packed {
                file: [flash_header(b"CWS", content), zlib(content, level)].concat(),
                scanned_as: [&flash_header(b"FWS", content), content].concat(),
            };
        }
        Carrier::Bzip2 => bzip2_file(content),
        Carrier::Installer(method) => installer_of(content, method),
    };
    Packed {
        file,
        scanned_as: content.to_vec(),
    }
}

fn content_from(recipe: &[u8], length: usize) -> Vec<u8> {
    let mut content = Vec::with_capacity(length);
    let (steps, _) = recipe.as_chunks::<STEP_BYTES>();
    for [kind, byte, low, high] in steps.iter().copied() {
        let count = usize::from(u16::from_le_bytes([low, high]));
        let left = length.saturating_sub(content.len());
        match kind % 3 {
            0 => content.extend(std::iter::repeat_n(byte, count.min(left))),
            1 => content.extend([byte, low, high].into_iter().take(left)),
            _ => {
                let back = usize::from(byte).saturating_add(1).min(content.len());
                let from = content.len().saturating_sub(back);
                for at in 0..count.min(left) {
                    let copied = content.get(from.saturating_add(at)).copied();
                    content.push(copied.unwrap_or(byte));
                }
            }
        }
    }
    let last = content.last().copied().unwrap_or(b' ');
    content.resize(length, last);
    content
}

struct Sought<'c> {
    content: &'c [u8],
    was_scanned: bool,
}

impl Sought<'_> {
    fn is(&self, bytes: &dyn ObjectBytes) -> bool {
        let mut piece = [0u8; COMPARED_AT_ONCE];
        bytes.length() == ObjectBytes::length(self.content)
            && (0u64..)
                .step_by(COMPARED_AT_ONCE)
                .zip(self.content.chunks(COMPARED_AT_ONCE))
                .all(|(at, expected)| {
                    piece
                        .get_mut(..expected.len())
                        .is_some_and(|piece| bytes.read_at(at, piece).is_ok() && piece == expected)
                })
    }
}

impl ObjectObserver for Sought<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.was_scanned = self.was_scanned || self.is(object.bytes);
    }
}

fn one_of<T: Copy>(mut choices: impl ExactSizeIterator<Item = T>, chosen: usize) -> Option<T> {
    choices.nth(chosen.checked_rem(choices.len())?)
}

fn fuzzed(input: &[u8]) {
    let Some((&[chosen, level, windows, low, high], recipe)) =
        input.split_first_chunk::<CHOICE_BYTES>()
    else {
        return;
    };
    let past = usize::from(u16::from_le_bytes([low, high]));
    let (Some(carrier), Some(windows), Some(past)) = (
        one_of(CARRIERS.into_iter(), usize::from(chosen)),
        WHOLE_WINDOWS.clone().cycle().nth(usize::from(windows)),
        one_of(BYTES_PAST_A_WINDOW, past),
    ) else {
        return;
    };
    let length = windows
        .saturating_mul(WINDOW)
        .saturating_add(past)
        .max(SHORTEST_CONTENT);
    let content = content_from(recipe, length);
    let Packed { file, scanned_as } = packed(
        carrier,
        Compression::new(u32::from(level) % LEVELS),
        &content,
    );
    let image = opened_image();
    let mut sought = Sought {
        content: &scanned_as,
        was_scanned: false,
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &file.as_slice(),
        &ScanSettings::default(),
        FormatModules::built_in(),
        &mut sought,
    );
    drop(report);
    set_memory_limit(usize::MAX);
    assert!(
        sought.was_scanned,
        "{length} bytes in {carrier:?} were not scanned as they were packed"
    );
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
