#![forbid(unsafe_code)]

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, EngineFeature, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{Completion, Limit, ObjectBytes, ScanReport, ScanSettings, Unobserved, scan};

const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b, 0x08];
const FLASH_MAGIC: &[u8] = b"CWS";
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const SCAN_TIME: &str = "10ms";
const EMPTY_BLOCKS: usize = 100_000;
const GZIP_HEADER: &[u8] = &[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
const EMPTY_FIXED_BLOCK_BITS: [(u32, u32); 3] = [(0, 1), (1, 2), (0, 7)];
const ZIP_DEFLATE: u16 = 8;
const ZIP_DEFLATE64: u16 = 9;
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

type Outcome = Result<(), Box<dyn std::error::Error>>;

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    filled: u32,
}

impl Bits {
    fn put(&mut self, value: u32, count: u32) {
        for bit in 0..count {
            if self.filled.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if (value >> bit) & 1 == 1
                && let Some(last) = self.bytes.last_mut()
            {
                *last |= 1 << (self.filled % 8);
            }
            self.filled = self.filled.saturating_add(1);
        }
    }

    fn last_block(&mut self) {
        self.put(1, 1);
        self.put(1, 2);
        self.put(0, 7);
    }
}

fn empty_fixed_blocks(blocks: usize) -> Vec<u8> {
    let mut bits = Bits::default();
    for _ in 0..blocks {
        for (value, count) in EMPTY_FIXED_BLOCK_BITS {
            bits.put(value, count);
        }
    }
    bits.last_block();
    bits.bytes
}

fn empty_dynamic_blocks(blocks: usize) -> Vec<u8> {
    let mut bits = Bits::default();
    for _ in 0..blocks {
        bits.put(0, 1);
        bits.put(2, 2);
        bits.put(0, 5);
        bits.put(0, 5);
        bits.put(15, 4);
        for symbol in CODE_LENGTH_ORDER {
            bits.put(u32::from(symbol == 1 || symbol == 18), 3);
        }
        bits.put(1, 1);
        bits.put(138 - 11, 7);
        bits.put(1, 1);
        bits.put(118 - 11, 7);
        bits.put(0, 1);
        bits.put(0, 1);
        bits.put(0, 1);
    }
    bits.last_block();
    bits.bytes
}

fn zlib_of(deflate: &[u8]) -> Vec<u8> {
    let mut zlib = vec![0x78, 0x01];
    zlib.extend_from_slice(deflate);
    zlib.extend_from_slice(&1u32.to_be_bytes());
    zlib
}

fn flash_of(deflate: &[u8]) -> Vec<u8> {
    let mut flash = FLASH_MAGIC.to_vec();
    flash.push(10);
    flash.extend_from_slice(&8u32.to_le_bytes());
    flash.extend_from_slice(&zlib_of(deflate));
    flash
}

fn gzip_member(deflate: &[u8]) -> Vec<u8> {
    let mut member = GZIP_HEADER.to_vec();
    member.extend_from_slice(deflate);
    member.extend_from_slice(&[0; 8]);
    member
}

fn empty_gzip_members(members: usize) -> Vec<u8> {
    gzip_member(&empty_fixed_blocks(0)).repeat(members)
}

fn zip_of(method: u16, compressed: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let name = b"a.txt";
    let size = u32::try_from(compressed.len())?;
    let name_length = u16::try_from(name.len())?;
    let mut zip = ZIP_MAGIC.to_vec();
    for half in [20u16, 0, method, 0, 0] {
        zip.extend_from_slice(&half.to_le_bytes());
    }
    for word in [0u32, size, 0] {
        zip.extend_from_slice(&word.to_le_bytes());
    }
    zip.extend_from_slice(&name_length.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(compressed);
    let directory_at = u32::try_from(zip.len())?;
    let mut directory = b"PK\x01\x02".to_vec();
    for half in [20u16, 20, 0, method, 0, 0] {
        directory.extend_from_slice(&half.to_le_bytes());
    }
    for word in [0u32, size, 0] {
        directory.extend_from_slice(&word.to_le_bytes());
    }
    for half in [name_length, 0, 0, 0, 0] {
        directory.extend_from_slice(&half.to_le_bytes());
    }
    directory.extend_from_slice(&0u32.to_le_bytes());
    directory.extend_from_slice(&0u32.to_le_bytes());
    directory.extend_from_slice(name);
    let directory_length = u32::try_from(directory.len())?;
    zip.extend_from_slice(&directory);
    zip.extend_from_slice(b"PK\x05\x06");
    for half in [0u16, 0, 1, 1] {
        zip.extend_from_slice(&half.to_le_bytes());
    }
    zip.extend_from_slice(&directory_length.to_le_bytes());
    zip.extend_from_slice(&directory_at.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    Ok(zip)
}

fn image_typing(kinds: &[(&[u8], ObjectKind)]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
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
    builder.set_engine_features(&[
        EngineFeature::ArchiveGzip,
        EngineFeature::ArchiveZip,
        EngineFeature::DocumentSwf,
    ]);
    for (magic, kind) in kinds {
        builder.add_type_magic(MagicTable::Files, 0, magic, *kind);
    }
    let described = kinds
        .iter()
        .map(|(_, kind)| *kind)
        .chain([ObjectKind::Text, ObjectKind::BinaryData]);
    for kind in described {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::NotMatched,
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    Ok(builder.finish()?)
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

fn scanned_within_the_scan_time(
    magic: &[u8],
    kind: ObjectKind,
    file: &[u8],
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let image = image_typing(&[(magic, kind)])?;
    let image = Image::open(&image)?;
    let settings: ScanSettings<'static> = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![("limits.scan-work".to_owned(), SCAN_TIME.to_owned())],
    })?
    .scan_settings();
    Ok(scan(&image, &Held(file), &settings, &mut Unobserved))
}

fn assert_stopped_at_the_scan_work_limit(report: &ScanReport, what: &str) {
    assert!(
        matches!(report.completion, Completion::LimitReached)
            && report
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::ScanTime),
        "{what} within {SCAN_TIME}: {} work units, {:?}, {:?}",
        report.work_spent,
        report.completion,
        report.limits
    );
}

#[test]
fn a_flash_file_of_empty_dynamic_deflate_blocks_stops_at_the_scan_work_limit() -> Outcome {
    let flash = flash_of(&empty_dynamic_blocks(EMPTY_BLOCKS));

    let report = scanned_within_the_scan_time(FLASH_MAGIC, ObjectKind::Flash, &flash)?;

    assert_stopped_at_the_scan_work_limit(&report, "empty dynamic blocks in a Flash file");
    Ok(())
}

#[test]
fn a_gzip_file_of_empty_members_stops_at_the_scan_work_limit() -> Outcome {
    let gzip = empty_gzip_members(EMPTY_BLOCKS);

    let report = scanned_within_the_scan_time(GZIP_MAGIC, ObjectKind::Gzip, &gzip)?;

    assert_stopped_at_the_scan_work_limit(&report, "empty gzip members");
    Ok(())
}

#[test]
fn a_gzip_member_of_empty_fixed_deflate_blocks_stops_at_the_scan_work_limit() -> Outcome {
    let gzip = gzip_member(&empty_fixed_blocks(EMPTY_BLOCKS));

    let report = scanned_within_the_scan_time(GZIP_MAGIC, ObjectKind::Gzip, &gzip)?;

    assert_stopped_at_the_scan_work_limit(&report, "empty fixed blocks in a gzip member");
    Ok(())
}

#[test]
fn a_zip_member_of_empty_dynamic_deflate_blocks_stops_at_the_scan_work_limit() -> Outcome {
    let zip = zip_of(ZIP_DEFLATE, &empty_dynamic_blocks(EMPTY_BLOCKS))?;

    let report = scanned_within_the_scan_time(ZIP_MAGIC, ObjectKind::Zip, &zip)?;

    assert_stopped_at_the_scan_work_limit(&report, "empty dynamic blocks in a deflated zip member");
    Ok(())
}

#[test]
fn a_zip_member_of_empty_fixed_deflate64_blocks_stops_at_the_scan_work_limit() -> Outcome {
    let zip = zip_of(ZIP_DEFLATE64, &empty_fixed_blocks(EMPTY_BLOCKS))?;

    let report = scanned_within_the_scan_time(ZIP_MAGIC, ObjectKind::Zip, &zip)?;

    assert_stopped_at_the_scan_work_limit(&report, "empty fixed blocks in a Deflate64 zip member");
    Ok(())
}
