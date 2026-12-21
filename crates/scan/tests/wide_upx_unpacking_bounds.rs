#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_image::{
    ByteSet, Category, EngineFeature, Image, ImageBuilder, Indicator, KindDescription, MagicTable,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    ExtraContentLimits, Limit, Limits, Matching, ScanReport, ScanSettings, ScanTime, Unobserved,
    UnprovedExtraContent, scan_for_a_comparison_report,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MARKER: &[u8] = b"WIDEUPXMARKERWIDEUPXMARKER";
const MARKER_AT: usize = 0x810;
const UNPACKED_AT: u32 = 0x1000;
const SECTION_ALIGNMENT: u32 = 0x1000;
const PROGRAM_BYTES: usize = 0x2_0000;
const HEADERS_BYTES: usize = 0x400;
const STORED_HEADER_BYTES: usize = 0x108;
const END_OF_STREAM_GAMMA: u32 = 0x0100_0002;

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, executable: bool) {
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
            found_at_an_offset: None,
            executable,
        },
    );
}

fn compiled_image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.set_engine_features(&[EngineFeature::UnpackUpx]);
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    for kind in [ObjectKind::Text, ObjectKind::BinaryData] {
        describe(&mut builder, kind, false);
    }
    describe(&mut builder, ObjectKind::WindowsExecutable, true);
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: MARKER
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::Detection {
                name: "Test.WideMarker",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    tag_at: usize,
    tag: u32,
    bits_used: u32,
}

impl BitWriter {
    fn bit(&mut self, set: bool) {
        if self.bits_used == 32 || self.out.is_empty() && self.bits_used == 0 {
            self.flush_tag();
            self.tag_at = self.out.len();
            self.out.extend_from_slice(&[0; 4]);
            self.tag = 0;
            self.bits_used = 0;
        }
        self.tag |= u32::from(set) << (31 - self.bits_used);
        self.bits_used += 1;
    }

    fn flush_tag(&mut self) {
        if !self.out.is_empty() {
            self.out[self.tag_at..self.tag_at + 4].copy_from_slice(&self.tag.to_le_bytes());
        }
    }

    fn finished(mut self) -> Vec<u8> {
        self.flush_tag();
        self.out
    }
}

fn nrv2b_literals(plain: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::default();
    for byte in plain {
        writer.bit(true);
        writer.out.push(*byte);
    }
    writer.bit(false);
    let bits = 32 - END_OF_STREAM_GAMMA.leading_zeros();
    for index in (0..bits - 1).rev() {
        writer.bit(END_OF_STREAM_GAMMA >> index & 1 == 1);
        writer.bit(index == 0);
    }
    writer.out.push(0xff);
    writer.finished()
}

fn decoded_program() -> Vec<u8> {
    let mut decoded = b"code of a 64-bit program ".repeat(PROGRAM_BYTES / 25);
    decoded.resize(PROGRAM_BYTES, 0);
    decoded[MARKER_AT..MARKER_AT + MARKER.len()].copy_from_slice(MARKER);
    let header_at = decoded.len();
    let mut header = vec![0u8; STORED_HEADER_BYTES];
    header[..4].copy_from_slice(b"PE\0\0");
    header[6..8].copy_from_slice(&1u16.to_le_bytes());
    header[20..22].copy_from_slice(&0xf0u16.to_le_bytes());
    header[24..26].copy_from_slice(&0x20bu16.to_le_bytes());
    header[24 + 20..24 + 24].copy_from_slice(&UNPACKED_AT.to_le_bytes());
    header[24 + 32..24 + 36].copy_from_slice(&SECTION_ALIGNMENT.to_le_bytes());
    let mut entry = [0u8; 40];
    entry[8..12].copy_from_slice(&u32::try_from(PROGRAM_BYTES).unwrap().to_le_bytes());
    entry[12..16].copy_from_slice(&UNPACKED_AT.to_le_bytes());
    header.extend(entry);
    decoded.extend(header);
    decoded.extend(u32::try_from(header_at).unwrap().to_le_bytes());
    decoded
}

fn wide_upx_packed() -> Vec<u8> {
    let decoded = decoded_program();
    let packed = nrv2b_literals(&decoded);
    let mut pack_header = [0u8; 32];
    pack_header[..4].copy_from_slice(b"UPX!");
    pack_header[4] = 13;
    pack_header[5] = 36;
    pack_header[6] = 2;
    pack_header[16..20].copy_from_slice(&u32::try_from(decoded.len()).unwrap().to_le_bytes());
    pack_header[20..24].copy_from_slice(&u32::try_from(packed.len()).unwrap().to_le_bytes());
    let summed: u32 = pack_header[4..31].iter().map(|byte| u32::from(*byte)).sum();
    pack_header[31] = u8::try_from(summed % 251).unwrap();
    let mut data = b"4.24\0".to_vec();
    data.extend(pack_header);
    data.extend(packed);
    let entry_at = data.len();
    data.extend([0x53, 0x56, 0x57, 0x55]);
    data.resize(data.len().next_multiple_of(0x200), 0);
    let raw = u32::try_from(data.len()).unwrap();
    let room = u32::try_from(decoded.len())
        .unwrap()
        .next_multiple_of(SECTION_ALIGNMENT);
    let packed_at = UNPACKED_AT + room;
    let mut file = vec![0u8; HEADERS_BYTES];
    let mut put = |at: usize, field: &[u8]| file[at..at + field.len()].copy_from_slice(field);
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &0x8664u16.to_le_bytes());
    put(0x86, &2u16.to_le_bytes());
    put(0x94, &0xf0u16.to_le_bytes());
    let optional = 0x98;
    put(optional, &0x20bu16.to_le_bytes());
    put(
        optional + 16,
        &(packed_at + u32::try_from(entry_at).unwrap()).to_le_bytes(),
    );
    put(optional + 32, &SECTION_ALIGNMENT.to_le_bytes());
    put(optional + 36, &0x200u32.to_le_bytes());
    put(
        optional + 56,
        &(packed_at + raw.next_multiple_of(SECTION_ALIGNMENT)).to_le_bytes(),
    );
    put(optional + 60, &0x400u32.to_le_bytes());
    put(optional + 108, &16u32.to_le_bytes());
    for (index, (virtual_size, address, raw_size, raw_at)) in [
        (room, UNPACKED_AT, 0, 0u32),
        (
            raw.next_multiple_of(SECTION_ALIGNMENT),
            packed_at,
            raw,
            0x400,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = optional + 0xf0 + index * 40;
        put(at + 8, &virtual_size.to_le_bytes());
        put(at + 12, &address.to_le_bytes());
        put(at + 16, &raw_size.to_le_bytes());
        put(at + 20, &raw_at.to_le_bytes());
    }
    file.extend(data);
    file
}

fn scanned_with(limits: &Limits) -> ScanReport {
    let compiled = compiled_image();
    let image = Image::open(&compiled).unwrap();
    let file = wide_upx_packed();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: *limits,
        ..ScanSettings::default()
    };
    scan_for_a_comparison_report(
        &image,
        &file.as_slice(),
        &settings,
        UnprovedExtraContent::Scanned,
        &mut Unobserved,
    )
}

fn limits_of(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|event| event.limit).collect()
}

fn detected(report: &ScanReport) -> bool {
    report
        .reported
        .iter()
        .any(|reported| reported.name.starts_with("Test.WideMarker"))
}

#[test]
fn an_unproved_wide_upx_image_is_unpacked_and_scanned() {
    let report = scanned_with(&Limits::default());
    assert!(detected(&report), "{:?}", report.reported);
    assert_eq!(limits_of(&report), [Limit::NotBuilt]);
}

#[test]
fn a_wide_upx_image_past_the_decoder_bound_is_left_packed_naming_decoder() {
    let report = scanned_with(&Limits {
        largest_decoder_history: u64::try_from(PROGRAM_BYTES).unwrap(),
        ..Limits::default()
    });
    assert!(!detected(&report), "{:?}", report.reported);
    assert!(
        limits_of(&report).contains(&Limit::LargestDecoderHistory),
        "{:?}",
        limits_of(&report)
    );
}

#[test]
fn unpacking_a_wide_upx_image_counts_against_the_added_scan_time() {
    let report = scanned_with(&Limits {
        extra_content: ExtraContentLimits {
            longest_added_scan: ScanTime::from_milliseconds(0),
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    });
    assert!(!detected(&report), "{:?}", report.reported);
    let limits = limits_of(&report);
    assert!(limits.contains(&Limit::AddedScanTime), "{limits:?}");
    assert!(!limits.contains(&Limit::ScanTime), "{limits:?}");
}
