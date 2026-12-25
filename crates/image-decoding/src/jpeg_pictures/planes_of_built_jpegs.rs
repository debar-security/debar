#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]

use std::io::Cursor;

use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_jpeg::JpegDecoder;

use super::decoder_options;
use super::held_decoder_planes::{Way, held_plane, way_read_as_the_held_decoder_reads};
use super::written_jpegs::{
    ADOBE, BASELINE_FRAME, BitWriter, COMMENT, END_OF_IMAGE, FrameEntry, PROGRESSIVE_FRAME,
    QUANTISATION_TABLES, RESTART_INTERVAL, START_OF_IMAGE, START_OF_SCAN, TRANSFORM_YCBCR, adobe,
    frame_header, huffman_table, scan_header, segment, size_of_magnitude,
};
use crate::{NoFingerprint, PictureFormat, picture_fingerprint};

#[path = "../../../../acceptance/tests/builders/jpegs.rs"]
pub(super) mod jpegs;

const TRANSFORM_UNCONVERTED: u8 = 0;
const COARSE_FIRST_QUANTISER: u8 = 40;
const RGB_IDS: [u8; 3] = *b"RGB";

fn marker_at(bytes: &[u8], marker: u8, nth: usize) -> usize {
    bytes
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == [0xff, marker])
        .nth(nth)
        .unwrap()
        .0
}

fn end_of_segment(bytes: &[u8], at: usize) -> usize {
    at + 2 + usize::from(u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]))
}

fn inserted(bytes: &[u8], at: usize, segment: &[u8]) -> Vec<u8> {
    [&bytes[..at], segment, &bytes[at..]].concat()
}

fn coarsely_quantised(mut bytes: Vec<u8>) -> Vec<u8> {
    let table = marker_at(&bytes, QUANTISATION_TABLES, 0);
    bytes[table + 5] = COARSE_FIRST_QUANTISER;
    bytes
}

fn with_rgb_component_ids(mut bytes: Vec<u8>, frame: u8) -> Vec<u8> {
    let entries = marker_at(&bytes, frame, 0) + 10;
    for (position, id) in RGB_IDS.iter().enumerate() {
        bytes[entries + 3 * position] = *id;
    }
    let scans: Vec<usize> = bytes
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == [0xff, START_OF_SCAN])
        .map(|(at, _)| at)
        .collect();
    for scan in scans {
        for listed in 0..usize::from(bytes[scan + 4]) {
            let id = &mut bytes[scan + 5 + 2 * listed];
            *id = RGB_IDS[usize::from(*id - 1)];
        }
    }
    bytes
}

fn assert_the_colours_tell_luma_from_grey(name: &str, bytes: &[u8]) {
    let mut luma = vec![0; 96 * 64];
    let options = decoder_options().jpeg_set_out_colorspace(ColorSpace::Luma);
    JpegDecoder::new_with_options(ZCursor::new(bytes), options)
        .decode_into(&mut luma)
        .unwrap();
    assert_ne!(held_plane(bytes).unwrap(), luma, "{name}");
}

#[test]
fn a_progressive_picture_is_left_to_the_held_decoder_only_where_its_colours_are_named_again_after_a_scan()
 {
    let plain = coarsely_quantised(jpegs::colour(96, 64, (1, 1)).progressive(0).encoded());
    assert_the_colours_tell_luma_from_grey("as built", &plain);
    let named_rgb = [
        (
            "by its ids",
            with_rgb_component_ids(plain.clone(), PROGRESSIVE_FRAME),
        ),
        (
            "by a first Adobe segment",
            inserted(&plain, 2, &adobe(TRANSFORM_UNCONVERTED)),
        ),
    ];
    for (naming, picture) in named_rgb {
        let after_the_frame = end_of_segment(&picture, marker_at(&picture, PROGRESSIVE_FRAME, 0));
        let between_scans = marker_at(&picture, START_OF_SCAN, 1);
        for (place, at, left_to_the_held_decoder) in [
            ("frame", after_the_frame, false),
            ("first scan", between_scans, true),
        ] {
            let renamed = inserted(&picture, at, &adobe(TRANSFORM_YCBCR));
            let name = format!("RGB {naming}, YCbCr after the {place}");
            let way = way_read_as_the_held_decoder_reads(&name, &renamed);
            assert_eq!(
                way == Way::TheHeldDecoder,
                left_to_the_held_decoder,
                "{name}: {way:?}"
            );
        }
    }
}

#[test]
fn a_baseline_picture_whose_colours_are_named_again_after_a_row_is_read_as_the_held_decoder_reads_it()
 {
    let picture = coarsely_quantised(jpegs::colour(96, 64, (1, 1)).encoded());
    for (first, second) in [
        (TRANSFORM_UNCONVERTED, TRANSFORM_YCBCR),
        (TRANSFORM_YCBCR, TRANSFORM_UNCONVERTED),
    ] {
        let picture = inserted(&picture, 2, &adobe(first));
        let scan = end_of_segment(&picture, marker_at(&picture, START_OF_SCAN, 0));
        for eighths in 1..8 {
            let at = scan + (picture.len() - 2 - scan) * eighths / 8;
            let at = at + usize::from(picture[at - 1] == 0xff);
            let renamed = inserted(&picture, at, &adobe(second));
            let name = format!("transform {first}, then {second} {eighths} eighths into the scan");
            let way = way_read_as_the_held_decoder_reads(&name, &renamed);
            assert_eq!(way, Way::EveryColour, "{name}");
        }
    }
}

fn with_a_fourth_component_named_in_the_frame(bytes: &[u8]) -> Vec<u8> {
    let frame = marker_at(bytes, PROGRESSIVE_FRAME, 0);
    let end = end_of_segment(bytes, frame);
    let mut header = bytes[frame..end].to_vec();
    header[9] = 4;
    header.extend([4, 0x11, 0]);
    let length = (header.len() - 2) as u16;
    header[2..4].copy_from_slice(&length.to_be_bytes());
    [
        &bytes[..frame],
        &header,
        &adobe(TRANSFORM_YCBCR),
        &bytes[end..],
    ]
    .concat()
}

#[test]
fn a_progressive_four_component_picture_said_to_be_ycbcr_after_its_frame_gets_no_fingerprint() {
    let three = jpegs::colour(96, 64, (1, 1)).progressive(0).encoded();
    let four = with_a_fourth_component_named_in_the_frame(&three);
    assert!(four.windows(2).any(|pair| pair == [0xff, ADOBE]));
    let way = way_read_as_the_held_decoder_reads("four components said to be YCbCr", &four);
    assert_eq!(way, Way::TheHeldDecoder);
    let fingerprint = picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(four.as_slice()),
        four.len() as u64,
        None,
        |_| Ok::<(), ()>(()),
    );
    assert!(
        matches!(
            fingerprint,
            Err(NoFingerprint::Damaged | NoFingerprint::DecoderPanicked)
        ),
        "{fingerprint:?}"
    );
}

const PAST_THE_END_CODE: (u32, u32) = (0b0, 1);
const SIXTEEN_ZEROS_CODE: (u32, u32) = (0b10, 2);
const ZERO_RUN_OF_SIXTEEN: u8 = 0xf0;
const END_OF_BLOCK: u8 = 0;

#[derive(Debug, Clone, Copy)]
struct PastTheLastPlace {
    value: i32,
    first_quantiser: u16,
    last_quantiser: u16,
    first_coefficient: i32,
}

impl PastTheLastPlace {
    fn picture(self, components: u8) -> Vec<u8> {
        let size = size_of_magnitude(self.value);
        let mut out = START_OF_IMAGE.to_vec();
        let mut quantisation = vec![0x10];
        for place in 0..64 {
            let quantiser = match place {
                0 => self.first_quantiser,
                63 => self.last_quantiser,
                _ => 1,
            };
            quantisation.extend(quantiser.to_be_bytes());
        }
        segment(&mut out, QUANTISATION_TABLES, &quantisation);
        let entries: Vec<FrameEntry> = (1..=components)
            .map(|id| FrameEntry {
                id,
                sampling: (1, 1),
                quantisation_table: 0,
            })
            .collect();
        frame_header(&mut out, BASELINE_FRAME, (16, 8), &entries);
        let mut dc_counts = [0; 16];
        dc_counts[3] = 12;
        huffman_table(&mut out, 0x00, dc_counts, &(0..12).collect::<Vec<_>>());
        let mut ac_counts = [0; 16];
        ac_counts[..3].fill(1);
        let past_the_end = 0xf0 | size as u8;
        huffman_table(
            &mut out,
            0x10,
            ac_counts,
            &[past_the_end, ZERO_RUN_OF_SIXTEEN, END_OF_BLOCK],
        );
        let scanned: Vec<(u8, u8)> = (1..=components).map(|id| (id, 0)).collect();
        scan_header(&mut out, &scanned, (0, 63), (0, 0));
        out.extend(self.two_units(components, size));
        out.extend(END_OF_IMAGE);
        out
    }

    fn two_units(self, components: u8, size: u32) -> Vec<u8> {
        let mut bits = BitWriter::default();
        for unit in 0..2 {
            for _ in 0..components {
                let difference = if unit == 0 { self.first_coefficient } else { 0 };
                let category = size_of_magnitude(difference);
                bits.put(category, 4);
                bits.put_magnitude(difference, category);
                for _ in 0..3 {
                    bits.put(SIXTEEN_ZEROS_CODE.0, SIXTEEN_ZEROS_CODE.1);
                }
                bits.put(PAST_THE_END_CODE.0, PAST_THE_END_CODE.1);
                bits.put_magnitude(self.value, size);
            }
        }
        bits.finish()
    }
}

#[test]
fn a_value_written_past_the_last_place_of_a_block_is_read_as_the_held_decoder_reads_it() {
    let written = |value, first_quantiser, last_quantiser| PastTheLastPlace {
        value,
        first_quantiser,
        last_quantiser,
        first_coefficient: 1_000,
    };
    let flat = [
        written(9, 4_000, 0),
        written(100, 4_000, 0),
        written(200, 4_000, 1),
        written(-200, 4_000, 1),
        written(200, 16, 1),
        written(9, 16, 1),
        written(100, 1, 200),
    ];
    let transformed = [written(9, 4_000, 1), written(100, 4_000, 7)];
    for components in [1, 3] {
        for case in flat {
            let name = format!("{case:?}, {components} components");
            let way = way_read_as_the_held_decoder_reads(&name, &case.picture(components));
            assert!(
                matches!(way, Way::EveryColour | Way::TheLumaWhereNoChannelIsClamped),
                "{name}: {way:?}"
            );
        }
        for case in transformed {
            let name = format!("{case:?}, {components} components");
            way_read_as_the_held_decoder_reads(&name, &case.picture(components));
        }
    }
}

#[test]
fn a_coefficient_at_a_zero_quantiser_leaves_a_progressive_block_flat() {
    for first_coefficient in [200, 500, 1_000, 2_000] {
        let mut out = START_OF_IMAGE.to_vec();
        let mut quantisation = vec![0x10];
        quantisation.extend(4_000_u16.to_be_bytes());
        quantisation.extend([0; 126]);
        segment(&mut out, QUANTISATION_TABLES, &quantisation);
        let entry = FrameEntry {
            id: 1,
            sampling: (1, 1),
            quantisation_table: 0,
        };
        frame_header(&mut out, PROGRESSIVE_FRAME, (8, 8), &[entry]);
        let mut dc_counts = [0; 16];
        dc_counts[3] = 12;
        huffman_table(&mut out, 0x00, dc_counts, &(0..12).collect::<Vec<_>>());
        let mut ac_counts = [0; 16];
        ac_counts[..2].fill(1);
        huffman_table(&mut out, 0x10, ac_counts, &[0x0a, END_OF_BLOCK]);
        scan_header(&mut out, &[(1, 0)], (0, 0), (0, 0));
        let mut bits = BitWriter::default();
        let category = size_of_magnitude(first_coefficient);
        bits.put(category, 4);
        bits.put_magnitude(first_coefficient, category);
        out.extend(bits.finish());
        scan_header(&mut out, &[(1, 0)], (1, 63), (0, 0));
        let mut bits = BitWriter::default();
        bits.put(0b0, 1);
        bits.put_magnitude(1_000, 10);
        bits.put(0b10, 2);
        out.extend(bits.finish());
        out.extend(END_OF_IMAGE);
        let name = format!("first coefficient {first_coefficient}");
        let way = way_read_as_the_held_decoder_reads(&name, &out);
        assert_eq!(way, Way::EveryColour, "{name}");
    }
}

#[test]
fn a_progressive_picture_with_tables_restarts_and_comments_between_its_scans_is_decoded_by_rows() {
    let picture = jpegs::colour(96, 64, (1, 1)).progressive(0).encoded();
    let between_scans = marker_at(&picture, START_OF_SCAN, 1);
    let mut interval = Vec::new();
    segment(&mut interval, RESTART_INTERVAL, &[0, 0]);
    let mut comment = Vec::new();
    segment(&mut comment, COMMENT, b"between two scans");
    let mut table = Vec::new();
    let mut counts = [0; 16];
    counts[0] = 1;
    huffman_table(&mut table, 0x13, counts, &[END_OF_BLOCK]);
    for (name, segments) in [
        ("a restart interval", interval),
        ("a comment", comment),
        ("a table", table),
    ] {
        let picture = inserted(&picture, between_scans, &segments);
        let way = way_read_as_the_held_decoder_reads(name, &picture);
        assert_eq!(way, Way::TheLumaWhereNoChannelIsClamped, "{name}");
    }
    let restarting = jpegs::colour(96, 64, (1, 1))
        .progressive(0)
        .restarting_every(5)
        .encoded();
    let way = way_read_as_the_held_decoder_reads("restarting", &restarting);
    assert_eq!(way, Way::TheLumaWhereNoChannelIsClamped);
}

#[test]
fn a_progressive_scan_of_one_component_over_the_first_place_and_others_is_not_decoded() {
    let picture = jpegs::grey(96, 64).progressive(0).encoded();
    let second_scan = marker_at(&picture, START_OF_SCAN, 1);
    let mut widened = picture;
    widened[second_scan + 7] = 0;
    let way = way_read_as_the_held_decoder_reads("a band from the first place on", &widened);
    assert_eq!(way, Way::EveryColour);
}
