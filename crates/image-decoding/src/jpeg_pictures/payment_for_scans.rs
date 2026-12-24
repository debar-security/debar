#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::io::Cursor;

use super::written_jpegs::{
    END_OF_IMAGE, FrameEntry, PROGRESSIVE_FRAME, QUANTISATION_TABLES, START_OF_IMAGE, frame_header,
    huffman_table, scan_header, segment,
};
use crate::{NoFingerprint, PictureFormat, PictureWork, picture_fingerprint};

const SIDE: usize = 256;
const BLOCKS: u64 = (SIDE as u64 / 8) * (SIDE as u64 / 8);
const SCANS_WITHOUT_DATA: u64 = 98;
const SYMBOLS_OF_A_BLOCK: u64 = 63;
const SYMBOLS_PAID_AS_ONE_BLOCK: u64 = 4;
const BLOCKS_PAID_AHEAD_FOR_A_BLOCK_AND_SCAN: u64 = 8;

#[derive(Clone, Copy)]
enum QuantisationAfterTheFirstScan {
    Absent,
    Present,
}

fn scans_without_data(after_the_first_scan: QuantisationAfterTheFirstScan) -> Vec<u8> {
    let mut quantisation = vec![0];
    quantisation.extend([1; 64]);
    let mut out = START_OF_IMAGE.to_vec();
    segment(&mut out, QUANTISATION_TABLES, &quantisation);
    let entry = FrameEntry {
        id: 1,
        sampling: (1, 1),
        quantisation_table: 0,
    };
    frame_header(&mut out, PROGRESSIVE_FRAME, (SIDE, SIDE), &[entry]);
    let mut counts = [0; 16];
    counts[0] = 1;
    huffman_table(&mut out, 0x00, counts, &[0]);
    huffman_table(&mut out, 0x10, counts, &[0x01]);
    scan_header(&mut out, &[(1, 0)], (0, 0), (0, 0));
    out.extend(std::iter::repeat_n(
        0,
        usize::try_from(BLOCKS / 8).unwrap_or(0),
    ));
    if matches!(after_the_first_scan, QuantisationAfterTheFirstScan::Present) {
        segment(&mut out, QUANTISATION_TABLES, &quantisation);
    }
    for _ in 0..SCANS_WITHOUT_DATA {
        scan_header(&mut out, &[(1, 0)], (1, 63), (0, 0));
    }
    out.extend(END_OF_IMAGE);
    out
}

fn paid_for(
    object: &[u8],
    mut pay: impl FnMut(PictureWork) -> Result<(), ()>,
) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(object),
        object.len() as u64,
        None,
        &mut pay,
    )
}

fn blocks_paid(object: &[u8]) -> (u64, u64) {
    let (mut in_all, mut for_symbols) = (0, 0);
    let fingerprint = paid_for(object, |work| {
        in_all += work.blocks_scanned;
        let only_blocks = PictureWork {
            blocks_scanned: work.blocks_scanned,
            ..PictureWork::NONE
        };
        if work == only_blocks {
            for_symbols += work.blocks_scanned;
        }
        Ok(())
    });
    assert!(fingerprint.is_ok(), "{fingerprint:?}");
    (in_all, for_symbols)
}

fn assert_refusing_midway_stops(object: &[u8], refused_past: u64) {
    let (mut in_all, mut refusals) = (0, 0);
    let fingerprint = paid_for(object, |work| {
        assert_eq!(refusals, 0, "asked again after a refusal");
        in_all += work.blocks_scanned;
        if in_all > refused_past {
            refusals += 1;
            return Err(());
        }
        Ok(())
    });
    assert_eq!(fingerprint, Err(NoFingerprint::Unpaid(())));
}

#[test]
fn progressive_scans_without_data_are_paid_for_by_the_symbols_they_are_read_as() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Absent);
    let least = SCANS_WITHOUT_DATA * BLOCKS * SYMBOLS_OF_A_BLOCK / SYMBOLS_PAID_AS_ONE_BLOCK;
    let (in_all, for_symbols) = blocks_paid(&object);
    assert!(for_symbols >= least, "{for_symbols} of {least}");
    assert_refusing_midway_stops(&object, in_all / 2);
}

#[test]
fn progressive_scans_without_data_read_by_the_held_decoder_are_paid_for_beforehand() {
    let object = scans_without_data(QuantisationAfterTheFirstScan::Present);
    let least = SCANS_WITHOUT_DATA * BLOCKS * BLOCKS_PAID_AHEAD_FOR_A_BLOCK_AND_SCAN;
    let (in_all, for_symbols) = blocks_paid(&object);
    assert_eq!(for_symbols, 0);
    assert!(in_all >= least, "{in_all} of {least}");
    assert_refusing_midway_stops(&object, in_all / 2);
}
