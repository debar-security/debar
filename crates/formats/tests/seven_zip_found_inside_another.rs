#![forbid(unsafe_code)]

use debar_formats::{
    ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, FormatModule, Limit,
    ModuleContext, ModuleError, Object, ProducedBytesHeld, Reached, Room, SEVEN_ZIP_ARCHIVES,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

const SIGNATURE_AND_VERSION: &[u8] = b"7z\xbc\xaf\x27\x1c\x00\x04";
const START_HEADER_AFTER_THE_VERSION_BYTES: usize = 24;
const LARGEST_DECODER_HISTORY: u64 = 16;
const HEADER_MARK: [u8; 2] = [0x01, 0x04];
const HEADER_AFTER_ITS_MARK_BYTES: usize = 40;
const LARGEST_HEADER_ALLOCATED: u64 = 1 << 30;
const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

struct ZerosAfterAStartHeader {
    start_header: Vec<u8>,
    length: u64,
}

impl ObjectBytes for ZerosAfterAStartHeader {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        into.fill(0);
        let header_bytes = self
            .start_header
            .get(usize::try_from(offset).unwrap_or(usize::MAX)..);
        for (slot, byte) in into.iter_mut().zip(header_bytes.unwrap_or_default()) {
            *slot = *byte;
        }
        Ok(())
    }
}

fn context(held: &ProducedBytesHeld, found_inside_another: bool) -> ModuleContext<'_> {
    ModuleContext::new(
        ContextOfTheObject {
            room: UNBOUNDED,
            room_to_produce: u64::MAX,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history: LARGEST_DECODER_HISTORY,
            found_inside_another,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::SevenZip,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
}

fn limits_reached_opening(archive: Vec<u8>) -> Result<Vec<Reached>, ModuleError> {
    limits_reached_opening_found(Object::held(archive, WorkMeter::unlimited()), true)
}

fn limits_reached_opening_found(
    archive: Object<'_>,
    found_inside_another: bool,
) -> Result<Vec<Reached>, ModuleError> {
    let held = ProducedBytesHeld::default();
    let mut opening = context(&held, found_inside_another);
    let mut entries = SEVEN_ZIP_ARCHIVES.open(archive, &mut opening)?;
    let mut reached = opening.into_refusals();
    loop {
        let mut reading = context(&held, found_inside_another);
        let output = entries.next(&mut reading);
        reached.extend(reading.into_refusals());
        if output?.is_none() {
            return Ok(reached);
        }
    }
}

#[test]
fn a_zeroed_start_header_whose_header_recovered_from_the_end_is_past_the_decoder_history_names_the_decoder_limit()
-> Result<(), ModuleError> {
    let mut archive = SIGNATURE_AND_VERSION.to_vec();
    archive.resize(
        archive
            .len()
            .saturating_add(START_HEADER_AFTER_THE_VERSION_BYTES),
        0,
    );
    archive.extend_from_slice(&HEADER_MARK);
    archive.resize(
        archive.len().saturating_add(HEADER_AFTER_ITS_MARK_BYTES),
        0xaa,
    );

    let reached = limits_reached_opening(archive)?;

    assert_eq!(reached, [Reached::Silently(Limit::LargestDecoderHistory)]);
    Ok(())
}

fn bare_signature_with_a_start_header_failing_its_check(
    next_header_length: u64,
    bytes_after_the_start_header: u64,
) -> Vec<u8> {
    let mut archive = SIGNATURE_AND_VERSION.to_vec();
    archive.extend_from_slice(&[0xff; 4]);
    archive.extend_from_slice(&0u64.to_le_bytes());
    archive.extend_from_slice(&next_header_length.to_le_bytes());
    archive.extend_from_slice(&[0u8; 4]);
    archive.resize(
        archive
            .len()
            .saturating_add(usize::try_from(bytes_after_the_start_header).unwrap_or(0)),
        0xaa,
    );
    archive
}

#[test]
fn a_start_header_failing_its_check_before_a_next_header_within_it_past_the_decoder_history_names_the_decoder_limit()
-> Result<(), ModuleError> {
    let next_header_length = LARGEST_DECODER_HISTORY.saturating_add(1);

    let reached = limits_reached_opening(bare_signature_with_a_start_header_failing_its_check(
        next_header_length,
        next_header_length,
    ))?;

    assert_eq!(reached, [Reached::Silently(Limit::LargestDecoderHistory)]);
    Ok(())
}

#[test]
fn a_start_header_failing_its_check_before_a_next_header_past_the_end_names_nothing()
-> Result<(), ModuleError> {
    let next_header_length = LARGEST_DECODER_HISTORY.saturating_add(1);

    let reached = limits_reached_opening(bare_signature_with_a_start_header_failing_its_check(
        next_header_length,
        next_header_length.saturating_sub(1),
    ))?;

    assert_eq!(reached, []);
    Ok(())
}

fn start_header_failing_its_check(next_header_length: u64) -> Vec<u8> {
    let mut start_header = SIGNATURE_AND_VERSION.to_vec();
    start_header.extend_from_slice(&[0xff; 4]);
    start_header.extend_from_slice(&0u64.to_le_bytes());
    start_header.extend_from_slice(&next_header_length.to_le_bytes());
    start_header.extend_from_slice(&[0u8; 4]);
    start_header
}

fn past_the_largest_header_allocated(object_length: u64) -> ZerosAfterAStartHeader {
    let start_header = start_header_failing_its_check(LARGEST_HEADER_ALLOCATED.saturating_add(1));
    ZerosAfterAStartHeader {
        start_header,
        length: object_length,
    }
}

fn whole_object_length() -> u64 {
    LARGEST_HEADER_ALLOCATED.saturating_add(64)
}

#[test]
fn a_start_header_failing_its_check_before_a_next_header_within_it_past_the_largest_allocation_names_the_decoder_limit()
-> Result<(), ModuleError> {
    let bytes = past_the_largest_header_allocated(whole_object_length());

    let reached =
        limits_reached_opening_found(Object::borrowed(&bytes, WorkMeter::unlimited()), true)?;

    assert_eq!(reached, [Reached::Silently(Limit::LargestDecoderHistory)]);
    Ok(())
}

#[test]
fn a_start_header_failing_its_check_before_a_next_header_past_the_largest_allocation_and_the_end_names_nothing()
-> Result<(), ModuleError> {
    let bytes = past_the_largest_header_allocated(LARGEST_HEADER_ALLOCATED);

    let reached =
        limits_reached_opening_found(Object::borrowed(&bytes, WorkMeter::unlimited()), true)?;

    assert_eq!(reached, []);
    Ok(())
}

#[test]
fn a_7z_scanned_on_its_own_with_a_next_header_past_the_largest_allocation_is_damaged() {
    let bytes = past_the_largest_header_allocated(whole_object_length());

    let reached =
        limits_reached_opening_found(Object::borrowed(&bytes, WorkMeter::unlimited()), false);

    assert!(
        matches!(reached, Err(ModuleError::Damaged { .. })),
        "{reached:?}"
    );
}

fn zeroed_start_header_then(tail: &[u8]) -> Vec<u8> {
    let mut archive = SIGNATURE_AND_VERSION.to_vec();
    archive.resize(
        archive
            .len()
            .saturating_add(START_HEADER_AFTER_THE_VERSION_BYTES),
        0,
    );
    archive.extend_from_slice(tail);
    archive
}

#[test]
fn a_zeroed_start_header_whose_header_recovered_from_the_end_is_invalid_is_damaged() {
    let archive = zeroed_start_header_then(&[0x01, 0x04, 0xaa, 0xaa, 0xaa, 0xaa]);

    let reached = limits_reached_opening(archive);

    assert!(
        matches!(reached, Err(ModuleError::Damaged { .. })),
        "{reached:?}"
    );
}

#[test]
fn a_zeroed_start_header_with_no_header_to_recover_names_nothing() -> Result<(), ModuleError> {
    let archive = zeroed_start_header_then(&[0xaa; 64]);

    let reached = limits_reached_opening(archive)?;

    assert_eq!(reached, []);
    Ok(())
}
