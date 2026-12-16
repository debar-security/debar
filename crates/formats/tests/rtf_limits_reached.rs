#![forbid(unsafe_code)]

use debar_formats::{
    ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, FormatModule, Limit,
    ModuleContext, ModuleError, Object, ProducedBytesHeld, RTF_DOCUMENTS, Reached, Room,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;

const DROPS: usize = 10_000;
const OLE1_HEADER_BEFORE_THE_SKIP: &str = "0105000002000000080000005061636b61676500";
const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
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
            largest_decoder_history: 0,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::RichText,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
}

fn limits_reached_reading(rtf: Vec<u8>) -> Result<Vec<Reached>, ModuleError> {
    let held = ProducedBytesHeld::default();
    let mut opening = context(&held);
    let mut objects =
        RTF_DOCUMENTS.open(Object::held(rtf, WorkMeter::unlimited()), &mut opening)?;
    let mut reached = opening.into_refusals();
    loop {
        let mut reading = context(&held);
        let output = objects.next(&mut reading);
        reached.extend(reading.into_refusals());
        if output?.is_none() {
            return Ok(reached);
        }
    }
}

#[test]
fn every_drop_in_one_pull_is_recorded_once() -> Result<(), ModuleError> {
    let skip_cut_every_byte = "00\\par ".repeat(DROPS);
    let over_long_words = format!("\\{}0", "x".repeat(33)).repeat(DROPS);
    let rtf = format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {OLE1_HEADER_BEFORE_THE_SKIP}{skip_cut_every_byte}{over_long_words}}}}}}}"
    );

    let reached = limits_reached_reading(rtf.into_bytes())?;

    assert_eq!(reached, [Reached::Silently(Limit::DamagedStructure)]);
    Ok(())
}
