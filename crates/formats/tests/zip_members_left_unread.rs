#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use debar_formats::{
    BoundedMemory, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, Limit, ModuleContext, ModuleOutput, Object, ProducedBytesHeld, Reached, Room,
    ScannedFor, UnprovedExtraContent, ZIP_ARCHIVES,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use zip_archive::{Member, zip_archive};

const MEMBERS: usize = 40;
const CENTRAL_RECORD: &[u8] = b"PK\x01\x02";
const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const METHOD_IN_A_CENTRAL_RECORD: usize = 10;
const DEFLATED: u8 = 8;
const HEADER_AND_NAME_BYTES: usize = 33;

fn places_of(mark: &[u8], archive: &[u8]) -> Vec<usize> {
    archive
        .windows(mark.len())
        .enumerate()
        .filter_map(|(at, bytes)| (bytes == mark).then_some(at))
        .collect()
}

fn archive_its_directory_contradicts() -> Vec<u8> {
    let members: Vec<Member> = (0..MEMBERS)
        .map(|nth| Member::stored(&format!("m{nth:02}"), format!("member {nth:02}").as_bytes()))
        .collect();
    let mut archive = zip_archive(&members);
    for record in places_of(CENTRAL_RECORD, &archive) {
        archive[record + METHOD_IN_A_CENTRAL_RECORD] = DEFLATED;
    }
    archive
}

struct Walked {
    listed_at: Vec<u64>,
    reached: Vec<Reached>,
}

fn context<'c>(
    held: &'c ProducedBytesHeld,
    history: &'c DecoderHistoryHeld,
    reading: &BoundedMemory,
) -> ModuleContext<'c> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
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
            current_kind: ObjectKind::Zip,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        history,
        reading,
    )
    .scanned_for(ScannedFor::AComparisonReport(UnprovedExtraContent::Scanned))
}

fn walked_within(archive: &[u8], most: Option<u64>) -> Walked {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let reading = BoundedMemory::bounded_by(most);
    let mut opening = context(&held, &history, &reading);
    let mut members = ZIP_ARCHIVES
        .open(
            Object::held(archive.to_vec(), WorkMeter::unlimited()),
            &mut opening,
        )
        .unwrap();
    let mut walked = Walked {
        listed_at: Vec::new(),
        reached: opening.into_refusals(),
    };
    loop {
        let mut pulling = context(&held, &history, &reading);
        let output = members.next(&mut pulling).unwrap();
        walked.reached.extend(pulling.into_refusals());
        match output {
            Some(ModuleOutput::ListedMember(member)) => walked.listed_at.push(member.starts_at),
            Some(_) => {}
            None => return walked,
        }
    }
}

fn the_data_of_every_member_starts_at(archive: &[u8]) -> Vec<u64> {
    places_of(LOCAL_HEADER, archive)
        .into_iter()
        .map(|at| u64::try_from(at + HEADER_AND_NAME_BYTES).unwrap())
        .collect()
}

#[test]
fn members_listed_and_not_read_are_handed_on_in_the_order_the_directory_lists_them() {
    let archive = archive_its_directory_contradicts();

    let walked = walked_within(&archive, None);

    assert_eq!(
        walked.listed_at,
        the_data_of_every_member_starts_at(&archive)
    );
}

#[test]
fn members_listed_and_not_read_that_do_not_fit_the_container_reading_memory_are_named() {
    let archive = archive_its_directory_contradicts();
    for most in (0..16_384).step_by(16) {
        let walked = walked_within(&archive, Some(most));

        assert!(
            walked.listed_at.len() == MEMBERS
                || walked.reached.iter().any(|reached| matches!(
                    reached,
                    Reached::Silently(Limit::RegeneratedReadingMemory)
                        | Reached::BeyondTheReference(Limit::RegeneratedReadingMemory)
                )),
            "within {most}: {} members, {:?}",
            walked.listed_at.len(),
            walked.reached
        );
    }
}
