#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "../../../acceptance/src/excel_workbook.rs"]
#[allow(dead_code)]
mod excel_workbook;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;

use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleOutput, OLE2_DOCUMENTS, Object,
    PartOutcome, ProducedBytesHeld, Production, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use excel_workbook::{picture_record, workbook_with_pictures};
use ole2_document::{Node, ole2_document};

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn context<'c>(
    held: &'c ProducedBytesHeld,
    history: &'c DecoderHistoryHeld,
    last_part: Option<PartOutcome>,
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
            current_kind: ObjectKind::Ole2,
            text_normalised_in_pieces_of: None,
        },
        last_part,
        WorkMeter::unlimited(),
        held,
        history,
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

fn parts_handed_on_where_each_is_answered(document: &[u8], answer: PartOutcome) -> usize {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut parts = OLE2_DOCUMENTS
        .open(
            Object::held(document.to_vec(), WorkMeter::unlimited()),
            &mut context(&held, &history, None),
        )
        .unwrap();
    let mut handed_on = 0;
    let mut last_part = None;
    loop {
        match parts
            .next(&mut context(&held, &history, last_part))
            .unwrap()
        {
            Some(ModuleOutput::Part(_)) => {
                handed_on += 1;
                last_part = Some(answer);
            }
            Some(_) => {}
            None => return handed_on,
        }
    }
}

#[test]
fn a_picture_larger_than_the_largest_file_leaves_the_pictures_after_it_handed_on() {
    let pictures: Vec<u8> = [b"first", b"other", b"third"]
        .iter()
        .flat_map(|picture| picture_record(*picture))
        .collect();
    let document = ole2_document(&[Node::stream("Workbook", &workbook_with_pictures(&pictures))]);

    let scanned = parts_handed_on_where_each_is_answered(&document, PartOutcome::Scanned);
    let refused =
        parts_handed_on_where_each_is_answered(&document, PartOutcome::Refused(Limit::LargestFile));

    assert!(scanned >= 3, "{scanned}");
    assert_eq!(refused, scanned);
}
