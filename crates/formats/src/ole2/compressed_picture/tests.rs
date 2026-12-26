use std::cell::Cell;
use std::io::Write as _;
use std::rc::Rc;

use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::{CompressedPicture, Inflated, inflated_to_its_end};
use crate::byte_store::StoreInMemory;
use crate::context::{ContextOfTheObject, ModuleContext};
use crate::held_bytes::{BoundedMemory, ProducedBytesHeld};
use crate::limits::Room;
use crate::object::{Object, ReadingCharged, Regenerable};

const PICTURE_BYTES: usize = 100_000;

struct Holder {
    bytes: Vec<u8>,
    waits: bool,
    is_gone: Rc<Cell<bool>>,
}

impl ObjectBytes for Holder {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if self.is_gone.get() {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted: into.length(),
                length: 0,
            });
        }
        self.bytes.as_slice().read_at(offset, into)
    }
}

impl Regenerable for Holder {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        self.waits
    }
}

fn context(largest_file: Option<u64>) -> ModuleContext<'static> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: crate::DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history: 0,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Ole2,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        &ProducedBytesHeld::default(),
        &crate::DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&StoreInMemory)
}

fn picture() -> Vec<u8> {
    (0..PICTURE_BYTES)
        .map(|at| u8::try_from(at.saturating_mul(at) % 251).unwrap())
        .collect()
}

fn holder(waits: bool, is_gone: &Rc<Cell<bool>>) -> Object<'static> {
    let mut encoder = ZlibEncoder::new(b"before".to_vec(), Compression::default());
    encoder.write_all(&picture()).unwrap();
    let bytes = [encoder.finish().unwrap(), b"behind".to_vec()].concat();
    Object::regenerable(
        Box::new(Holder {
            bytes,
            waits,
            is_gone: Rc::clone(is_gone),
        }),
        WorkMeter::unlimited(),
        ReadingCharged::within(&BoundedMemory::default(), 0).unwrap(),
    )
}

fn inflated_of(holder: &Object<'_>, context: &mut ModuleContext<'_>) -> Inflated {
    inflated_to_its_end(&holder.onward_from(6).unwrap(), context)
        .unwrap()
        .unwrap()
}

#[test]
fn a_picture_is_read_whole_from_any_place_and_in_any_order() {
    let is_gone = Rc::default();
    let holder = holder(true, &is_gone);
    let mut context = context(None);
    let inflated = inflated_of(&holder, &mut context);
    assert!(inflated.is_whole);
    assert_eq!(inflated.compressed_length, holder.length() - 12);
    let read = CompressedPicture::of(&holder, 6, &inflated, &context)
        .unwrap()
        .unwrap();
    let expected = picture();
    for at in [70_000, 100, 99_000, 0, 40_000] {
        let mut bytes = [0; 1000];
        read.read_at(u64::try_from(at).unwrap(), &mut bytes)
            .unwrap();
        assert_eq!(bytes[..], expected[at..at + 1000]);
    }
    let past_the_end = u64::try_from(PICTURE_BYTES - 1).unwrap();
    assert!(read.read_at(past_the_end, &mut [0; 2]).is_err());
}

#[test]
fn a_picture_outlives_the_bytes_of_a_holder_that_does_not_wait_in_its_place() {
    for waits in [true, false] {
        let is_gone = Rc::default();
        let holder = holder(waits, &is_gone);
        let mut context = context(None);
        let inflated = inflated_of(&holder, &mut context);
        let read = CompressedPicture::of(&holder, 6, &inflated, &context)
            .unwrap()
            .unwrap();
        is_gone.set(true);
        let mut bytes = vec![0; PICTURE_BYTES];
        let was_read = read.read_at(0, &mut bytes).is_ok();
        assert_eq!(was_read, !waits);
        assert!(waits || bytes == picture());
    }
}

#[test]
fn a_picture_larger_than_a_file_may_be_is_not_inflated_to_its_end() {
    let is_gone = Rc::default();
    let holder = holder(true, &is_gone);
    let compressed = holder.onward_from(6).unwrap();
    let largest = u64::try_from(PICTURE_BYTES).unwrap();
    let mut of_its_size = context(Some(largest));
    assert!(
        inflated_to_its_end(&compressed, &mut of_its_size)
            .unwrap()
            .is_ok()
    );
    let mut of_less = context(Some(largest - 1));
    assert!(
        inflated_to_its_end(&compressed, &mut of_less)
            .unwrap()
            .is_err()
    );
}
