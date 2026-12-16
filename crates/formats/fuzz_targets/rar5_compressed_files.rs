#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, ModuleContext, ModuleOutput, Object, PartBytes, ProducedBytesHeld, Production,
    RAR_ARCHIVES, Room, StoreError, StoreFault,
};
use debar_fuzz::{RAR5_SETTINGS_BYTES, rar5_archive_from};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 48 * 1024 * 1024;
const LARGEST_DECODER_HISTORY: u64 = 4 * 1024 * 1024;
const LARGEST_FILE: u64 = 8 * 1024 * 1024;
const WORK_BUDGET: u64 = 64 * 1024 * 1024;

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

fn context<'h>(
    held: &'h ProducedBytesHeld,
    history: &'h DecoderHistoryHeld,
    work: &WorkMeter,
) -> ModuleContext<'h> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: Some(LARGEST_FILE),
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
            largest_decoder_history: LARGEST_DECODER_HISTORY,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Rar,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        held,
        history,
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

fn fuzzed(input: &[u8]) {
    let Some((settings, packed)) = input.split_first_chunk::<RAR5_SETTINGS_BYTES>() else {
        return;
    };
    let archive = rar5_archive_from(*settings, packed);
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .ok();
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let work = WorkMeter::allowing(WORK_BUDGET);
    let object = Object::held(archive, work.clone());
    let mut opening = context(&held, &history, &work);
    let Ok(mut entries) = RAR_ARCHIVES.open(object, &mut opening) else {
        return;
    };
    loop {
        let mut walking = context(&held, &history, &work);
        match entries.next(&mut walking) {
            Ok(Some(ModuleOutput::Part(part))) => {
                if let PartBytes::Kept(bytes) = part.bytes {
                    assert!(
                        bytes.length() <= LARGEST_FILE,
                        "a file decoded to {} bytes where the room is {LARGEST_FILE}",
                        bytes.length()
                    );
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    drop(entries);
    assert!(
        history.bytes() == 0,
        "the decoder's history is still charged once the archive is walked"
    );
    ALLOCATOR.set_limit(usize::MAX).ok();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
