#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::cell::Cell;
use std::io::Write as _;
use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, GZIP_FILES, ModuleContext, ModuleOutput, Object, ProducedBytesHeld, Production,
    Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Compression;
use flate2::write::GzEncoder;

const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

struct NothingKept {
    fault_published: Rc<Cell<bool>>,
}

impl ByteStore for NothingKept {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(FaultedProduction {
            fault: StoreFault::BoundExceeded { kept_bound: 0 },
            fault_published: Rc::clone(&self.fault_published),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

struct FaultedProduction {
    fault: StoreFault,
    fault_published: Rc<Cell<bool>>,
}

impl Production for FaultedProduction {
    fn write(&mut self, _bytes: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }

    fn length(&self) -> u64 {
        0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: u64::try_from(into.len()).unwrap(),
            length: 0,
        })
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Err(&self.fault)
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        self.fault_published.set(true);
        let nothing: &'static [u8] = &[];
        Rc::new(nothing)
    }
}

fn context<'a>(held: &'a ProducedBytesHeld, store: &'a NothingKept) -> ModuleContext<'a> {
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
            largest_decoder_history: 64 * 1024 * 1024,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Gzip,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(store)
}

#[test]
fn a_decoded_child_the_store_could_not_keep_publishes_the_fault_instead_of_vanishing() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&[b'x'; 4096]).unwrap();
    let file = encoder.finish().unwrap();
    let fault_published = Rc::new(Cell::new(false));
    let store = NothingKept {
        fault_published: Rc::clone(&fault_published),
    };
    let held = ProducedBytesHeld::default();
    let object = Object::held(file, WorkMeter::unlimited());
    let mut children = GZIP_FILES
        .open(object, &mut context(&held, &store))
        .unwrap();
    let mut parts = 0usize;
    while let Ok(Some(output)) = children.next(&mut context(&held, &store)) {
        if matches!(output, ModuleOutput::Part(_)) {
            parts += 1;
        }
    }

    assert!(
        fault_published.get(),
        "the store's fault reaches the scan, so the child is reported as not scanned"
    );
    assert_eq!(parts, 0);
}
