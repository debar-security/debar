#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/tnef_file.rs"]
#[allow(dead_code)]
mod tnef_file;

use std::alloc::System;
use std::rc::Rc;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, ModuleContext, ModuleError, Object, ProducedBytesHeld,
    Production, Room, StoreError, StoreFault, TNEF_FILES, WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use tnef_file::{
    MESSAGE, RECIPIENTS, TEXT_VALUE, attribute, checksum_of, data, message_properties, property,
    rich_text_property, rich_text_value, title, tnef_file,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const FEWEST_BYTES: usize = 1 << 14;
const DOUBLINGS: u32 = 5;
const HELD_WHILE_READING: usize = 160 * 1024;
const MOST_UNITS_FOR_A_BYTE: u64 = 400;
const MOST_UNITS_AT_ONCE: u64 = 2_100;

struct Counted;

struct Length(u64);

struct BeyondTheReference(WorkMeter);

impl WorkBeyondTheReference for BeyondTheReference {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

impl ByteStore for Counted {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Length(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

impl Production for Length {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Length {
    fn length(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }
}

fn opened(file: Vec<u8>, work: &WorkMeter) -> Result<usize, ModuleError> {
    opened_with(file, work, None)
}

fn opened_with(
    file: Vec<u8>,
    work: &WorkMeter,
    beyond: Option<&BeyondTheReference>,
) -> Result<usize, ModuleError> {
    let held = ProducedBytesHeld::default();
    let context = ModuleContext::new(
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
            current_kind: ObjectKind::Tnef,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&Counted);
    let mut context = match beyond {
        Some(beyond) => context
            .keeping_bytes_beyond_the_reference_in(&Counted)
            .reading_beyond_the_reference_within(BoundedMemory::default())
            .metering_work_beyond_the_reference_by(beyond),
        None => context,
    };
    let mut parts = TNEF_FILES.open(Object::held(file, work.clone()), &mut context)?;
    let mut handed_on = 0usize;
    while parts.next(&mut context)?.is_some() {
        handed_on = handed_on.saturating_add(1);
    }
    Ok(handed_on)
}

fn limit_the_allocator(bytes: usize) -> Result<(), &'static str> {
    ALLOCATOR
        .set_limit(bytes)
        .map_err(|()| "more is already held")
}

fn list(one: &[u8], bytes: usize) -> Vec<u8> {
    let count = bytes.div_ceil(one.len());
    let counted = u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes();
    [counted.as_slice(), &one.repeat(count)].concat()
}

fn packed(group: &[u8], bytes: usize) -> Vec<u8> {
    let packed = group.repeat(bytes.div_ceil(group.len()));
    let text = rich_text_value(b"LZFu", &packed, 0, checksum_of(&packed));
    tnef_file(&[message_properties(&list(&rich_text_property(&text), 1))])
}

fn hostile_files(bytes: usize) -> [(&'static str, Vec<u8>); 8] {
    let empty = attribute(MESSAGE, 0x8004, 1, b"");
    let small = data(b"nothing");
    let copies = [[0xff].as_slice(), &[0x00, 0x0f].repeat(8)].concat();
    [
        (
            "empty attributes",
            tnef_file(&[empty.repeat(bytes.div_ceil(empty.len()))]),
        ),
        (
            "joined attachments",
            tnef_file(&[title(b"a"), small.repeat(bytes.div_ceil(small.len()))]),
        ),
        (
            "empty texts",
            tnef_file(&[message_properties(&list(
                &property(TEXT_VALUE, 1, &[b""]),
                bytes,
            ))]),
        ),
        (
            "recipients without properties",
            tnef_file(&[attribute(MESSAGE, RECIPIENTS, 6, &list(&[0; 4], bytes))]),
        ),
        ("one attachment", tnef_file(&[data(&vec![b'x'; bytes])])),
        (
            "zeros after the last attribute",
            [tnef_file(&[empty]), vec![0; bytes]].concat(),
        ),
        ("rich text without copies", packed(b"\0xxxxxxxx", bytes)),
        ("rich text of the longest copies", packed(&copies, bytes)),
    ]
}

#[test]
fn reading_a_tnef_file_costs_work_in_step_with_its_length_and_memory_that_does_not_grow()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut before = [None; 8];
    for doubling in 0..DOUBLINGS {
        for ((case, file), before) in hostile_files(FEWEST_BYTES << doubling)
            .into_iter()
            .zip(&mut before)
        {
            let length = u64::try_from(file.len())?;
            let work = WorkMeter::unlimited();
            let beyond = BeyondTheReference(WorkMeter::unlimited());
            limit_the_allocator(ALLOCATOR.allocated().saturating_add(HELD_WHILE_READING))?;
            let handed_on = opened_with(file, &work, Some(&beyond));
            limit_the_allocator(usize::MAX)?;
            handed_on.map_err(|error| format!("{case}: {error:?}"))?;

            let spent = work.spent().saturating_add(beyond.0.spent());
            assert!(
                spent <= length.saturating_mul(MOST_UNITS_FOR_A_BYTE),
                "{case}: {spent} units for {length} bytes"
            );
            if let Some(before) = before.replace(spent) {
                assert!(
                    spent <= before * 5 / 2,
                    "{case}: {spent} units after {before} for half the length"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn reading_a_tnef_file_stops_within_one_step_of_where_its_work_runs_out() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, file) in hostile_files(FEWEST_BYTES) {
        let unlimited = WorkMeter::unlimited();
        assert!(opened(file.clone(), &unlimited).is_ok(), "{case}");
        for part in 1..8 {
            let allowed = unlimited.spent().saturating_mul(part) / 8;
            let work = WorkMeter::allowing(allowed);
            assert!(
                matches!(
                    opened(file.clone(), &work),
                    Err(ModuleError::Input(InputError::WorkSpent))
                ),
                "{case}: {part} eighths of the work"
            );
            assert!(
                work.spent() <= allowed.saturating_add(MOST_UNITS_AT_ONCE),
                "{case}: {} units spent where {allowed} were allowed",
                work.spent()
            );
        }
    }
}

#[test]
fn what_only_debar_reads_is_paid_for_beyond_the_references_work() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, file) in hostile_files(FEWEST_BYTES) {
        let alone = WorkMeter::unlimited();
        let work = WorkMeter::unlimited();
        let beyond = BeyondTheReference(WorkMeter::unlimited());
        assert!(opened(file.clone(), &alone).is_ok(), "{case}");
        assert!(opened_with(file, &work, Some(&beyond)).is_ok(), "{case}");
        assert_eq!(work.spent(), alone.spent(), "{case}");
        assert!(beyond.0.spent() > 0, "{case}");
    }
}
