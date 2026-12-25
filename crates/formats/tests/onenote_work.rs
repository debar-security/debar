#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/hostile_onenote_files.rs"]
mod hostile_onenote_files;
#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;

use std::alloc::System;
use std::rc::Rc;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ONENOTE_SECTIONS, Object,
    ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault, WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use hostile_onenote_files::{hostile_packages, hostile_sections_on_disk};
use onenote_file::{
    Object as Made, Value, id, page, section_of, section_on_disk, section_saved_online,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const SMALLEST: usize = 1 << 14;
const DOUBLINGS: u32 = 5;
const MOST_UNITS_FOR_A_BYTE: u64 = 40;
const MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH: u64 = 3;
const PAGES_READ_AGAIN: [&str; 2] = [
    "packaged, pages sharing a group",
    "packaged, pages in a chain of revisions",
];
const NOT_READ_PAST_THE_FIRST_FILE_THAT_DOES_NOT_FIT: [&str; 2] =
    ["on disk, bare marks", "on disk, file data without an end"];
const TIMES_ITS_LENGTH_IS_READ_FOR_ITS_PAGES: u64 = 4;
const READ_FOR_ITS_PAGES_WHATEVER_ITS_LENGTH: u64 = 1024 * 1024;
const FEWEST_BYTES_FOR_A_UNIT: u64 = 32;
const FEWEST_UNITS_FOR_A_PART: u64 = 16;
const UNITS_CHARGED_AT_ONCE: u64 = 40_000;
const HELD_BY_A_BOUNDED_READING: usize = 128 * 1024;
const HELD_BESIDE_WHAT_IS_BOUNDED: usize = 64 * 1024;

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

struct Opened {
    parts: u64,
    refusals: Vec<Reached>,
}

struct Meters {
    work: WorkMeter,
    beyond: BeyondTheReference,
    most_held: Option<u64>,
    most_held_beyond_the_reference: Option<u64>,
}

impl Meters {
    fn allowing(work: Option<u64>, beyond: Option<u64>) -> Self {
        let meter =
            |allowed: Option<u64>| allowed.map_or_else(WorkMeter::unlimited, WorkMeter::allowing);
        Self {
            work: meter(work),
            beyond: BeyondTheReference(meter(beyond)),
            most_held: None,
            most_held_beyond_the_reference: None,
        }
    }

    fn spent(&self) -> u64 {
        self.work.spent().saturating_add(self.beyond.0.spent())
    }
}

fn opened(file: Vec<u8>, meters: &Meters) -> Result<Opened, ModuleError> {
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
            current_kind: ObjectKind::OneNote,
            text_normalised_in_pieces_of: None,
        },
        None,
        meters.work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::bounded_by(meters.most_held),
    )
    .keeping_produced_bytes_in(&Counted);
    let mut context = context
        .keeping_bytes_beyond_the_reference_in(&Counted)
        .reading_beyond_the_reference_within(BoundedMemory::bounded_by(
            meters.most_held_beyond_the_reference.or(meters.most_held),
        ))
        .metering_work_beyond_the_reference_by(&meters.beyond);
    let object = Object::held(file, meters.work.clone());
    let mut source = ONENOTE_SECTIONS.open(object, &mut context)?;
    let mut parts = 0u64;
    while source.next(&mut context)?.is_some() {
        parts = parts.saturating_add(1);
    }
    Ok(Opened {
        parts,
        refusals: context.into_refusals(),
    })
}

fn hostile_files(size: usize) -> Vec<(String, Vec<u8>)> {
    let named = |form: &str, files: Vec<(&'static str, Vec<u8>)>| -> Vec<(String, Vec<u8>)> {
        files
            .into_iter()
            .map(|(shape, file)| (format!("{form}, {shape}"), file))
            .collect()
    };
    [
        named("on disk", hostile_sections_on_disk(size)),
        named("packaged", hostile_packages(size)),
    ]
    .concat()
}

fn alone() -> std::sync::MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn reading_a_section_costs_work_in_step_with_its_length_whatever_it_repeats() {
    let _alone = alone();
    let mut before: Vec<u64> = Vec::new();
    for doubling in 0..DOUBLINGS {
        let mut now = Vec::new();
        for (at, (case, file)) in hostile_files(SMALLEST << doubling).into_iter().enumerate() {
            let length = u64::try_from(file.len()).unwrap_or(u64::MAX);
            let meters = Meters::allowing(None, None);
            let parts = opened(file, &meters).map_or(0, |opened| opened.parts);
            let spent = meters.spent();
            let read_again = PAGES_READ_AGAIN.contains(&case.as_str());
            let bytes_read = if read_again {
                length
                    .saturating_mul(TIMES_ITS_LENGTH_IS_READ_FOR_ITS_PAGES + 1)
                    .saturating_add(READ_FOR_ITS_PAGES_WHATEVER_ITS_LENGTH)
            } else {
                length
            };
            assert!(
                spent <= bytes_read.saturating_mul(MOST_UNITS_FOR_A_BYTE),
                "{case}: {spent} units for {length} bytes"
            );
            assert!(
                NOT_READ_PAST_THE_FIRST_FILE_THAT_DOES_NOT_FIT.contains(&case.as_str())
                    || spent >= length.div_euclid(FEWEST_BYTES_FOR_A_UNIT),
                "{case}: {spent} units for {length} bytes"
            );
            assert!(
                spent >= parts.saturating_mul(FEWEST_UNITS_FOR_A_PART),
                "{case}: {spent} units for {parts} parts"
            );
            if !read_again && let Some(before) = before.get(at) {
                assert!(
                    spent <= before.saturating_mul(MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH),
                    "{case}: {before} units, then {spent} at twice the length"
                );
            }
            now.push(spent);
        }
        before = now;
    }
}

#[test]
fn reading_a_section_holds_no_more_than_it_was_given_room_for_and_names_the_room_it_lacked()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = alone();
    let mut refused = 0usize;
    for doubling in 0..DOUBLINGS {
        for (case, file) in hostile_files(SMALLEST << doubling) {
            let meters = Meters {
                most_held: Some(u64::try_from(HELD_BY_A_BOUNDED_READING)?),
                ..Meters::allowing(None, None)
            };
            let held_at_most = HELD_BY_A_BOUNDED_READING
                .saturating_mul(2)
                .saturating_add(HELD_BESIDE_WHAT_IS_BOUNDED);
            ALLOCATOR
                .set_limit(ALLOCATOR.allocated().saturating_add(held_at_most))
                .map_err(|()| "more is already held")?;
            let opened = opened(file, &meters);
            ALLOCATOR
                .set_limit(usize::MAX)
                .map_err(|()| "more is already held")?;
            let opened = opened.map_err(|error| format!("{case}: {error:?}"))?;
            refused = refused.saturating_add(usize::from(opened.refusals.iter().any(|reached| {
                matches!(
                    reached,
                    Reached::Silently(Limit::RegeneratedReadingMemory)
                        | Reached::BeyondTheReference(Limit::RegeneratedReadingMemory)
                )
            })));
        }
    }
    assert!(refused > 0, "no file was refused room");
    Ok(())
}

#[test]
fn an_object_whose_properties_find_no_room_is_named() -> Result<(), ModuleError> {
    let _alone = alone();
    let mut properties = vec![(0x2222, Value::Bytes(b"short".to_vec())); 3000];
    properties.push((0x2222, Value::Bytes(vec![0xab; 80])));
    let object = Made::new(id(0x100), 0x0012_0001, properties);
    let file = section_of(vec![page(0, Vec::new(), vec![object])]).bytes();
    let whole = opened(file.clone(), &Meters::allowing(None, None))?;
    assert!(whole.refusals.is_empty(), "{:?}", whole.refusals);
    let mut refused = 0u32;
    for room in (0..512u64).map(|step| step.saturating_mul(1024)) {
        let meters = Meters {
            most_held_beyond_the_reference: Some(room),
            ..Meters::allowing(None, None)
        };
        let read = opened(file.clone(), &meters)?;
        let named = read
            .refusals
            .contains(&Reached::BeyondTheReference(Limit::ExtraSize));
        assert!(named || read.parts == whole.parts, "{room} bytes of room");
        refused = refused.saturating_add(u32::from(named));
    }
    assert!((2..512).contains(&refused), "{refused} times refused");
    Ok(())
}

#[test]
fn reading_a_section_stops_where_its_work_runs_out() {
    let _alone = alone();
    let files = [
        ("on disk".to_owned(), section_on_disk(&[b"attached"]).bytes),
        (
            "saved online".to_owned(),
            section_saved_online(&[b"attached"]),
        ),
    ];
    for (case, file) in hostile_files(SMALLEST).into_iter().chain(files) {
        let unlimited = Meters::allowing(None, None);
        assert!(opened(file.clone(), &unlimited).is_ok(), "{case}");
        for part in 1..8u64 {
            let allowed = unlimited.work.spent().saturating_mul(part) / 8;
            let meters = Meters::allowing(Some(allowed), None);
            assert!(
                matches!(
                    opened(file.clone(), &meters),
                    Err(ModuleError::Input(InputError::WorkSpent))
                ),
                "{case}: {part} eighths of the work"
            );
            assert!(
                meters.work.spent() <= allowed.saturating_add(UNITS_CHARGED_AT_ONCE),
                "{case}: {} units spent where {allowed} were allowed",
                meters.work.spent()
            );
            let allowed = unlimited.beyond.0.spent().saturating_mul(part) / 8;
            let meters = Meters::allowing(None, Some(allowed));
            let named = opened(file.clone(), &meters).is_ok_and(|opened| {
                opened
                    .refusals
                    .contains(&Reached::BeyondTheReference(Limit::AddedScanTime))
            });
            assert!(named, "{case}: {part} eighths of the added work");
        }
    }
}
