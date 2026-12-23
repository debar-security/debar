#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/hostile_xml_documents.rs"]
mod hostile_xml_documents;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;

use std::alloc::System;
use std::rc::Rc;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, EXCEL_XML_DOCUMENTS, FormatModule, HANGUL_XML_DOCUMENTS, Limit,
    ModuleContext, ModuleError, Object, ProducedBytesHeld, Production, Reached, Room, StoreError,
    StoreFault, WORD_XML_DOCUMENTS, WorkBeyondTheReference, XML_DATA_PACKAGES,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use hostile_xml_documents::hostile_documents;
use xml_document::{LANGUAGES, Language};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const SMALLEST: usize = 1 << 14;
const DOUBLINGS: u32 = 6;
const MOST_UNITS_FOR_A_BYTE: u64 = 40;
const MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH: u64 = 3;
const FEWEST_BYTES_FOR_A_UNIT: u64 = 32;
const FEWEST_UNITS_FOR_A_PART: u64 = 16;
const UNITS_CHARGED_AT_ONCE: u64 = 40_000;
const HELD_BY_A_BOUNDED_READING: usize = 32 * 1024;
const HELD_BESIDE_WHAT_IS_BOUNDED: usize = 192 * 1024;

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
}

impl Meters {
    fn allowing(work: Option<u64>, beyond: Option<u64>) -> Self {
        let meter =
            |allowed: Option<u64>| allowed.map_or_else(WorkMeter::unlimited, WorkMeter::allowing);
        Self {
            work: meter(work),
            beyond: BeyondTheReference(meter(beyond)),
            most_held: None,
        }
    }

    fn spent(&self) -> u64 {
        self.work.spent().saturating_add(self.beyond.0.spent())
    }
}

fn module_of(language: Language) -> (&'static dyn FormatModule, ObjectKind) {
    match language {
        Language::Word => (&WORD_XML_DOCUMENTS, ObjectKind::XmlWord),
        Language::Excel => (&EXCEL_XML_DOCUMENTS, ObjectKind::XmlSpreadsheet),
        Language::Hangul => (&HANGUL_XML_DOCUMENTS, ObjectKind::XmlHangul),
        Language::Package => (&XML_DATA_PACKAGES, ObjectKind::XmlDataPackage),
    }
}

fn opened(language: Language, file: Vec<u8>, meters: &Meters) -> Result<Opened, ModuleError> {
    let (module, kind) = module_of(language);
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
            current_kind: kind,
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
        .reading_beyond_the_reference_within(BoundedMemory::bounded_by(meters.most_held))
        .metering_work_beyond_the_reference_by(&meters.beyond);
    let object = Object::held(file, meters.work.clone());
    let mut source = module.open(object, &mut context)?;
    let mut parts = 0u64;
    while source.next(&mut context)?.is_some() {
        parts = parts.saturating_add(1);
    }
    Ok(Opened {
        parts,
        refusals: context.into_refusals(),
    })
}

fn alone() -> std::sync::MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn reading_an_xml_document_costs_work_in_step_with_its_length_whatever_it_repeats() {
    let _alone = alone();
    let mut before: Vec<u64> = Vec::new();
    for doubling in 0..DOUBLINGS {
        let mut now = Vec::new();
        for (at, (language, case, file)) in hostile_documents(SMALLEST << doubling)
            .into_iter()
            .enumerate()
        {
            let length = u64::try_from(file.len()).unwrap_or(u64::MAX);
            let meters = Meters::allowing(None, None);
            let parts = opened(language, file, &meters).map_or(0, |opened| opened.parts);
            let spent = meters.spent();
            assert!(
                spent <= length.saturating_mul(MOST_UNITS_FOR_A_BYTE),
                "{language:?}, {case}: {spent} units for {length} bytes"
            );
            assert!(
                spent >= length.div_euclid(FEWEST_BYTES_FOR_A_UNIT),
                "{language:?}, {case}: {spent} units for {length} bytes"
            );
            assert!(
                spent >= parts.saturating_mul(FEWEST_UNITS_FOR_A_PART),
                "{language:?}, {case}: {spent} units for {parts} parts"
            );
            if let Some(before) = before.get(at) {
                assert!(
                    spent <= before.saturating_mul(MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH),
                    "{language:?}, {case}: {before} units, then {spent} at twice the length"
                );
            }
            now.push(spent);
        }
        before = now;
    }
}

#[test]
fn reading_an_xml_document_holds_no_more_than_it_was_given_room_for_and_names_the_room_it_lacked()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = alone();
    let mut refused = 0usize;
    for doubling in 0..DOUBLINGS {
        for (language, case, file) in hostile_documents(SMALLEST << doubling) {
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
            let opened = opened(language, file, &meters);
            ALLOCATOR
                .set_limit(usize::MAX)
                .map_err(|()| "more is already held")?;
            let opened = opened.map_err(|error| format!("{language:?}, {case}: {error:?}"))?;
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
fn reading_an_xml_document_stops_where_its_work_runs_out() {
    let _alone = alone();
    let ordinary = LANGUAGES.map(|language| {
        (
            language,
            "a document",
            language.document_holding(&[b"%PDF-1.4 embedded"]),
        )
    });
    for (language, case, file) in hostile_documents(SMALLEST).into_iter().chain(ordinary) {
        let unlimited = Meters::allowing(None, None);
        assert!(
            opened(language, file.clone(), &unlimited).is_ok(),
            "{language:?}, {case}"
        );
        for part in 1..8u64 {
            let allowed = unlimited.work.spent().saturating_mul(part) / 8;
            let meters = Meters::allowing(Some(allowed), None);
            assert!(
                matches!(
                    opened(language, file.clone(), &meters),
                    Err(ModuleError::Input(InputError::WorkSpent))
                ),
                "{language:?}, {case}: {part} eighths of the work"
            );
            assert!(
                meters.work.spent() <= allowed.saturating_add(UNITS_CHARGED_AT_ONCE),
                "{language:?}, {case}: {} units spent where {allowed} were allowed",
                meters.work.spent()
            );
            if unlimited.beyond.0.spent() == 0 {
                continue;
            }
            let allowed = unlimited.beyond.0.spent().saturating_mul(part) / 8;
            let meters = Meters::allowing(None, Some(allowed));
            let named = opened(language, file.clone(), &meters).is_ok_and(|opened| {
                opened
                    .refusals
                    .contains(&Reached::BeyondTheReference(Limit::AddedScanTime))
            });
            assert!(
                named,
                "{language:?}, {case}: {part} eighths of the added work"
            );
        }
    }
}
