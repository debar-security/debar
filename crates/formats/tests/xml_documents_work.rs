#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/hostile_xml_documents.rs"]
mod hostile_xml_documents;
#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;
#[path = "modules/xml_document_opened_alone.rs"]
mod xml_document_opened_alone;

use std::alloc::System;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{Limit, ModuleError, Reached};
use debar_platform::input::InputError;
use hostile_xml_documents::hostile_documents;
use module_opened_alone::{Meters, reserve_the_buffers};
use xml_document::LANGUAGES;
use xml_document_opened_alone::opened;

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
    reserve_the_buffers();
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
            if unlimited.beyond.spent() == 0 {
                continue;
            }
            let allowed = unlimited.beyond.spent().saturating_mul(part) / 8;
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
