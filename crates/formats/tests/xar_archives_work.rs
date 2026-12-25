#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/hostile_xar_archives.rs"]
mod hostile_xar_archives;
#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/xar_archive.rs"]
#[allow(dead_code)]
mod xar_archive;
#[path = "../../../acceptance/src/xz_files.rs"]
#[allow(dead_code)]
mod xz_files;

use std::alloc::System;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{Limit, ModuleError, Reached, XAR_ARCHIVES};
use debar_image::ObjectKind;
use debar_platform::input::InputError;
use hostile_xar_archives::{HostileArchive, hostile_archives};
use module_opened_alone::{Meters, Opened, opened_by, reserve_the_buffers};
use xar_archive::{Members, Method};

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
const HELD_BESIDE_WHAT_IS_BOUNDED: usize = 256 * 1024;

fn alone() -> std::sync::MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn opened(file: Vec<u8>, meters: &Meters) -> Result<Opened, ModuleError> {
    opened_by(&XAR_ARCHIVES, ObjectKind::Xar, file, meters)
}

#[test]
fn reading_a_xar_archive_costs_work_in_step_with_its_length_whatever_it_repeats()
-> std::io::Result<()> {
    let _alone = alone();
    let mut out_of_step = Vec::new();
    let mut before: Vec<u64> = Vec::new();
    for doubling in 0..DOUBLINGS {
        let mut now = Vec::new();
        for (at, archive) in hostile_archives(SMALLEST << doubling)?
            .into_iter()
            .filter(|archive| archive.grows_with_its_length)
            .enumerate()
        {
            let HostileArchive {
                named: case,
                bytes: file,
                is_read_whole,
                ..
            } = archive;
            let length = u64::try_from(file.len()).unwrap_or(u64::MAX);
            let meters = Meters::allowing(None, None);
            let parts = opened(file, &meters).map_or(0, |opened| opened.parts);
            let spent = meters.spent();
            let at_half_the_length = before.get(at).copied().unwrap_or(u64::MAX);
            let in_step = spent <= length.saturating_mul(MOST_UNITS_FOR_A_BYTE)
                && (!is_read_whole || spent >= length.div_euclid(FEWEST_BYTES_FOR_A_UNIT))
                && spent >= parts.saturating_mul(FEWEST_UNITS_FOR_A_PART)
                && spent
                    <= at_half_the_length.saturating_mul(MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH);
            if !in_step {
                out_of_step.push(format!(
                    "{case}: {spent} units for {length} bytes and {parts} parts, {at_half_the_length} at half the length"
                ));
            }
            now.push(spent);
        }
        before = now;
    }
    assert_eq!(out_of_step, Vec::<String>::new());
    Ok(())
}

#[test]
fn reading_a_xar_archive_holds_no_more_than_it_was_given_room_for_and_names_the_room_it_lacked()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = alone();
    reserve_the_buffers();
    let mut refused = 0usize;
    for doubling in 0..DOUBLINGS {
        for HostileArchive {
            named: case,
            bytes: file,
            ..
        } in hostile_archives(SMALLEST << doubling)?
        {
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
fn reading_a_xar_archive_stops_where_its_work_runs_out() -> std::io::Result<()> {
    let _alone = alone();
    let contents = b"an archived file".as_slice();
    let ordinary = Members::holding(&Method::ALL.map(|method| (method, contents)))?.archive()?;
    let hostile = hostile_archives(SMALLEST)?
        .into_iter()
        .map(|archive| (archive.named, archive.bytes));
    for (case, file) in hostile.chain([("an ordinary archive", ordinary)]) {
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
            if unlimited.beyond.spent() == 0 {
                continue;
            }
            let allowed = unlimited.beyond.spent().saturating_mul(part) / 8;
            let meters = Meters::allowing(None, Some(allowed));
            let named = opened(file.clone(), &meters).is_ok_and(|opened| {
                opened
                    .refusals
                    .contains(&Reached::BeyondTheReference(Limit::AddedScanTime))
            });
            assert!(named, "{case}: {part} eighths of the added work");
        }
    }
    Ok(())
}
