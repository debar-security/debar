#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/hostile_nullsoft_installers.rs"]
mod hostile_nullsoft_installers;
#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;

use std::alloc::System;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{Limit, ModuleError, NULLSOFT_INSTALLERS, Reached};
use debar_image::ObjectKind;
use debar_platform::input::InputError;
use hostile_nullsoft_installers::{HostileInstaller, hostile_installers};
use module_opened_alone::{
    Meters, Opened, each_output_found_behind, read_whole_where_made_again, reserve_the_buffers,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const SMALLEST: usize = 1 << 14;
const DOUBLINGS: u32 = 5;
const MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH: u64 = 3;
const FEWEST_BYTES_FOR_A_UNIT: u64 = 32;
const FEWEST_UNITS_FOR_A_PART: u64 = 16;
const UNITS_CHARGED_AT_ONCE: u64 = 40_000;
const HELD_BY_A_BOUNDED_READING: usize = 32 * 1024;
const HELD_BESIDE_WHAT_IS_BOUNDED: usize = 8 * 1024 * 1024;

fn alone() -> std::sync::MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn opened(installer: HostileInstaller, meters: &Meters) -> Result<Opened, ModuleError> {
    each_output_found_behind(
        installer.bytes_ahead,
        &NULLSOFT_INSTALLERS,
        ObjectKind::NullsoftInstaller,
        installer.bytes,
        meters,
        &mut |output| read_whole_where_made_again(&output),
    )
}

#[test]
fn reading_an_installer_costs_work_in_step_with_its_length_whatever_it_repeats()
-> std::io::Result<()> {
    let _alone = alone();
    let mut out_of_step = Vec::new();
    let mut before: Vec<u64> = Vec::new();
    for doubling in 0..DOUBLINGS {
        let mut now = Vec::new();
        for (at, installer) in hostile_installers(SMALLEST << doubling)?
            .into_iter()
            .enumerate()
        {
            let case = installer.named;
            let length = u64::try_from(installer.bytes.len()).unwrap_or(u64::MAX);
            let meters = Meters::allowing(None, None);
            let parts = opened(installer, &meters).map_or(0, |opened| opened.parts);
            let spent = meters.spent();
            let at_half_the_length = before.get(at).copied().unwrap_or(u64::MAX);
            let in_step = spent >= length.div_euclid(FEWEST_BYTES_FOR_A_UNIT)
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
fn reading_an_installer_holds_no_more_than_one_decoder_and_a_little_whatever_it_repeats()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = alone();
    reserve_the_buffers();
    for doubling in 0..DOUBLINGS {
        for installer in hostile_installers(SMALLEST << doubling)? {
            let case = installer.named;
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
            let opened = opened(installer, &meters);
            ALLOCATOR
                .set_limit(usize::MAX)
                .map_err(|()| "more is already held")?;
            opened.map_err(|error| format!("{case}: {error:?}"))?;
        }
    }
    Ok(())
}

#[test]
fn reading_an_installer_stops_where_its_work_runs_out() -> std::io::Result<()> {
    let _alone = alone();
    for installer in hostile_installers(SMALLEST)? {
        let case = installer.named;
        let unlimited = Meters::allowing(None, None);
        assert!(opened(installer.clone(), &unlimited).is_ok(), "{case}");
        for part in 1..8u64 {
            let allowed = unlimited.work.spent().saturating_mul(part) / 8;
            let meters = Meters::allowing(Some(allowed), None);
            assert!(
                matches!(
                    opened(installer.clone(), &meters),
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
            let named = opened(installer.clone(), &meters).is_ok_and(|opened| {
                opened
                    .refusals
                    .contains(&Reached::BeyondTheReference(Limit::AddedScanTime))
            });
            assert!(named, "{case}: {part} eighths of the added work");
        }
    }
    Ok(())
}
