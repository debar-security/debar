#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/install_shield.rs"]
#[allow(dead_code)]
mod install_shield;
#[path = "../../../acceptance/src/install_shield_cabinets.rs"]
#[allow(dead_code)]
mod install_shield_cabinets;
#[path = "../../../acceptance/src/install_shield_hostile.rs"]
mod install_shield_hostile;
#[path = "modules/opened_as_install_shield.rs"]
mod opened_as_install_shield;
#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;

use std::alloc::System;
use std::error::Error;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cap::Cap;
use debar_formats::{Accounts, BoundedMemory, ContentBeingScanned, ModuleError};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use install_shield_hostile::{hostile_files, hostile_marks};
use opened_as_install_shield::{marks_checked, opened, opened_keeping};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const FEWEST: usize = 1 << 8;
const DOUBLINGS: u32 = 5;
const HELD_BY_THE_ACCOUNTS: u64 = 256 * 1024;
const HELD_WHILE_READING: usize = 768 * 1024;
const MOST_UNITS_FOR_TWICE_AS_MANY: u64 = 5;
const UNITS_NOT_IN_STEP: u64 = 32 * 1024;
const UNITS_FOR_A_PIECE: u64 = 16 * 1024;
const CONTENTS: [ContentBeingScanned; 2] =
    [ContentBeingScanned::Required, ContentBeingScanned::Extra];

fn measured_alone() -> MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn limit_the_allocator(bytes: usize) -> Result<(), &'static str> {
    ALLOCATOR
        .set_limit(bytes)
        .map_err(|()| "more is already held")
}

#[test]
fn reading_an_installshield_file_costs_work_in_step_with_its_length_and_memory_that_does_not_grow()
-> Result<(), Box<dyn Error>> {
    let _alone = measured_alone();
    for content in CONTENTS {
        let mut units_before: Option<Vec<u64>> = None;
        for doubling in 0..=DOUBLINGS {
            let mut units = Vec::new();
            for file in hostile_files(FEWEST << doubling) {
                let work = WorkMeter::unlimited();
                limit_the_allocator(ALLOCATOR.allocated().saturating_add(HELD_WHILE_READING))?;
                let accounts = Accounts::kept_apart(
                    BoundedMemory::bounded_by(Some(HELD_BY_THE_ACCOUNTS)),
                    work.clone(),
                );
                let read = opened_keeping(&accounts, file.bytes, content, &work);
                limit_the_allocator(usize::MAX)?;
                assert!(read.is_ok(), "{}: {:?}", file.shape, read.err());
                units.push((file.shape, work.spent()));
            }
            for ((shape, now), before) in units.iter().zip(units_before.iter().flatten()) {
                assert!(
                    now.saturating_mul(2)
                        <= before
                            .saturating_mul(MOST_UNITS_FOR_TWICE_AS_MANY)
                            .saturating_add(UNITS_NOT_IN_STEP),
                    "{shape}: {before} units, then {now} for twice as many"
                );
            }
            units_before = Some(units.into_iter().map(|(_, units)| units).collect());
        }
    }
    Ok(())
}

#[test]
fn checking_marks_of_an_installshield_setup_costs_work_in_step_with_their_number()
-> Result<(), Box<dyn Error>> {
    let _alone = measured_alone();
    for (fewer, more) in hostile_marks(FEWEST)
        .into_iter()
        .zip(hostile_marks(FEWEST * 2))
    {
        let units_of = |bytes: Vec<u8>| -> Result<u64, ModuleError> {
            let work = WorkMeter::unlimited();
            marks_checked(bytes, &work)?;
            Ok(work.spent())
        };
        let shape = more.shape;
        let units = [units_of(fewer.bytes), units_of(more.bytes)];
        let [Ok(before), Ok(now)] = units else {
            return Err(format!("{shape}: {units:?}").into());
        };
        assert!(
            now.saturating_mul(2) <= before.saturating_mul(MOST_UNITS_FOR_TWICE_AS_MANY),
            "{shape}: {before} units, then {now} for twice as many"
        );
    }
    Ok(())
}

#[test]
fn reading_an_installshield_file_stops_within_a_piece_of_where_its_work_runs_out() {
    let _alone = measured_alone();
    for content in CONTENTS {
        for file in hostile_files(FEWEST) {
            let unlimited = WorkMeter::unlimited();
            assert!(opened(file.bytes.clone(), content, &unlimited).is_ok());
            for part in 1..8 {
                let allowed = unlimited.spent().saturating_mul(part) / 8;
                let work = WorkMeter::allowing(allowed);
                let read = opened(file.bytes.clone(), content, &work);
                assert!(
                    matches!(read, Err(ModuleError::Input(InputError::WorkSpent))),
                    "{}: {part} eighths of the work: {read:?}",
                    file.shape
                );
                assert!(
                    work.spent() <= allowed.saturating_add(UNITS_FOR_A_PIECE),
                    "{}: {} units spent where {allowed} were allowed",
                    file.shape,
                    work.spent()
                );
            }
        }
    }
}
