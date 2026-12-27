#![forbid(unsafe_code)]

#[path = "modules/opened_by_a_module.rs"]
mod opened_by_a_module;
#[path = "../../../acceptance/src/symbian.rs"]
#[allow(dead_code)]
mod symbian;
#[path = "../../../acceptance/src/symbian_hostile.rs"]
mod symbian_hostile;

use std::alloc::System;
use std::error::Error;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cap::Cap;
use debar_formats::{Accounts, BoundedMemory, ContentBeingScanned, ModuleError, SYMBIAN_PACKAGES};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use opened_by_a_module::opened_by;
use symbian_hostile::hostile_files;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const FEWEST: usize = 1 << 8;
const DOUBLINGS: u32 = 5;
const HELD_BY_THE_ACCOUNTS: u64 = 256 * 1024;
const HELD_WHILE_READING: usize = 768 * 1024;
const MOST_UNITS_FOR_TWICE_AS_MANY: u64 = 5;
const UNITS_NOT_IN_STEP: u64 = 16 * 1024;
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

fn read(
    file: Vec<u8>,
    content: ContentBeingScanned,
    work: &WorkMeter,
    kept_in: Option<&Accounts>,
) -> Result<usize, ModuleError> {
    opened_by(
        &SYMBIAN_PACKAGES,
        ObjectKind::SymbianInstaller,
        file,
        content,
        work,
        kept_in,
    )
}

#[test]
fn reading_a_symbian_package_costs_work_in_step_with_its_length_and_memory_that_does_not_grow()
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
                let outcome = read(file.bytes, content, &work, Some(&accounts));
                limit_the_allocator(usize::MAX)?;
                assert!(outcome.is_ok(), "{}: {:?}", file.shape, outcome.err());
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
fn reading_a_symbian_package_stops_within_a_piece_of_where_its_work_runs_out() {
    let _alone = measured_alone();
    for content in CONTENTS {
        for file in hostile_files(FEWEST) {
            let unlimited = WorkMeter::unlimited();
            assert!(read(file.bytes.clone(), content, &unlimited, None).is_ok());
            for part in 1..8 {
                let allowed = unlimited.spent().saturating_mul(part) / 8;
                let work = WorkMeter::allowing(allowed);
                let outcome = read(file.bytes.clone(), content, &work, None);
                assert!(
                    matches!(outcome, Err(ModuleError::Input(InputError::WorkSpent))),
                    "{}: {part} eighths of the work: {outcome:?}",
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
