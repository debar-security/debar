use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::scan_speed::{as_float, best_recorded};
use crate::{Failure, Outcome, instruction_counter, run, target_directory, workspace_root};

pub const BEST_PROGRAM_COST_RECORD: &str = "acceptance/best-program-cost.json";
pub const PROGRAM_WORK_KINDS: [&str; 6] = [
    "instructions",
    "calls",
    "object-bytes",
    "search",
    "state-zeroing",
    "state-copying",
];
pub const REFERENCE_NANOSECONDS_PER_UNIT: f64 = 2.31;
const LARGEST_SHORTFALL_DIVISOR: u64 = 50;
const COUNTED_FROM: u64 = 400_000;
const COUNTED_TO: u64 = 4_000_000;
const TIMED_FROM: u64 = 40_000_000;
const TIMED_TO: u64 = 400_000_000;
const TIMED_ROUNDS: usize = 3;

pub struct ProgramCost {
    pub kind: &'static str,
    pub instructions: u64,
    pub units: u64,
    pub nanoseconds_per_unit: f64,
}

impl ProgramCost {
    #[must_use]
    pub fn instructions_per_unit(&self) -> f64 {
        as_float(self.instructions) / as_float(self.units)
    }
}

pub fn best_program_cost(kind: &str) -> Outcome<u64> {
    best_recorded(BEST_PROGRAM_COST_RECORD, kind)
}

pub fn measured_program_cost() -> Outcome<Vec<ProgramCost>> {
    let program_cost = program_cost_example()?;
    PROGRAM_WORK_KINDS
        .iter()
        .map(|kind| {
            let to = counted(&program_cost, kind, COUNTED_TO)?;
            let from = counted(&program_cost, kind, COUNTED_FROM)?;
            let elapsed = fastest(&program_cost, kind, TIMED_TO)?.saturating_sub(fastest(
                &program_cost,
                kind,
                TIMED_FROM,
            )?);
            Ok(ProgramCost {
                kind,
                instructions: over_the_nominal_units(
                    to.instructions.saturating_sub(from.instructions),
                    to.units.saturating_sub(from.units),
                ),
                units: COUNTED_TO.saturating_sub(COUNTED_FROM),
                nanoseconds_per_unit: elapsed.as_secs_f64() * 1e9
                    / as_float(TIMED_TO.saturating_sub(TIMED_FROM)),
            })
        })
        .collect()
}

fn program_cost_example() -> Outcome<PathBuf> {
    static BUILT: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            run(Command::new(option_env!("CARGO").unwrap_or("cargo"))
                .args([
                    "build",
                    "--release",
                    "--locked",
                    "-p",
                    "debar-formats",
                    "--example",
                    "program_cost",
                ])
                .current_dir(workspace_root()))
            .map_err(|failure| failure.0)?;
            Ok(target_directory()
                .join("release")
                .join("examples")
                .join("program_cost"))
        })
        .clone()
        .map_err(Failure)
}

struct CountedRun {
    instructions: u64,
    units: u64,
}

fn over_the_nominal_units(instructions: u64, units: u64) -> u64 {
    let nominal = u128::from(COUNTED_TO.saturating_sub(COUNTED_FROM));
    let scaled = u128::from(instructions)
        .saturating_mul(nominal)
        .div_ceil(u128::from(units).max(1));
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

fn units_done(output: &[u8], kind: &str, work: u64) -> Outcome<u64> {
    let printed = String::from_utf8_lossy(output);
    let expected = format!("{kind} work ");
    let done = printed
        .lines()
        .find_map(|line| line.strip_prefix(&expected))
        .and_then(|units| units.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            Failure(format!(
                "program_cost printed no work for {kind}: {printed}"
            ))
        })?;
    if done.abs_diff(work) > work / LARGEST_SHORTFALL_DIVISOR {
        return Err(Failure(format!(
            "program_cost {kind} did {done} units of the {work} asked for"
        )));
    }
    Ok(done)
}

fn counted(program_cost: &PathBuf, kind: &str, work: u64) -> Outcome<CountedRun> {
    let profile = target_directory()
        .join("acceptance")
        .join(format!("program-cost-{kind}-{work}.callgrind"));
    if let Some(parent) = profile.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(program_cost)
        .arg(kind)
        .arg(work.to_string()))?;
    let units = units_done(&output, kind, work)?;
    let instructions = std::fs::read_to_string(&profile)?
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| Failure(format!("{} holds no instruction total", profile.display())))?;
    Ok(CountedRun {
        instructions,
        units,
    })
}

fn fastest(program_cost: &PathBuf, kind: &str, work: u64) -> Outcome<Duration> {
    let mut fastest = Duration::MAX;
    for _ in 0..TIMED_ROUNDS {
        let started = Instant::now();
        let output = run(Command::new(program_cost).arg(kind).arg(work.to_string()))?;
        fastest = fastest.min(started.elapsed());
        units_done(&output, kind, work)?;
    }
    Ok(fastest)
}
