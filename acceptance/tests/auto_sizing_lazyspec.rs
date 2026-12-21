#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, clippy::panic)]

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::{release_binaries, scratch_directory, write_file};
use debar::{
    EffectiveSettings, Environment, GivenSettings, Listing, MemoryBudget, MemorySetBy,
    MemoryThisProcessMayUse, PeakMemory, SpillSpace, Value, settings_listing,
};

const MEBIBYTE: u64 = 1024 * 1024;
const GIBIBYTE: u64 = 1024 * MEBIBYTE;
const STEP: u64 = 16_842_752;
const SPILL_DIRECTORY: &str = "/function/tmp";
const SETTINGS_REFUSED: i32 = 4;

struct Function {
    memory: Result<u64, String>,
    free_bytes: Result<u64, String>,
    reads: Cell<u32>,
}

impl Function {
    fn of(memory: u64, free_bytes: u64) -> Self {
        Self {
            memory: Ok(memory),
            free_bytes: Ok(free_bytes),
            reads: Cell::new(0),
        }
    }

    fn unreadable() -> Self {
        Self {
            memory: Err("no memory controller here".to_owned()),
            free_bytes: Err("no such directory".to_owned()),
            reads: Cell::new(0),
        }
    }
}

impl Environment for Function {
    fn memory_this_process_may_use(&self) -> Result<MemoryThisProcessMayUse, String> {
        self.reads.set(self.reads.get() + 1);
        self.memory.clone().map(|bytes| MemoryThisProcessMayUse {
            bytes,
            set_by: MemorySetBy::ControlGroup(PathBuf::from("/sys/fs/cgroup/memory.max")),
        })
    }

    fn free_bytes_for_this_user(&self, directory: &Path) -> Result<u64, String> {
        assert_eq!(directory, Path::new(SPILL_DIRECTORY));
        self.reads.set(self.reads.get() + 1);
        self.free_bytes.clone()
    }
}

fn given(settings: &[(&str, &str)]) -> GivenSettings {
    let mut command_line = vec![("spill.directory".to_owned(), SPILL_DIRECTORY.to_owned())];
    command_line.extend(
        settings
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    }
}

fn settings_in(function: &Function, settings: &[(&str, &str)]) -> EffectiveSettings {
    EffectiveSettings::from_given_in(&given(settings), function).unwrap()
}

fn value_of(effective: &EffectiveSettings, name: &str) -> Value {
    effective
        .settings()
        .iter()
        .find(|entry| entry.setting().name() == name)
        .unwrap()
        .value()
        .clone()
}

fn spill_space_in(function: &Function, settings: &[(&str, &str)]) -> Value {
    value_of(&settings_in(function, settings), "spill.space")
}

fn memory_budget_in(function: &Function, settings: &[(&str, &str)]) -> Value {
    value_of(&settings_in(function, settings), "memory.budget")
}

fn one_scans_peak(function: &Function, settings: &[(&str, &str)]) -> u64 {
    let effective = settings_in(function, settings);
    match effective.one_scans_peak_memory() {
        PeakMemory::Bounded(bytes) => bytes,
        PeakMemory::Unbounded => panic!("the peak is unbounded"),
    }
}

#[test]
fn spill_space_at_auto_is_one_scans_worst_case_at_most_an_equal_share_of_seven_eighths_of_spill_directorys_free_space_for_each_scan_at_once()
 {
    const REQUIREMENT: &str = "spill.space At auto Is One Scan's Worst Case, At Most An Equal Share Of 7/8 Of spill.directory's Free Space For Each Scan At Once";
    let one_scan = [("threads.scans", "1")];
    let worst_case = 243 * STEP;
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, 10 * GIBIBYTE), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(worst_case)),
        "{REQUIREMENT}: a share holding the worst case"
    );
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, worst_case / 7 * 8 + 8), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(worst_case)),
        "{REQUIREMENT}: a share of exactly the worst case"
    );
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, 512 * MEBIBYTE), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(27 * STEP)),
        "{REQUIREMENT}: 512 MiB free for one scan"
    );
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, 4 * GIBIBYTE), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(223 * STEP)),
        "{REQUIREMENT}: 4 GiB free for one scan"
    );
    assert_eq!(
        spill_space_in(
            &Function::of(GIBIBYTE, 512 * MEBIBYTE),
            &[("threads.scans", "2")]
        ),
        Value::SpillSpace(SpillSpace::Bounded(13 * STEP)),
        "{REQUIREMENT}: 512 MiB free shared by two scans"
    );
    assert_eq!(
        spill_space_in(
            &Function::of(GIBIBYTE, 10 * GIBIBYTE),
            &[
                ("threads.scans", "1"),
                ("limits.scan-size", "unbounded"),
                ("limits.file-size", "unbounded"),
            ]
        ),
        Value::SpillSpace(SpillSpace::Bounded(10 * GIBIBYTE / 8 * 7 / STEP * STEP)),
        "{REQUIREMENT}: an unbounded worst case"
    );
}

#[test]
fn memory_budget_is_auto_by_default_and_at_auto_is_seven_eighths_of_the_memory_this_process_may_use_beyond_64_mib_and_at_least_one_scans_peak()
 {
    const REQUIREMENT: &str = "memory.budget Is auto By Default, And At auto Is 7/8 Of The Memory This Process May Use Beyond 64 MiB, And At Least One Scan's Peak";
    assert_eq!(
        value_of(&EffectiveSettings::defaults(), "memory.budget"),
        Value::MemoryBudget(MemoryBudget::FromTheEnvironment),
        "{REQUIREMENT}: the default"
    );
    assert_eq!(
        memory_budget_in(&Function::of(10 * GIBIBYTE, GIBIBYTE), &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(9_336_520_704)),
        "{REQUIREMENT}: a 10 GiB function"
    );
    assert_eq!(
        memory_budget_in(&Function::of(4 * GIBIBYTE, GIBIBYTE), &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(3_699_376_128)),
        "{REQUIREMENT}: a 4 GiB function"
    );
    assert_eq!(
        memory_budget_in(&Function::of(GIBIBYTE, GIBIBYTE), &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(one_scans_peak(
            &Function::of(GIBIBYTE, GIBIBYTE),
            &[]
        ))),
        "{REQUIREMENT}: a 1 GiB function, below one scan's peak"
    );
    let unbounded_peak = [("memory.waiting-candidates", "unbounded")];
    assert_eq!(
        memory_budget_in(&Function::of(GIBIBYTE, GIBIBYTE), &unbounded_peak),
        Value::MemoryBudget(MemoryBudget::Unbounded),
        "{REQUIREMENT}: an unbounded peak"
    );
}

#[test]
fn a_setting_resolved_from_auto_is_listed_in_bytes_with_where_they_came_from_and_every_results_settings_digest_covers_them()
 {
    const REQUIREMENT: &str = "A Setting Resolved From auto Is Listed In Bytes With Where They Came From, And Every Result's Settings Digest Covers Them";
    let function = Function::of(4 * GIBIBYTE, 512 * MEBIBYTE);
    let one_scan = [("threads.scans", "1")];
    let resolved = settings_in(&function, &one_scan);
    let listing = settings_listing(&resolved, Listing::Values);
    let line = |name: &str| {
        listing
            .lines()
            .find(|line| line.starts_with(&format!("{name} = ")))
            .unwrap()
            .to_owned()
    };
    let spill_space = line("spill.space");
    assert!(
        !spill_space.contains("= \"auto\"")
            && spill_space.contains("# default; auto:")
            && spill_space.contains(&format!("{}", 512 * MEBIBYTE))
            && spill_space.contains(SPILL_DIRECTORY)
            && spill_space.contains("1 scans at once"),
        "{REQUIREMENT}: {spill_space}"
    );
    let memory_budget = line("memory.budget");
    assert!(
        !memory_budget.contains("= \"auto\"")
            && memory_budget.contains("# default; auto:")
            && memory_budget.contains(&format!("{}", 4 * GIBIBYTE)),
        "{REQUIREMENT}: {memory_budget}"
    );

    let spill_bytes = format!("{}B", 27 * STEP);
    let explicit = settings_in(
        &Function::unreadable(),
        &[
            ("threads.scans", "1"),
            ("spill.space", &spill_bytes),
            ("memory.budget", "3699376128B"),
        ],
    );
    assert_eq!(
        resolved.digest_of_what_changes_results(),
        explicit.digest_of_what_changes_results(),
        "{REQUIREMENT}: the same resolved bytes set explicitly"
    );
    let elsewhere = settings_in(&Function::of(4 * GIBIBYTE, GIBIBYTE), &one_scan);
    assert_ne!(
        resolved.digest_of_what_changes_results(),
        elsewhere.digest_of_what_changes_results(),
        "{REQUIREMENT}: an environment resolving spill.space otherwise"
    );
}

#[test]
fn a_setting_at_auto_whose_environment_cannot_be_read_refuses_a_scans_start_and_debar_settings_lists_it_unresolved_with_why()
 {
    const REQUIREMENT: &str = "A Setting At auto Whose Environment Cannot Be Read Refuses A Scan's Start, And debar settings Lists It Unresolved With Why";
    let refused = EffectiveSettings::from_given_in(
        &given(&[("memory.budget", "unbounded")]),
        &Function::unreadable(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.contains("spill.space")
            && refused.contains(SPILL_DIRECTORY)
            && refused.contains("no such directory"),
        "{REQUIREMENT}: {refused}"
    );

    let refused = EffectiveSettings::from_given_in(
        &given(&[("spill.space", "64MiB")]),
        &Function::unreadable(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.contains("memory.budget") && refused.contains("no memory controller here"),
        "{REQUIREMENT}: {refused}"
    );

    let function = Function::unreadable();
    for sized in [["64MiB", "1TiB"], ["unbounded", "unbounded"]] {
        EffectiveSettings::from_given_in(
            &given(&[("spill.space", sized[0]), ("memory.budget", sized[1])]),
            &function,
        )
        .unwrap();
    }
    assert_eq!(function.reads.get(), 0, "{REQUIREMENT}: sizes read nothing");

    let listed =
        EffectiveSettings::listed_from_given_in(&given(&[]), &Function::unreadable()).unwrap();
    let listing = settings_listing(&listed, Listing::Values);
    for (name, reason) in [
        ("spill.space", "no such directory"),
        ("memory.budget", "no memory controller here"),
    ] {
        let line = listing
            .lines()
            .find(|line| line.starts_with(&format!("{name} = ")))
            .unwrap();
        assert!(
            line.starts_with(&format!("{name} = \"auto\" # default; auto, unresolved: "))
                && line.contains(reason),
            "{REQUIREMENT}: listed: {line}"
        );
    }

    let directory = scratch_directory("auto-unresolved").unwrap();
    let missing = directory.join("no-spill-directory");
    let missing_setting = format!("--spill.directory={}", missing.display());
    let debar = &release_binaries().unwrap().debar;
    let settings = Command::new(debar)
        .env_clear()
        .args(["settings", &missing_setting])
        .output()
        .unwrap();
    let listed = String::from_utf8_lossy(&settings.stdout);
    assert!(
        settings.status.success()
            && listed.contains("spill.space = \"auto\" # default; auto, unresolved: ")
            && listed.contains(missing.to_str().unwrap()),
        "{REQUIREMENT}: debar settings: {listed}"
    );
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();
    let scan = Command::new(debar)
        .env_clear()
        .args(["scan", "--image"])
        .arg(directory.join("no-image"))
        .arg(&missing_setting)
        .arg(&scanned)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&scan.stderr);
    assert!(
        scan.status.code() == Some(SETTINGS_REFUSED)
            && scan.stdout.is_empty()
            && said.contains("spill.space")
            && said.contains(missing.to_str().unwrap()),
        "{REQUIREMENT}: debar scan: {said}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}
