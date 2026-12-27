#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use debar_platform::process::confine_this_process;
use debar_platform::process::{
    ChildEnd, HowItEnded, MOST_ERROR_OUTPUT_KEPT, ProcessError, Program, run_to_end,
};

const ENOUGH_TIME: Duration = Duration::from_secs(60);
const SIGNAL_ABORT: i32 = 6;

fn child_program() -> Program {
    Program::at(Path::new(env!("CARGO_BIN_EXE_process-gate-probe"))).unwrap()
}

#[cfg(target_os = "linux")]
const SETSID: &str = "/usr/bin/setsid";
#[cfg(target_os = "linux")]
const SLEEP: &str = "/bin/sleep";

fn run_child(words: &[&str], time_allowed: Duration) -> ChildEnd {
    let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
    run_to_end(&child_program(), &arguments, time_allowed).unwrap()
}

fn reported_lines(end: &ChildEnd) -> Vec<String> {
    String::from_utf8_lossy(&end.error_output)
        .lines()
        .map(str::to_owned)
        .collect()
}

fn scratch_directory(test: &str) -> PathBuf {
    let directory = std::env::temp_dir()
        .join(format!("debar-process-tests-{}", std::process::id()))
        .join(test);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_reports_how_it_exited() {
    assert_eq!(
        run_child(&["exit", "7"], ENOUGH_TIME).how,
        HowItEnded::Exited(7)
    );
    assert_eq!(
        run_child(&["exit", "0"], ENOUGH_TIME).how,
        HowItEnded::Exited(0)
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_still_running_at_its_time_is_ended() {
    let started = Instant::now();
    let end = run_child(&["wait-forever"], Duration::from_millis(200));
    assert_eq!(end.how, HowItEnded::OutOfTime);
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_starts_with_no_environment_and_only_its_standard_streams() {
    let end = run_child(&["report-inheritance"], ENOUGH_TIME);
    let lines = reported_lines(&end);
    assert_eq!(end.how, HowItEnded::Exited(0));
    assert_eq!(lines[0], "environment 0");
    let descriptors: Vec<u32> = lines[1]
        .trim_start_matches("descriptors ")
        .split(',')
        .map(|number| number.parse().unwrap())
        .collect();
    let past_the_standard_streams: Vec<&u32> =
        descriptors.iter().filter(|number| **number > 2).collect();
    assert!(
        past_the_standard_streams.len() <= 1,
        "only the listing's own descriptor may be open past the standard streams: {descriptors:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_childs_error_output_is_kept_up_to_its_bound() {
    let written = MOST_ERROR_OUTPUT_KEPT * 3;
    let end = run_child(&["write-error-output", &written.to_string()], ENOUGH_TIME);
    assert_eq!(end.how, HowItEnded::Exited(0));
    assert_eq!(end.error_output.len(), MOST_ERROR_OUTPUT_KEPT);
}

#[test]
fn a_program_is_started_only_from_an_absolute_path() {
    assert!(matches!(
        Program::at(Path::new("debar-compiler")),
        Err(ProcessError::ProgramPathNotAbsolute(_))
    ));
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_process_cannot_allocate_past_the_memory_limit_it_set() {
    let limit = 256 * 1024 * 1024;
    let end = run_child(
        &["allocate", &limit.to_string(), &(limit * 2).to_string()],
        ENOUGH_TIME,
    );
    assert_eq!(reported_lines(&end), ["limit Set", "refused"]);
    let end = run_child(
        &["allocate", &limit.to_string(), &(1024 * 1024).to_string()],
        ENOUGH_TIME,
    );
    assert_eq!(reported_lines(&end), ["limit Set", "allocated"]);
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_confined_process_reaches_only_its_folders_makes_no_file_and_starts_no_program_or_socket() {
    let scratch = scratch_directory("confined");
    let reading = scratch.join("reading");
    let writing = scratch.join("writing");
    let outside = scratch.join("outside");
    for folder in [&reading, &writing] {
        std::fs::create_dir(folder).unwrap();
    }
    std::fs::write(reading.join("given"), b"given").unwrap();
    std::fs::write(&outside, b"outside").unwrap();
    let end = run_child(
        &[
            "confined",
            reading.to_str().unwrap(),
            writing.to_str().unwrap(),
            outside.to_str().unwrap(),
        ],
        ENOUGH_TIME,
    );
    let lines = reported_lines(&end);
    assert_eq!(end.how, HowItEnded::Exited(0), "{lines:?}");
    assert!(
        lines[0].starts_with("confinement Whole"),
        "this kernel must confine wholly: {lines:?}"
    );
    assert_eq!(
        lines[1..],
        [
            "read inside: done",
            "write a file made before: done",
            "make a file inside: refused",
            "read outside: refused",
            "write where only reading is allowed: refused",
            "change a file's permissions: refused",
            "truncate a file: refused",
            "open a socket: refused",
            "start a program: refused",
        ]
    );
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_limited_in_the_size_of_each_file_it_writes_cannot_write_one_past_it() {
    let scratch = scratch_directory("file-size");
    let within = scratch.join("within");
    let past = scratch.join("past");
    let end = run_child(
        &["write-a-file", "4096", "4096", within.to_str().unwrap()],
        ENOUGH_TIME,
    );
    assert_eq!(reported_lines(&end), ["limit Set", "written"]);
    let end = run_child(
        &["write-a-file", "4096", "4097", past.to_str().unwrap()],
        ENOUGH_TIME,
    );
    assert_eq!(end.how, HowItEnded::Exited(0));
    assert_eq!(reported_lines(&end), ["limit Set", "too large"]);
    assert_eq!(std::fs::metadata(&past).unwrap().len(), 4096);
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_ended_by_a_signal_is_reported_by_it() {
    let end = run_child(&["abort"], ENOUGH_TIME);
    assert_eq!(end.how, HowItEnded::EndedBySignal(SIGNAL_ABORT));
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_descendant_holding_the_error_output_is_ended_and_reaped_with_the_child_s_group() {
    let started = Instant::now();
    let end = run_child(&["leave-a-writer"], Duration::from_secs(1));
    assert_eq!(end.how, HowItEnded::Exited(0));
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the error output was waited on past its deadline"
    );
    let lines = reported_lines(&end);
    let descendant = lines[0].strip_prefix("descendant ").unwrap();
    assert!(
        !Path::new("/proc").join(descendant).exists(),
        "the descendant {descendant} still exists after the child's end was reported"
    );
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_and_its_descendant_still_running_at_its_time_are_ended_and_reaped() {
    let started = Instant::now();
    let end = run_child(&["leave-a-writer-and-wait"], Duration::from_millis(500));
    assert_eq!(end.how, HowItEnded::OutOfTime);
    assert!(started.elapsed() < Duration::from_secs(15));
    let lines = reported_lines(&end);
    let descendant = lines[0].strip_prefix("descendant ").unwrap();
    assert!(
        !Path::new("/proc").join(descendant).exists(),
        "the descendant {descendant} still exists after the child ran out of time"
    );
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn no_member_of_a_child_s_group_can_start_a_session() {
    let end = run_child(&["start-a-session", SETSID], ENOUGH_TIME);
    assert_eq!(reported_lines(&end), ["start a session: refused"]);
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_helper_program_that_cannot_start_fails_the_probe_instead_of_reading_as_refused() {
    for words in [
        ["start-a-session", "/nonexistent/setsid"],
        ["leave-the-group", "/nonexistent/sleep"],
    ] {
        let end = run_child(&words, ENOUGH_TIME);
        assert_eq!(end.how, HowItEnded::Exited(1), "{words:?}");
        let lines = reported_lines(&end);
        assert_eq!(lines.len(), 1, "{words:?}: {lines:?}");
        assert!(
            lines[0].starts_with("cannot ") && !lines[0].contains("refused"),
            "{words:?}: {lines:?}"
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot read this process's threads")]
fn a_process_running_more_than_one_thread_is_refused_confinement() {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let other_thread = std::thread::spawn(move || {
        let _ = held.recv();
    });

    let confined = confine_this_process(&[], &[]);

    assert!(
        matches!(
            confined,
            Err(ProcessError::ConfinementNeedsOneThread { threads }) if threads >= 2
        ),
        "{confined:?}"
    );
    drop(release);
    other_thread.join().unwrap();
}

#[cfg(target_os = "linux")]
fn processes_started_by(parent: u32) -> Vec<PathBuf> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|process| {
            std::fs::read_to_string(process.join("stat"))
                .ok()
                .and_then(|stat| {
                    let (_, after_the_name) = stat.rsplit_once(')')?;
                    after_the_name.split_whitespace().nth(1)?.parse().ok()
                })
                .is_some_and(|started_by: u32| started_by == parent)
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn still_runs(process: &Path) -> bool {
    match std::fs::read(process.join("cmdline")) {
        Ok(command) => !command.is_empty(),
        Err(error) => {
            assert!(
                error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH),
                "cannot tell whether {} still runs: {error}",
                process.display()
            );
            false
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_ends_with_the_process_that_started_it_however_that_ends() {
    let mut parent = std::process::Command::new(child_program().path())
        .arg("start-a-child-and-wait")
        .spawn()
        .unwrap();
    let started = Instant::now();
    let child = loop {
        let children = processes_started_by(parent.id());
        if let Some(child) = children.into_iter().find(|child| {
            std::fs::read(child.join("cmdline"))
                .is_ok_and(|command| command.ends_with(b"wait-forever\0"))
        }) {
            break child;
        }
        assert!(started.elapsed() < ENOUGH_TIME);
        std::thread::sleep(Duration::from_millis(5));
    };

    parent.kill().unwrap();
    parent.wait().unwrap();

    let killed = Instant::now();
    while still_runs(&child) {
        assert!(
            killed.elapsed() < Duration::from_secs(10),
            "the child outlived the process that started it"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn no_member_of_a_child_s_group_can_leave_it() {
    let end = run_child(&["leave-the-group", SLEEP], ENOUGH_TIME);
    assert_eq!(reported_lines(&end), ["leave the group: refused"]);
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_child_writing_past_its_time_is_ended_within_its_bound_and_its_error_output_closed() {
    let descriptors_before = open_descriptor_count();
    let started = Instant::now();
    let end = run_child(&["write-forever"], Duration::from_millis(300));
    assert_eq!(end.how, HowItEnded::OutOfTime);
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(end.error_output.len(), MOST_ERROR_OUTPUT_KEPT);
    assert_eq!(open_descriptor_count(), descriptors_before);
}

#[cfg(target_os = "linux")]
fn open_descriptor_count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_descriptor_open_at_every_start_is_reported_left_open_without_starting_again() {
    let end = run_child(
        &["close-with-a-descriptor-open", "/proc/self/status"],
        ENOUGH_TIME,
    );
    assert_eq!(end.how, HowItEnded::Exited(0), "{end:?}");
    let lines = reported_lines(&end);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], "started", "{lines:?}");
    assert!(
        lines[1].starts_with("LeftOpen") && lines[1].contains("already marked to close on exec"),
        "{lines:?}"
    );
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_spill_not_made_ahead_keeps_its_first_failure_while_only_the_filesystem_rules_are_in_force() {
    let directory = scratch_directory("spill-after-confining");
    let probe = child_program();
    let probe_path = probe.path().to_str().unwrap();
    let place = directory.to_str().unwrap();
    let end = run_child(
        &[
            "with-the-system-call-filter-refused",
            probe_path,
            "spill-after-confining",
            place,
        ],
        ENOUGH_TIME,
    );
    assert_eq!(end.how, HowItEnded::Exited(0), "{end:?}");
    let lines = reported_lines(&end);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].starts_with("made ahead: "), "{lines:?}");
    assert_eq!(
        lines[1], "confinement Unconfined { missing: [SystemCallFilter] }",
        "{lines:?}"
    );
    assert_eq!(
        lines[2],
        lines[0].replacen("made ahead: ", "spill: ", 1),
        "the first failure is kept, not replaced by a refused retry: {lines:?}"
    );
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn private_mebibytes_kept_by_eight_threads(most_kept: u64, work: [&str; 3]) -> u64 {
    let most_kept = most_kept.to_string();
    let [blocks, bytes, results] = work;
    let end = run_child(
        &[
            "free-memory-on-threads",
            &most_kept,
            "8",
            blocks,
            bytes,
            results,
        ],
        Duration::from_secs(60),
    );
    let lines = reported_lines(&end);
    assert_eq!(end.how, HowItEnded::Exited(0), "{lines:?}");
    lines
        .iter()
        .find_map(|line| line.strip_prefix("private ")?.parse::<u64>().ok())
        .unwrap()
        / 1024
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn memory_threads_freed_stays_within_the_bound_whatever_they_freed_it_beside() {
    const MOST_KEPT: u64 = 64 << 20;
    const KEPT_AND_READY_MEBIBYTES: u64 = 64 + 8;
    for work in [
        ["3", "20000000", "nothing-outlives-it"],
        ["60", "1000000", "results-outlive-it"],
        ["6000", "10000", "results-outlive-it"],
        ["600", "100000", "nothing-outlives-it"],
    ] {
        let unbounded = private_mebibytes_kept_by_eight_threads(u64::MAX, work);
        let bounded = private_mebibytes_kept_by_eight_threads(MOST_KEPT, work);
        println!("{work:?}: {unbounded} MiB kept without a bound, {bounded} MiB with one");
        assert!(bounded <= KEPT_AND_READY_MEBIBYTES, "{work:?}: {bounded}");
    }
}
