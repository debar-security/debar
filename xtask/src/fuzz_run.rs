use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::shard::Shard;

const SEEDS_DIRECTORY: &str = "seeds";
const BUILDS_BESIDE_ONE_ANOTHER: &str = "CARGO_UNSTABLE_FINE_GRAIN_LOCKING";
pub const SLOWED_MOST_BESIDE_OTHERS: [&str; 3] = [
    "apple_disk_images",
    "executable_icons",
    "logical_expressions",
];

pub struct FuzzRun<'a> {
    pub fuzz_workspace: &'a Path,
    pub toolchain: &'a str,
    pub corpus_directory: &'a Path,
    pub seconds: u32,
}

#[derive(Debug)]
pub enum TargetNotRun {
    CorpusNotUtf8(PathBuf),
    CorpusNotMade(PathBuf, io::Error),
    CargoNotRun(io::Error),
}

impl fmt::Display for TargetNotRun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorpusNotUtf8(corpus) => write!(
                formatter,
                "the shared fuzz corpus {} has a path that is not UTF-8",
                corpus.display()
            ),
            Self::CorpusNotMade(corpus, error) => write!(
                formatter,
                "cannot make the shared fuzz corpus {}: {error}",
                corpus.display()
            ),
            Self::CargoNotRun(error) => write!(formatter, "cannot run cargo: {error}"),
        }
    }
}

struct Finished {
    status: ExitStatus,
    printed: Vec<u8>,
}

impl FuzzRun<'_> {
    #[must_use]
    pub fn failures<'t>(&self, targets: &[&'t str], at_once: NonZeroUsize) -> Vec<&'t str> {
        failures_side_by_side(targets, at_once, |target| self.passes(target))
    }

    #[must_use]
    pub fn not_built<'t>(&self, targets: &[&'t str], at_once: NonZeroUsize) -> Vec<&'t str> {
        let Some((builds_the_dependencies, others)) = targets.split_first() else {
            return Vec::new();
        };
        if !self.builds(builds_the_dependencies) {
            return vec![builds_the_dependencies];
        }
        failures_side_by_side(others, at_once, |target| self.builds(target))
    }

    #[must_use]
    pub fn part_of<'t>(&self, targets: &[&'t str], shard: Shard) -> Vec<&'t str> {
        let timed = targets
            .iter()
            .map(|target| (f64::from(self.seconds_for(target)), *target))
            .collect();
        shard
            .takes(timed)
            .into_iter()
            .map(|(_, target)| target)
            .collect()
    }

    fn seconds_for(&self, target: &str) -> u32 {
        if SLOWED_MOST_BESIDE_OTHERS.contains(&target) {
            self.seconds.saturating_mul(2)
        } else {
            self.seconds
        }
    }

    fn builds(&self, target: &str) -> bool {
        let mut command = crate::start::program("cargo");
        command
            .current_dir(self.fuzz_workspace)
            .env(BUILDS_BESIDE_ONE_ANOTHER, "true")
            .args([self.toolchain, "fuzz", "build", target]);
        let (printed, built) = match run_keeping_what_it_prints(command) {
            Ok(Finished { status, printed }) => (printed, status.success()),
            Err(error) => (format!("cannot run cargo: {error}\n").into_bytes(), false),
        };
        io::stderr().lock().write_all(&printed).is_ok() && built
    }

    fn passes(&self, target: &str) -> bool {
        eprintln!("==> fuzz {target} for {} s", self.seconds_for(target));
        let (printed, ending, passed) = match self.finished(target) {
            Ok(Finished { status, printed }) => (printed, status.to_string(), status.success()),
            Err(not_run) => (Vec::new(), not_run.to_string(), false),
        };
        let mut report = format!("==> what fuzz {target} printed\n").into_bytes();
        report.extend(printed);
        report.extend(format!("==> fuzz {target}: {ending}\n").into_bytes());
        io::stderr().lock().write_all(&report).is_ok() && passed
    }

    fn finished(&self, target: &str) -> Result<Finished, TargetNotRun> {
        let corpus = self.corpus_directory.join(target);
        std::fs::create_dir_all(&corpus)
            .map_err(|error| TargetNotRun::CorpusNotMade(corpus.clone(), error))?;
        let corpus = corpus
            .to_str()
            .ok_or_else(|| TargetNotRun::CorpusNotUtf8(corpus.clone()))?;
        let mut command = crate::start::program("cargo");
        command.current_dir(self.fuzz_workspace).args([
            self.toolchain,
            "fuzz",
            "run",
            target,
            corpus,
        ]);
        let seeds = Path::new(SEEDS_DIRECTORY).join(target);
        if self.fuzz_workspace.join(&seeds).is_dir() {
            command.arg(seeds);
        }
        command.args([
            "--",
            &format!("-max_total_time={}", self.seconds_for(target)),
        ]);
        run_keeping_what_it_prints(command).map_err(TargetNotRun::CargoNotRun)
    }
}

fn run_keeping_what_it_prints(mut command: Command) -> io::Result<Finished> {
    let (mut reader, writer) = io::pipe()?;
    let mut child = command.stdout(writer.try_clone()?).stderr(writer).spawn()?;
    drop(command);
    let mut printed = Vec::new();
    reader.read_to_end(&mut printed)?;
    let status = child.wait()?;
    Ok(Finished { status, printed })
}

fn failures_side_by_side<'t>(
    targets: &[&'t str],
    at_once: NonZeroUsize,
    runs_clean: impl Fn(&str) -> bool + Sync,
) -> Vec<&'t str> {
    let next = AtomicUsize::new(0);
    let passed = Mutex::new(BTreeSet::new());
    std::thread::scope(|scope| {
        for _ in 0..at_once.get().min(targets.len()) {
            scope.spawn(|| {
                while let Some(target) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if runs_clean(target)
                        && let Ok(mut passed) = passed.lock()
                    {
                        passed.insert(*target);
                    }
                }
            });
        }
    });
    let passed = passed.into_inner().unwrap_or_default();
    targets
        .iter()
        .copied()
        .filter(|target| !passed.contains(target))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;
    use std::time::Duration;

    use super::*;

    const LONG_ENOUGH: Duration = Duration::from_secs(60);
    const FOR_ONE_TOO_MANY: Duration = Duration::from_millis(200);
    const TARGETS: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

    fn targets_that_never_saw(targets: &[&str], at_once: usize, enough: usize) -> usize {
        let running = Mutex::new(0_usize);
        let one_more_runs = Condvar::new();
        let wait = if enough > at_once {
            FOR_ONE_TOO_MANY
        } else {
            LONG_ENOUGH
        };
        failures_side_by_side(targets, NonZeroUsize::new(at_once).unwrap(), |_| {
            let mut running = running.lock().unwrap();
            *running = running.saturating_add(1);
            one_more_runs.notify_all();
            let (mut running, waited) = one_more_runs
                .wait_timeout_while(running, wait, |running| *running < enough)
                .unwrap();
            let seen = !waited.timed_out();
            if enough > at_once {
                *running = running.saturating_sub(1);
            }
            seen
        })
        .len()
    }

    #[test]
    fn as_many_targets_run_at_once_as_asked_and_never_more() {
        assert_eq!(targets_that_never_saw(&TARGETS[..3], 3, 3), 0);
        assert_eq!(targets_that_never_saw(&TARGETS, 3, 4), TARGETS.len());
    }

    #[test]
    fn every_target_runs_once_and_those_that_failed_are_named_in_order() {
        for at_once in 1..=8 {
            let ran = Mutex::new(Vec::new());

            let failures =
                failures_side_by_side(&TARGETS, NonZeroUsize::new(at_once).unwrap(), |target| {
                    ran.lock().unwrap().push(target.to_owned());
                    !["b", "e"].contains(&target)
                });

            let mut ran = ran.into_inner().unwrap();
            ran.sort_unstable();
            assert_eq!(ran, TARGETS);
            assert_eq!(failures, ["b", "e"]);
        }
    }
}
