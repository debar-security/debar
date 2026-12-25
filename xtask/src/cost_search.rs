use std::fmt;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;

const DEFAULT_SECONDS_A_FORMAT: u64 = 60;
const DEFAULT_SEARCHES_AT_ONCE: usize = 3;
const LONGEST_PAST_ITS_TIME: Duration = Duration::from_secs(300);
const BETWEEN_LOOKS_AT_A_SEARCH: Duration = Duration::from_millis(200);
const MOST_TENTHS_OF_THE_CHARGE: u64 = 20;
const LEAST_TENTHS_OF_THE_CHARGE: u64 = 5;
const LEAST_UNITS_THAT_SHOW_A_CHARGE: u64 = 100_000;
const LEAST_SHARE_ADDED_IS_ONE_IN: u64 = 100;
const PROFILE_TOTALS: [&str; 2] = ["summary:", "totals:"];
const SCALED_DOWN_FOR_CALLGRIND: [u64; 4] = [256, 64, 16, 4];
const LONGEST_UNDER_CALLGRIND: Duration = Duration::from_secs(180);
const COUNTED_BY_CALLGRIND: &str = "*scanned_under_the_counter*";
const COUNTED_IN_INSTRUCTIONS: &str = "Instructions";
const SEEDS: &str = "cost-search/seeds";
const SMALL_DATABASES: &str = "cost-search/one-signature-of-each-kind";
const RESULTS: &str = "target/cost-search";
const RESULTS_OF_CHEAP_FILES: &str = "target/cost-search/cheap";
const SUMMARY: &str = "summary.txt";
const SEARCHER: &str = "target/release/cost-search";
const COMPILER: &str = "target/release/debar-compiler";
pub const USAGE: &str = "cost-search [--seconds COUNT] [--at-once COUNT] [--looking-for dear|cheap] [--random-seed NUMBER] [--format NAME]... [--official-signatures] [--public-log]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostSearch {
    pub seconds_a_format: u64,
    pub searches_at_once: usize,
    pub random_seed: u64,
    pub looking_for: LookingFor,
    pub formats: Vec<String>,
    pub official_signatures: bool,
    pub public_log: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookingFor {
    Dear,
    Cheap,
}

impl LookingFor {
    fn named(name: &str) -> Option<Self> {
        [Self::Dear, Self::Cheap]
            .into_iter()
            .find(|one| one.name() == name)
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Dear => "dear",
            Self::Cheap => "cheap",
        }
    }

    const fn is_past_what_is_allowed(self, tenths_of_the_charge: u64) -> bool {
        match self {
            Self::Dear => tenths_of_the_charge > MOST_TENTHS_OF_THE_CHARGE,
            Self::Cheap => tenths_of_the_charge < LEAST_TENTHS_OF_THE_CHARGE,
        }
    }

    const fn results(self) -> &'static str {
        match self {
            Self::Dear => RESULTS,
            Self::Cheap => RESULTS_OF_CHEAP_FILES,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CostSearchError(pub String);

impl fmt::Display for CostSearchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for CostSearchError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub format: String,
    pub ended: Ended,
    pub findings: Vec<Found>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Searched {
        tries: u64,
        behaviours: u64,
        kinds_opened: usize,
    },
    CouldNotBeSearched {
        reason: String,
    },
    HeldByATry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub file_bytes: u64,
    pub scale: u64,
    pub tenths_of_the_charge: u64,
    pub looking_for: LookingFor,
    pub counted: Counted,
    pub printed: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Counted {
    InInstructions,
    InProcessorTimeOnly,
    AgainByCallgrind { tenths_of_the_charge: u64 },
    NotAgainByCallgrind { reason: String },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Printed {
    pub findings: Vec<String>,
    pub summary: Option<String>,
    pub last_measured: Option<String>,
}

impl Printed {
    pub fn take(&mut self, line: String) {
        if line.starts_with("{\"measuring\"") {
            self.last_measured = Some(line);
        } else if line.starts_with("{\"finding\"") {
            self.findings.push(line);
        } else if line.starts_with("{\"searched\"") {
            self.summary = Some(line);
        }
    }
}

impl CostSearch {
    pub fn from_arguments(arguments: &[String], runs_in_ci: bool) -> Result<Self, CostSearchError> {
        let refused = || CostSearchError(format!("usage: cargo xtask {USAGE}"));
        let mut asked = Self {
            seconds_a_format: DEFAULT_SECONDS_A_FORMAT,
            searches_at_once: DEFAULT_SEARCHES_AT_ONCE,
            random_seed: 0,
            looking_for: LookingFor::Dear,
            formats: Vec::new(),
            official_signatures: false,
            public_log: runs_in_ci,
        };
        let mut rest = arguments.iter();
        while let Some(option) = rest.next() {
            match option.as_str() {
                "--official-signatures" => {
                    asked.official_signatures = true;
                    continue;
                }
                "--public-log" => {
                    asked.public_log = true;
                    continue;
                }
                _ => {}
            }
            let value = rest.next().ok_or_else(refused)?;
            match option.as_str() {
                "--seconds" => asked.seconds_a_format = value.parse().map_err(|_| refused())?,
                "--at-once" => {
                    asked.searches_at_once = value
                        .parse()
                        .ok()
                        .filter(|count| *count > 0)
                        .ok_or_else(refused)?;
                }
                "--random-seed" => asked.random_seed = value.parse().map_err(|_| refused())?,
                "--looking-for" => {
                    asked.looking_for = LookingFor::named(value).ok_or_else(refused)?;
                }
                "--format" => asked.formats.push(value.clone()),
                _ => return Err(refused()),
            }
        }
        Ok(asked)
    }
}

impl Outcome {
    #[must_use]
    pub fn from_printed(format: &str, printed: &Printed, ran: Ran) -> Self {
        let summary = printed.summary.as_deref().and_then(parsed);
        let counted_in_instructions = summary
            .as_ref()
            .and_then(|summary| summary.pointer("/searched/counted_in")?.as_str())
            == Some(COUNTED_IN_INSTRUCTIONS);
        let blind = summary
            .as_ref()
            .and_then(|summary| summary.pointer("/searched/blind_because")?.as_str())
            .map(str::to_owned);
        let could_not = |reason: String| Ended::CouldNotBeSearched { reason };
        let ended = match (ran, blind) {
            (Ran::HeldByATry, _) => Ended::HeldByATry,
            (_, Some(reason)) | (Ran::Failed(reason), None) => could_not(reason),
            (Ran::ToTheEnd, None) => summary
                .as_ref()
                .and_then(|summary| searched_from_json(summary.get("searched")?))
                .unwrap_or_else(|| could_not("it printed no summary".to_owned())),
        };
        Self {
            format: format.to_owned(),
            ended,
            findings: printed
                .findings
                .iter()
                .filter_map(|line| Found::from_line(line, counted_in_instructions))
                .collect(),
        }
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.has_a_finding() && !self.could_not_be_searched()
    }

    #[must_use]
    pub fn has_a_finding(&self) -> bool {
        self.ended == Ended::HeldByATry
            || self
                .findings
                .iter()
                .any(|found| found.verdict() == Verdict::Found)
    }

    #[must_use]
    pub fn could_not_be_searched(&self) -> bool {
        matches!(self.ended, Ended::CouldNotBeSearched { .. })
            || (!self.has_a_finding()
                && self
                    .findings
                    .iter()
                    .any(|found| found.verdict() == Verdict::NotSettled))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    ToTheEnd,
    Failed(String),
    HeldByATry,
}

fn parsed(line: &str) -> Option<Value> {
    serde_json::from_str(line).ok()
}

fn searched_from_json(searched: &Value) -> Option<Ended> {
    Some(Ended::Searched {
        tries: searched.get("tries")?.as_u64()?,
        behaviours: searched
            .get("behaviours")?
            .as_u64()
            .filter(|count| *count > 0)?,
        kinds_opened: Some(searched.get("kinds_opened")?.as_array()?.len())
            .filter(|count| *count > 0)?,
    })
}

impl Found {
    fn from_line(line: &str, counted_in_instructions: bool) -> Option<Self> {
        let parsed = parsed(line)?;
        let finding = parsed.get("finding")?;
        Some(Self {
            file_bytes: finding.get("file_bytes")?.as_u64()?,
            scale: finding.get("scale")?.as_u64()?,
            tenths_of_the_charge: tenths(finding.get("times_the_charge")?.as_f64()?),
            looking_for: LookingFor::named(finding.get("looking_for")?.as_str()?)?,
            counted: if counted_in_instructions {
                Counted::InInstructions
            } else {
                Counted::InProcessorTimeOnly
            },
            printed: line.to_owned(),
        })
    }

    #[must_use]
    pub fn verdict(&self) -> Verdict {
        match self.counted {
            Counted::InInstructions => Verdict::Found,
            Counted::AgainByCallgrind {
                tenths_of_the_charge,
            } if self
                .looking_for
                .is_past_what_is_allowed(tenths_of_the_charge) =>
            {
                Verdict::Found
            }
            Counted::AgainByCallgrind { .. } => Verdict::WithinTheCharge,
            Counted::InProcessorTimeOnly | Counted::NotAgainByCallgrind { .. } => {
                Verdict::NotSettled
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Found,
    WithinTheCharge,
    NotSettled,
}

fn tenths(times: f64) -> u64 {
    format!("{:.0}", (times * 10.0).max(0.0))
        .parse()
        .unwrap_or(u64::MAX)
}

fn written_in_tenths(tenths: u64) -> String {
    format!(
        "{}.{}",
        tenths.checked_div(10).unwrap_or(0),
        tenths.checked_rem(10).unwrap_or(0)
    )
}

impl fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.ended {
            Ended::Searched {
                tries,
                behaviours,
                kinds_opened,
            } => write!(
                formatter,
                "{}: {tries} tries, {behaviours} behaviours, {kinds_opened} kinds opened",
                self.format
            )?,
            Ended::CouldNotBeSearched { reason } => {
                write!(
                    formatter,
                    "{}: COULD NOT BE SEARCHED: {reason}",
                    self.format
                )?;
            }
            Ended::HeldByATry => write!(
                formatter,
                "{}: ONE TRY HELD IT; its recipe is in {}.held.json beside the summary",
                self.format, self.format
            )?,
        }
        for found in &self.findings {
            write!(
                formatter,
                "\n  {} {} bytes, {} times the charge{}",
                match found.verdict() {
                    Verdict::Found => "FOUND",
                    Verdict::WithinTheCharge => "within the charge:",
                    Verdict::NotSettled => "NOT SETTLED:",
                },
                found.file_bytes,
                written_in_tenths(found.tenths_of_the_charge),
                match &found.counted {
                    Counted::InInstructions => String::new(),
                    Counted::InProcessorTimeOnly => " by processor time".to_owned(),
                    Counted::AgainByCallgrind {
                        tenths_of_the_charge,
                    } => format!(
                        " by processor time, {} by callgrind",
                        written_in_tenths(*tenths_of_the_charge)
                    ),
                    Counted::NotAgainByCallgrind { reason } =>
                        format!(" by processor time; callgrind could not count it: {reason}"),
                }
            )?;
        }
        Ok(())
    }
}

#[must_use]
pub fn instructions_in_a_profile(profile: &str) -> Option<u64> {
    profile.lines().find_map(|line| {
        PROFILE_TOTALS
            .iter()
            .find_map(|prefix| line.strip_prefix(prefix))
            .and_then(|count| count.trim().parse().ok())
    })
}

#[must_use]
pub fn told_in_public(outcomes: &[Outcome]) -> String {
    let count = |which: fn(&Outcome) -> bool| outcomes.iter().filter(|one| which(one)).count();
    format!(
        "of {} formats, {} could not be searched and {} have a finding",
        outcomes.len(),
        count(Outcome::could_not_be_searched),
        count(Outcome::has_a_finding)
    )
}

pub fn judged(outcomes: &[Outcome]) -> Result<(), CostSearchError> {
    if outcomes.is_empty() {
        Err(CostSearchError("no format was searched".to_owned()))
    } else if outcomes.iter().all(Outcome::is_clean) {
        Ok(())
    } else {
        Err(CostSearchError(format!(
            "{}; {SUMMARY} under {RESULTS} on the machine that ran this says which and why",
            told_in_public(outcomes)
        )))
    }
}

pub fn formats_to_search(
    known: Vec<String>,
    asked: &[String],
) -> Result<Vec<String>, CostSearchError> {
    if known.is_empty() {
        return Err(CostSearchError(format!(
            "{SEEDS} holds no seeds, so nothing can be searched"
        )));
    }
    if let Some(unknown) = asked.iter().find(|format| !known.contains(format)) {
        return Err(CostSearchError(format!(
            "there are no seeds of {unknown}; the formats are {}",
            known.join(", ")
        )));
    }
    Ok(if asked.is_empty() {
        known
    } else {
        asked.to_vec()
    })
}

pub fn can_confirm(counter: &str, valgrind_is_here: bool) -> Result<(), CostSearchError> {
    if counter == COUNTED_IN_INSTRUCTIONS || valgrind_is_here {
        Ok(())
    } else {
        Err(CostSearchError(
            "this machine counts no instructions and has no valgrind, so no finding could be confirmed; install valgrind"
                .to_owned(),
        ))
    }
}

struct Searcher<'a> {
    root: &'a Path,
    asked: &'a CostSearch,
    image: PathBuf,
    results: PathBuf,
}

pub fn run(root: &Path, asked: &CostSearch, databases: &Path) -> Result<(), CostSearchError> {
    let results = root.join(asked.looking_for.results());
    std::fs::create_dir_all(&results).map_err(|error| failed(&results.display(), &error))?;
    finished(crate::start::program("cargo").current_dir(root).args([
        "build",
        "--release",
        "--locked",
        "--bin",
        "cost-search",
        "--bin",
        "debar-compiler",
    ]))?;
    let counter = printed_by(Command::new(root.join(SEARCHER)).arg("counter"))?;
    can_confirm(counter.trim(), valgrind_is_here())?;
    let known = printed_by(
        Command::new(root.join(SEARCHER))
            .args(["formats", "--seeds"])
            .arg(root.join(SEEDS)),
    )?;
    let formats = formats_to_search(known.lines().map(str::to_owned).collect(), &asked.formats)?;
    let small = root.join(SMALL_DATABASES);
    let image = results.join("image");
    finished(
        Command::new(root.join(COMPILER))
            .arg("--databases")
            .arg(if asked.official_signatures {
                databases
            } else {
                &small
            })
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(results.join("account.json")),
    )?;
    let searcher = Searcher {
        root,
        asked,
        image,
        results,
    };
    let mut outcomes = searcher.searched_together(&formats);
    for outcome in &mut outcomes {
        searcher.confirm(outcome);
    }
    let mut summary = String::new();
    for outcome in &outcomes {
        writeln!(summary, "{outcome}").map_err(|error| failed(&SUMMARY, &error))?;
    }
    let kept = searcher.results.join(SUMMARY);
    std::fs::write(&kept, &summary).map_err(|error| failed(&kept.display(), &error))?;
    if asked.public_log {
        println!("{}", told_in_public(&outcomes));
    } else {
        println!(
            "\n{summary}The recipes are in {}; {SEARCHER} replay scans one again.",
            asked.looking_for.results()
        );
    }
    judged(&outcomes)
}

fn valgrind_is_here() -> bool {
    Command::new("valgrind")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn failed(what: &dyn fmt::Display, error: &dyn fmt::Display) -> CostSearchError {
    CostSearchError(format!("{what}: {error}"))
}

fn finished(command: &mut Command) -> Result<(), CostSearchError> {
    let status = command
        .status()
        .map_err(|error| failed(&format!("{command:?}"), &error))?;
    if status.success() {
        Ok(())
    } else {
        Err(failed(&format!("{command:?}"), &status))
    }
}

fn printed_by(command: &mut Command) -> Result<String, CostSearchError> {
    let output = command
        .output()
        .map_err(|error| failed(&format!("{command:?}"), &error))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(failed(
            &output.status,
            &String::from_utf8_lossy(&output.stderr).trim(),
        ))
    }
}

fn printed_within(allowed: Duration, command: &mut Command) -> Result<String, CostSearchError> {
    let mut running = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| failed(&format!("{command:?}"), &error))?;
    match waited_for(&mut running, allowed) {
        Ran::ToTheEnd => {}
        Ran::Failed(reason) => return Err(CostSearchError(reason)),
        Ran::HeldByATry => {
            return Err(CostSearchError(format!(
                "it ran past {} seconds",
                allowed.as_secs()
            )));
        }
    }
    let mut printed = String::new();
    if let Some(mut output) = running.stdout.take() {
        output
            .read_to_string(&mut printed)
            .map_err(|error| failed(&"its output", &error))?;
    }
    Ok(printed)
}

#[must_use]
pub fn last_line_of(said: &str) -> Option<&str> {
    said.lines().map(str::trim).rfind(|line| !line.is_empty())
}

pub fn read_lines(from: impl Read) -> Printed {
    let mut printed = Printed::default();
    for line in BufReader::new(from).lines().map_while(Result::ok) {
        printed.take(line);
    }
    printed
}

pub fn waited_for(child: &mut Child, allowed: Duration) -> Ran {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ran::ToTheEnd,
            Ok(Some(status)) => return Ran::Failed(status.to_string()),
            Err(error) => return Ran::Failed(error.to_string()),
            Ok(None) if started.elapsed() > allowed => {
                return match child.kill().and_then(|()| child.wait()) {
                    Ok(_) => Ran::HeldByATry,
                    Err(error) => Ran::Failed(error.to_string()),
                };
            }
            Ok(None) => std::thread::sleep(BETWEEN_LOOKS_AT_A_SEARCH),
        }
    }
}

impl Searcher<'_> {
    fn searched_together(&self, formats: &[String]) -> Vec<Outcome> {
        let next = AtomicUsize::new(0);
        let outcomes = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..self.asked.searches_at_once {
                scope.spawn(|| {
                    while let Some(format) = formats.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if !self.asked.public_log {
                            eprintln!("==> search {format}");
                        }
                        let outcome = self.searched(format);
                        if let Ok(mut outcomes) = outcomes.lock() {
                            outcomes.push(outcome);
                        }
                    }
                });
            }
        });
        let mut outcomes = outcomes.into_inner().unwrap_or_default();
        outcomes.sort_by(|one, other| one.format.cmp(&other.format));
        outcomes
    }

    fn searched(&self, format: &str) -> Outcome {
        let could_not = |error: CostSearchError| {
            Outcome::from_printed(format, &Printed::default(), Ran::Failed(error.0))
        };
        let (printed, ran) = match self.search(format) {
            Ok(searched) => searched,
            Err(error) => return could_not(error),
        };
        match self.keep(format, &printed, &ran) {
            Ok(()) => Outcome::from_printed(format, &printed, self.with_its_last_line(format, ran)),
            Err(error) => could_not(error),
        }
    }

    fn with_its_last_line(&self, format: &str, ran: Ran) -> Ran {
        let Ran::Failed(reason) = ran else {
            return ran;
        };
        let said = std::fs::read_to_string(self.messages_of(format)).unwrap_or_default();
        Ran::Failed(match last_line_of(&said) {
            Some(last) => format!("{reason}: {last}"),
            None => reason,
        })
    }

    fn messages_of(&self, format: &str) -> PathBuf {
        self.results.join(format!("{format}.stderr"))
    }

    fn search(&self, format: &str) -> Result<(Printed, Ran), CostSearchError> {
        let messages = self.messages_of(format);
        let messages =
            File::create(&messages).map_err(|error| failed(&messages.display(), &error))?;
        let mut searching = Command::new(self.root.join(SEARCHER))
            .arg("search")
            .arg("--image")
            .arg(&self.image)
            .arg("--seeds")
            .arg(self.root.join(SEEDS))
            .args(["--format", format])
            .args(["--seconds", &self.asked.seconds_a_format.to_string()])
            .args(["--random-seed", &self.asked.random_seed.to_string()])
            .args(["--looking-for", self.asked.looking_for.name()])
            .args(["--each-measurement", "yes"])
            .stdout(Stdio::piped())
            .stderr(messages)
            .spawn()
            .map_err(|error| failed(&SEARCHER, &error))?;
        let lines = searching
            .stdout
            .take()
            .ok_or_else(|| failed(&SEARCHER, &"its output cannot be read"))?;
        let allowed =
            Duration::from_secs(self.asked.seconds_a_format).saturating_add(LONGEST_PAST_ITS_TIME);
        std::thread::scope(|scope| {
            let reading = scope.spawn(|| read_lines(lines));
            let ran = waited_for(&mut searching, allowed);
            let printed = reading
                .join()
                .map_err(|_| failed(&SEARCHER, &"its output could not be read"))?;
            Ok((printed, ran))
        })
    }

    fn keep(&self, format: &str, printed: &Printed, ran: &Ran) -> Result<(), CostSearchError> {
        let write = |name: String, contents: String| {
            let path = self.results.join(name);
            std::fs::write(&path, contents).map_err(|error| failed(&path.display(), &error))
        };
        let lines: Vec<&str> = printed
            .findings
            .iter()
            .chain(&printed.summary)
            .map(String::as_str)
            .collect();
        write(format!("{format}.jsonl"), lines.join("\n"))?;
        match (ran, &printed.last_measured) {
            (Ran::ToTheEnd, _) | (_, None) => Ok(()),
            (Ran::Failed(_) | Ran::HeldByATry, Some(last)) => {
                write(format!("{format}.held.json"), last.clone())
            }
        }
    }

    fn confirm(&self, outcome: &mut Outcome) {
        for found in &mut outcome.findings {
            if found.counted != Counted::InProcessorTimeOnly {
                continue;
            }
            let printed = &found.printed;
            found.counted = counted_at_growing_scales(found.looking_for, found.scale, |scale| {
                self.under_callgrind(printed, scale)
            });
            if found.verdict() == Verdict::Found {
                return;
            }
        }
    }

    fn under_callgrind(&self, finding: &str, scale: u64) -> Result<Replayed, CostSearchError> {
        let recipe = self.results.join("confirming.json");
        let profile = self.results.join("callgrind.out");
        std::fs::write(&recipe, finding).map_err(|error| failed(&recipe.display(), &error))?;
        let replayed = printed_within(
            LONGEST_UNDER_CALLGRIND,
            Command::new("valgrind")
                .args(["--tool=callgrind", "--quiet", "--collect-atstart=no"])
                .arg(format!("--toggle-collect={COUNTED_BY_CALLGRIND}"))
                .arg(format!("--callgrind-out-file={}", profile.display()))
                .arg(self.root.join(SEARCHER))
                .arg("replay")
                .arg("--image")
                .arg(&self.image)
                .arg("--recipe")
                .arg(&recipe)
                .args(["--scale", &scale.to_string()]),
        )?;
        let profiled = std::fs::read_to_string(&profile)
            .map_err(|error| failed(&profile.display(), &error))?;
        let instructions = instructions_in_a_profile(&profiled).filter(|counted| *counted > 0);
        let figure = |name: &str| parsed(replayed.lines().last()?)?.get(name)?.as_u64();
        instructions
            .zip(figure("units"))
            .zip(figure("instructions_a_unit_stands_for"))
            .map(
                |((instructions, units), instructions_a_unit_stands_for)| Replayed {
                    instructions,
                    units,
                    instructions_a_unit_stands_for,
                },
            )
            .ok_or_else(|| CostSearchError("callgrind counted no scan".to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replayed {
    pub instructions: u64,
    pub units: u64,
    pub instructions_a_unit_stands_for: u64,
}

pub fn counted_at_growing_scales(
    looking_for: LookingFor,
    found_at: u64,
    mut count: impl FnMut(u64) -> Result<Replayed, CostSearchError>,
) -> Counted {
    let mut at_the_largest = Counted::NotAgainByCallgrind {
        reason: "it was never counted over a doubling that adds enough".to_owned(),
    };
    for scaled_down in SCALED_DOWN_FOR_CALLGRIND {
        let scale = found_at.checked_div(scaled_down).unwrap_or(0).max(1);
        match tenths_a_doubling_adds(scale, &mut count) {
            Ok(doubling) if !doubling.shows_enough_for(looking_for) => {}
            Ok(Doubling {
                tenths_of_the_charge,
                ..
            }) => {
                at_the_largest = Counted::AgainByCallgrind {
                    tenths_of_the_charge,
                };
                if looking_for == LookingFor::Dear
                    && looking_for.is_past_what_is_allowed(tenths_of_the_charge)
                {
                    break;
                }
            }
            Err(error) => {
                return Counted::NotAgainByCallgrind {
                    reason: format!("at a scale of {scale}: {error}"),
                };
            }
        }
    }
    at_the_largest
}

struct Doubling {
    units: u64,
    instructions: u64,
    instructions_before: u64,
    tenths_of_the_charge: u64,
}

impl Doubling {
    const fn shows_enough_for(&self, looking_for: LookingFor) -> bool {
        match looking_for {
            LookingFor::Dear => {
                self.instructions
                    .saturating_mul(LEAST_SHARE_ADDED_IS_ONE_IN)
                    >= self.instructions_before
            }
            LookingFor::Cheap => self.units >= LEAST_UNITS_THAT_SHOW_A_CHARGE,
        }
    }
}

fn tenths_a_doubling_adds(
    scale: u64,
    count: &mut impl FnMut(u64) -> Result<Replayed, CostSearchError>,
) -> Result<Doubling, CostSearchError> {
    let one = count(scale)?;
    let twice = count(scale.saturating_mul(2))?;
    let instructions = twice.instructions.saturating_sub(one.instructions);
    let units = twice.units.saturating_sub(one.units).max(1);
    Ok(Doubling {
        units,
        instructions,
        instructions_before: one.instructions,
        tenths_of_the_charge: instructions
            .saturating_mul(10)
            .checked_div(units.saturating_mul(twice.instructions_a_unit_stands_for))
            .unwrap_or(u64::MAX),
    })
}
