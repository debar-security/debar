use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;

const DEFAULT_SECONDS_A_FORMAT: u64 = 60;
const DEFAULT_SEARCHES_AT_ONCE: usize = 3;
const LONGEST_PAST_ITS_TIME: Duration = Duration::from_secs(300);
const BETWEEN_LOOKS_AT_A_SEARCH: Duration = Duration::from_millis(200);
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const PROFILE_TOTALS: [&str; 2] = ["summary:", "totals:"];
const SCALED_DOWN_FOR_THE_PROOF: u64 = 16;
const SEEDS: &str = "cost-search/seeds";
const SMALL_DATABASES: &str = "cost-search/one-signature-of-each-kind";
const RESULTS: &str = "target/cost-search";
const SEARCHER: &str = "target/release/cost-search";
const COMPILER: &str = "target/release/debar-compiler";
const SCANNER: &str = "target/release/debar";
const NOT_A_FILE_ALONE: &str = "SignaturesAndAnObject";
pub const USAGE: &str = "cost-search [--seconds COUNT] [--at-once COUNT] [--random-seed NUMBER] [--format NAME]... [--official-signatures]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostSearch {
    pub seconds_a_format: u64,
    pub searches_at_once: usize,
    pub random_seed: u64,
    pub formats: Vec<String>,
    pub official_signatures: bool,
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
        counted_in: String,
    },
    Early {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub file_bytes: u64,
    pub instructions: u64,
    pub units: u64,
    pub scale: u64,
    pub is_a_file_alone: bool,
}

impl CostSearch {
    pub fn from_arguments(arguments: &[String]) -> Result<Self, CostSearchError> {
        let refused = || CostSearchError(format!("usage: cargo xtask {USAGE}"));
        let mut asked = Self {
            seconds_a_format: DEFAULT_SECONDS_A_FORMAT,
            searches_at_once: DEFAULT_SEARCHES_AT_ONCE,
            random_seed: 0,
            formats: Vec::new(),
            official_signatures: false,
        };
        let mut rest = arguments.iter();
        while let Some(option) = rest.next() {
            if option == "--official-signatures" {
                asked.official_signatures = true;
                continue;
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
                "--format" => asked.formats.push(value.clone()),
                _ => return Err(refused()),
            }
        }
        Ok(asked)
    }
}

impl Outcome {
    #[must_use]
    pub fn from_printed(format: &str, printed: &str, ended_early: Option<String>) -> Self {
        let lines: Vec<Value> = printed
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let findings = lines
            .iter()
            .filter_map(|line| Found::from_json(line.get("finding")?))
            .collect();
        let searched = lines
            .iter()
            .find_map(|line| searched_from_json(line.get("searched")?));
        Self {
            format: format.to_owned(),
            ended: match (ended_early, searched) {
                (Some(reason), _) => Ended::Early { reason },
                (None, Some(searched)) => searched,
                (None, None) => Ended::Early {
                    reason: "it printed no summary".to_owned(),
                },
            },
            findings,
        }
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty() && matches!(self.ended, Ended::Searched { .. })
    }
}

fn searched_from_json(searched: &Value) -> Option<Ended> {
    Some(Ended::Searched {
        tries: searched.get("tries")?.as_u64()?,
        behaviours: searched.get("behaviours")?.as_u64()?,
        kinds_opened: searched.get("kinds_opened")?.as_array()?.len(),
        counted_in: searched.get("counted_in")?.as_str()?.to_owned(),
    })
}

impl Found {
    fn from_json(finding: &Value) -> Option<Self> {
        let count = |name: &str| finding.get(name)?.as_u64();
        Some(Self {
            file_bytes: count("file_bytes")?,
            instructions: count("instructions")?,
            units: count("units")?,
            scale: count("scale")?,
            is_a_file_alone: finding.pointer("/recipe/assembly")?.as_str()? != NOT_A_FILE_ALONE,
        })
    }

    #[must_use]
    pub fn tenths_of_the_charge(&self) -> u64 {
        tenths_of_the_charge(self.instructions, self.units)
    }
}

#[must_use]
pub fn tenths_of_the_charge(instructions: u64, units: u64) -> u64 {
    instructions
        .saturating_mul(10)
        .checked_div(units.saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR))
        .unwrap_or(u64::MAX)
}

impl fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.ended {
            Ended::Searched {
                tries,
                behaviours,
                kinds_opened,
                counted_in,
            } => write!(
                formatter,
                "{}: {tries} tries, {behaviours} behaviours, {kinds_opened} kinds opened, counted in {counted_in}, {} found",
                self.format,
                self.findings.len()
            )?,
            Ended::Early { reason } => write!(
                formatter,
                "{}: ended early ({reason}), {} found",
                self.format,
                self.findings.len()
            )?,
        }
        for found in &self.findings {
            let tenths = found.tenths_of_the_charge();
            write!(
                formatter,
                "\n  {} bytes: {} instructions for {} units, {}.{} times the charge",
                found.file_bytes,
                found.instructions,
                found.units,
                tenths.checked_div(10).unwrap_or(0),
                tenths.checked_rem(10).unwrap_or(0)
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

pub fn run(root: &Path, asked: &CostSearch, databases: &Path) -> Result<(), CostSearchError> {
    let results = root.join(RESULTS);
    std::fs::create_dir_all(&results).map_err(|error| failed(&results.display(), &error))?;
    finished(Command::new("cargo").current_dir(root).args([
        "build",
        "--release",
        "--locked",
        "--bin",
        "cost-search",
        "--bin",
        "debar-compiler",
        "--bin",
        "debar",
    ]))?;
    let small = root.join(SMALL_DATABASES);
    let compiled = if asked.official_signatures {
        databases
    } else {
        &small
    };
    let image = results.join("image");
    finished(
        Command::new(root.join(COMPILER))
            .arg("--databases")
            .arg(compiled)
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(results.join("account.json")),
    )?;
    let formats = formats_asked_for(root, asked)?;
    let outcomes = searched_together(root, asked, &image, &formats);
    println!();
    for outcome in &outcomes {
        println!("{outcome}");
    }
    prove(root, &image, &results, &outcomes)?;
    let not_clean = outcomes
        .iter()
        .filter(|outcome| !outcome.is_clean())
        .count();
    if not_clean == 0 {
        Ok(())
    } else {
        Err(CostSearchError(format!(
            "{not_clean} of {} formats have files that cost more than twice what they are charged, or were not searched to the end; the recipes are in {RESULTS} and are not printed, since a recipe for an open flaw is not for a public log. Replay one with {SEARCHER} replay",
            outcomes.len()
        )))
    }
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
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| failed(&format!("{command:?}"), &error))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(failed(&format!("{command:?}"), &output.status))
    }
}

fn formats_asked_for(root: &Path, asked: &CostSearch) -> Result<Vec<String>, CostSearchError> {
    let known: Vec<String> = printed_by(
        Command::new(root.join(SEARCHER))
            .args(["formats", "--seeds"])
            .arg(root.join(SEEDS)),
    )?
    .lines()
    .map(str::to_owned)
    .collect();
    if let Some(unknown) = asked.formats.iter().find(|format| !known.contains(format)) {
        return Err(CostSearchError(format!(
            "there are no seeds of {unknown}; the formats are {}",
            known.join(", ")
        )));
    }
    Ok(if asked.formats.is_empty() {
        known
    } else {
        asked.formats.clone()
    })
}

fn searched_together(
    root: &Path,
    asked: &CostSearch,
    image: &Path,
    formats: &[String],
) -> Vec<Outcome> {
    let next = AtomicUsize::new(0);
    let outcomes = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..asked.searches_at_once {
            scope.spawn(|| {
                while let Some(format) = formats.get(next.fetch_add(1, Ordering::Relaxed)) {
                    eprintln!("==> search {format}");
                    let outcome = searched(root, asked, image, format);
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

fn results_of(root: &Path, format: &str) -> PathBuf {
    root.join(RESULTS).join(format!("{format}.jsonl"))
}

fn searched(root: &Path, asked: &CostSearch, image: &Path, format: &str) -> Outcome {
    let kept = results_of(root, format);
    let ended_early = search_into(root, asked, image, format, &kept)
        .err()
        .map(|error| error.to_string());
    let printed = std::fs::read_to_string(&kept).unwrap_or_default();
    Outcome::from_printed(format, &printed, ended_early)
}

fn search_into(
    root: &Path,
    asked: &CostSearch,
    image: &Path,
    format: &str,
    kept: &Path,
) -> Result<(), CostSearchError> {
    let into = File::create(kept).map_err(|error| failed(&kept.display(), &error))?;
    let mut searching = Command::new(root.join(SEARCHER))
        .arg("search")
        .arg("--image")
        .arg(image)
        .arg("--seeds")
        .arg(root.join(SEEDS))
        .args(["--format", format])
        .args(["--seconds", &asked.seconds_a_format.to_string()])
        .args(["--random-seed", &asked.random_seed.to_string()])
        .stdout(into)
        .spawn()
        .map_err(|error| failed(&SEARCHER, &error))?;
    let allowed = Duration::from_secs(asked.seconds_a_format).saturating_add(LONGEST_PAST_ITS_TIME);
    let started = Instant::now();
    loop {
        let ended = searching
            .try_wait()
            .map_err(|error| failed(&SEARCHER, &error))?;
        match ended {
            Some(status) if status.success() => return Ok(()),
            Some(status) => return Err(failed(&SEARCHER, &status)),
            None if started.elapsed() > allowed => {
                let stopped = searching.kill().and_then(|()| searching.wait());
                return Err(CostSearchError(format!(
                    "one try held it past {} seconds: {stopped:?}",
                    allowed.as_secs()
                )));
            }
            None => std::thread::sleep(BETWEEN_LOOKS_AT_A_SEARCH),
        }
    }
}

fn prove(
    root: &Path,
    image: &Path,
    results: &Path,
    outcomes: &[Outcome],
) -> Result<(), CostSearchError> {
    let can_prove = Command::new("valgrind")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !can_prove {
        println!("\nvalgrind is not here, so no finding is counted again under callgrind");
        return Ok(());
    }
    for outcome in outcomes {
        let printed =
            std::fs::read_to_string(results_of(root, &outcome.format)).unwrap_or_default();
        let recipes = printed.lines().filter(|line| line.contains("\"finding\""));
        for (found, recipe) in outcome.findings.iter().zip(recipes) {
            if !found.is_a_file_alone {
                println!(
                    "{}: a finding in signatures is not counted under callgrind; replay it",
                    outcome.format
                );
                continue;
            }
            let scale = found
                .scale
                .checked_div(SCALED_DOWN_FOR_THE_PROOF)
                .unwrap_or(0)
                .max(1);
            let one = under_callgrind(root, image, results, recipe, scale)?;
            let twice = under_callgrind(root, image, results, recipe, scale.saturating_mul(2))?;
            let tenths = tenths_of_the_charge(
                twice.0.saturating_sub(one.0),
                twice.1.saturating_sub(one.1).max(1),
            );
            println!(
                "{}: under callgrind, doubling a file a sixteenth as large adds {}.{} times what it adds to the charge",
                outcome.format,
                tenths.checked_div(10).unwrap_or(0),
                tenths.checked_rem(10).unwrap_or(0)
            );
        }
    }
    Ok(())
}

fn under_callgrind(
    root: &Path,
    image: &Path,
    results: &Path,
    recipe: &str,
    scale: u64,
) -> Result<(u64, u64), CostSearchError> {
    let recipe_file = results.join("proved.json");
    let file = results.join("proved");
    let profile = results.join("callgrind.out");
    std::fs::write(&recipe_file, recipe).map_err(|error| failed(&recipe_file.display(), &error))?;
    printed_by(
        Command::new(root.join(SEARCHER))
            .arg("replay")
            .arg("--image")
            .arg(image)
            .arg("--recipe")
            .arg(&recipe_file)
            .args(["--scale", &scale.to_string()])
            .arg("--write")
            .arg(&file),
    )?;
    let measured = printed_by(
        Command::new("valgrind")
            .args(["--tool=callgrind", "--quiet"])
            .arg(format!("--callgrind-out-file={}", profile.display()))
            .arg(root.join(SCANNER))
            .arg("measure-scan")
            .arg("--image")
            .arg(image)
            .arg(&file),
    )?;
    let profiled =
        std::fs::read_to_string(&profile).map_err(|error| failed(&profile.display(), &error))?;
    let instructions = instructions_in_a_profile(&profiled);
    let units = serde_json::from_str::<Value>(&measured)
        .ok()
        .and_then(|report| report.get("work_units")?.as_u64());
    instructions
        .zip(units)
        .ok_or_else(|| CostSearchError(format!("{} holds no totals", profile.display())))
}
