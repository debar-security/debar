#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use cost_search::formats::{SeedFile, formats_of, recipes_of};
use cost_search::projection::{Sought, as_float, times_the_charge};
use cost_search::random_choices::RandomChoices;
use cost_search::recipe::Recipe;
use cost_search::recipe_json::{recipe_from_json, recipe_to_json};
use cost_search::scan_cost::{
    Cost, CostNotMeasured, INSTRUCTIONS_A_UNIT_STANDS_FOR, RecipeMeter as _, ScanMeter,
};
use cost_search::search::{Announcer, Finding, Search, SearchFor, Searched};
use debar_image::Image;
use debar_platform::command_line::arguments;
use debar_platform::filesystem::{read_file, regular_files_under, write_file_atomically};
use debar_platform::mapped_file::{
    DEFAULT_COPY_DIRECTORY, DEFAULT_LARGEST_COPIED, DeclaredLength, MappedFile, MappingRules,
    Overlay, SharedFolder,
};
use debar_platform::processor_work::ProcessorWork;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use serde_json::{Value, json};

const USAGE: &str = "usage: cost-search formats --seeds DIRECTORY\n\
  Lists the formats DIRECTORY holds seeds of, one to a line.\n\
       cost-search search --image IMAGE --seeds DIRECTORY --format FORMAT [--looking-for dear|cheap] [--seconds COUNT] [--random-seed NUMBER] [--each-measurement yes]\n\
  Searches for COUNT seconds (default 60) for files of FORMAT whose scan costs more than twice what\n\
  it is charged (dear, the default) or less than half of it (cheap), and prints each finding, then what was covered, as one JSON line each. It fails when\n\
  it could not see: no work counted, most tries not measured, or no kind of file opened.\n\
  --each-measurement also prints each recipe before it is scanned, so one that never ends is known.\n\
       cost-search counter\n\
  Prints what this machine lets the search count: Instructions or ProcessorNanoseconds.\n\
       cost-search replay --image IMAGE --recipe FILE [--looking-for dear|cheap] [--scale NUMBER] [--write FILE]\n\
  Scans the file the recipe in FILE makes at 64, 128, 256... until the scan is long, or once at\n\
  NUMBER, and prints what each scan cost and was charged. Where only processor time is counted, the\n\
  instructions are the most it can stand for when looking for dear files, the usual for cheap ones. --write keeps the last file made.\n\
  FILE holds a finding as search printed it. A recipe for a flaw still open is not for publishing.";
const LOOKING_FOR: &str = "--looking-for";
const DEFAULT_SECONDS: u64 = 60;
const FIRST_SCALE_REPLAYED: u32 = 64;
const DOUBLINGS_REPLAYED: u32 = 20;
const WORK_ENOUGH_TO_SEE: u64 = 8_000_000_000;
const MOST_BYTES_REPLAYED: usize = 100 * 1024 * 1024;

struct Options(Vec<(String, String)>);

#[derive(Debug)]
struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for Refused {}

impl Options {
    fn from(arguments: &[String]) -> Result<Self, Refused> {
        arguments
            .chunks(2)
            .map(|pair| match pair {
                [name, value] if name.starts_with("--") => Ok((name.clone(), value.clone())),
                _ => Err(Refused(USAGE.to_owned())),
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn given(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(given, _)| given == name)
            .map(|(_, value)| value.as_str())
    }

    fn needed(&self, name: &str) -> Result<&str, Refused> {
        self.given(name)
            .ok_or_else(|| Refused(format!("{name} is missing\n{USAGE}")))
    }

    fn sought(&self) -> Result<Sought, Refused> {
        match self.given(LOOKING_FOR) {
            None | Some("dear") => Ok(Sought::Dear),
            Some("cheap") => Ok(Sought::Cheap),
            Some(other) => Err(Refused(format!(
                "{LOOKING_FOR} takes dear or cheap, not {other}"
            ))),
        }
    }

    fn number(&self, name: &str) -> Result<Option<u64>, Refused> {
        self.given(name)
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| Refused(format!("{name} takes a number, not {value}")))
            })
            .transpose()
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say_if_anyone_listens(&format!("cost-search: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let given: Vec<String> = arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let Some((task, rest)) = given.split_first() else {
        return Err(Refused(USAGE.to_owned()).into());
    };
    let options = Options::from(rest)?;
    match task.as_str() {
        "formats" => {
            let formats = formats_of(&seeds_in(Path::new(options.needed("--seeds")?))?);
            if formats.is_empty() {
                return Err(
                    Refused("there are no seeds, so nothing can be searched".to_owned()).into(),
                );
            }
            for format in formats {
                standard_output().write(&format!("{format}\n"))?;
            }
            Ok(())
        }
        "counter" => {
            standard_output().write(&format!(
                "{:?}\n",
                ProcessorWork::most_exact_here().counted_in()
            ))?;
            Ok(())
        }
        "search" => search(&options),
        "replay" => replay(&options),
        _ => Err(Refused(USAGE.to_owned()).into()),
    }
}

fn seeds_in(directory: &Path) -> Result<Vec<SeedFile>, Box<dyn Error>> {
    let mut paths = regular_files_under(directory)?;
    paths.sort();
    let mut seeds = Vec::new();
    for path in paths {
        let within = path.strip_prefix(directory)?.to_string_lossy().into_owned();
        if let Some((format, name)) = within.split_once('/') {
            seeds.push(SeedFile {
                format: format.to_owned(),
                name: name.to_owned(),
                contents: read_file(&path)?,
            });
        }
    }
    Ok(seeds)
}

fn mapped(image: &str) -> Result<MappedFile, Box<dyn Error>> {
    Ok(MappedFile::open(
        Path::new(image),
        &MappingRules {
            copy_directory: Path::new(DEFAULT_COPY_DIRECTORY),
            largest_copied: DEFAULT_LARGEST_COPIED,
            declared_length: DeclaredLength {
                prefix_bytes: debar_image::DECLARED_LENGTH_PREFIX_BYTES,
                of: debar_image::declared_image_length,
            },
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::NotDeclared,
        },
    )?)
}

fn opened(mapped: &MappedFile) -> Result<Image<'_>, Refused> {
    Image::open(mapped.bytes())
        .map_err(|error| Refused(format!("the image does not open: {error:?}")))
}

fn search(options: &Options) -> Result<(), Box<dyn Error>> {
    let format = options.needed("--format")?;
    let seeds = seeds_in(Path::new(options.needed("--seeds")?))?;
    let own = recipes_of(format, &seeds);
    if own.is_empty() {
        return Err(Refused(format!("there are no seeds of {format}")).into());
    }
    let donors: Vec<Recipe> = formats_of(&seeds)
        .iter()
        .flat_map(|format| recipes_of(format, &seeds))
        .collect();
    let seconds = options.number("--seconds")?.unwrap_or(DEFAULT_SECONDS);
    let random_seed = options.number("--random-seed")?.unwrap_or(0);
    let mapped = mapped(options.needed("--image")?)?;
    let mut meter = ScanMeter::over(opened(&mapped)?, options.sought()?)?;
    let counted_in = format!("{:?}", meter.counted_in());
    let mut announcer = LinesPrinted {
        format,
        each_measurement: options.given("--each-measurement") == Some("yes"),
        lost: None,
    };
    let searched = Search::new(
        &mut meter,
        &mut announcer,
        options.sought()?,
        RandomChoices::from_seed(random_seed),
        own,
        donors,
    )
    .run(SearchFor::ATime(Duration::from_secs(seconds)))?;
    if let Some(reason) = announcer.lost {
        return Err(reason.into());
    }
    standard_output().write(&format!("{}\n",
        json!({"searched": searched_to_json(format, options.sought()?, seconds, random_seed, &counted_in, &searched)})))?;
    match searched.blind_because() {
        Some(reason) => Err(Refused(format!("{format} was not searched: {reason}")).into()),
        None => Ok(()),
    }
}

struct LinesPrinted<'f> {
    format: &'f str,
    each_measurement: bool,
    lost: Option<std::io::Error>,
}

impl LinesPrinted<'_> {
    fn print(&mut self, line: &Value) {
        if let Err(reason) = standard_output().write(&format!("{line}\n")) {
            self.lost.get_or_insert(reason);
        }
    }
}

impl Announcer for LinesPrinted<'_> {
    fn about_to_measure(&mut self, recipe: &Recipe, scale: u32) {
        if self.each_measurement {
            self.print(&json!({"measuring": {"recipe": recipe_to_json(recipe), "scale": scale}}));
        }
    }

    fn found(&mut self, finding: &Finding) {
        self.print(&json!({"finding": finding_to_json(self.format, finding)}));
    }
}

fn finding_to_json(format: &str, finding: &Finding) -> Value {
    json!({
        "format": format,
        "looking_for": named(finding.projection.sought),
        "recipe": recipe_to_json(&finding.recipe),
        "scale": finding.scale,
        "file_bytes": finding.cost.file_bytes,
        "written_bytes": finding.cost.written,
        "instructions": finding.cost.instructions,
        "units": finding.cost.units,
        "times_the_charge": as_float(finding.cost.instructions)
            / (as_float(finding.cost.units).max(1.0) * as_float(INSTRUCTIONS_A_UNIT_STANDS_FOR)),
        "stopped_by_the_scan_time_limit": finding.cost.stopped_by_the_scan_time_limit,
        "kinds": finding.cost.kinds,
        "projected_times_the_charge": finding.projection.times_the_charge,
        "projected_times_the_limit": finding.projection.times_the_limit,
        "growth_of_the_work": finding.projection.growth_of_the_work,
        "growth_of_the_charge": finding.projection.growth_of_the_charge,
    })
}

const fn named(sought: Sought) -> &'static str {
    match sought {
        Sought::Dear => "dear",
        Sought::Cheap => "cheap",
    }
}

fn searched_to_json(
    format: &str,
    sought: Sought,
    seconds: u64,
    random_seed: u64,
    counted_in: &str,
    searched: &Searched,
) -> Value {
    json!({
        "format": format,
        "looking_for": named(sought),
        "seconds": seconds,
        "random_seed": random_seed,
        "counted_in": counted_in,
        "tries": searched.tries,
        "not_measured": searched.not_measured,
        "blind_because": searched.blind_because(),
        "of_another_kind": searched.of_another_kind,
        "like_a_finding": searched.like_a_finding,
        "behaviours": searched.behaviours.len(),
        "kinds_opened": searched.kinds_opened,
        "findings": searched.findings.len(),
        "worst_not_a_finding": searched.worst_not_a_finding.as_ref().map(|elite| json!({
            "projected_times_the_charge": elite.projection.times_the_charge,
            "projected_times_the_limit": elite.projection.times_the_limit,
            "growth_of_the_work": elite.projection.growth_of_the_work,
            "recipe": recipe_to_json(&elite.recipe),
        })),
    })
}

fn replay(options: &Options) -> Result<(), Box<dyn Error>> {
    let kept: Value = serde_json::from_slice(&read_file(Path::new(options.needed("--recipe")?))?)?;
    let recipe = recipe_from_json(
        kept.pointer("/finding/recipe")
            .or_else(|| kept.pointer("/measuring/recipe"))
            .or_else(|| kept.get("recipe"))
            .unwrap_or(&kept),
    )?;
    let mapped = mapped(options.needed("--image")?)?;
    let only = options.number("--scale")?.map(u32::try_from).transpose()?;
    let mut meter = ScanMeter::over(opened(&mapped)?, options.sought()?)?;
    if only.is_some() {
        meter = meter.scanning_each_file_once();
    }
    let small = meter.cost_of(&recipe, 1, MOST_BYTES_REPLAYED)?;
    let scales: Vec<u32> = match only {
        Some(scale) => vec![scale],
        None => (0..DOUBLINGS_REPLAYED)
            .map(|doubling| FIRST_SCALE_REPLAYED << doubling)
            .collect(),
    };
    let mut last = None;
    for scale in scales {
        let cost = match meter.cost_of(&recipe, scale, MOST_BYTES_REPLAYED) {
            Ok(cost) => cost,
            Err(CostNotMeasured::TooLarge) => break,
            Err(error) => return Err(error.into()),
        };
        standard_output().write(&format!("{}\n", replayed_to_json(scale, &cost, &small)))?;
        last = Some(scale);
        if cost.instructions > WORK_ENOUGH_TO_SEE {
            break;
        }
    }
    if let (Some(path), Some(scale)) = (options.given("--write").map(PathBuf::from), last) {
        let built = recipe
            .built(scale, MOST_BYTES_REPLAYED)
            .map_err(CostNotMeasured::from)?;
        write_file_atomically(&path, &recipe.assembly.file(&built.parts))?;
    }
    Ok(())
}

fn replayed_to_json(scale: u32, cost: &Cost, small: &Cost) -> Value {
    json!({
        "scale": scale,
        "file_bytes": cost.file_bytes,
        "instructions": cost.instructions,
        "units": cost.units,
        "instructions_a_unit": as_float(cost.instructions) / as_float(cost.units).max(1.0),
        "instructions_a_unit_stands_for": INSTRUCTIONS_A_UNIT_STANDS_FOR,
        "times_the_charge": times_the_charge(cost, small),
        "stopped_by_the_scan_time_limit": cost.stopped_by_the_scan_time_limit,
    })
}
