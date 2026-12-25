use std::collections::BTreeSet;
use std::fmt;
use std::io;

use debar_clamav_signatures::{DatabaseError, DatabaseFile, compile};
use debar_image::{BuildError, Image, ImageBuilder, ImageError};
use debar_platform::processor_work::{ProcessorWork, WorkCountedIn};
use debar_scan::{
    Completion, FinishedObject, INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, Limit, ObjectObserver,
    ScanReport, ScanSettings, scan,
};

use crate::assembling::{Assembly, FilePart};
use crate::projection::Sought;
use crate::recipe::{Recipe, TooLarge};

pub const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS;
const MOST_INSTRUCTIONS_IN_A_NANOSECOND: u64 = 12;
const USUAL_INSTRUCTIONS_IN_A_NANOSECOND: u64 = 10;
const TIMED_LONG_ENOUGH_TO_TIME_ONCE: u64 = 3_000_000;
const SMALL_CLEAN_FILE: &[u8] = b"a small clean file to scan\n";
const SCANS_BEFORE_THE_FIRST_MEASURED: usize = 20;
const TIMED_SCANS_TO_TAKE_THE_LEAST_OF: usize = 3;
const OBJECT_PART: &[u8] = b"object";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost {
    pub instructions: u64,
    pub units: u64,
    pub objects: u64,
    pub kinds: BTreeSet<String>,
    pub kind_of_the_file: Option<String>,
    pub stopped_by_the_scan_time_limit: bool,
    pub written: usize,
    pub file_bytes: usize,
}

#[derive(Debug)]
pub enum CostNotMeasured {
    TooLarge,
    NotAssembled,
    Counter(io::Error),
    CounterReadsNothing,
    Signatures(DatabaseError),
    SignaturesNotBuilt(BuildError),
    SignaturesNotOpened(ImageError),
    ScanFailed(String),
}

impl fmt::Display for CostNotMeasured {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(formatter, "the file would be larger than allowed"),
            Self::NotAssembled => write!(formatter, "the parts do not make a file"),
            Self::Counter(error) => write!(formatter, "the processor's work is unread: {error}"),
            Self::CounterReadsNothing => write!(
                formatter,
                "the processor's work reads as nothing over a scan, so no cost can be seen"
            ),
            Self::Signatures(error) => write!(formatter, "the signatures do not load: {error}"),
            Self::SignaturesNotBuilt(error) => {
                write!(formatter, "the signatures do not compile: {error}")
            }
            Self::SignaturesNotOpened(error) => {
                write!(formatter, "the compiled signatures do not open: {error:?}")
            }
            Self::ScanFailed(reason) => write!(formatter, "the scan failed: {reason}"),
        }
    }
}

impl std::error::Error for CostNotMeasured {}

impl From<TooLarge> for CostNotMeasured {
    fn from(_: TooLarge) -> Self {
        Self::TooLarge
    }
}

pub trait RecipeMeter {
    fn cost_of(
        &mut self,
        recipe: &Recipe,
        scale: u32,
        most_bytes: usize,
    ) -> Result<Cost, CostNotMeasured>;
}

pub struct ScanMeter<'i> {
    image: Image<'i>,
    work: Work,
}

struct Work {
    counter: ProcessorWork,
    instructions_in_a_nanosecond: u64,
    scans_timed: usize,
}

#[derive(Default)]
struct ObjectsOpened {
    count: u64,
    kinds: BTreeSet<String>,
    kind_of_the_file: Option<String>,
}

impl ObjectObserver for ObjectsOpened {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.count = self.count.saturating_add(1);
        if let Some(kind) = object.kind {
            let kind = format!("{kind:?}");
            if object.parent.is_none() {
                self.kind_of_the_file = Some(kind.clone());
            }
            self.kinds.insert(kind);
        }
    }
}

impl RecipeMeter for ScanMeter<'_> {
    fn cost_of(
        &mut self,
        recipe: &Recipe,
        scale: u32,
        most_bytes: usize,
    ) -> Result<Cost, CostNotMeasured> {
        let built = recipe.built(scale, most_bytes)?;
        let cost = if recipe.assembly == Assembly::SignaturesAndAnObject {
            self.of_signatures_and_an_object(&built.parts)?
        } else {
            let file = std::panic::catch_unwind(|| recipe.assembly.file(&built.parts))
                .map_err(|_| CostNotMeasured::NotAssembled)?;
            self.of_file(&file)?
        };
        Ok(Cost {
            written: built.written,
            ..cost
        })
    }
}

impl<'i> ScanMeter<'i> {
    pub fn over(image: Image<'i>, sought: Sought) -> Result<Self, CostNotMeasured> {
        let mut meter = Self {
            image,
            work: Work {
                counter: ProcessorWork::most_exact_here(),
                instructions_in_a_nanosecond: match sought {
                    Sought::Dear => MOST_INSTRUCTIONS_IN_A_NANOSECOND,
                    Sought::Cheap => USUAL_INSTRUCTIONS_IN_A_NANOSECOND,
                },
                scans_timed: TIMED_SCANS_TO_TAKE_THE_LEAST_OF,
            },
        };
        for _ in 0..SCANS_BEFORE_THE_FIRST_MEASURED {
            meter.of_file(SMALL_CLEAN_FILE)?;
        }
        if meter.of_file(SMALL_CLEAN_FILE)?.instructions == 0 {
            return Err(CostNotMeasured::CounterReadsNothing);
        }
        Ok(meter)
    }

    #[must_use]
    pub const fn scanning_each_file_once(mut self) -> Self {
        self.work.scans_timed = 1;
        self
    }

    #[must_use]
    pub const fn counted_in(&self) -> WorkCountedIn {
        self.work.counter.counted_in()
    }

    pub fn of_file(&mut self, file: &[u8]) -> Result<Cost, CostNotMeasured> {
        measured(&mut self.work, &self.image, file)
    }

    fn of_signatures_and_an_object(&mut self, parts: &[FilePart]) -> Result<Cost, CostNotMeasured> {
        let named: Vec<(String, &[u8])> = parts
            .iter()
            .filter(|part| part.name != OBJECT_PART)
            .map(|part| {
                (
                    String::from_utf8_lossy(&part.name).into_owned(),
                    part.contents.as_slice(),
                )
            })
            .collect();
        let databases: Vec<DatabaseFile<'_>> = named
            .iter()
            .map(|(name, contents)| DatabaseFile { name, contents })
            .collect();
        let mut builder = ImageBuilder::new();
        compile(&databases, &mut builder).map_err(CostNotMeasured::Signatures)?;
        let compiled = builder
            .finish()
            .map_err(CostNotMeasured::SignaturesNotBuilt)?;
        let image = Image::open(&compiled).map_err(CostNotMeasured::SignaturesNotOpened)?;
        measured(&mut self.work, &image, SMALL_CLEAN_FILE)?;
        let object: Vec<u8> = parts
            .iter()
            .filter(|part| part.name == OBJECT_PART)
            .flat_map(|part| part.contents.iter().copied())
            .collect();
        measured(&mut self.work, &image, &object)
    }
}

fn measured(work: &mut Work, image: &Image<'_>, file: &[u8]) -> Result<Cost, CostNotMeasured> {
    match work.counter.counted_in() {
        WorkCountedIn::Instructions => measured_once(&mut work.counter, image, file),
        WorkCountedIn::ProcessorNanoseconds => {
            let mut least = measured_once(&mut work.counter, image, file)?;
            for _ in 1..work.scans_timed {
                if least.instructions > TIMED_LONG_ENOUGH_TO_TIME_ONCE {
                    break;
                }
                let again = measured_once(&mut work.counter, image, file)?;
                least.instructions = least.instructions.min(again.instructions);
            }
            least.instructions = least
                .instructions
                .saturating_mul(work.instructions_in_a_nanosecond);
            Ok(least)
        }
    }
}

#[inline(never)]
fn scanned_under_the_counter(
    image: &Image<'_>,
    file: &[u8],
    opened: &mut ObjectsOpened,
) -> ScanReport {
    scan(image, &file, &ScanSettings::default(), opened)
}

fn measured_once(
    work: &mut ProcessorWork,
    image: &Image<'_>,
    file: &[u8],
) -> Result<Cost, CostNotMeasured> {
    let mut opened = ObjectsOpened::default();
    let before = work.so_far().map_err(CostNotMeasured::Counter)?;
    let report = scanned_under_the_counter(image, file, &mut opened);
    let after = work.so_far().map_err(CostNotMeasured::Counter)?;
    if let Completion::Incomplete(failure) = report.completion {
        return Err(CostNotMeasured::ScanFailed(failure.to_string()));
    }
    Ok(Cost {
        instructions: after.saturating_sub(before),
        units: report.work_spent,
        objects: opened.count,
        kinds: opened.kinds,
        kind_of_the_file: opened.kind_of_the_file,
        stopped_by_the_scan_time_limit: report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::ScanTime),
        written: file.len(),
        file_bytes: file.len(),
    })
}
