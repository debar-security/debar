use std::fmt;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use debar_image::CivilTime;
use debar_platform::network;
use debar_platform::walk;
use debar_scan::DeepestLevel;
use debar_updater::publishers_databases;

use crate::following::Taken;
use crate::settings_table::SettingId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Amount {
    Bounded(u64),
    Unbounded,
}

impl Amount {
    #[must_use]
    pub const fn limit(self) -> Option<u64> {
        match self {
            Self::Bounded(amount) => Some(amount),
            Self::Unbounded => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level(DeepestLevel);

impl Level {
    pub(crate) const fn of(deepest_level: DeepestLevel) -> Self {
        Self(deepest_level)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.level()
    }

    pub(crate) const fn deepest_level(self) -> DeepestLevel {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    Size { default: Amount },
    Duration { default: Amount },
    DurationFromOne { default: Amount },
    BoundedDuration { default: u64 },
    DurationOfAtLeast { default: Amount, least: u64 },
    Count { unit: &'static str, default: Amount },
    BoundedCount { unit: &'static str, default: u64 },
    CountFromOne { unit: &'static str, default: Amount },
    BoundedCountFromOne { unit: &'static str, default: u64 },
    BoundedSize { default: u64, largest: u64 },
    SizeBetween { least: u64, largest: u64 },
    SpillSpace,
    Depth { default: Level },
    Switch { default: bool },
    OutputFormat { default: OutputFormat },
    Threads,
    Directory { default: &'static str },
    File { default: &'static str },
    OptionalDirectory,
    Versions,
    DatabaseNames,
    Moment,
    WebAddresses,
    OptionalWebAddress,
    ExcludedPaths,
    MemoryBudget,
    Follows { followed: SettingId, taken: Taken },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryBudget {
    FromTheEnvironment,
    Bounded(u64),
    Unbounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpillSpace {
    OneScansWorstCase,
    Bounded(u64),
    Unbounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidityMoment {
    ScanTime,
    DatabasesBuildTime,
    Fixed(SecondsSinceTheEpoch),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecondsSinceTheEpoch(pub i64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAddress(network::WebAddress);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedPaths(walk::ExcludedPaths);

impl ExcludedPaths {
    #[must_use]
    pub fn pattern(&self) -> &str {
        self.0.pattern()
    }

    pub(crate) fn for_the_walk(self) -> walk::ExcludedPaths {
        self.0
    }
}

impl SpillSpace {
    pub(crate) const fn for_the_scan(self) -> debar_scan::SpillSpace {
        match self {
            Self::OneScansWorstCase => debar_scan::SpillSpace::OneScansWorstCase,
            Self::Bounded(space) => debar_scan::SpillSpace::Bounded(space),
            Self::Unbounded => debar_scan::SpillSpace::Unbounded,
        }
    }
}

impl ValidityMoment {
    pub(crate) const fn for_the_scan(self) -> debar_scan::ValidityMoment {
        match self {
            Self::ScanTime => debar_scan::ValidityMoment::ScanTime,
            Self::DatabasesBuildTime => debar_scan::ValidityMoment::DatabasesBuildTime,
            Self::Fixed(moment) => {
                debar_scan::ValidityMoment::Fixed(debar_image::SecondsSinceTheEpoch(moment.0))
            }
        }
    }
}

impl WebAddress {
    fn parse(text: &str) -> Option<Self> {
        network::WebAddress::parse(text).ok().map(Self)
    }

    pub(crate) fn for_the_network(self) -> network::WebAddress {
        self.0
    }
}

impl fmt::Display for WebAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    Amount(Amount),
    Count(u64),
    Depth(Level),
    Switch(bool),
    OutputFormat(OutputFormat),
    Threads(Threads),
    SpillSpace(SpillSpace),
    Path(PathBuf),
    Absent,
    Versions(Vec<(String, u32)>),
    DatabaseNames(Vec<String>),
    Moment(ValidityMoment),
    WebAddresses(Vec<WebAddress>),
    WebAddress(WebAddress),
    ExcludedPaths(ExcludedPaths),
    MemoryBudget(MemoryBudget),
    OfAnotherSetting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Auto,
    JsonLines,
    Text,
}

impl OutputFormat {
    const EVERY: [Self; 3] = [Self::Auto, Self::JsonLines, Self::Text];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::JsonLines => "json-lines",
            Self::Text => "text",
        }
    }
}

pub const MOST_SCANS_AT_ONCE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Threads {
    Auto,
    Count(NonZeroUsize),
}

pub const AUTO: &str = "auto";

pub const UNBOUNDED: &str = "unbounded";
pub const DATABASES: &str = "databases";
pub const SCAN_TIME: &str = "scan-time";

pub const NONE: &str = "none";

const SIZE_UNITS: [(&str, u64); 5] = [
    ("TiB", 1 << 40),
    ("GiB", 1 << 30),
    ("MiB", 1 << 20),
    ("KiB", 1 << 10),
    ("B", 1),
];

const DURATION_UNITS: [(&str, u64); 3] = [("min", 60_000), ("s", 1_000), ("ms", 1)];

const NO_UNIT: [(&str, u64); 1] = [("", 1)];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueNotTaken {
    NotOfItsKind { expected: String },
    TooLarge { largest: String },
    TooSmall { least: String },
    NotARegularExpression { reason: String },
    Empty,
}

impl fmt::Display for ValueNotTaken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOfItsKind { expected } => write!(formatter, "it takes {expected}"),
            Self::TooLarge { largest } => {
                write!(
                    formatter,
                    "it is too large: the largest it takes is {largest}"
                )
            }
            Self::TooSmall { least } => {
                write!(formatter, "it is too small: the least it takes is {least}")
            }
            Self::NotARegularExpression { reason } => {
                write!(formatter, "it is not a regular expression: {reason}")
            }
            Self::Empty => write!(
                formatter,
                "it is empty, and an empty expression matches every path: write {NONE} to leave out none"
            ),
        }
    }
}

enum Number {
    Read(u64),
    TooLarge,
    Unreadable,
}

impl Kind {
    #[must_use]
    pub fn default_value(self) -> Value {
        match self {
            Self::Size { default }
            | Self::Count { default, .. }
            | Self::CountFromOne { default, .. }
            | Self::Duration { default }
            | Self::DurationFromOne { default }
            | Self::DurationOfAtLeast { default, .. } => Value::Amount(default),
            Self::BoundedCount { default, .. } | Self::BoundedCountFromOne { default, .. } => {
                Value::Count(default)
            }
            Self::BoundedSize { default, .. } | Self::BoundedDuration { default } => {
                Value::Amount(Amount::Bounded(default))
            }
            Self::SizeBetween { least, .. } => Value::Amount(Amount::Bounded(least)),
            Self::Depth { default } => Value::Depth(default),
            Self::Switch { default } => Value::Switch(default),
            Self::OutputFormat { default } => Value::OutputFormat(default),
            Self::Threads => Value::Threads(Threads::Auto),
            Self::Directory { default } | Self::File { default } => {
                Value::Path(PathBuf::from(default))
            }
            Self::OptionalDirectory | Self::OptionalWebAddress | Self::ExcludedPaths => {
                Value::Absent
            }
            Self::SpillSpace => Value::SpillSpace(SpillSpace::OneScansWorstCase),
            Self::Versions => Value::Versions(Vec::new()),
            Self::DatabaseNames => Value::DatabaseNames(Vec::new()),
            Self::Moment => Value::Moment(ValidityMoment::ScanTime),
            Self::WebAddresses => Value::WebAddresses(Vec::new()),
            Self::MemoryBudget => Value::MemoryBudget(MemoryBudget::FromTheEnvironment),
            Self::Follows { .. } => Value::OfAnotherSetting,
        }
    }

    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Size { .. }
            | Self::BoundedSize { .. }
            | Self::SizeBetween { .. }
            | Self::SpillSpace
            | Self::MemoryBudget => "size",
            Self::Duration { .. }
            | Self::DurationFromOne { .. }
            | Self::BoundedDuration { .. }
            | Self::DurationOfAtLeast { .. } => "duration",
            Self::Count { .. }
            | Self::BoundedCount { .. }
            | Self::CountFromOne { .. }
            | Self::BoundedCountFromOne { .. }
            | Self::Depth { .. } => "count",
            Self::Switch { .. } => "switch",
            Self::OutputFormat { .. } => "choice",
            Self::Threads => "thread count",
            Self::Directory { .. } | Self::OptionalDirectory => "directory",
            Self::File { .. } => "file",
            Self::Versions => "versions",
            Self::DatabaseNames => "database names",
            Self::Moment => "moment",
            Self::WebAddresses | Self::OptionalWebAddress => "web address",
            Self::ExcludedPaths => "regular expression",
            Self::Follows { taken, .. } => taken.kind().type_name(),
        }
    }

    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::Size { .. } | Self::BoundedSize { .. } | Self::SizeBetween { .. } => {
                "bytes, written with B, KiB, MiB, GiB or TiB"
            }
            Self::SpillSpace => {
                "bytes, written with B, KiB, MiB, GiB or TiB, or auto for one scan's worst case"
            }
            Self::MemoryBudget => {
                "bytes, written with B, KiB, MiB, GiB or TiB, or auto for 7/8 of the memory this process may use beyond 64MiB"
            }
            Self::Duration { .. }
            | Self::DurationFromOne { .. }
            | Self::BoundedDuration { .. }
            | Self::DurationOfAtLeast { .. } => "time, written with ms, s or min",
            Self::Count { unit, .. }
            | Self::BoundedCount { unit, .. }
            | Self::CountFromOne { unit, .. }
            | Self::BoundedCountFromOne { unit, .. } => unit,
            Self::Depth { .. } => "levels",
            Self::Switch { .. } => "none, true or false",
            Self::OutputFormat { .. } => "none, one of the choices",
            Self::Threads => "threads, or auto for the cores this process may use",
            Self::Directory { .. } | Self::File { .. } => "none, an absolute path",
            Self::OptionalDirectory => "none, an absolute path or none",
            Self::Versions => "none, database:version pairs separated by commas, or none",
            Self::DatabaseNames => "none, database names separated by commas, or none",
            Self::Moment => {
                "scan-time for the moment each scan runs, databases for the newest build time the loaded signed databases record, or a moment in RFC 3339, such as 2026-12-06T00:00:00Z, or seconds since 1970-01-01T00:00:00Z"
            }
            Self::WebAddresses => {
                "none, http:// or https:// addresses separated by commas, or none"
            }
            Self::OptionalWebAddress => "none, an http:// or https:// address, or none",
            Self::ExcludedPaths => "none, a regular expression matched anywhere in a path, or none",
            Self::Follows { taken, .. } => taken.kind().unit(),
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn parse(self, text: &str) -> Result<Value, ValueNotTaken> {
        let not_of_its_kind = || ValueNotTaken::NotOfItsKind {
            expected: self.expected(),
        };
        let too_large = |largest: String| ValueNotTaken::TooLarge { largest };
        match self {
            Self::Size { .. } | Self::Duration { .. } | Self::Count { .. } => {
                if text == UNBOUNDED {
                    return Ok(Value::Amount(Amount::Unbounded));
                }
                match number_with_units(text, self.units()) {
                    Number::Read(amount) => Ok(Value::Amount(Amount::Bounded(amount))),
                    Number::TooLarge => Err(too_large(self.written(Value::Count(u64::MAX)).bare())),
                    Number::Unreadable => Err(not_of_its_kind()),
                }
            }
            Self::DurationFromOne { .. } => {
                if text == UNBOUNDED {
                    return Ok(Value::Amount(Amount::Unbounded));
                }
                match number_with_units(text, self.units()) {
                    Number::Read(0) | Number::Unreadable => Err(not_of_its_kind()),
                    Number::Read(amount) => Ok(Value::Amount(Amount::Bounded(amount))),
                    Number::TooLarge => Err(too_large(self.written(Value::Count(u64::MAX)).bare())),
                }
            }
            Self::SpillSpace => self.spill_space(text),
            Self::BoundedSize { largest, .. } => match number_with_units(text, &SIZE_UNITS) {
                Number::Read(amount) if amount <= largest => {
                    Ok(Value::Amount(Amount::Bounded(amount)))
                }
                Number::Read(_) | Number::TooLarge => Err(too_large(
                    self.written(Value::Amount(Amount::Bounded(largest))).bare(),
                )),
                Number::Unreadable => Err(not_of_its_kind()),
            },
            Self::DurationOfAtLeast { least, .. } => self.duration_of_at_least(text, least),
            Self::SizeBetween { least, largest } => self.size_between(text, least, largest),
            Self::BoundedDuration { .. } => match number_with_units(text, &DURATION_UNITS) {
                Number::Read(amount) => Ok(Value::Amount(Amount::Bounded(amount))),
                Number::TooLarge => Err(too_large(self.written(Value::Count(u64::MAX)).bare())),
                Number::Unreadable => Err(not_of_its_kind()),
            },
            Self::BoundedCount { .. } => match number_with_units(text, &NO_UNIT) {
                Number::Read(count) => Ok(Value::Count(count)),
                Number::TooLarge => Err(too_large(u64::MAX.to_string())),
                Number::Unreadable => Err(not_of_its_kind()),
            },
            Self::CountFromOne { .. } => {
                if text == UNBOUNDED {
                    return Ok(Value::Amount(Amount::Unbounded));
                }
                match number_with_units(text, &NO_UNIT) {
                    Number::Read(0) | Number::Unreadable => Err(not_of_its_kind()),
                    Number::Read(count) => Ok(Value::Amount(Amount::Bounded(count))),
                    Number::TooLarge => Err(too_large(u64::MAX.to_string())),
                }
            }
            Self::BoundedCountFromOne { .. } => match number_with_units(text, &NO_UNIT) {
                Number::Read(0) | Number::Unreadable => Err(not_of_its_kind()),
                Number::Read(count) => Ok(Value::Count(count)),
                Number::TooLarge => Err(too_large(u64::MAX.to_string())),
            },
            Self::Depth { .. } => {
                let deepest = DeepestLevel::DEEPEST_THE_CALL_STACK_HOLDS;
                match number_with_units(text, &NO_UNIT) {
                    Number::Read(level) => u32::try_from(level)
                        .ok()
                        .and_then(DeepestLevel::new)
                        .map(|level| Value::Depth(Level::of(level)))
                        .ok_or_else(|| too_large(deepest.to_string())),
                    Number::TooLarge => Err(too_large(deepest.to_string())),
                    Number::Unreadable => Err(not_of_its_kind()),
                }
            }
            Self::Switch { .. } => match text {
                "true" => Ok(Value::Switch(true)),
                "false" => Ok(Value::Switch(false)),
                _ => Err(not_of_its_kind()),
            },
            Self::OutputFormat { .. } => OutputFormat::EVERY
                .into_iter()
                .find(|format| format.name() == text)
                .map(Value::OutputFormat)
                .ok_or_else(not_of_its_kind),
            Self::Directory { .. } | Self::File { .. } => absolute_path(text)
                .map(Value::Path)
                .ok_or_else(not_of_its_kind),
            Self::OptionalDirectory => {
                if text == NONE {
                    return Ok(Value::Absent);
                }
                absolute_path(text)
                    .map(Value::Path)
                    .ok_or_else(not_of_its_kind)
            }
            Self::WebAddresses => web_addresses(text)
                .map(Value::WebAddresses)
                .ok_or_else(not_of_its_kind),
            Self::OptionalWebAddress => {
                if text == NONE {
                    return Ok(Value::Absent);
                }
                WebAddress::parse(text)
                    .map(Value::WebAddress)
                    .ok_or_else(not_of_its_kind)
            }
            Self::ExcludedPaths => {
                if text == NONE {
                    return Ok(Value::Absent);
                }
                if text.is_empty() {
                    return Err(ValueNotTaken::Empty);
                }
                walk::ExcludedPaths::new(text)
                    .map(|excluded| Value::ExcludedPaths(ExcludedPaths(excluded)))
                    .map_err(|refused| ValueNotTaken::NotARegularExpression {
                        reason: refused.reason,
                    })
            }
            Self::MemoryBudget => self.memory_budget(text),
            Self::Follows { taken, .. } => match text {
                AUTO => Ok(Value::OfAnotherSetting),
                _ => taken.kind().parse(text).map_err(|refused| match refused {
                    ValueNotTaken::NotOfItsKind { .. } => not_of_its_kind(),
                    refused => refused,
                }),
            },
            Self::Versions => versions(text)
                .map(Value::Versions)
                .ok_or_else(not_of_its_kind),
            Self::DatabaseNames => database_names(text)
                .map(Value::DatabaseNames)
                .ok_or_else(not_of_its_kind),
            Self::Threads => self.threads_from(text),
            Self::Moment => validity_moment(text)
                .map(Value::Moment)
                .ok_or_else(not_of_its_kind),
        }
    }

    fn duration_of_at_least(self, text: &str, least: u64) -> Result<Value, ValueNotTaken> {
        if text == UNBOUNDED {
            return Ok(Value::Amount(Amount::Unbounded));
        }
        match number_with_units(text, &DURATION_UNITS) {
            Number::Read(amount) if amount >= least => Ok(Value::Amount(Amount::Bounded(amount))),
            Number::Read(_) => Err(ValueNotTaken::TooSmall {
                least: self.written(Value::Amount(Amount::Bounded(least))).bare(),
            }),
            Number::TooLarge => Err(ValueNotTaken::TooLarge {
                largest: self.written(Value::Count(u64::MAX)).bare(),
            }),
            Number::Unreadable => Err(ValueNotTaken::NotOfItsKind {
                expected: self.expected(),
            }),
        }
    }

    fn threads_from(self, text: &str) -> Result<Value, ValueNotTaken> {
        if text == AUTO {
            return Ok(Value::Threads(Threads::Auto));
        }
        let too_large = || ValueNotTaken::TooLarge {
            largest: MOST_SCANS_AT_ONCE.to_string(),
        };
        let not_of_its_kind = || ValueNotTaken::NotOfItsKind {
            expected: self.expected(),
        };
        match number_with_units(text, &NO_UNIT) {
            Number::Read(count) => {
                let count = usize::try_from(count)
                    .ok()
                    .filter(|count| *count <= MOST_SCANS_AT_ONCE)
                    .ok_or_else(too_large)?;
                NonZeroUsize::new(count)
                    .map(|count| Value::Threads(Threads::Count(count)))
                    .ok_or_else(not_of_its_kind)
            }
            Number::TooLarge => Err(too_large()),
            Number::Unreadable => Err(not_of_its_kind()),
        }
    }

    fn size_between(self, text: &str, least: u64, largest: u64) -> Result<Value, ValueNotTaken> {
        let written = |bytes: u64| self.written(Value::Amount(Amount::Bounded(bytes))).bare();
        match number_with_units(text, &SIZE_UNITS) {
            Number::Read(amount) if amount < least => Err(ValueNotTaken::TooSmall {
                least: written(least),
            }),
            Number::Read(amount) if amount <= largest => Ok(Value::Amount(Amount::Bounded(amount))),
            Number::Read(_) | Number::TooLarge => Err(ValueNotTaken::TooLarge {
                largest: written(largest),
            }),
            Number::Unreadable => Err(ValueNotTaken::NotOfItsKind {
                expected: self.expected(),
            }),
        }
    }

    fn spill_space(self, text: &str) -> Result<Value, ValueNotTaken> {
        match text {
            AUTO => return Ok(Value::SpillSpace(SpillSpace::OneScansWorstCase)),
            UNBOUNDED => return Ok(Value::SpillSpace(SpillSpace::Unbounded)),
            _ => {}
        }
        match number_with_units(text, &SIZE_UNITS) {
            Number::Read(space) => Ok(Value::SpillSpace(SpillSpace::Bounded(space))),
            Number::TooLarge => Err(ValueNotTaken::TooLarge {
                largest: self.written(Value::Count(u64::MAX)).bare(),
            }),
            Number::Unreadable => Err(ValueNotTaken::NotOfItsKind {
                expected: self.expected(),
            }),
        }
    }

    fn memory_budget(self, text: &str) -> Result<Value, ValueNotTaken> {
        match text {
            AUTO => return Ok(Value::MemoryBudget(MemoryBudget::FromTheEnvironment)),
            UNBOUNDED => return Ok(Value::MemoryBudget(MemoryBudget::Unbounded)),
            _ => {}
        }
        match number_with_units(text, &SIZE_UNITS) {
            Number::Read(0) | Number::Unreadable => Err(ValueNotTaken::NotOfItsKind {
                expected: self.expected(),
            }),
            Number::Read(budget) => Ok(Value::MemoryBudget(MemoryBudget::Bounded(budget))),
            Number::TooLarge => Err(ValueNotTaken::TooLarge {
                largest: self.written(Value::Count(u64::MAX)).bare(),
            }),
        }
    }

    const fn units(self) -> &'static [(&'static str, u64)] {
        match self {
            Self::Follows { taken, .. } => taken.kind().units(),
            Self::Size { .. }
            | Self::BoundedSize { .. }
            | Self::SizeBetween { .. }
            | Self::SpillSpace
            | Self::MemoryBudget => &SIZE_UNITS,
            Self::Duration { .. }
            | Self::DurationFromOne { .. }
            | Self::BoundedDuration { .. }
            | Self::DurationOfAtLeast { .. } => &DURATION_UNITS,
            Self::Count { .. }
            | Self::BoundedCount { .. }
            | Self::CountFromOne { .. }
            | Self::BoundedCountFromOne { .. }
            | Self::Depth { .. }
            | Self::Switch { .. }
            | Self::OutputFormat { .. }
            | Self::Threads
            | Self::Directory { .. }
            | Self::File { .. }
            | Self::OptionalDirectory
            | Self::Versions
            | Self::DatabaseNames
            | Self::Moment
            | Self::WebAddresses
            | Self::OptionalWebAddress
            | Self::ExcludedPaths => &NO_UNIT,
        }
    }

    #[must_use]
    pub fn takes(self) -> String {
        self.expected()
    }

    fn expected(self) -> String {
        match self {
            Self::Size { .. } => {
                format!("a whole number followed by B, KiB, MiB, GiB or TiB, or {UNBOUNDED}")
            }
            Self::Duration { .. } => {
                format!("a whole number followed by ms, s or min, or {UNBOUNDED}")
            }
            Self::DurationFromOne { .. } => {
                format!("a whole number of at least 1 followed by ms, s or min, or {UNBOUNDED}")
            }
            Self::BoundedDuration { .. } => "a whole number followed by ms, s or min".to_owned(),
            Self::DurationOfAtLeast { least, .. } => format!(
                "a whole number followed by ms, s or min, of at least {}, or {UNBOUNDED}",
                with_largest_whole_unit(least, &DURATION_UNITS)
            ),
            Self::Count { .. } => format!("a whole number, or {UNBOUNDED}"),
            Self::BoundedCount { .. } => "a whole number".to_owned(),
            Self::CountFromOne { .. } => format!("a whole number of at least 1, or {UNBOUNDED}"),
            Self::BoundedCountFromOne { .. } => "a whole number of at least 1".to_owned(),
            Self::BoundedSize { .. } => {
                "a whole number followed by B, KiB, MiB, GiB or TiB".to_owned()
            }
            Self::SizeBetween { least, largest } => format!(
                "a whole number followed by B, KiB, MiB, GiB or TiB, from {} to {}",
                with_largest_whole_unit(least, &SIZE_UNITS),
                with_largest_whole_unit(largest, &SIZE_UNITS)
            ),
            Self::SpillSpace | Self::MemoryBudget => {
                format!("a whole number followed by B, KiB, MiB, GiB or TiB, {AUTO} or {UNBOUNDED}")
            }
            Self::Depth { .. } => format!(
                "a whole number of at most {}",
                DeepestLevel::DEEPEST_THE_CALL_STACK_HOLDS
            ),
            Self::Switch { .. } => "true or false".to_owned(),
            Self::OutputFormat { .. } => format!(
                "one of {}",
                OutputFormat::EVERY.map(OutputFormat::name).join(", ")
            ),
            Self::Threads => {
                format!("a whole number from 1 to {MOST_SCANS_AT_ONCE}, or {AUTO}")
            }
            Self::Directory { .. } | Self::File { .. } => {
                "an absolute path, starting with /".to_owned()
            }
            Self::OptionalDirectory => {
                format!("an absolute path, starting with /, or {NONE}")
            }
            Self::WebAddresses => format!(
                "http:// or https:// addresses separated by commas, naming no user or password, or {NONE}"
            ),
            Self::OptionalWebAddress => {
                format!("an http:// or https:// address naming no user or password, or {NONE}")
            }
            Self::ExcludedPaths => format!("a regular expression, or {NONE}"),
            Self::Follows { taken, .. } => format!("{}, or {AUTO}", taken.kind().expected()),

            Self::Versions => format!(
                "database:version pairs separated by commas, such as daily:28200,main:63, for the publisher's databases ({}), or {NONE}",
                the_publishers_databases()
            ),
            Self::DatabaseNames => format!(
                "names of the publisher's databases ({}) separated by commas, or {NONE} alone",
                the_publishers_databases()
            ),
            Self::Moment => format!(
                "{SCAN_TIME}, {DATABASES}, a moment in RFC 3339, or a whole number of seconds since 1970-01-01T00:00:00Z"
            ),
        }
    }

    #[must_use]
    pub fn written(self, value: Value) -> WrittenValue {
        let amount = match value {
            Value::Amount(Amount::Unbounded) => return WrittenValue::Text(UNBOUNDED.to_owned()),
            Value::Amount(Amount::Bounded(amount)) | Value::Count(amount) => amount,
            Value::Depth(level) => u64::from(level.get()),
            Value::Switch(on) => return WrittenValue::Switch(on),
            Value::OutputFormat(format) => return WrittenValue::Text(format.name().to_owned()),
            Value::Threads(Threads::Auto)
            | Value::SpillSpace(SpillSpace::OneScansWorstCase)
            | Value::MemoryBudget(MemoryBudget::FromTheEnvironment)
            | Value::OfAnotherSetting => {
                return WrittenValue::Text(AUTO.to_owned());
            }
            Value::Threads(Threads::Count(count)) => u64::try_from(count.get()).unwrap_or(u64::MAX),
            Value::SpillSpace(SpillSpace::Unbounded)
            | Value::MemoryBudget(MemoryBudget::Unbounded) => {
                return WrittenValue::Text(UNBOUNDED.to_owned());
            }
            Value::SpillSpace(SpillSpace::Bounded(space))
            | Value::MemoryBudget(MemoryBudget::Bounded(space)) => space,
            Value::WebAddress(address) => return WrittenValue::Text(address.to_string()),
            Value::WebAddresses(addresses) => {
                return WrittenValue::Text(if addresses.is_empty() {
                    NONE.to_owned()
                } else {
                    addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                });
            }
            Value::Path(path) => return WrittenValue::Text(path.display().to_string()),
            Value::Absent => return WrittenValue::Text(NONE.to_owned()),
            Value::ExcludedPaths(excluded) => {
                return WrittenValue::Text(excluded.pattern().to_owned());
            }
            Value::Versions(versions) => {
                return WrittenValue::Text(if versions.is_empty() {
                    NONE.to_owned()
                } else {
                    versions
                        .iter()
                        .map(|(name, version)| format!("{name}:{version}"))
                        .collect::<Vec<_>>()
                        .join(",")
                });
            }
            Value::DatabaseNames(names) => {
                return WrittenValue::Text(if names.is_empty() {
                    NONE.to_owned()
                } else {
                    names.join(",")
                });
            }
            Value::Moment(ValidityMoment::ScanTime) => {
                return WrittenValue::Text(SCAN_TIME.to_owned());
            }
            Value::Moment(ValidityMoment::DatabasesBuildTime) => {
                return WrittenValue::Text(DATABASES.to_owned());
            }
            Value::Moment(ValidityMoment::Fixed(moment)) => {
                return WrittenValue::Text(rfc_3339(moment));
            }
        };
        match self {
            Self::Follows { taken, .. } => taken.kind().written(Value::Count(amount)),
            Self::Size { .. }
            | Self::BoundedSize { .. }
            | Self::SizeBetween { .. }
            | Self::SpillSpace
            | Self::MemoryBudget
            | Self::Duration { .. }
            | Self::DurationFromOne { .. }
            | Self::BoundedDuration { .. }
            | Self::DurationOfAtLeast { .. } => {
                WrittenValue::Text(with_largest_whole_unit(amount, self.units()))
            }
            Self::Count { .. }
            | Self::BoundedCount { .. }
            | Self::CountFromOne { .. }
            | Self::BoundedCountFromOne { .. }
            | Self::Depth { .. }
            | Self::Switch { .. }
            | Self::OutputFormat { .. }
            | Self::Threads
            | Self::Directory { .. }
            | Self::File { .. }
            | Self::OptionalDirectory
            | Self::Versions
            | Self::DatabaseNames
            | Self::Moment
            | Self::WebAddresses
            | Self::OptionalWebAddress
            | Self::ExcludedPaths => WrittenValue::Number(amount),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrittenValue {
    Text(String),
    Number(u64),
    Switch(bool),
}

impl WrittenValue {
    fn bare(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Number(number) => number.to_string(),
            Self::Switch(on) => on.to_string(),
        }
    }
}

impl fmt::Display for WrittenValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write_as_a_basic_string(formatter, text),
            Self::Number(number) if i64::try_from(*number).is_ok() => write!(formatter, "{number}"),
            Self::Number(number) => write!(formatter, "\"{number}\""),
            Self::Switch(on) => write!(formatter, "{on}"),
        }
    }
}

fn validity_moment(text: &str) -> Option<ValidityMoment> {
    match text {
        SCAN_TIME => Some(ValidityMoment::ScanTime),
        DATABASES => Some(ValidityMoment::DatabasesBuildTime),
        _ => moment(text).map(ValidityMoment::Fixed),
    }
}

fn write_as_a_basic_string(formatter: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    formatter.write_str("\"")?;
    for character in text.chars() {
        match character {
            '"' => formatter.write_str("\\\"")?,
            '\\' => formatter.write_str("\\\\")?,
            '\n' => formatter.write_str("\\n")?,
            '\t' => formatter.write_str("\\t")?,
            '\r' => formatter.write_str("\\r")?,
            control if control.is_control() => write!(formatter, "\\u{:04X}", u32::from(control))?,
            plain => write!(formatter, "{plain}")?,
        }
    }
    formatter.write_str("\"")
}

fn number_with_units(text: &str, units: &[(&str, u64)]) -> Number {
    let digits_end = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    let Some((digits, unit)) = text.split_at_checked(digits_end) else {
        return Number::Unreadable;
    };
    let Some((_, scale)) = units.iter().find(|(name, _)| *name == unit) else {
        return Number::Unreadable;
    };
    if digits.is_empty() {
        return Number::Unreadable;
    }
    match digits
        .parse::<u64>()
        .ok()
        .and_then(|amount| amount.checked_mul(*scale))
    {
        Some(amount) => Number::Read(amount),
        None => Number::TooLarge,
    }
}

fn with_largest_whole_unit(amount: u64, units: &[(&str, u64)]) -> String {
    units
        .iter()
        .find(|(_, scale)| amount.checked_rem(*scale) == Some(0) && (amount != 0 || *scale == 1))
        .and_then(|(name, scale)| Some(format!("{}{name}", amount.checked_div(*scale)?)))
        .unwrap_or_else(|| amount.to_string())
}

const LATEST_FOUR_DIGIT_YEAR: i64 = 9999;

fn moment(text: &str) -> Option<SecondsSinceTheEpoch> {
    if let Ok(seconds) = text.parse::<i64>() {
        return Some(SecondsSinceTheEpoch(seconds));
    }
    rfc_3339_moment(text.as_bytes())
}

fn rfc_3339_moment(text: &[u8]) -> Option<SecondsSinceTheEpoch> {
    let field = |from: usize, digits: usize| -> Option<i64> {
        let written = text.get(from..from.checked_add(digits)?)?;
        if !written.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(written).ok()?.parse().ok()
    };
    let separated = |at: usize, separators: &[u8]| {
        text.get(at)
            .is_some_and(|written| separators.contains(written))
    };
    if !(separated(4, b"-")
        && separated(7, b"-")
        && separated(10, b"Tt")
        && separated(13, b":")
        && separated(16, b":"))
    {
        return None;
    }
    let year = field(0, 4)?;
    let month = field(5, 2).filter(|month| (1..=12).contains(month))?;
    let day = field(8, 2).filter(|day| (1..=days_in_the_month(year, month)).contains(day))?;
    let hour = field(11, 2).filter(|hour| (0..=23).contains(hour))?;
    let minute = field(14, 2).filter(|minute| (0..=59).contains(minute))?;
    let second = field(17, 2).filter(|second| (0..=60).contains(second))?;
    let mut at = 19;
    if separated(at, b".") {
        let fraction_digits = text
            .get(at.checked_add(1)?..)?
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if fraction_digits == 0 {
            return None;
        }
        at = at.checked_add(1)?.checked_add(fraction_digits)?;
    }
    let east_of_utc = match text.get(at..)? {
        b"Z" | b"z" => 0,
        offset if offset.len() == 6 && separated(at.checked_add(3)?, b":") => {
            let hours = field(at.checked_add(1)?, 2).filter(|hours| (0..=23).contains(hours))?;
            let minutes =
                field(at.checked_add(4)?, 2).filter(|minutes| (0..=59).contains(minutes))?;
            let seconds = hours
                .checked_mul(3600)?
                .checked_add(minutes.checked_mul(60)?)?;
            match offset.first()? {
                b'+' => seconds,
                b'-' => seconds.checked_neg()?,
                _ => return None,
            }
        }
        _ => return None,
    };
    let local = debar_image::SecondsSinceTheEpoch::of_civil_time(CivilTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    });
    Some(SecondsSinceTheEpoch(local.0.checked_sub(east_of_utc)?))
}

const fn days_in_the_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn rfc_3339(moment: SecondsSinceTheEpoch) -> String {
    let time = debar_image::SecondsSinceTheEpoch(moment.0).civil_time();
    if !(0..=LATEST_FOUR_DIGIT_YEAR).contains(&time.year) {
        return moment.0.to_string();
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

fn absolute_path(text: &str) -> Option<PathBuf> {
    (text.starts_with('/') && !text.contains('\0')).then(|| PathBuf::from(text))
}

fn web_addresses(text: &str) -> Option<Vec<WebAddress>> {
    if text == NONE {
        return Some(Vec::new());
    }
    text.split(',')
        .map(|address| WebAddress::parse(address.trim()))
        .collect()
}

fn versions(text: &str) -> Option<Vec<(String, u32)>> {
    if text == NONE {
        return Some(Vec::new());
    }
    text.split(',')
        .map(|pair| {
            let (name, version) = pair.split_once(':')?;
            let version_is_digits =
                !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit());
            (is_a_publishers_database(name) && version_is_digits)
                .then(|| {
                    version
                        .parse()
                        .ok()
                        .map(|version| (name.to_owned(), version))
                })
                .flatten()
        })
        .collect()
}

fn database_names(text: &str) -> Option<Vec<String>> {
    if text == NONE {
        return Some(Vec::new());
    }
    text.split(',')
        .map(|name| is_a_publishers_database(name).then(|| name.to_owned()))
        .collect()
}

fn is_a_publishers_database(name: &str) -> bool {
    publishers_databases().any(|database| database == name)
}

fn the_publishers_databases() -> String {
    publishers_databases().collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: Kind = Kind::Size {
        default: Amount::Bounded(0),
    };
    const DEPTH: Kind = Kind::Depth {
        default: Level::of(debar_scan::DEFAULT_DEEPEST_LEVEL),
    };
    const OUTPUTS: Kind = Kind::BoundedCount {
        unit: "outputs",
        default: 1,
    };
    const DURATION: Kind = Kind::Duration {
        default: Amount::Bounded(0),
    };
    const MOMENT: Kind = Kind::Moment;

    #[test]
    fn database_names_are_read_and_written_back_and_anything_else_is_refused() {
        let kind = Kind::DatabaseNames;
        for (text, names) in [
            ("none", vec![]),
            ("main", vec!["main"]),
            ("bytecode,main", vec!["bytecode", "main"]),
        ] {
            let value = kind.parse(text).unwrap();
            assert_eq!(
                value,
                Value::DatabaseNames(names.into_iter().map(str::to_owned).collect())
            );
            assert_eq!(kind.written(value).bare(), text);
        }
        for refused in [
            "",
            "main,",
            "main, daily",
            "main.cvd",
            "main:63",
            "Main",
            "none,main",
            "main,none",
            "dayly",
            "my-own",
            "my_own",
        ] {
            assert!(kind.parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_minimum_version_is_taken_only_for_a_database_of_the_publisher_s() {
        assert_eq!(
            Kind::Versions.parse("daily:28200,main:63").unwrap(),
            Value::Versions(vec![("daily".to_owned(), 28_200), ("main".to_owned(), 63)])
        );
        for refused in ["dayly:1", "Daily:1", "my-own:1", "my_own:1", "none,main:63"] {
            assert!(Kind::Versions.parse(refused).is_err(), "{refused:?}");
        }
    }

    fn too_large(largest: &str) -> Result<Value, ValueNotTaken> {
        Err(ValueNotTaken::TooLarge {
            largest: largest.to_owned(),
        })
    }

    #[test]
    fn a_duration_from_one_refuses_no_time_at_all() {
        let kind = Kind::DurationFromOne {
            default: Amount::Bounded(1),
        };
        for zero in ["0", "0ms", "0s", "0min"] {
            assert!(
                matches!(kind.parse(zero), Err(ValueNotTaken::NotOfItsKind { .. })),
                "{zero}"
            );
        }
        assert_eq!(kind.parse("1ms"), Ok(Value::Amount(Amount::Bounded(1))));
    }

    #[test]
    fn a_size_is_read_in_its_unit() {
        assert_eq!(
            SIZE.parse("10MiB"),
            Ok(Value::Amount(Amount::Bounded(10 << 20)))
        );
        assert_eq!(SIZE.parse("0B"), Ok(Value::Amount(Amount::Bounded(0))));
        assert_eq!(
            SIZE.parse("unbounded"),
            Ok(Value::Amount(Amount::Unbounded))
        );
    }

    #[test]
    fn a_size_without_its_unit_is_refused() {
        for text in ["10", "MiB", "10 MiB", "10mib", "-1B", ""] {
            assert!(
                matches!(SIZE.parse(text), Err(ValueNotTaken::NotOfItsKind { .. })),
                "{text}"
            );
        }
    }

    #[test]
    fn a_value_too_large_to_hold_is_refused_naming_the_largest() {
        assert_eq!(
            SIZE.parse("18446744073709551615KiB"),
            too_large("18446744073709551615B")
        );
        assert_eq!(
            SIZE.parse("99999999999999999999999B"),
            too_large("18446744073709551615B")
        );
        assert_eq!(
            OUTPUTS.parse("99999999999999999999999"),
            too_large("18446744073709551615")
        );
    }

    #[test]
    fn a_depth_above_the_deepest_the_call_stack_holds_or_unbounded_is_refused() {
        assert_eq!(
            DEPTH.parse("99"),
            Ok(Value::Depth(Level::of(DeepestLevel::new(99).unwrap())))
        );
        assert_eq!(DEPTH.parse("100"), too_large("99"));
        assert_eq!(DEPTH.parse("99999999999999999999999"), too_large("99"));
        assert!(matches!(
            DEPTH.parse("unbounded"),
            Err(ValueNotTaken::NotOfItsKind { .. })
        ));
        assert!(DEPTH.parse("1B").is_err());
    }

    #[test]
    fn a_bounded_count_is_never_unbounded() {
        assert_eq!(OUTPUTS.parse("0"), Ok(Value::Count(0)));
        assert!(matches!(
            OUTPUTS.parse("unbounded"),
            Err(ValueNotTaken::NotOfItsKind { .. })
        ));
    }

    #[test]
    fn a_duration_is_read_in_its_unit() {
        assert_eq!(
            DURATION.parse("2min"),
            Ok(Value::Amount(Amount::Bounded(120_000)))
        );
        assert_eq!(
            DURATION.parse("1500ms"),
            Ok(Value::Amount(Amount::Bounded(1_500)))
        );
        assert!(DURATION.parse("120").is_err());
    }

    #[test]
    fn a_directory_is_written_as_a_toml_string_that_reads_back_to_the_same_directory() {
        let directory = Kind::Directory {
            default: "/var/tmp",
        };
        for text in [
            "/var/tmp",
            "/spill/with \"quotes\"",
            "/spill\\with\\backslashes",
            "/spill/with\na line break",
            "/spill/with\ttab\u{7}bell",
        ] {
            let value = directory.parse(text).unwrap();
            let line = format!("directory = {}", directory.written(value.clone()));
            let table: toml::Table = line.parse().unwrap();
            let read_back = table["directory"].as_str().unwrap();
            assert_eq!(directory.parse(read_back), Ok(value), "{line}");
        }
    }

    #[test]
    fn a_value_is_written_in_its_largest_whole_unit_and_reads_back() {
        for (kind, text, written) in [
            (SIZE, "1024KiB", "\"1MiB\""),
            (SIZE, "1025B", "\"1025B\""),
            (SIZE, "0B", "\"0B\""),
            (SIZE, "unbounded", "\"unbounded\""),
            (DURATION, "120000ms", "\"2min\""),
            (DURATION, "1500ms", "\"1500ms\""),
            (DEPTH, "16", "16"),
            (OUTPUTS, "7", "7"),
        ] {
            let value = kind.parse(text).unwrap();
            let shown = kind.written(value.clone()).to_string();
            assert_eq!(shown, written);
            assert_eq!(kind.parse(shown.trim_matches('"')), Ok(value));
        }
    }

    #[test]
    fn a_moment_is_read_in_rfc_3339_or_as_seconds_since_the_epoch() {
        for (text, seconds) in [
            ("2026-12-06T00:00:00Z", 1_796_515_200),
            ("2026-12-06t00:00:00z", 1_796_515_200),
            ("2026-12-06T02:00:00+02:00", 1_796_515_200),
            ("2026-12-05T23:30:00.75-00:30", 1_796_515_200),
            ("1796515200", 1_796_515_200),
            ("-1", -1),
        ] {
            assert_eq!(
                MOMENT.parse(text),
                Ok(Value::Moment(ValidityMoment::Fixed(SecondsSinceTheEpoch(
                    seconds
                )))),
                "{text}"
            );
        }
        assert_eq!(
            MOMENT.parse("databases"),
            Ok(Value::Moment(ValidityMoment::DatabasesBuildTime))
        );
        assert_eq!(
            MOMENT.parse("scan-time"),
            Ok(Value::Moment(ValidityMoment::ScanTime))
        );
    }

    #[test]
    fn a_moment_that_is_not_one_is_refused() {
        for text in [
            "2026-02-29T00:00:00Z",
            "2026-12-06T24:00:00Z",
            "2026-12-06 00:00:00Z",
            "2026-12-06T00:00:00",
            "2026-12-06T00:00:00.Z",
            "2026-12-06T00:00:00+0200",
            "1.5",
            "",
            "now",
        ] {
            assert!(
                matches!(MOMENT.parse(text), Err(ValueNotTaken::NotOfItsKind { .. })),
                "{text}"
            );
        }
    }

    #[test]
    fn a_moment_is_written_in_rfc_3339_and_reads_back() {
        for (text, written) in [
            ("1796515200", "\"2026-12-06T00:00:00Z\""),
            ("2026-12-06T02:00:00+02:00", "\"2026-12-06T00:00:00Z\""),
            ("databases", "\"databases\""),
            ("scan-time", "\"scan-time\""),
            ("253402300800", "\"253402300800\""),
            ("-62167219201", "\"-62167219201\""),
            ("253402300799", "\"9999-12-31T23:59:59Z\""),
        ] {
            let value = MOMENT.parse(text).unwrap();
            let shown = MOMENT.written(value.clone()).to_string();
            assert_eq!(shown, written);
            assert_eq!(MOMENT.parse(shown.trim_matches('"')), Ok(value));
        }
    }
}
