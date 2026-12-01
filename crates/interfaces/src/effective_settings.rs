use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use debar_matching::UnwantedCategories;
use debar_platform::filesystem::{FilesystemError, read_file};
use debar_scan::{Facts, Limits, Matching, ObjectSteps, ScanSettings, ScanTime};
use toml::{Table, Value as TomlValue};

use crate::setting_values::{Value, ValueNotTaken};
use crate::settings_table::{
    ENVIRONMENT_PREFIX, SCOPE_SEPARATOR, Setting, SettingId, settings_table,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Default,
    SettingsFile(PathBuf),
    Environment(String),
    CommandLine,
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => write!(formatter, "default"),
            Self::SettingsFile(path) => write!(formatter, "settings file {}", path.display()),
            Self::Environment(variable) => write!(formatter, "environment {variable}"),
            Self::CommandLine => write!(formatter, "command line"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSetting {
    pub setting: Setting,
    pub value: Value,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSettings {
    pub settings: Vec<EffectiveSetting>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenSettings {
    pub settings_file: Option<PathBuf>,
    pub environment: Vec<(OsString, OsString)>,
    pub command_line: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum SettingsError {
    UnknownSetting {
        name: String,
        source: Source,
    },
    ValueNotTaken {
        name: String,
        value: String,
        source: Source,
        expected: String,
    },
    EnvironmentValueNotText {
        variable: String,
    },
    SettingsFileUnreadable(FilesystemError),
    SettingsFileNotToml {
        path: PathBuf,
        reason: String,
    },
    ScopeNotATable {
        scope: String,
        path: PathBuf,
    },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSetting { name, source } => {
                write!(formatter, "{name}, given in the {source}, is not a setting")
            }
            Self::ValueNotTaken {
                name,
                value,
                source,
                expected,
            } => write!(
                formatter,
                "{name} cannot take {value}, given in the {source}; it takes {expected}"
            ),
            Self::EnvironmentValueNotText { variable } => {
                write!(formatter, "the environment's {variable} is not UTF-8 text")
            }
            Self::SettingsFileUnreadable(error) => write!(formatter, "{error}"),
            Self::SettingsFileNotToml { path, reason } => {
                write!(
                    formatter,
                    "the settings file {} is not TOML: {reason}",
                    path.display()
                )
            }
            Self::ScopeNotATable { scope, path } => write!(
                formatter,
                "{scope} in the settings file {} is not a table of settings",
                path.display()
            ),
        }
    }
}

impl std::error::Error for SettingsError {}

impl EffectiveSettings {
    pub fn from_given(given: &GivenSettings) -> Result<Self, SettingsError> {
        let mut effective = Self::defaults();
        if let Some(path) = &given.settings_file {
            effective.apply_settings_file(path)?;
        }
        effective.apply_environment(&given.environment)?;
        for (name, value) in &given.command_line {
            effective.apply(name, value, Source::CommandLine)?;
        }
        Ok(effective)
    }

    #[must_use]
    pub fn defaults() -> Self {
        Self {
            settings: settings_table()
                .into_iter()
                .map(|setting| EffectiveSetting {
                    setting,
                    value: setting.kind.default_value(),
                    source: Source::Default,
                })
                .collect(),
        }
    }

    fn apply_settings_file(&mut self, path: &Path) -> Result<(), SettingsError> {
        let contents = read_file(path).map_err(SettingsError::SettingsFileUnreadable)?;
        let not_toml = |reason: String| SettingsError::SettingsFileNotToml {
            path: path.to_path_buf(),
            reason,
        };
        let text = String::from_utf8(contents).map_err(|error| not_toml(error.to_string()))?;
        let file: Table = text
            .parse()
            .map_err(|error: toml::de::Error| not_toml(error.to_string()))?;
        let source = Source::SettingsFile(path.to_path_buf());
        for (scope, settings) in &file {
            let TomlValue::Table(settings) = settings else {
                return Err(SettingsError::ScopeNotATable {
                    scope: scope.clone(),
                    path: path.to_path_buf(),
                });
            };
            for (setting, value) in settings {
                let name = format!("{scope}.{setting}");
                let text = match value {
                    TomlValue::String(text) => text.clone(),
                    TomlValue::Integer(number) => number.to_string(),
                    TomlValue::Boolean(on) => on.to_string(),
                    other => format!("a TOML {}", other.type_str()),
                };
                self.apply(&name, &text, source.clone())?;
            }
        }
        Ok(())
    }

    fn apply_environment(
        &mut self,
        environment: &[(OsString, OsString)],
    ) -> Result<(), SettingsError> {
        for (variable, value) in environment {
            let Some(variable) = variable.to_str() else {
                continue;
            };
            let Some(scoped) = variable.strip_prefix(ENVIRONMENT_PREFIX) else {
                continue;
            };
            if !scoped.contains(SCOPE_SEPARATOR) {
                continue;
            }
            let source = Source::Environment(variable.to_owned());
            let value = value
                .to_str()
                .ok_or_else(|| SettingsError::EnvironmentValueNotText {
                    variable: variable.to_owned(),
                })?;
            let entry = self
                .settings
                .iter_mut()
                .find(|entry| entry.setting.environment_variable() == variable)
                .ok_or_else(|| SettingsError::UnknownSetting {
                    name: variable.to_owned(),
                    source: source.clone(),
                })?;
            set(entry, value, source)?;
        }
        Ok(())
    }

    fn apply(&mut self, name: &str, value: &str, source: Source) -> Result<(), SettingsError> {
        let entry = self
            .settings
            .iter_mut()
            .find(|entry| entry.setting.name() == name)
            .ok_or_else(|| SettingsError::UnknownSetting {
                name: name.to_owned(),
                source: source.clone(),
            })?;
        set(entry, value, source)
    }

    #[must_use]
    pub fn scan_settings(&self) -> ScanSettings<'static> {
        let mut scan = ScanSettings {
            unwanted_categories: UnwantedCategories::Every,
            facts: Facts::NotGathered,
            ..ScanSettings::default()
        };
        for entry in &self.settings {
            apply_to_scan(entry.setting.id, entry.value, &mut scan);
        }
        scan
    }
}

fn set(entry: &mut EffectiveSetting, value: &str, source: Source) -> Result<(), SettingsError> {
    let parsed = entry
        .setting
        .kind
        .parse(value)
        .map_err(|ValueNotTaken { expected }| SettingsError::ValueNotTaken {
            name: entry.setting.name(),
            value: value.to_owned(),
            source: source.clone(),
            expected,
        })?;
    entry.value = parsed;
    entry.source = source;
    Ok(())
}

fn apply_to_scan(id: SettingId, value: Value, scan: &mut ScanSettings<'static>) {
    let limit = match value {
        Value::Amount(amount) => amount.limit(),
        Value::Switch(_) => None,
    };
    let on = value == Value::Switch(true);
    let limits: &mut Limits = &mut scan.limits;
    match id {
        SettingId::FileSize => limits.largest_file = limit,
        SettingId::ScanSize => limits.largest_scan = limit,
        SettingId::Files => limits.most_files = limit,
        SettingId::Depth => {
            limits.deepest_level = limit
                .and_then(|level| u32::try_from(level).ok())
                .unwrap_or(u32::MAX);
        }
        SettingId::ScanTime => limits.longest_scan = limit.map(ScanTime::from_milliseconds),
        SettingId::DecodedScriptSize => limits.most_decoded_script_bytes = limit,
        SettingId::RegularExpressionObjectSize => {
            scan.largest_object_for_regular_expressions = limit;
        }
        SettingId::NormalisedPageSize => limits.largest_page_normalised = limit,
        SettingId::PageWithoutTagsSize => limits.largest_page_without_tags = limit,
        SettingId::NormalisedTextSize => limits.largest_text_normalised = limit,
        SettingId::ModuleOutputs => {
            limits.most_uncounted_module_outputs = limit.unwrap_or(u64::MAX);
        }
        SettingId::ReadsPerScannedByte => {
            limits.reads_of_each_counted_byte = limit.unwrap_or(u64::MAX);
        }
        SettingId::ProducedBytes => limits.most_produced_bytes_held = limit,
        SettingId::EveryMatch => {
            scan.matching = if on {
                Matching::EveryMatch
            } else {
                Matching::FirstMatch
            };
        }
        SettingId::PotentiallyUnwanted => scan.potentially_unwanted = on,
        SettingId::HeuristicPrecedence => scan.heuristic_precedence = on,
        SettingId::RawOnly => {
            scan.object_steps = if on {
                ObjectSteps::RawOnly
            } else {
                ObjectSteps::Every
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setting_values::Amount;

    #[test]
    fn the_default_settings_are_the_scan_core_s_defaults() {
        let defaults = ScanSettings {
            largest_object_for_regular_expressions: Some(
                debar_scan::DEFAULT_LARGEST_OBJECT_FOR_REGULAR_EXPRESSIONS,
            ),
            ..ScanSettings::default()
        };
        assert_eq!(EffectiveSettings::defaults().scan_settings(), defaults);
    }

    #[test]
    fn every_setting_changes_the_scan_it_bounds() {
        let defaults = EffectiveSettings::defaults();
        for index in 0..defaults.settings.len() {
            let mut changed = defaults.clone();
            let entry = changed.settings.get_mut(index).unwrap();
            let name = entry.setting.name();
            entry.value = match entry.value {
                Value::Switch(on) => Value::Switch(!on),
                Value::Amount(Amount::Bounded(amount)) => {
                    Value::Amount(Amount::Bounded(amount.checked_sub(1).unwrap()))
                }
                Value::Amount(Amount::Unbounded) => Value::Amount(Amount::Bounded(1)),
            };
            assert_ne!(changed.scan_settings(), defaults.scan_settings(), "{name}");
        }
    }
}
