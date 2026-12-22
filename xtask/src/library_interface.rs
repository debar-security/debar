use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::Value;

const THE_STANDARD_LIBRARY: [&str; 3] = ["std", "core", "alloc"];
const HIDDEN: &str = "#[doc(hidden)]";

pub struct HiddenForTheCratesOwnTests {
    pub path: &'static str,
    pub why: &'static str,
}

pub const HIDDEN_FOR_THE_CRATES_OWN_TESTS: [HiddenForTheCratesOwnTests; 3] = [
    HiddenForTheCratesOwnTests {
        path: "debar::for_the_crates_own_tests",
        why: "the crate's married tests feed scan reports from hand-built images, and comparison reports, into the record writers; and the image-swap acceptance tests and swap-cost hold the older image through a stream scan that takes its image before reading; no program outside crates/interfaces/tests, acceptance/tests and acceptance/src/bin/swap-cost.rs uses it",
    },
    HiddenForTheCratesOwnTests {
        path: "debar::effective_settings::EffectiveSettings::scan_settings",
        why: "the crate's own tests scan hand-built images with the scan core under the settings a process takes",
    },
    HiddenForTheCratesOwnTests {
        path: "debar::effective_settings::CommandSettings",
        why: "the crate's own tests read the settings a command takes, image mapping rules included, as a process resolves them",
    },
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ForeignItem {
    pub foreign: String,
    pub reached_through: String,
    pub hidden_under: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum InterfaceFinding {
    ForeignItemInTheInterface {
        foreign: String,
        reached_through: String,
    },
    ForeignItemUnderAnUnlistedHiddenItem {
        foreign: String,
        hidden_under: String,
    },
    ListedHiddenItemNamesNothingForeign {
        path: &'static str,
    },
}

impl fmt::Display for InterfaceFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignItemInTheInterface {
                foreign,
                reached_through,
            } => write!(
                formatter,
                "debar's public interface names {foreign}, reached through {reached_through}; cargo-semver-checks sees only items defined in debar, so a change to it would pass unchecked: give debar a type of its own for it"
            ),
            Self::ForeignItemUnderAnUnlistedHiddenItem {
                foreign,
                hidden_under,
            } => write!(
                formatter,
                "the hidden item {hidden_under} names {foreign}; a hidden item may name another crate's item only when HIDDEN_FOR_THE_CRATES_OWN_TESTS in xtask/src/library_interface.rs lists it with why"
            ),
            Self::ListedHiddenItemNamesNothingForeign { path } => write!(
                formatter,
                "{path} is listed in HIDDEN_FOR_THE_CRATES_OWN_TESTS but names no other crate's item; remove it from the list"
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct UnreadableDocumentation(pub String);

impl fmt::Display for UnreadableDocumentation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "debar's rustdoc JSON cannot be read: {}", self.0)
    }
}

pub fn foreign_items(documentation: &Value) -> Result<Vec<ForeignItem>, UnreadableDocumentation> {
    let mut reading = Reading::of(documentation)?;
    let root = documentation
        .get("root")
        .and_then(Value::as_u64)
        .ok_or_else(|| UnreadableDocumentation("it names no root item".to_owned()))?;
    reading.visit(root, "", None, Reach::ThroughAPublicReExport);
    Ok(reading.found.into_iter().collect())
}

#[must_use]
pub fn interface_findings(
    found: &[ForeignItem],
    listed: &[HiddenForTheCratesOwnTests],
) -> Vec<InterfaceFinding> {
    let mut findings = Vec::new();
    let mut named_by_a_listed_item = BTreeSet::new();
    for item in found {
        match &item.hidden_under {
            None => findings.push(InterfaceFinding::ForeignItemInTheInterface {
                foreign: item.foreign.clone(),
                reached_through: item.reached_through.clone(),
            }),
            Some(hidden) => match listed.iter().find(|entry| entry.path == hidden) {
                Some(entry) => {
                    named_by_a_listed_item.insert(entry.path);
                }
                None => findings.push(InterfaceFinding::ForeignItemUnderAnUnlistedHiddenItem {
                    foreign: item.foreign.clone(),
                    hidden_under: hidden.clone(),
                }),
            },
        }
    }
    for entry in listed {
        if !named_by_a_listed_item.contains(entry.path) {
            findings
                .push(InterfaceFinding::ListedHiddenItemNamesNothingForeign { path: entry.path });
        }
    }
    findings.dedup();
    findings
}

struct Reading<'documentation> {
    index: &'documentation serde_json::Map<String, Value>,
    paths: &'documentation serde_json::Map<String, Value>,
    crate_names: BTreeMap<u64, &'documentation str>,
    visited: BTreeSet<(u64, Option<String>)>,
    found: BTreeSet<ForeignItem>,
}

impl<'documentation> Reading<'documentation> {
    fn of(documentation: &'documentation Value) -> Result<Self, UnreadableDocumentation> {
        let table = |name: &str| {
            documentation
                .get(name)
                .and_then(Value::as_object)
                .ok_or_else(|| UnreadableDocumentation(format!("it has no {name} table")))
        };
        let crate_names = table("external_crates")?
            .iter()
            .filter_map(|(id, external)| Some((id.parse().ok()?, external.get("name")?.as_str()?)))
            .collect();
        Ok(Self {
            index: table("index")?,
            paths: table("paths")?,
            crate_names,
            visited: BTreeSet::new(),
            found: BTreeSet::new(),
        })
    }

    fn visit(&mut self, id: u64, trail: &str, hidden_under: Option<&str>, reach: Reach) {
        let Some(item) = self
            .index
            .get(&id.to_string())
            .filter(|item| is_local(item))
        else {
            self.foreign(id, trail, hidden_under);
            return;
        };
        if reach == Reach::AsAPartOfItsParent && !is_public(item) {
            return;
        }
        if !self.visited.insert((id, hidden_under.map(str::to_owned))) {
            return;
        }
        let trail = match (
            self.canonical_path(id),
            item.get("name").and_then(Value::as_str),
        ) {
            (Some(canonical), _) => canonical,
            (None, Some(name)) => format!("{trail}::{name}"),
            (None, None) => trail.to_owned(),
        };
        let hidden_under = if is_hidden(item) {
            Some(if item.get("name").and_then(Value::as_str).is_some() {
                trail.clone()
            } else {
                format!("{trail}::<impl>")
            })
        } else {
            hidden_under.map(str::to_owned)
        };
        let Some((kind, inner)) = item
            .get("inner")
            .and_then(Value::as_object)
            .and_then(|inner| inner.iter().next())
        else {
            return;
        };
        for (next, reach) in reached_from(kind, inner) {
            self.visit(next, &trail, hidden_under.as_deref(), reach);
        }
    }

    fn canonical_path(&self, id: u64) -> Option<String> {
        let summary = self.paths.get(&id.to_string())?;
        if summary.get("crate_id").and_then(Value::as_u64) != Some(0) {
            return None;
        }
        Some(joined_path(summary))
    }

    fn foreign(&mut self, id: u64, trail: &str, hidden_under: Option<&str>) {
        let Some(summary) = self.paths.get(&id.to_string()) else {
            return;
        };
        let crate_name = summary
            .get("crate_id")
            .and_then(Value::as_u64)
            .and_then(|crate_id| self.crate_names.get(&crate_id));
        if crate_name.is_none_or(|name| THE_STANDARD_LIBRARY.contains(name)) {
            return;
        }
        self.found.insert(ForeignItem {
            foreign: joined_path(summary),
            reached_through: trail.to_owned(),
            hidden_under: hidden_under.map(str::to_owned),
        });
    }
}

fn joined_path(summary: &Value) -> String {
    summary
        .get("path")
        .and_then(Value::as_array)
        .map_or_else(String::new, |segments| {
            segments
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("::")
        })
}

fn is_local(item: &Value) -> bool {
    item.get("crate_id").and_then(Value::as_u64) == Some(0)
}

fn is_public(item: &Value) -> bool {
    matches!(
        item.get("visibility").and_then(Value::as_str),
        Some("public" | "default")
    )
}

fn is_hidden(item: &Value) -> bool {
    item.get("attrs")
        .and_then(Value::as_array)
        .is_some_and(|attributes| {
            attributes.iter().any(|attribute| {
                attribute.get("other").and_then(Value::as_str) == Some(HIDDEN)
                    || attribute.as_str() == Some(HIDDEN)
            })
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    AsAPartOfItsParent,
    ThroughAPublicReExport,
}

const CHILD_LISTS: [&str; 5] = ["items", "impls", "implementations", "variants", "fields"];

fn reached_from(kind: &str, inner: &Value) -> Vec<(u64, Reach)> {
    if kind == "use" {
        return inner
            .get("id")
            .and_then(Value::as_u64)
            .map(|target| (target, Reach::ThroughAPublicReExport))
            .into_iter()
            .collect();
    }
    let mut reached = Vec::new();
    if kind == "impl" {
        let made_by_the_compiler = inner.get("is_synthetic").and_then(Value::as_bool) == Some(true)
            || inner
                .get("blanket_impl")
                .is_some_and(|blanket| !blanket.is_null());
        if !made_by_the_compiler {
            children(inner, &mut reached);
            for part in ["for", "trait", "generics"] {
                if let Some(part) = inner.get(part) {
                    named_types(part, &mut reached);
                }
            }
        }
    } else {
        children(inner, &mut reached);
        if let Some(fields) = inner.as_object() {
            for (name, value) in fields {
                if !CHILD_LISTS.contains(&name.as_str()) && name != "kind" {
                    named_types(value, &mut reached);
                }
            }
        }
    }
    reached
        .into_iter()
        .map(|next| (next, Reach::AsAPartOfItsParent))
        .collect()
}

fn children(inner: &Value, reached: &mut Vec<u64>) {
    for list in CHILD_LISTS {
        child_ids(inner.get(list), reached);
    }
    if let Some(shape) = inner.get("kind") {
        match shape {
            Value::Object(shapes) => {
                for shape in shapes.values() {
                    match shape {
                        Value::Object(_) => child_ids(shape.get("fields"), reached),
                        Value::Array(_) => child_ids(Some(shape), reached),
                        _ => {}
                    }
                }
            }
            Value::String(_)
            | Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::Array(_) => {}
        }
    }
}

fn child_ids(list: Option<&Value>, reached: &mut Vec<u64>) {
    if let Some(list) = list.and_then(Value::as_array) {
        reached.extend(list.iter().filter_map(Value::as_u64));
    }
}

fn named_types(value: &Value, reached: &mut Vec<u64>) {
    match value {
        Value::Object(fields) => {
            if let Some(id) = fields.get("id").and_then(Value::as_u64) {
                reached.push(id);
            }
            for nested in fields.values() {
                named_types(nested, reached);
            }
        }
        Value::Array(values) => {
            for nested in values {
                named_types(nested, reached);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}
