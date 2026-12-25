use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprAssign, ExprCall, ExprIf, ExprMatch, ExprMethodCall, File,
    Ident, ImplItem, ImplItemConst, ImplItemFn, Item, ItemConst, ItemFn, ItemMod, ItemStatic,
    ItemUse, Lit, Macro, Meta, Pat, Path as SyntaxPath, Stmt, TraitItem, TraitItemConst,
    TraitItemFn, UnOp, Visibility,
};
use toml::{Table, Value};

use crate::bound_ledger::{Basis, RecordedBound, UNSETTLED_HELD_BY, UnsettledBound};
use crate::requirements::TextFile;
use crate::setting_defaults::{
    ItemPath, Reexport, SETTING_DEFAULT_PREFIX, SETTINGS_TABLE, setting_default_paths, written_uses,
};
use crate::test_only_code::{
    attributes_of_impl_item, attributes_of_item, attributes_of_trait_item, is_only_for_tests,
};

pub const CHECKED_CRATES: [(&str, &str); 2] = [
    ("crates/formats/src/", "debar_formats"),
    ("crates/scan/src/", "debar_scan"),
];
pub const BOUND_PREFIXES: [&str; 7] = [
    "MOST_",
    "LARGEST_",
    "LONGEST_",
    "DEEPEST_",
    "FARTHEST_",
    "MAX_",
    "MAXIMUM_",
];
pub const BOUND_SUFFIXES: [&str; 1] = ["_WITHIN"];
pub const STUDY_NOTES_ROOT: &str = "knowledge";
const ADMISSIONS: [&str; 7] = [
    "admit",
    "admit_a_part",
    "admit_a_view",
    "admit_a_declared_size",
    "admission",
    "admission_a_level_below",
    "admits_a_level_below",
];
const KEPT_ADAPTER: &str = "ok";
const REFUSAL_ADAPTER: &str = "err";
pub const REPORTING_ONLY_HELPERS: [(&str, &str); 1] =
    [("crates/formats/src/context.rs", "charge_noting_any_refusal")];
const DROP_PATHS: [&[&str]; 4] = [
    &["drop"],
    &["mem", "drop"],
    &["std", "mem", "drop"],
    &["core", "mem", "drop"],
];
const BOUNDS_FILE_NAME: &str = "bounds.toml";
const CRATE_ROOT_FILES: [&str; 3] = ["lib.rs", "main.rs", "mod.rs"];

fn has_extension(path: &str, wanted: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == wanted)
}

#[must_use]
pub fn is_checked_source(path: &str) -> bool {
    has_extension(path, "rs") && module_of(path).is_some()
}

#[must_use]
pub fn module_of(path: &str) -> Option<ItemPath> {
    let (root, crate_name) = CHECKED_CRATES
        .iter()
        .find(|(root, _)| path.starts_with(root))?;
    let within = path.strip_prefix(root)?.strip_suffix(".rs")?;
    let mut module: ItemPath = vec![(*crate_name).to_owned()];
    module.extend(within.split('/').map(str::to_owned));
    let is_a_root =
        within == "lib" || within == "main" || module.last().is_some_and(|last| last == "mod");
    if is_a_root {
        module.pop();
    }
    Some(module)
}

#[must_use]
pub fn is_a_bounds_file(path: &str) -> bool {
    CHECKED_CRATES
        .iter()
        .any(|(root, _)| path.starts_with(root))
        && Path::new(path)
            .file_name()
            .is_some_and(|name| name == BOUNDS_FILE_NAME)
}

fn bounds_file_of(path: &str) -> Option<String> {
    let (root, _) = CHECKED_CRATES
        .iter()
        .find(|(root, _)| path.starts_with(root))?;
    let module = path
        .strip_prefix(root)?
        .strip_suffix(".rs")?
        .split('/')
        .next()?;
    Some(format!("{root}{module}/{BOUNDS_FILE_NAME}"))
}

#[must_use]
pub fn recorded_bounds(files: &[TextFile]) -> (Vec<RecordedBound>, Vec<BoundFinding>) {
    let mut ledger = Vec::new();
    let mut findings = Vec::new();
    for file in files {
        match bounds_recorded_in(&file.text) {
            Ok(bounds) => {
                findings.extend(
                    bounds
                        .iter()
                        .filter(|bound| bounds_file_of(&bound.path).as_ref() != Some(&file.path))
                        .map(|bound| BoundFinding::RecordedElsewhere {
                            path: bound.path.clone(),
                            name: bound.name.clone(),
                            file: file.path.clone(),
                        }),
                );
                ledger.extend(bounds);
            }
            Err(reason) => findings.push(BoundFinding::NotALedger {
                path: file.path.clone(),
                reason,
            }),
        }
    }
    (ledger, findings)
}

fn bounds_recorded_in(text: &str) -> Result<Vec<RecordedBound>, String> {
    let table: Table = text
        .parse()
        .map_err(|error: toml::de::Error| error.message().to_owned())?;
    let entries = match table.get("bound") {
        Some(Value::Array(entries)) if table.len() == 1 && !entries.is_empty() => entries,
        _ => return Err("it holds something other than one or more `[[bound]]`".to_owned()),
    };
    entries.iter().map(bound_recorded_as).collect()
}

fn bound_recorded_as(entry: &Value) -> Result<RecordedBound, String> {
    let text_of = |key: &str| entry.get(key).and_then(Value::as_str).map(str::to_owned);
    let grounds: Vec<Basis> = [
        text_of("format").map(|fact| Basis::Format { fact }),
        text_of("observed").map(|note| Basis::Observed { note }),
        text_of("security").map(|risk| Basis::Security { risk }),
    ]
    .into_iter()
    .flatten()
    .collect();
    let fields = entry.as_table().map_or(0, Table::len);
    match (
        text_of("path"),
        text_of("name"),
        <[Basis; 1]>::try_from(grounds),
    ) {
        (Some(path), Some(name), Ok([basis])) if fields == 3 => {
            Ok(RecordedBound { path, name, basis })
        }
        (path, name, _) => Err(format!(
            "the entry of {} in {} is not one",
            name.unwrap_or_else(|| "no name".to_owned()),
            path.unwrap_or_else(|| "no path".to_owned())
        )),
    }
}

#[must_use]
pub fn is_a_bound_name(name: &str) -> bool {
    let named = name.strip_prefix(SETTING_DEFAULT_PREFIX).unwrap_or(name);
    BOUND_PREFIXES
        .iter()
        .any(|prefix| named.starts_with(prefix))
        || BOUND_SUFFIXES.iter().any(|suffix| named.ends_with(suffix))
}

#[must_use]
pub fn is_a_study_note(note: &str) -> bool {
    let parts: Vec<&str> = note.split('/').collect();
    matches!(parts.as_slice(), [root, _, ..] if *root == STUDY_NOTES_ROOT)
        && parts
            .iter()
            .all(|part| !part.is_empty() && *part != "." && *part != "..")
        && has_extension(note, "md")
}

#[derive(Debug, PartialEq, Eq)]
pub enum BoundFinding {
    Unrecorded {
        path: String,
        name: String,
    },
    UnregisteredDefault {
        path: String,
        name: String,
    },
    Recorded {
        path: String,
        name: String,
    },
    Stale {
        path: String,
        name: String,
    },
    NoReason {
        path: String,
        name: String,
    },
    NotACitation {
        path: String,
        name: String,
    },
    Settled {
        path: String,
        name: String,
    },
    DiscardedAdmission {
        path: String,
        line: usize,
    },
    EmptyRefusalArm {
        path: String,
        line: usize,
    },
    StaleReportingOnlyHelper {
        path: String,
        function: String,
    },
    NotParsed {
        path: String,
        reason: String,
    },
    NotALedger {
        path: String,
        reason: String,
    },
    RecordedElsewhere {
        path: String,
        name: String,
        file: String,
    },
}

fn reporting_only_helpers_named() -> String {
    REPORTING_ONLY_HELPERS
        .iter()
        .map(|(path, function)| format!("{function} in {path}"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl fmt::Display for BoundFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecorded { path, name } => write!(
                formatter,
                "{path}: {name} is a bound Debar sets on its own work and has no recorded basis (Constitution §20). Make it a setting: a `{SETTING_DEFAULT_PREFIX}` constant that a setting in {SETTINGS_TABLE} has as its default, with a scoped name, a description and a requirement. Or, only where one of these is true, add an entry for it to {}, a `[[bound]]` of its `path`, its `name` and one of: `format`, the fact, when the file format's own specification fixes the value, so it is not a bound Debar chose; `observed` when it reproduces what a signature observes (Constitution §2), the path of the study note that shows it, relative to the format's study folder, such as knowledge/scan-limits.md; or `security`, the risk, when making it a setting would itself add one, with its requirement in specs/. UNSETTLED in xtask/src/bound_ledger.rs holds only the bounds that predate this check, held by #{UNSETTLED_HELD_BY}, and takes no new one",
                bounds_file_of(path).unwrap_or_default()
            ),
            Self::UnregisteredDefault { path, name } => write!(
                formatter,
                "{path}: {name} is named as a setting's default, but no setting in {SETTINGS_TABLE} has it as its default; register the setting there with its scoped name, description and requirement, or name it as the bound it is and record its basis (Constitution §20)"
            ),
            Self::Recorded { path, name } => write!(
                formatter,
                "the bound ledger records {name} in {path} more than once"
            ),
            Self::Stale { path, name } => write!(
                formatter,
                "the bound ledger records {name} in {path}, which holds no such bound; remove the entry"
            ),
            Self::NoReason { path, name } => write!(
                formatter,
                "the bound ledger records {name} in {path} with an empty reason"
            ),
            Self::NotACitation { path, name } => write!(
                formatter,
                "the bound ledger cites no study note for {name} in {path}; a note is a path under {STUDY_NOTES_ROOT}/ in the format's study folder, ending in .md, with no `.` or `..` in it"
            ),
            Self::Settled { path, name } => write!(
                formatter,
                "the bound ledger records {name} in {path} with a basis, and UNSETTLED in xtask/src/bound_ledger.rs still lists it; remove it from UNSETTLED, which only shrinks"
            ),
            Self::DiscardedAdmission { path, line } => write!(
                formatter,
                "{path}:{line} drops what the context's admission returned; a refusal is handled, or returned to the caller (Constitution §15)"
            ),
            Self::EmptyRefusalArm { path, line } => write!(
                formatter,
                "{path}:{line} carries on when the context's admission refuses, with an empty arm for the refusal (Constitution §15). Stop on the refusal: return it, or end the object. Only where the context has already recorded the refusal and nothing here may stop, call a reporting-only helper; the check accepts an empty refusal arm only in {}",
                reporting_only_helpers_named()
            ),
            Self::StaleReportingOnlyHelper { path, function } => write!(
                formatter,
                "xtask/src/bounds.rs lists {function} in {path} as a reporting-only helper, but it holds no empty arm over a refusal; remove the entry"
            ),
            Self::NotParsed { path, reason } => {
                write!(formatter, "{path} is not Rust that can be read: {reason}")
            }
            Self::NotALedger { path, reason } => write!(
                formatter,
                "{path} is no list of recorded bounds: {reason}; each `[[bound]]` has a `path`, a `name` and one of `format`, `observed` or `security`, all text, and nothing else"
            ),
            Self::RecordedElsewhere { path, name, file } => write!(
                formatter,
                "{file} records {name} in {path}, whose bounds are recorded in {}",
                bounds_file_of(path).unwrap_or_else(|| "no file, as it is not checked".to_owned())
            ),
        }
    }
}

#[must_use]
pub fn bound_findings(
    sources: &[TextFile],
    settings_table: &TextFile,
    ledger: &[RecordedBound],
    unsettled: &[UnsettledBound],
) -> Vec<BoundFinding> {
    let mut findings = Vec::new();
    let mut readings = Vec::new();
    for source in sources
        .iter()
        .filter(|source| is_checked_source(&source.path))
    {
        match syn::parse_file(&source.text) {
            Ok(file) => {
                let mut reading = Reading::default();
                reading.visit_file(&file);
                readings.push((source.path.as_str(), reading));
            }
            Err(error) => findings.push(BoundFinding::NotParsed {
                path: source.path.clone(),
                reason: error.to_string(),
            }),
        }
    }
    let test_modules = test_module_paths(&readings);
    let readings: Vec<(&str, ItemPath, Reading)> = readings
        .into_iter()
        .filter(|(path, _)| !test_modules.contains(path))
        .filter_map(|(path, reading)| Some((path, module_of(path)?, reading)))
        .collect();
    let crates: Vec<&str> = CHECKED_CRATES.iter().map(|(_, name)| *name).collect();
    let reexports: Vec<Reexport> = readings
        .iter()
        .flat_map(|(_, module, reading)| {
            reading
                .reexports
                .iter()
                .map(|(inline, written, exported_as)| Reexport {
                    module: module.iter().chain(inline).cloned().collect(),
                    written: written.clone(),
                    exported_as: exported_as.clone(),
                })
        })
        .collect();
    let setting_defaults = match syn::parse_file(&settings_table.text) {
        Ok(table) => setting_default_paths(&table, &reexports, &crates),
        Err(error) => {
            findings.push(BoundFinding::NotParsed {
                path: settings_table.path.clone(),
                reason: error.to_string(),
            });
            BTreeSet::new()
        }
    };
    let mut present: BTreeSet<(String, String)> = BTreeSet::new();
    let paths_read: BTreeSet<&str> = readings.iter().map(|(path, _, _)| *path).collect();
    let mut helpers_used: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (path, module, reading) in readings {
        for (inline, name) in reading.bounds {
            let defined_at: ItemPath = module
                .iter()
                .chain(&inline)
                .chain([&name])
                .cloned()
                .collect();
            let is_a_setting_default =
                name.starts_with(SETTING_DEFAULT_PREFIX) && setting_defaults.contains(&defined_at);
            if !is_a_setting_default {
                present.insert((path.to_owned(), name));
            }
        }
        for line in reading.discarded_admissions {
            findings.push(BoundFinding::DiscardedAdmission {
                path: path.to_owned(),
                line,
            });
        }
        for refusal in reading.empty_refusals {
            let reporting_only = REPORTING_ONLY_HELPERS
                .iter()
                .find(|(helper_path, function)| {
                    *helper_path == path && refusal.function.as_deref() == Some(*function)
                });
            match reporting_only {
                Some(helper) => {
                    helpers_used.insert(*helper);
                }
                None => findings.push(BoundFinding::EmptyRefusalArm {
                    path: path.to_owned(),
                    line: refusal.line,
                }),
            }
        }
    }
    for (path, function) in REPORTING_ONLY_HELPERS {
        if paths_read.contains(path) && !helpers_used.contains(&(path, function)) {
            findings.push(BoundFinding::StaleReportingOnlyHelper {
                path: path.to_owned(),
                function: function.to_owned(),
            });
        }
    }
    findings.extend(ledger_findings(&present, ledger, unsettled));
    findings
}

struct TestModules {
    files: BTreeSet<String>,
    directories: Vec<String>,
}

impl TestModules {
    fn contains(&self, path: &str) -> bool {
        self.files.contains(path)
            || self
                .directories
                .iter()
                .any(|directory| path.starts_with(directory.as_str()))
    }
}

fn test_module_paths(readings: &[(&str, Reading)]) -> TestModules {
    let mut modules = TestModules {
        files: BTreeSet::new(),
        directories: Vec::new(),
    };
    for (path, reading) in readings {
        let file = Path::new(path);
        let directory = file.parent().map_or_else(String::new, |parent| {
            format!("{}/", parent.to_string_lossy())
        });
        let module_directory = directory_owned_by(path);
        if reading.whole_file_for_tests {
            modules.files.insert((*path).to_owned());
            modules.directories.push(module_directory.clone());
        }
        for child in &reading.test_only_children {
            let mut nesting = child.inline_modules.join("/");
            if !nesting.is_empty() {
                nesting.push('/');
            }
            if let Some(declared) = &child.path_attribute {
                let base = if child.inline_modules.is_empty() {
                    directory.clone()
                } else {
                    format!("{module_directory}{nesting}")
                };
                let declared_file = format!("{base}{declared}");
                modules.directories.push(directory_owned_by(&declared_file));
                modules.files.insert(declared_file);
            } else {
                let child_directory = format!("{module_directory}{nesting}{}", child.name);
                modules.files.insert(format!("{child_directory}.rs"));
                modules.directories.push(format!("{child_directory}/"));
            }
        }
    }
    modules
}

fn directory_owned_by(file: &str) -> String {
    let path = Path::new(file);
    let parent = path.parent().map_or_else(String::new, |parent| {
        let parent = parent.to_string_lossy();
        if parent.is_empty() {
            String::new()
        } else {
            format!("{parent}/")
        }
    });
    let owns_its_directory = path
        .file_name()
        .is_some_and(|name| CRATE_ROOT_FILES.iter().any(|root| name == *root));
    if owns_its_directory {
        parent
    } else {
        path.file_stem().map_or(parent.clone(), |stem| {
            format!("{parent}{}/", stem.to_string_lossy())
        })
    }
}

fn ledger_findings(
    present: &BTreeSet<(String, String)>,
    ledger: &[RecordedBound],
    unsettled: &[UnsettledBound],
) -> Vec<BoundFinding> {
    let mut findings = Vec::new();
    let mut recorded: BTreeSet<(String, String)> = BTreeSet::new();
    for entry in ledger {
        let key = (entry.path.clone(), entry.name.clone());
        let (path, name) = key.clone();
        if !recorded.insert(key.clone()) {
            findings.push(BoundFinding::Recorded { path, name });
        } else if !present.contains(&key) {
            findings.push(BoundFinding::Stale { path, name });
        } else if let Some(finding) = flaw_in(entry) {
            findings.push(finding);
        }
    }
    let mut held: BTreeSet<(String, String)> = BTreeSet::new();
    for bound in unsettled {
        let key = (bound.path.to_owned(), bound.name.to_owned());
        let (path, name) = key.clone();
        if recorded.contains(&key) {
            findings.push(BoundFinding::Settled { path, name });
        } else if !held.insert(key.clone()) {
            findings.push(BoundFinding::Recorded { path, name });
        } else if !present.contains(&key) {
            findings.push(BoundFinding::Stale { path, name });
        }
    }
    for (path, name) in present.difference(&recorded) {
        if held.contains(&(path.clone(), name.clone())) {
            continue;
        }
        let (path, name) = (path.clone(), name.clone());
        findings.push(if name.starts_with(SETTING_DEFAULT_PREFIX) {
            BoundFinding::UnregisteredDefault { path, name }
        } else {
            BoundFinding::Unrecorded { path, name }
        });
    }
    findings
}

fn flaw_in(entry: &RecordedBound) -> Option<BoundFinding> {
    let path = entry.path.clone();
    let name = entry.name.clone();
    match &entry.basis {
        Basis::Format { fact: reason } | Basis::Security { risk: reason }
            if reason.trim().is_empty() =>
        {
            Some(BoundFinding::NoReason { path, name })
        }
        Basis::Observed { note } if !is_a_study_note(note) => {
            Some(BoundFinding::NotACitation { path, name })
        }
        Basis::Format { .. } | Basis::Security { .. } | Basis::Observed { .. } => None,
    }
}

struct TestOnlyChild {
    inline_modules: Vec<String>,
    name: String,
    path_attribute: Option<String>,
}

#[derive(Default)]
struct Reading {
    bounds: Vec<(ItemPath, String)>,
    reexports: Vec<(ItemPath, ItemPath, String)>,
    discarded_admissions: Vec<usize>,
    empty_refusals: Vec<EmptyRefusal>,
    functions: Vec<String>,
    test_only_children: Vec<TestOnlyChild>,
    inline_modules: Vec<String>,
    whole_file_for_tests: bool,
}

struct EmptyRefusal {
    line: usize,
    function: Option<String>,
}

impl Reading {
    fn note_empty_refusal_at(&mut self, line: usize) {
        self.empty_refusals.push(EmptyRefusal {
            line,
            function: self.functions.last().cloned(),
        });
    }

    fn within_function(&mut self, name: &Ident, read: impl FnOnce(&mut Self)) {
        self.functions.push(name.to_string());
        read(self);
        self.functions.pop();
    }

    fn note_name(&mut self, name: &Ident) {
        let name = name.to_string();
        if is_a_bound_name(&name) {
            self.bounds.push((self.inline_modules.clone(), name));
        }
    }

    fn note_discard_of(&mut self, expression: &Expr) {
        if holds_an_admission(expression) {
            self.discarded_admissions
                .push(expression.span().start().line);
        }
    }
}

fn path_attribute(attributes: &[Attribute]) -> Option<String> {
    attributes
        .iter()
        .find_map(|attribute| match &attribute.meta {
            Meta::NameValue(pair) if pair.path.is_ident("path") => match &pair.value {
                Expr::Lit(literal) => match &literal.lit {
                    Lit::Str(text) => Some(text.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AdmissionAs {
    Result,
    OptionOfAdmitted,
    OptionOfRefusal,
}

impl AdmissionAs {
    const fn refusal_variant(self) -> &'static str {
        match self {
            Self::Result => "Err",
            Self::OptionOfAdmitted => "None",
            Self::OptionOfRefusal => "Some",
        }
    }

    fn refusing_branch_of(self, asked: &Ident) -> Option<Branch> {
        let (asked_refusal, asked_admitted) = match self {
            Self::Result => ("is_err", "is_ok"),
            Self::OptionOfAdmitted => ("is_none", "is_some"),
            Self::OptionOfRefusal => ("is_some", "is_none"),
        };
        if asked == asked_refusal {
            Some(Branch::Then)
        } else if asked == asked_admitted {
            Some(Branch::Else)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Branch {
    Then,
    Else,
}

impl Branch {
    const fn other(self) -> Self {
        match self {
            Self::Then => Self::Else,
            Self::Else => Self::Then,
        }
    }
}

fn admission_in(expression: &Expr) -> Option<AdmissionAs> {
    match expression {
        Expr::MethodCall(call) if ADMISSIONS.iter().any(|name| call.method == name) => {
            Some(AdmissionAs::Result)
        }
        Expr::MethodCall(call) if is_a_dropping_adapter(call) => admission_in(&call.receiver)
            .filter(|shape| *shape == AdmissionAs::Result)
            .map(|_| {
                if call.method == KEPT_ADAPTER {
                    AdmissionAs::OptionOfAdmitted
                } else {
                    AdmissionAs::OptionOfRefusal
                }
            }),
        Expr::Paren(inner) => admission_in(&inner.expr),
        Expr::Group(inner) => admission_in(&inner.expr),
        _ => None,
    }
}

fn holds_an_admission(expression: &Expr) -> bool {
    admission_in(expression).is_some()
}

fn is_a_dropping_adapter(call: &ExprMethodCall) -> bool {
    (call.method == KEPT_ADAPTER || call.method == REFUSAL_ADAPTER) && call.args.is_empty()
}

fn can_match(pattern: &Pat, variant: &str) -> bool {
    match pattern {
        Pat::Or(alternatives) => alternatives
            .cases
            .iter()
            .any(|alternative| can_match(alternative, variant)),
        Pat::Paren(inner) => can_match(&inner.pat, variant),
        Pat::Reference(inner) => can_match(&inner.pat, variant),
        Pat::Type(inner) => can_match(&inner.pat, variant),
        Pat::TupleStruct(named) => ends_with_variant(&named.path, variant),
        Pat::Struct(named) => ends_with_variant(&named.path, variant),
        Pat::Path(named) => ends_with_variant(&named.path, variant),
        Pat::Ident(binding) => binding.subpat.as_ref().map_or_else(
            || {
                let is_a_variant = binding.ident.to_string().starts_with(char::is_uppercase);
                !is_a_variant || binding.ident == variant
            },
            |(_, inner)| can_match(inner, variant),
        ),
        _ => true,
    }
}

fn ends_with_variant(path: &SyntaxPath, variant: &str) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident == variant)
}

fn is_an_empty_body(expression: &Expr) -> bool {
    match expression {
        Expr::Block(block) => is_an_empty_block(&block.block),
        Expr::Tuple(tuple) => tuple.elems.is_empty(),
        Expr::Paren(inner) => is_an_empty_body(&inner.expr),
        Expr::Group(inner) => is_an_empty_body(&inner.expr),
        _ => false,
    }
}

fn is_an_empty_block(block: &Block) -> bool {
    block.stmts.iter().all(
        |statement| matches!(statement, Stmt::Expr(expression, _) if is_an_empty_body(expression)),
    )
}

fn branch_taken_on_refusal(condition: &Expr) -> Option<Branch> {
    match condition {
        Expr::Paren(inner) => branch_taken_on_refusal(&inner.expr),
        Expr::Group(inner) => branch_taken_on_refusal(&inner.expr),
        Expr::Unary(negated) if matches!(negated.op, UnOp::Not(_)) => {
            branch_taken_on_refusal(&negated.expr).map(Branch::other)
        }
        Expr::Binary(joined) if matches!(joined.op, BinOp::Or(_) | BinOp::And(_)) => {
            branch_taken_on_refusal(&joined.left).or_else(|| branch_taken_on_refusal(&joined.right))
        }
        Expr::MethodCall(asked) if asked.args.is_empty() => {
            admission_in(&asked.receiver).and_then(|shape| shape.refusing_branch_of(&asked.method))
        }
        Expr::Let(matched) => admission_in(&matched.expr).map(|shape| {
            if can_match(&matched.pat, shape.refusal_variant()) {
                Branch::Then
            } else {
                Branch::Else
            }
        }),
        _ => None,
    }
}

fn is_drop(function: &Expr) -> bool {
    let Expr::Path(path) = function else {
        return false;
    };
    let segments: Vec<String> = path
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    DROP_PATHS
        .iter()
        .any(|spelling| spelling.iter().eq(segments.iter()))
}

fn binding_of(pattern: &Pat) -> Option<&Pat> {
    match pattern {
        Pat::Type(typed) => binding_of(&typed.pat),
        Pat::Wild(_) | Pat::Ident(_) => Some(pattern),
        _ => None,
    }
}

fn is_mentioned_in(name: &Ident, statements: &[Stmt]) -> bool {
    let mut mentions = Mentions { name, found: false };
    for statement in statements {
        mentions.visit_stmt(statement);
    }
    mentions.found
}

struct Mentions<'n> {
    name: &'n Ident,
    found: bool,
}

impl Visit<'_> for Mentions<'_> {
    fn visit_ident(&mut self, ident: &Ident) {
        self.found |= ident == self.name;
    }

    fn visit_macro(&mut self, called: &Macro) {
        self.found |= tokens_mention(&called.tokens, self.name);
        visit::visit_macro(self, called);
    }
}

fn tokens_mention(tokens: &TokenStream, name: &Ident) -> bool {
    tokens.clone().into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => ident == *name,
        TokenTree::Group(group) => tokens_mention(&group.stream(), name),
        TokenTree::Literal(literal) => literal.to_string().contains(&name.to_string()),
        TokenTree::Punct(_) => false,
    })
}

impl<'ast> Visit<'ast> for Reading {
    fn visit_file(&mut self, file: &'ast File) {
        if is_only_for_tests(&file.attrs) {
            self.whole_file_for_tests = true;
        } else {
            visit::visit_file(self, file);
        }
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if !is_only_for_tests(attributes_of_item(item)) {
            visit::visit_item(self, item);
        } else if let Item::Mod(module) = item {
            self.test_only_children.push(TestOnlyChild {
                inline_modules: self.inline_modules.clone(),
                name: module.ident.to_string(),
                path_attribute: path_attribute(&module.attrs),
            });
        }
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !is_only_for_tests(attributes_of_impl_item(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if !is_only_for_tests(attributes_of_trait_item(item)) {
            visit::visit_trait_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        self.within_function(&function.sig.ident, |reading| {
            visit::visit_item_fn(reading, function);
        });
    }

    fn visit_impl_item_fn(&mut self, function: &'ast ImplItemFn) {
        self.within_function(&function.sig.ident, |reading| {
            visit::visit_impl_item_fn(reading, function);
        });
    }

    fn visit_trait_item_fn(&mut self, function: &'ast TraitItemFn) {
        self.within_function(&function.sig.ident, |reading| {
            visit::visit_trait_item_fn(reading, function);
        });
    }

    fn visit_expr_match(&mut self, matched: &'ast ExprMatch) {
        if let Some(shape) = admission_in(&matched.expr) {
            for arm in &matched.arms {
                if is_an_empty_body(&arm.body) && can_match(&arm.pat, shape.refusal_variant()) {
                    self.note_empty_refusal_at(arm.span().start().line);
                }
            }
        }
        visit::visit_expr_match(self, matched);
    }

    fn visit_expr_if(&mut self, conditional: &'ast ExprIf) {
        match branch_taken_on_refusal(&conditional.cond) {
            Some(Branch::Then) if is_an_empty_block(&conditional.then_branch) => {
                self.note_empty_refusal_at(conditional.then_branch.span().start().line);
            }
            Some(Branch::Else) => {
                if let Some((_, otherwise)) = &conditional.else_branch
                    && is_an_empty_body(otherwise)
                {
                    self.note_empty_refusal_at(otherwise.span().start().line);
                }
            }
            Some(Branch::Then) | None => {}
        }
        visit::visit_expr_if(self, conditional);
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        if !matches!(item.vis, Visibility::Inherited) {
            for (written, exported_as) in written_uses(&item.tree) {
                self.reexports
                    .push((self.inline_modules.clone(), written, exported_as));
            }
        }
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        self.inline_modules.push(module.ident.to_string());
        visit::visit_item_mod(self, module);
        self.inline_modules.pop();
    }

    fn visit_item_const(&mut self, item: &'ast ItemConst) {
        self.note_name(&item.ident);
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast ItemStatic) {
        self.note_name(&item.ident);
        visit::visit_item_static(self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast ImplItemConst) {
        self.note_name(&item.ident);
        visit::visit_impl_item_const(self, item);
    }

    fn visit_trait_item_const(&mut self, item: &'ast TraitItemConst) {
        self.note_name(&item.ident);
        visit::visit_trait_item_const(self, item);
    }

    fn visit_block(&mut self, block: &'ast Block) {
        for (index, statement) in block.stmts.iter().enumerate() {
            let Stmt::Local(local) = statement else {
                continue;
            };
            let Some(initial) = &local.init else {
                continue;
            };
            let unused = match binding_of(&local.pat) {
                Some(Pat::Wild(_)) => true,
                Some(Pat::Ident(binding)) => {
                    binding.ident.to_string().starts_with('_')
                        && block
                            .stmts
                            .get(index.saturating_add(1)..)
                            .is_none_or(|later| !is_mentioned_in(&binding.ident, later))
                }
                _ => false,
            };
            if unused {
                self.note_discard_of(&initial.expr);
            }
        }
        visit::visit_block(self, block);
    }

    fn visit_expr_assign(&mut self, assignment: &'ast ExprAssign) {
        if matches!(*assignment.left, Expr::Infer(_)) {
            self.note_discard_of(&assignment.right);
        }
        visit::visit_expr_assign(self, assignment);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if is_drop(&call.func)
            && let Some(argument) = call.args.first()
        {
            self.note_discard_of(argument);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_stmt(&mut self, statement: &'ast Stmt) {
        let attributes: &[Attribute] = match statement {
            Stmt::Local(local) => &local.attrs,
            Stmt::Macro(called) => &called.attrs,
            Stmt::Item(_) | Stmt::Expr(..) => &[],
        };
        if is_only_for_tests(attributes) {
            return;
        }
        if let Stmt::Expr(expression, Some(_)) = statement {
            self.note_discard_of(expression);
        }
        visit::visit_stmt(self, statement);
    }
}
