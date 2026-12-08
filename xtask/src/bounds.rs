use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprAssign, ExprCall, ExprMethodCall, ExprStruct, FieldValue, File,
    Ident, ImplItem, ImplItemConst, Item, ItemConst, ItemMod, ItemStatic, Lit, Macro, Member, Meta,
    Pat, Stmt, Token, TraitItem, TraitItemConst,
};

use crate::bound_ledger::{Basis, RecordedBound, UNSETTLED_HELD_BY, UnsettledBound};
use crate::requirements::TextFile;

pub const SOURCE_ROOTS: [&str; 2] = ["crates/formats/src/", "crates/scan/src/"];
pub const BOUND_PREFIXES: [&str; 7] = [
    "MOST_",
    "LARGEST_",
    "LONGEST_",
    "DEEPEST_",
    "FARTHEST_",
    "MAX_",
    "MAXIMUM_",
];
pub const SETTING_DEFAULT_PREFIX: &str = "DEFAULT_";
pub const SETTINGS_TABLE: &str = "crates/interfaces/src/settings_table.rs";
const SETTING_TYPE: &str = "Setting";
const DEFAULT_FIELD: &str = "default";
pub const BOUND_SUFFIXES: [&str; 1] = ["_WITHIN"];
pub const STUDY_NOTES_ROOT: &str = "knowledge";
const ADMISSION: &str = "admit";
const DROPPING_ADAPTERS: [&str; 2] = ["ok", "err"];
const DROP_PATHS: [&[&str]; 4] = [
    &["drop"],
    &["mem", "drop"],
    &["std", "mem", "drop"],
    &["core", "mem", "drop"],
];
const CRATE_ROOT_FILES: [&str; 3] = ["lib.rs", "main.rs", "mod.rs"];

fn has_extension(path: &str, wanted: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == wanted)
}

#[must_use]
pub fn is_checked_source(path: &str) -> bool {
    has_extension(path, "rs") && SOURCE_ROOTS.iter().any(|root| path.starts_with(root))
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
pub fn settings_defaults(table: &syn::File) -> BTreeSet<String> {
    let mut defaults = SettingsDefaults::default();
    defaults.visit_file(table);
    defaults.names
}

#[derive(Default)]
struct SettingsDefaults {
    names: BTreeSet<String>,
    inside_a_setting: bool,
}

impl<'ast> Visit<'ast> for SettingsDefaults {
    fn visit_expr_struct(&mut self, literal: &'ast ExprStruct) {
        let is_a_setting = literal
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == SETTING_TYPE);
        let outer = self.inside_a_setting;
        self.inside_a_setting |= is_a_setting;
        visit::visit_expr_struct(self, literal);
        self.inside_a_setting = outer;
    }

    fn visit_field_value(&mut self, field: &'ast FieldValue) {
        let is_a_default =
            matches!(&field.member, Member::Named(member) if member == DEFAULT_FIELD);
        if self.inside_a_setting && is_a_default {
            let mut named = NamedIn::default();
            named.visit_expr(&field.expr);
            self.names.extend(named.names);
        }
        visit::visit_field_value(self, field);
    }
}

#[derive(Default)]
struct NamedIn {
    names: BTreeSet<String>,
}

impl Visit<'_> for NamedIn {
    fn visit_ident(&mut self, ident: &Ident) {
        self.names.insert(ident.to_string());
    }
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
    Unrecorded { path: String, name: String },
    UnregisteredDefault { path: String, name: String },
    Recorded { path: String, name: String },
    Stale { path: String, name: String },
    NoReason { path: String, name: String },
    NotACitation { path: String, name: String },
    Settled { path: String, name: String },
    DiscardedAdmission { path: String, line: usize },
    NotParsed { path: String, reason: String },
}

impl fmt::Display for BoundFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecorded { path, name } => write!(
                formatter,
                "{path}: {name} is a bound Debar sets on its own work and has no recorded basis (Constitution §20). Make it a setting: a `{SETTING_DEFAULT_PREFIX}` constant that a setting in {SETTINGS_TABLE} has as its default, with a scoped name, a description and a requirement. Or, only where one of these is true, add an entry for it to LEDGER in xtask/src/bound_ledger.rs: Basis::Format {{ fact }} when the file format's own specification fixes the value, so it is not a bound Debar chose; Basis::Observed {{ note }} when it reproduces what a signature observes (Constitution §2), with note the path of the study note that shows it, relative to the format's study folder, such as knowledge/scan-limits.md; or Basis::Security {{ risk }} when making it a setting would itself add a risk, with its requirement in specs/. UNSETTLED holds only the bounds that predate this check, held by #{UNSETTLED_HELD_BY}, and takes no new one"
            ),
            Self::UnregisteredDefault { path, name } => write!(
                formatter,
                "{path}: {name} is named as a setting's default, but no setting in {SETTINGS_TABLE} has it as its default; register the setting there with its scoped name, description and requirement, or name it as the bound it is and record its basis (Constitution §20)"
            ),
            Self::Recorded { path, name } => write!(
                formatter,
                "xtask/src/bound_ledger.rs records {name} in {path} more than once"
            ),
            Self::Stale { path, name } => write!(
                formatter,
                "xtask/src/bound_ledger.rs records {name} in {path}, which holds no such bound; remove the entry"
            ),
            Self::NoReason { path, name } => write!(
                formatter,
                "xtask/src/bound_ledger.rs records {name} in {path} with an empty reason"
            ),
            Self::NotACitation { path, name } => write!(
                formatter,
                "xtask/src/bound_ledger.rs cites no study note for {name} in {path}; a note is a path under {STUDY_NOTES_ROOT}/ in the format's study folder, ending in .md, with no `.` or `..` in it"
            ),
            Self::Settled { path, name } => write!(
                formatter,
                "xtask/src/bound_ledger.rs records {name} in {path} with a basis and still lists it in UNSETTLED; remove it from UNSETTLED, which only shrinks"
            ),
            Self::DiscardedAdmission { path, line } => write!(
                formatter,
                "{path}:{line} drops what the context's admission returned; a refusal is handled, or returned to the caller (Constitution §15)"
            ),
            Self::NotParsed { path, reason } => {
                write!(formatter, "{path} is not Rust that can be read: {reason}")
            }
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
    let registered_defaults = match syn::parse_file(&settings_table.text) {
        Ok(table) => settings_defaults(&table),
        Err(error) => {
            findings.push(BoundFinding::NotParsed {
                path: settings_table.path.clone(),
                reason: error.to_string(),
            });
            BTreeSet::new()
        }
    };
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
    let mut present: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, reading) in readings
        .into_iter()
        .filter(|(path, _)| !test_modules.contains(path))
    {
        for name in reading
            .bounds
            .into_iter()
            .filter(|name| !registered_defaults.contains(name))
        {
            present.insert((path.to_owned(), name));
        }
        for line in reading.discarded_admissions {
            findings.push(BoundFinding::DiscardedAdmission {
                path: path.to_owned(),
                line,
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
        let key = (entry.path.to_owned(), entry.name.to_owned());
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
    let path = entry.path.to_owned();
    let name = entry.name.to_owned();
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
    bounds: Vec<String>,
    discarded_admissions: Vec<usize>,
    test_only_children: Vec<TestOnlyChild>,
    inline_modules: Vec<String>,
    whole_file_for_tests: bool,
}

impl Reading {
    fn note_name(&mut self, name: &Ident) {
        let name = name.to_string();
        if is_a_bound_name(&name) {
            self.bounds.push(name);
        }
    }

    fn note_discard_of(&mut self, expression: &Expr) {
        if holds_an_admission(expression) {
            self.discarded_admissions
                .push(expression.span().start().line);
        }
    }
}

fn is_only_for_tests(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| match &attribute.meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) => {
            list.path.is_ident("cfg")
                && list
                    .parse_args::<Meta>()
                    .is_ok_and(|predicate| requires_test(&predicate))
        }
        Meta::NameValue(_) => false,
    })
}

fn attributes_of_item(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(inner) => &inner.attrs,
        Item::Enum(inner) => &inner.attrs,
        Item::ExternCrate(inner) => &inner.attrs,
        Item::Fn(inner) => &inner.attrs,
        Item::ForeignMod(inner) => &inner.attrs,
        Item::Impl(inner) => &inner.attrs,
        Item::Macro(inner) => &inner.attrs,
        Item::Mod(inner) => &inner.attrs,
        Item::Static(inner) => &inner.attrs,
        Item::Struct(inner) => &inner.attrs,
        Item::Trait(inner) => &inner.attrs,
        Item::TraitAlias(inner) => &inner.attrs,
        Item::Type(inner) => &inner.attrs,
        Item::Union(inner) => &inner.attrs,
        Item::Use(inner) => &inner.attrs,
        _ => &[],
    }
}

fn attributes_of_impl_item(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(inner) => &inner.attrs,
        ImplItem::Fn(inner) => &inner.attrs,
        ImplItem::Type(inner) => &inner.attrs,
        ImplItem::Macro(inner) => &inner.attrs,
        _ => &[],
    }
}

fn attributes_of_trait_item(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(inner) => &inner.attrs,
        TraitItem::Fn(inner) => &inner.attrs,
        TraitItem::Type(inner) => &inner.attrs,
        TraitItem::Macro(inner) => &inner.attrs,
        _ => &[],
    }
}

fn requires_test(predicate: &Meta) -> bool {
    match predicate {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) => {
            let Ok(parts) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                parts.iter().any(requires_test)
            } else if list.path.is_ident("any") {
                !parts.is_empty() && parts.iter().all(requires_test)
            } else {
                false
            }
        }
        Meta::NameValue(_) => false,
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

fn holds_an_admission(expression: &Expr) -> bool {
    match expression {
        Expr::MethodCall(call) => {
            call.method == ADMISSION
                || (is_a_dropping_adapter(call) && holds_an_admission(&call.receiver))
        }
        Expr::Paren(inner) => holds_an_admission(&inner.expr),
        Expr::Group(inner) => holds_an_admission(&inner.expr),
        _ => false,
    }
}

fn is_a_dropping_adapter(call: &ExprMethodCall) -> bool {
    DROPPING_ADAPTERS
        .iter()
        .any(|adapter| call.method == adapter)
        && call.args.is_empty()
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
