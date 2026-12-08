use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprAssign, ExprCall, ExprMethodCall, Ident, ImplItemConst, ItemConst,
    ItemFn, ItemImpl, ItemMod, ItemStatic, ItemTrait, Lit, Macro, Meta, Pat, Stmt, Token,
    TraitItemConst,
};

use crate::bound_ledger::{Basis, RecordedBound};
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
    BOUND_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || BOUND_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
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
    Recorded { path: String, name: String },
    Stale { path: String, name: String },
    NoReason { path: String, name: String },
    NotACitation { path: String, name: String },
    UnsettledCountMoved { recorded: usize, allowed: usize },
    DiscardedAdmission { path: String, line: usize },
    NotParsed { path: String, reason: String },
}

impl fmt::Display for BoundFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecorded { path, name } => write!(
                formatter,
                "{path}: {name} is a bound Debar sets on its own work and has no recorded basis (Constitution §20). Make it a setting: a `DEFAULT_` constant in the settings table, with a scoped name, a description and a requirement. Or, only where one of these is true, add an entry for it to LEDGER in xtask/src/bound_ledger.rs: Basis::Format {{ fact }} when the file format's own specification fixes the value, so it is not a bound Debar chose; Basis::Observed {{ note }} when it reproduces what a signature observes (Constitution §2), with note the path of the study note that shows it, relative to the format's study folder, such as knowledge/scan-limits.md; or Basis::Security {{ risk }} when making it a setting would itself add a risk, with its requirement in specs/"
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
            Self::UnsettledCountMoved { recorded, allowed } => write!(
                formatter,
                "xtask/src/bound_ledger.rs records {recorded} unsettled bounds and UNSETTLED_ALLOWANCE is {allowed}; a new bound is a setting or has a basis, never unsettled, and when one is settled the allowance comes down to the count"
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
    ledger: &[RecordedBound],
    unsettled_allowance: usize,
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
    let mut present: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, reading) in readings
        .into_iter()
        .filter(|(path, _)| !test_modules.contains(path))
    {
        for name in reading.bounds {
            present.insert((path.to_owned(), name));
        }
        for line in reading.discarded_admissions {
            findings.push(BoundFinding::DiscardedAdmission {
                path: path.to_owned(),
                line,
            });
        }
    }
    findings.extend(ledger_findings(&present, ledger));
    let unsettled = ledger
        .iter()
        .filter(|entry| matches!(entry.basis, Basis::Unsettled { .. }))
        .count();
    if unsettled != unsettled_allowance {
        findings.push(BoundFinding::UnsettledCountMoved {
            recorded: unsettled,
            allowed: unsettled_allowance,
        });
    }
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
        let owns_its_directory = file
            .file_name()
            .is_some_and(|name| CRATE_ROOT_FILES.iter().any(|root| name == *root));
        let module_directory = if owns_its_directory {
            directory.clone()
        } else {
            file.file_stem().map_or_else(String::new, |stem| {
                format!("{directory}{}/", stem.to_string_lossy())
            })
        };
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
                if let Some(stem) = declared_file.strip_suffix(".rs") {
                    modules.directories.push(format!("{stem}/"));
                }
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

fn ledger_findings(
    present: &BTreeSet<(String, String)>,
    ledger: &[RecordedBound],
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
    for (path, name) in present.difference(&recorded) {
        findings.push(BoundFinding::Unrecorded {
            path: path.clone(),
            name: name.clone(),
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
        Basis::Format { .. }
        | Basis::Security { .. }
        | Basis::Observed { .. }
        | Basis::Unsettled { .. } => None,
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
    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let name = module.ident.to_string();
        if is_only_for_tests(&module.attrs) {
            if module.content.is_none() {
                self.test_only_children.push(TestOnlyChild {
                    inline_modules: self.inline_modules.clone(),
                    name,
                    path_attribute: path_attribute(&module.attrs),
                });
            }
            return;
        }
        self.inline_modules.push(name);
        visit::visit_item_mod(self, module);
        self.inline_modules.pop();
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        if !is_only_for_tests(&function.attrs) {
            visit::visit_item_fn(self, function);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if !is_only_for_tests(&item.attrs) {
            visit::visit_item_impl(self, item);
        }
    }

    fn visit_item_trait(&mut self, item: &'ast ItemTrait) {
        if !is_only_for_tests(&item.attrs) {
            visit::visit_item_trait(self, item);
        }
    }

    fn visit_item_const(&mut self, item: &'ast ItemConst) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident);
            visit::visit_item_const(self, item);
        }
    }

    fn visit_item_static(&mut self, item: &'ast ItemStatic) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident);
            visit::visit_item_static(self, item);
        }
    }

    fn visit_impl_item_const(&mut self, item: &'ast ImplItemConst) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident);
            visit::visit_impl_item_const(self, item);
        }
    }

    fn visit_trait_item_const(&mut self, item: &'ast TraitItemConst) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident);
            visit::visit_trait_item_const(self, item);
        }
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
        if let Stmt::Expr(expression, Some(_)) = statement {
            self.note_discard_of(expression);
        }
        visit::visit_stmt(self, statement);
    }
}
