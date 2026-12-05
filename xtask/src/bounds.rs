use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprAssign, ExprCall, ExprMethodCall, ImplItemConst, ItemConst, ItemFn,
    ItemMod, ItemStatic, Local, Meta, Pat, Stmt, TraitItemConst,
};

use crate::bound_ledger::{Basis, RecordedBound};
use crate::requirements::TextFile;

pub const SOURCE_ROOTS: [&str; 2] = ["crates/formats/src/", "crates/scan/src/"];
pub const BOUND_PREFIXES: [&str; 4] = ["MOST_", "LARGEST_", "LONGEST_", "DEEPEST_"];
const ADMISSION: &str = "admit";
const DROPPING_ADAPTERS: [&str; 2] = ["ok", "err"];

fn has_extension(path: &str, wanted: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == wanted)
}

#[must_use]
pub fn is_checked_source(path: &str) -> bool {
    has_extension(path, "rs") && SOURCE_ROOTS.iter().any(|root| path.starts_with(root))
}

#[derive(Debug, PartialEq, Eq)]
pub enum BoundFinding {
    Unrecorded { path: String, name: String },
    Recorded { path: String, name: String },
    Stale { path: String, name: String },
    NoReason { path: String, name: String },
    NotACitation { path: String, name: String },
    DiscardedAdmission { path: String, line: usize },
    NotParsed { path: String, reason: String },
}

impl fmt::Display for BoundFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecorded { path, name } => write!(
                formatter,
                "{path}: {name} is a bound Debar sets on its own work and has no recorded basis (Constitution §20). Make it a setting: a `DEFAULT_` constant in the settings table, with a name, a description and a requirement. Or add an entry for it to LEDGER in xtask/src/bound_ledger.rs: Basis::Reference {{ note, claim }} when the study notes show the reference scanner uses this value there (note is a path under knowledge/, such as knowledge/scan-limits.md; claim says what it states), Basis::Format {{ fact }} when the file format itself fixes it, or Basis::Security {{ risk }} when making it a setting would itself add a risk (with its requirement in specs/)"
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
                "xtask/src/bound_ledger.rs cites no study note for {name} in {path}; a note is a path under knowledge/ ending in .md, and the claim says what it states"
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
pub fn bound_findings(sources: &[TextFile], ledger: &[RecordedBound]) -> Vec<BoundFinding> {
    let mut findings = Vec::new();
    let mut present: BTreeSet<(String, String)> = BTreeSet::new();
    for source in sources
        .iter()
        .filter(|source| is_checked_source(&source.path))
    {
        let file = match syn::parse_file(&source.text) {
            Ok(file) => file,
            Err(error) => {
                findings.push(BoundFinding::NotParsed {
                    path: source.path.clone(),
                    reason: error.to_string(),
                });
                continue;
            }
        };
        let mut reading = Reading::default();
        reading.visit_file(&file);
        for name in reading.bounds {
            present.insert((source.path.clone(), name));
        }
        for line in reading.discarded_admissions {
            findings.push(BoundFinding::DiscardedAdmission {
                path: source.path.clone(),
                line,
            });
        }
    }
    findings.extend(ledger_findings(&present, ledger));
    findings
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
        Basis::Format { fact } if fact.trim().is_empty() => {
            Some(BoundFinding::NoReason { path, name })
        }
        Basis::Security { risk } if risk.trim().is_empty() => {
            Some(BoundFinding::NoReason { path, name })
        }
        Basis::Reference { note, claim } => {
            if claim.trim().is_empty() {
                Some(BoundFinding::NoReason { path, name })
            } else if !(note.starts_with("knowledge/") && has_extension(note, "md")) {
                Some(BoundFinding::NotACitation { path, name })
            } else {
                None
            }
        }
        Basis::Format { .. } | Basis::Security { .. } | Basis::Unsettled { .. } => None,
    }
}

#[derive(Default)]
struct Reading {
    bounds: Vec<String>,
    discarded_admissions: Vec<usize>,
}

impl Reading {
    fn note_name(&mut self, name: &str) {
        if BOUND_PREFIXES.iter().any(|prefix| name.starts_with(prefix)) {
            self.bounds.push(name.to_owned());
        }
    }

    fn note_discard_of(&mut self, expression: &Expr) {
        if returns_an_admission(expression) {
            self.discarded_admissions
                .push(expression.span().start().line);
        }
    }
}

fn is_only_for_tests(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| match &attribute.meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) => list.path.is_ident("cfg") && list.tokens.to_string().trim() == "test",
        Meta::NameValue(_) => false,
    })
}

fn returns_an_admission(expression: &Expr) -> bool {
    match expression {
        Expr::MethodCall(call) => call.method == ADMISSION,
        Expr::Paren(inner) => returns_an_admission(&inner.expr),
        Expr::Group(inner) => returns_an_admission(&inner.expr),
        _ => false,
    }
}

fn is_dropped_by(call: &ExprMethodCall) -> bool {
    DROPPING_ADAPTERS
        .iter()
        .any(|adapter| call.method == adapter)
        && call.args.is_empty()
        && returns_an_admission(&call.receiver)
}

impl<'ast> Visit<'ast> for Reading {
    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        if !is_only_for_tests(&module.attrs) {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        if !is_only_for_tests(&function.attrs) {
            visit::visit_item_fn(self, function);
        }
    }

    fn visit_item_const(&mut self, item: &'ast ItemConst) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident.to_string());
        }
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast ItemStatic) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident.to_string());
        }
        visit::visit_item_static(self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast ImplItemConst) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident.to_string());
        }
        visit::visit_impl_item_const(self, item);
    }

    fn visit_trait_item_const(&mut self, item: &'ast TraitItemConst) {
        if !is_only_for_tests(&item.attrs) {
            self.note_name(&item.ident.to_string());
        }
        visit::visit_trait_item_const(self, item);
    }

    fn visit_local(&mut self, local: &'ast Local) {
        let unused = match &local.pat {
            Pat::Wild(_) => true,
            Pat::Ident(binding) => binding.ident.to_string().starts_with('_'),
            _ => false,
        };
        if unused && let Some(initial) = &local.init {
            self.note_discard_of(&initial.expr);
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_assign(&mut self, assignment: &'ast ExprAssign) {
        if matches!(*assignment.left, Expr::Infer(_)) {
            self.note_discard_of(&assignment.right);
        }
        visit::visit_expr_assign(self, assignment);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        let is_drop = matches!(&*call.func, Expr::Path(path) if path.path.is_ident("drop"));
        if is_drop && let Some(argument) = call.args.first() {
            self.note_discard_of(argument);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_stmt(&mut self, statement: &'ast Stmt) {
        if let Stmt::Expr(Expr::MethodCall(call), Some(_)) = statement
            && is_dropped_by(call)
        {
            self.discarded_admissions
                .push(call.receiver.span().start().line);
        }
        visit::visit_stmt(self, statement);
    }
}
