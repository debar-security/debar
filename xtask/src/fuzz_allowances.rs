use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprClosure, ExprMacro, File, ForeignItemMacro, Ident, ImplItem, ImplItemFn,
    ImplItemMacro, Item, ItemEnum, ItemFn, ItemMacro, ItemMod, ItemStatic, ItemStruct, ItemUse,
    Lit, Macro, MacroDelimiter, Meta, Pat, StmtMacro, Token, TraitItem, TraitItemMacro, Type,
    TypeMacro, UseTree,
};

use crate::fuzz_roots::is_a_rust_source_cargo_would_see;
use crate::lint_tables::LintTableFinding;

const SETUP_LINTS: [&str; 3] = [
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
];
const ENTRY_LINT: &str = "clippy::disallowed_types";
const ENTRY_MODULE: &str = "entry";
const ENTRY_MACRO: [&str; 2] = ["libfuzzer_sys", "fuzz_target"];
const ENTRY_CALLEE: [&str; 2] = ["super", "fuzzed"];
const FUZZED: &str = "fuzzed";
const STANDARD_DERIVES: [&str; 9] = [
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "PartialEq",
    "Eq",
    "Hash",
    "PartialOrd",
    "Ord",
];
const MACROS: [&str; 17] = [
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "unreachable",
    "format",
    "vec",
    "write",
    "writeln",
    "print",
    "println",
    "eprint",
    "eprintln",
    "matches",
];
const NAMES_AN_IMPORT_MAY_NOT_BIND: [&str; 4] =
    ["libfuzzer_sys", "fuzz_target", FUZZED, ENTRY_MODULE];

pub struct FuzzSource {
    pub path: String,
    pub text: String,
}

pub struct FuzzTree<'a> {
    pub read: &'a dyn Fn(&str) -> Option<String>,
    pub is_symlinked: &'a dyn Fn(&str) -> bool,
    pub list: &'a dyn Fn(&str) -> Result<Vec<String>, String>,
    pub exists: &'a dyn Fn(&str) -> bool,
}

#[must_use]
pub fn is_fuzz_source(path: &str) -> bool {
    let is_rust = std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs");
    is_rust
        && is_a_rust_source_cargo_would_see(path)
        && (path.starts_with("fuzz/") || path.contains("/fuzz_targets/"))
}

#[must_use]
pub fn fuzz_allowance_findings(roots: &[FuzzSource], tree: &FuzzTree<'_>) -> Vec<LintTableFinding> {
    let mut findings = Vec::new();
    let mut seen: BTreeSet<String> = roots.iter().map(|root| root.path.clone()).collect();
    let mut pending: Vec<(String, String)> = Vec::new();
    for root in roots {
        if (tree.is_symlinked)(&root.path) {
            findings.push(finding(&root.path, "is, or lies under, a symlink"));
        } else {
            pending.push((root.path.clone(), root.text.clone()));
        }
    }
    while let Some((path, text)) = pending.pop() {
        let file = match syn::parse_file(&text) {
            Ok(file) => file,
            Err(error) => {
                findings.push(finding(&path, &format!("does not parse: {error}")));
                continue;
            }
        };
        let mut reading = Reading::new(&path);
        reading.file(&file);
        findings.extend(reading.findings);
        for candidates in reading.included {
            if let Some(linked) = candidates
                .iter()
                .find(|candidate| (tree.is_symlinked)(candidate))
            {
                findings.push(finding(
                    &path,
                    &format!("includes {linked}, which is, or lies under, a symlink"),
                ));
                continue;
            }
            let readable: Vec<(String, String)> = candidates
                .iter()
                .filter_map(|candidate| {
                    (tree.read)(candidate).map(|text| (candidate.clone(), text))
                })
                .collect();
            let existing = candidates
                .iter()
                .filter(|candidate| (tree.exists)(candidate))
                .count();
            match readable.as_slice() {
                [(_, _)] if existing > 1 => findings.push(finding(
                    &path,
                    &format!(
                        "includes {}, which is ambiguous, one of the two existing without being readable",
                        candidates.join(" and ")
                    ),
                )),
                [(included, _)] if is_a_crate_root(included) => findings.push(finding(
                    &path,
                    &format!("includes {included}, which is itself a crate root"),
                )),
                [(included, text)] => {
                    if seen.insert(included.clone()) {
                        pending.push((included.clone(), text.clone()));
                    }
                }
                [] => findings.push(finding(
                    &path,
                    &format!("includes {}, which cannot be read", candidates.join(" or ")),
                )),
                _ => findings.push(finding(
                    &path,
                    &format!("includes {}, which is ambiguous", candidates.join(" and ")),
                )),
            }
        }
    }
    findings
}

fn finding(path: &str, relaxation: &str) -> LintTableFinding {
    LintTableFinding::FuzzSourceRelaxesALint {
        path: path.to_owned(),
        relaxation: relaxation.to_owned(),
    }
}

fn is_a_fuzz_target_file(path: &str) -> bool {
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    directory.rsplit('/').next() == Some("fuzz_targets")
        && !name.starts_with('.')
        && std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "rs")
}

fn plain_name(identifier: &Ident) -> String {
    identifier.to_string().trim_start_matches("r#").to_owned()
}

#[derive(Default)]
struct References {
    names: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for References {
    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(name) = top_level_name(&path.path) {
            self.names.insert(name);
        }
        visit::visit_expr_path(self, path);
    }

    fn visit_macro(&mut self, call: &'ast Macro) {
        let Some(name) = single_name(&call.path) else {
            return;
        };
        let Some(arguments) = macro_arguments(&name, call.tokens.clone()) else {
            return;
        };
        for expression in &arguments.expressions {
            self.visit_expr(expression);
        }
        if let Some((pattern, guard)) = &arguments.pattern {
            self.visit_pat(pattern);
            if let Some(guard) = guard {
                self.visit_expr(guard);
            }
        }
    }
}

fn top_level_function_names(file: &File) -> BTreeSet<String> {
    file.items
        .iter()
        .filter_map(|item| match item {
            Item::Fn(function) => Some(plain_name(&function.sig.ident)),
            _ => None,
        })
        .collect()
}

fn use_bound_names(tree: &UseTree) -> Vec<String> {
    match tree {
        UseTree::Name(name) => vec![name.ident.to_string()],
        UseTree::Rename(rename) => vec![rename.rename.to_string()],
        UseTree::Path(path) => use_bound_names(&path.tree),
        UseTree::Glob(_) => Vec::new(),
        UseTree::Group(group) => group.items.iter().flat_map(use_bound_names).collect(),
    }
}

fn helpers_fuzzed_reaches(file: &File) -> BTreeSet<String> {
    let functions: BTreeMap<String, &ItemFn> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Fn(function) => Some((plain_name(&function.sig.ident), function)),
            _ => None,
        })
        .collect();
    let mut reached = BTreeSet::new();
    let mut pending = vec![FUZZED.to_owned()];
    while let Some(name) = pending.pop() {
        let Some(function) = functions.get(&name) else {
            continue;
        };
        let mut references = References::default();
        references.visit_item_fn(function);
        for referenced in references.names {
            if functions.contains_key(&referenced) && reached.insert(referenced.clone()) {
                pending.push(referenced);
            }
        }
    }
    reached
}

fn is_a_crate_root(path: &str) -> bool {
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    name == "lib.rs" || name == "main.rs" || directory.rsplit('/').next() == Some("fuzz_targets")
}

struct Reading {
    path: String,
    crate_root: bool,
    findings: Vec<LintTableFinding>,
    included: Vec<Vec<String>>,
    nesting: usize,
    block_depth: usize,
    test_modules: usize,
    is_a_target: bool,
    entries: usize,
    functions: BTreeSet<String>,
    body_depth: usize,
    vetted: BTreeSet<usize>,
    kept_alive: Vec<Rc<MacroArguments>>,
}

impl Reading {
    fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            crate_root: is_a_crate_root(path),
            findings: Vec::new(),
            included: Vec::new(),
            nesting: 0,
            block_depth: 0,
            test_modules: 0,
            is_a_target: is_a_fuzz_target_file(path),
            entries: 0,
            functions: BTreeSet::new(),
            body_depth: 0,
            vetted: BTreeSet::new(),
            kept_alive: Vec::new(),
        }
    }

    fn file(&mut self, file: &File) {
        self.vet(&file.attrs, |attribute| {
            is_inner_forbid_of_unsafe_code(attribute) || is_inner_plain(attribute, "no_main")
        });
        for attribute in &file.attrs {
            self.visit_attribute(attribute);
        }
        let helpers = helpers_fuzzed_reaches(file);
        if self.is_a_target {
            self.functions = top_level_function_names(file);
        }
        for item in &file.items {
            if let Item::Mod(module) = item
                && is_named(&module.ident, ENTRY_MODULE)
            {
                self.entry_module(module);
                continue;
            }
            if let Item::Fn(function) = item
                && !is_named(&function.sig.ident, FUZZED)
                && helpers.contains(&plain_name(&function.sig.ident))
            {
                self.vet(&function.attrs, is_setup_expect);
            }
            self.visit_item(item);
        }
        if self.is_a_target && self.entries == 0 {
            self.refuse(
                "declares no `mod entry` of the exact form the list allows, so it is not a fuzz target",
            );
        }
    }

    fn entry_module(&mut self, module: &ItemMod) {
        if is_the_exact_entry_module(module) {
            self.entries = self.entries.saturating_add(1);
            self.vet(&module.attrs, is_the_entry_allowance);
            for attribute in &module.attrs {
                self.visit_attribute(attribute);
            }
            return;
        }
        self.refuse(
            "declares `mod entry` that is not exactly the `fuzz_target!` call the list allows",
        );
        self.visit_item_mod(module);
    }

    fn refuse_a_name_a_top_level_function_has(&mut self, name: &str) {
        if self.functions.contains(name) {
            self.refuse(&format!(
                "binds `{name}`, the name of a top-level function, so the check could not tell which one a use of it reaches"
            ));
        }
    }

    fn refuse(&mut self, relaxation: &str) {
        self.findings.push(finding(&self.path, relaxation));
    }

    fn vet(&mut self, attributes: &[Attribute], allowed: impl Fn(&Attribute) -> bool) {
        for attribute in attributes {
            if allowed(attribute) {
                self.vetted.insert(std::ptr::from_ref(attribute).addr());
            }
        }
    }

    fn out_of_line_module(&mut self, module: &ItemMod) {
        self.vet(&module.attrs, |attribute| {
            matches!(attribute.style, syn::AttrStyle::Outer) && attribute.path().is_ident("path")
        });
        if self.nesting > 0 || self.block_depth > 0 || !self.crate_root {
            self.refuse(
                "declares an out-of-line module outside the top level of a crate root, which the check does not resolve as the compiler does",
            );
            return;
        }
        let paths: Vec<&Attribute> = module
            .attrs
            .iter()
            .filter(|attribute| attribute.path().is_ident("path"))
            .collect();
        match paths.as_slice() {
            [] => {
                let name = module.ident.to_string();
                let candidates: Option<Vec<String>> =
                    [format!("{name}.rs"), format!("{name}/mod.rs")]
                        .iter()
                        .map(|relative| resolved(&self.path, relative))
                        .collect();
                match candidates {
                    Some(candidates) => self.included.push(candidates),
                    None => self.refuse("declares a module whose file the check cannot place"),
                }
            }
            [attribute] => match path_literal(attribute) {
                Some(relative) => match resolved(&self.path, &relative) {
                    Some(placed) => {
                        self.included.push(vec![placed]);
                    }
                    None => self.refuse(
                        "carries a `path` that is absolute, empty-stepped, climbs after a plain step or leaves the repository, which the check does not resolve as the compiler does",
                    ),
                },
                None => self.refuse("carries a `path` attribute that is not a plain string"),
            },
            _ => self.refuse("carries more than one `path` attribute"),
        }
    }

    fn macro_call(&mut self, call: &Macro) {
        let Some(name) = single_name(&call.path).filter(|name| MACROS.contains(&name.as_str()))
        else {
            self.refuse(&format!(
                "invokes `{}!`, which the list of macros does not hold",
                path_text(&call.path)
            ));
            return;
        };
        let Some(arguments) = macro_arguments(&name, call.tokens.clone()) else {
            self.refuse(&format!(
                "invokes `{name}!` with arguments that are not plain expressions"
            ));
            return;
        };
        let arguments = Rc::new(arguments);
        self.kept_alive.push(Rc::clone(&arguments));
        for expression in &arguments.expressions {
            self.visit_expr(expression);
        }
        if let Some((pattern, guard)) = &arguments.pattern {
            self.visit_pat(pattern);
            if let Some(guard) = guard {
                self.visit_expr(guard);
            }
        }
    }
}

struct MacroArguments {
    expressions: Vec<Expr>,
    pattern: Option<(Pat, Option<Expr>)>,
}

fn macro_arguments(name: &str, tokens: TokenStream) -> Option<MacroArguments> {
    match name {
        "matches" => {
            let parser = |input: ParseStream<'_>| {
                let expression: Expr = input.parse()?;
                input.parse::<Token![,]>()?;
                let pattern = Pat::parse_multi_with_leading_vert(input)?;
                let guard = if input.peek(Token![if]) {
                    input.parse::<Token![if]>()?;
                    Some(input.parse::<Expr>()?)
                } else {
                    None
                };
                if input.peek(Token![,]) {
                    input.parse::<Token![,]>()?;
                }
                Ok(MacroArguments {
                    expressions: vec![expression],
                    pattern: Some((pattern, guard)),
                })
            };
            parser.parse2(tokens).ok()
        }
        "vec" => {
            let bracketed =
                TokenStream::from(TokenTree::Group(Group::new(Delimiter::Bracket, tokens)));
            let expression = syn::parse2::<Expr>(bracketed).ok()?;
            Some(MacroArguments {
                expressions: vec![expression],
                pattern: None,
            })
        }
        _ => {
            let expressions = Punctuated::<Expr, Token![,]>::parse_terminated
                .parse2(tokens)
                .ok()?;
            Some(MacroArguments {
                expressions: expressions.into_iter().collect(),
                pattern: None,
            })
        }
    }
}

impl<'ast> Visit<'ast> for Reading {
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        if !self.vetted.contains(&std::ptr::from_ref(attribute).addr()) {
            self.refuse(&format!(
                "carries `{}`, which the list does not allow in this place",
                describe(attribute)
            ));
        }
    }

    fn visit_ident(&mut self, identifier: &'ast Ident) {
        if is_raw(identifier) {
            self.refuse(
                "uses a raw identifier, which the check does not read as the compiler does",
            );
        }
    }

    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Const(_)
            | Item::Enum(_)
            | Item::Fn(_)
            | Item::Impl(_)
            | Item::Mod(_)
            | Item::Static(_)
            | Item::Struct(_)
            | Item::Trait(_)
            | Item::Type(_)
            | Item::Use(_)
            | Item::Macro(_) => visit::visit_item(self, item),
            _ => self.refuse(
                "declares an item the list does not allow (an extern crate, an extern block, a union, a trait alias or syntax the check cannot read)",
            ),
        }
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        let in_a_test_module = self.test_modules > 0;
        self.vet(&function.attrs, |attribute| {
            is_outer_plain(attribute, "must_use")
                || (in_a_test_module && is_outer_plain(attribute, "test"))
        });
        if self.body_depth > 0 {
            self.refuse_a_name_a_top_level_function_has(&plain_name(&function.sig.ident));
        }
        self.body_depth = self.body_depth.saturating_add(1);
        visit::visit_item_fn(self, function);
        self.body_depth = self.body_depth.saturating_sub(1);
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        self.vet(&function.attrs, |attribute| {
            is_outer_plain(attribute, "must_use")
        });
        visit::visit_trait_item_fn(self, function);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast ImplItemFn) {
        self.vet(&function.attrs, |attribute| {
            is_outer_plain(attribute, "must_use")
        });
        self.body_depth = self.body_depth.saturating_add(1);
        visit::visit_impl_item_fn(self, function);
        self.body_depth = self.body_depth.saturating_sub(1);
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.block_depth = self.block_depth.saturating_add(1);
        visit::visit_block(self, block);
        self.block_depth = self.block_depth.saturating_sub(1);
    }

    fn visit_const_param(&mut self, parameter: &'ast syn::ConstParam) {
        self.refuse_a_name_a_top_level_function_has(&plain_name(&parameter.ident));
        visit::visit_const_param(self, parameter);
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if self.body_depth > 0 {
            self.refuse_a_name_a_top_level_function_has(&plain_name(&item.ident));
        }
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast ItemStatic) {
        self.vet(&item.attrs, |attribute| {
            is_outer_plain(attribute, "global_allocator")
        });
        if self.body_depth > 0 {
            self.refuse_a_name_a_top_level_function_has(&plain_name(&item.ident));
        }
        visit::visit_item_static(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast ItemStruct) {
        self.vet(&item.attrs, is_standard_derive);
        if self.body_depth > 0 {
            self.refuse_a_name_a_top_level_function_has(&plain_name(&item.ident));
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast ItemEnum) {
        self.vet(&item.attrs, is_standard_derive);
        visit::visit_item_enum(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if names_the_fuzzer_crate(path.segments.first().map(|segment| &segment.ident)) {
            self.refuse(
                "names `libfuzzer_sys`, whose public functions only the entry module may reach",
            );
        }
        visit::visit_path(self, path);
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        if use_roots(&item.tree)
            .iter()
            .any(|root| names_the_fuzzer_crate(Some(root)))
        {
            self.refuse(
                "imports from `libfuzzer_sys`, whose public functions only the entry module may reach",
            );
        }
        if self.body_depth > 0 {
            for name in use_bound_names(&item.tree) {
                self.refuse_a_name_a_top_level_function_has(&name);
            }
        }
        if !binds_only_plain_names(&item.tree) {
            self.refuse(
                "imports with a glob, a rename or a name the check reserves (a macro, `libfuzzer_sys`, `fuzzed` or `entry`)",
            );
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let inline = module.content.is_some();
        let is_a_test_module = inline && module.attrs.iter().any(is_a_bare_cfg_test);
        if !inline {
            self.out_of_line_module(module);
        }
        self.vet(&module.attrs, |attribute| {
            inline && is_a_bare_cfg_test(attribute)
        });
        for attribute in &module.attrs {
            self.visit_attribute(attribute);
        }
        self.visit_visibility(&module.vis);
        self.visit_ident(&module.ident);
        let Some((_, items)) = &module.content else {
            return;
        };
        self.nesting = self.nesting.saturating_add(1);
        if is_a_test_module {
            self.test_modules = self.test_modules.saturating_add(1);
        }
        for item in items {
            self.visit_item(item);
        }
        if is_a_test_module {
            self.test_modules = self.test_modules.saturating_sub(1);
        }
        self.nesting = self.nesting.saturating_sub(1);
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        for attribute in &item.attrs {
            self.visit_attribute(attribute);
        }
        self.refuse("defines or invokes a macro where items go, which the list does not allow");
    }

    fn visit_impl_item_macro(&mut self, item: &'ast ImplItemMacro) {
        for attribute in &item.attrs {
            self.visit_attribute(attribute);
        }
        self.refuse("invokes a macro inside an impl block, which the list does not allow");
    }

    fn visit_trait_item_macro(&mut self, item: &'ast TraitItemMacro) {
        for attribute in &item.attrs {
            self.visit_attribute(attribute);
        }
        self.refuse("invokes a macro inside a trait, which the list does not allow");
    }

    fn visit_foreign_item_macro(&mut self, item: &'ast ForeignItemMacro) {
        for attribute in &item.attrs {
            self.visit_attribute(attribute);
        }
        self.refuse("invokes a macro inside an extern block, which the list does not allow");
    }

    fn visit_type_macro(&mut self, _kind: &'ast TypeMacro) {
        self.refuse("invokes a macro in a type, which the list does not allow");
    }

    fn visit_expr_macro(&mut self, expression: &'ast ExprMacro) {
        for attribute in &expression.attrs {
            self.visit_attribute(attribute);
        }
        self.macro_call(&expression.mac);
    }

    fn visit_stmt_macro(&mut self, statement: &'ast StmtMacro) {
        for attribute in &statement.attrs {
            self.visit_attribute(attribute);
        }
        self.macro_call(&statement.mac);
    }

    fn visit_macro(&mut self, _call: &'ast Macro) {
        self.refuse("invokes a macro in a place the list does not allow");
    }

    fn visit_expr(&mut self, expression: &'ast Expr) {
        if matches!(expression, Expr::Verbatim(_)) {
            self.refuse("holds an expression the check cannot read");
            return;
        }
        visit::visit_expr(self, expression);
    }

    fn visit_pat(&mut self, pattern: &'ast Pat) {
        if matches!(pattern, Pat::Macro(_)) {
            self.refuse("invokes a macro in a pattern, which the list does not allow");
            return;
        }
        if matches!(pattern, Pat::Verbatim(_)) {
            self.refuse("holds a pattern the check cannot read");
            return;
        }
        if let Pat::Ident(binding) = pattern {
            self.refuse_a_name_a_top_level_function_has(&plain_name(&binding.ident));
        }
        visit::visit_pat(self, pattern);
    }

    fn visit_type(&mut self, kind: &'ast Type) {
        if matches!(kind, Type::Verbatim(_)) {
            self.refuse("holds a type the check cannot read");
            return;
        }
        visit::visit_type(self, kind);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if matches!(item, ImplItem::Verbatim(_)) {
            self.refuse("holds an impl item the check cannot read");
            return;
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if matches!(item, TraitItem::Verbatim(_)) {
            self.refuse("holds a trait item the check cannot read");
            return;
        }
        visit::visit_trait_item(self, item);
    }
}

fn names_the_fuzzer_crate(identifier: Option<&Ident>) -> bool {
    identifier.is_some_and(|identifier| is_named(identifier, ENTRY_MACRO[0]))
}

fn use_roots(tree: &UseTree) -> Vec<Ident> {
    match tree {
        UseTree::Path(path) => vec![path.ident.clone()],
        UseTree::Name(name) => vec![name.ident.clone()],
        UseTree::Rename(rename) => vec![rename.ident.clone()],
        UseTree::Glob(_) => Vec::new(),
        UseTree::Group(group) => group.items.iter().flat_map(use_roots).collect(),
    }
}

fn is_raw(identifier: &Ident) -> bool {
    identifier.to_string().starts_with("r#")
}

fn is_named(identifier: &Ident, name: &str) -> bool {
    identifier.to_string().trim_start_matches("r#") == name
}

fn single_name(path: &syn::Path) -> Option<String> {
    let mut segments = path.segments.iter();
    let (Some(segment), None) = (segments.next(), segments.next()) else {
        return None;
    };
    (path.leading_colon.is_none() && segment.arguments.is_none() && !is_raw(&segment.ident))
        .then(|| segment.ident.to_string())
}

fn top_level_name(path: &syn::Path) -> Option<String> {
    let mut segments = path.segments.iter();
    let is_a_plain_or_turbofish_name = |segment: &syn::PathSegment| {
        !is_raw(&segment.ident)
            && matches!(
                segment.arguments,
                syn::PathArguments::None | syn::PathArguments::AngleBracketed(_)
            )
    };
    match (segments.next(), segments.next(), segments.next()) {
        (Some(name), None, None) => (path.leading_colon.is_none()
            && is_a_plain_or_turbofish_name(name))
        .then(|| name.ident.to_string()),
        (Some(root), Some(name), None) => (path.leading_colon.is_none()
            && (root.ident == "crate" || root.ident == "self")
            && root.arguments.is_none()
            && is_a_plain_or_turbofish_name(name))
        .then(|| name.ident.to_string()),
        _ => None,
    }
}

fn describe(attribute: &Attribute) -> String {
    let style = if matches!(attribute.style, syn::AttrStyle::Inner(_)) {
        "#!"
    } else {
        "#"
    };
    let lints = lints_of(attribute).map_or_else(String::new, |lints| {
        if lints.is_empty() {
            String::new()
        } else {
            format!("({})", lints.join(", "))
        }
    });
    format!("{style}[{}{lints}]", path_text(attribute.path()))
}

fn is_outer_plain(attribute: &Attribute, name: &str) -> bool {
    matches!(attribute.style, syn::AttrStyle::Outer)
        && matches!(attribute.meta, Meta::Path(_))
        && attribute.path().is_ident(name)
}

fn is_inner_plain(attribute: &Attribute, name: &str) -> bool {
    matches!(attribute.style, syn::AttrStyle::Inner(_))
        && matches!(attribute.meta, Meta::Path(_))
        && attribute.path().is_ident(name)
}

fn is_inner_forbid_of_unsafe_code(attribute: &Attribute) -> bool {
    matches!(attribute.style, syn::AttrStyle::Inner(_))
        && attribute.path().is_ident("forbid")
        && lints_of(attribute).is_some_and(|lints| lints == ["unsafe_code"])
}

fn is_standard_derive(attribute: &Attribute) -> bool {
    if !(matches!(attribute.style, syn::AttrStyle::Outer) && attribute.path().is_ident("derive")) {
        return false;
    }
    let Ok(derives) =
        attribute.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
    else {
        return false;
    };
    !derives.is_empty()
        && derives.iter().all(|derive| {
            STANDARD_DERIVES
                .iter()
                .any(|standard| derive.is_ident(standard))
        })
}

fn is_setup_expect(attribute: &Attribute) -> bool {
    matches!(attribute.style, syn::AttrStyle::Outer)
        && attribute.path().is_ident("expect")
        && lints_of(attribute).is_some_and(|lints| {
            !lints.is_empty()
                && lints
                    .iter()
                    .all(|lint| SETUP_LINTS.contains(&lint.as_str()))
        })
}

fn is_the_entry_allowance(attribute: &Attribute) -> bool {
    matches!(attribute.style, syn::AttrStyle::Outer)
        && attribute.path().is_ident("allow")
        && lints_of(attribute).is_some_and(|lints| lints == [ENTRY_LINT])
}

fn is_a_bare_cfg_test(attribute: &Attribute) -> bool {
    matches!(attribute.style, syn::AttrStyle::Outer)
        && attribute.path().is_ident("cfg")
        && attribute
            .parse_args::<Ident>()
            .is_ok_and(|argument| argument == "test")
}

fn path_literal(attribute: &Attribute) -> Option<String> {
    let Meta::NameValue(pair) = &attribute.meta else {
        return None;
    };
    let Expr::Lit(literal) = &pair.value else {
        return None;
    };
    let Lit::Str(text) = &literal.lit else {
        return None;
    };
    Some(text.value())
}

fn lints_of(attribute: &Attribute) -> Option<Vec<String>> {
    let mut lints = Vec::new();
    attribute
        .parse_nested_meta(|meta| {
            if meta.path.is_ident("reason") {
                let _: Expr = meta.value()?.parse()?;
            } else {
                lints.push(path_text(&meta.path));
            }
            Ok(())
        })
        .ok()?;
    Some(lints)
}

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn binds_only_plain_names(tree: &UseTree) -> bool {
    fn names(tree: &UseTree, last: Option<&Ident>, bound: &mut Vec<String>) -> bool {
        match tree {
            UseTree::Name(name) => {
                let binding = if name.ident == "self" {
                    last.map(ToString::to_string)
                } else {
                    Some(name.ident.to_string())
                };
                bound.extend(binding);
                true
            }
            UseTree::Path(path) => names(&path.tree, Some(&path.ident), bound),
            UseTree::Group(group) => group.items.iter().all(|item| names(item, last, bound)),
            UseTree::Rename(_) | UseTree::Glob(_) => false,
        }
    }
    let mut bound = Vec::new();
    names(tree, None, &mut bound)
        && bound.iter().all(|name| {
            let name = name.trim_start_matches("r#");
            !MACROS.contains(&name) && !NAMES_AN_IMPORT_MAY_NOT_BIND.contains(&name)
        })
}

fn is_the_exact_entry_module(module: &ItemMod) -> bool {
    let Some((_, items)) = &module.content else {
        return false;
    };
    let [Item::Macro(call)] = items.as_slice() else {
        return false;
    };
    let [allowance] = module.attrs.as_slice() else {
        return false;
    };
    is_the_entry_allowance(allowance)
        && !is_raw(&module.ident)
        && matches!(module.vis, syn::Visibility::Inherited)
        && module.unsafety.is_none()
        && call.attrs.is_empty()
        && call.ident.is_none()
        && call.mac.path.leading_colon.is_none()
        && path_is(&call.mac.path, &ENTRY_MACRO)
        && matches!(call.mac.delimiter, MacroDelimiter::Paren(_))
        && syn::parse2::<Expr>(call.mac.tokens.clone())
            .is_ok_and(|expression| is_exactly_the_entry_closure(&expression))
}

fn path_is(path: &syn::Path, names: &[&str]) -> bool {
    path.segments.len() == names.len()
        && path
            .segments
            .iter()
            .zip(names)
            .all(|(segment, name)| segment.arguments.is_none() && segment.ident == name)
}

fn is_exactly_the_entry_closure(expression: &Expr) -> bool {
    let Expr::Closure(ExprClosure {
        attrs,
        lifetimes,
        constness,
        movability,
        asyncness,
        capture,
        inputs,
        body,
        ..
    }) = expression
    else {
        return false;
    };
    if !(attrs.is_empty()
        && lifetimes.is_none()
        && constness.is_none()
        && movability.is_none()
        && asyncness.is_none()
        && capture.is_none())
    {
        return false;
    }
    let mut inputs = inputs.iter();
    let (Some(Pat::Type(input)), None) = (inputs.next(), inputs.next()) else {
        return false;
    };
    let Pat::Ident(parameter) = input.pat.as_ref() else {
        return false;
    };
    if !(input.attrs.is_empty()
        && parameter.by_ref.is_none()
        && parameter.mutability.is_none()
        && parameter.subpat.is_none()
        && !is_raw(&parameter.ident)
        && is_a_reference_to_a_slice_of_u8(&input.ty))
    {
        return false;
    }
    let Expr::Call(call) = body.as_ref() else {
        return false;
    };
    let Expr::Path(callee) = call.func.as_ref() else {
        return false;
    };
    let mut arguments = call.args.iter();
    let (Some(Expr::Path(argument)), None) = (arguments.next(), arguments.next()) else {
        return false;
    };
    call.attrs.is_empty()
        && callee.qself.is_none()
        && callee.path.leading_colon.is_none()
        && path_is(&callee.path, &ENTRY_CALLEE)
        && argument.attrs.is_empty()
        && argument.path.is_ident(&parameter.ident)
}

fn is_a_reference_to_a_slice_of_u8(kind: &Type) -> bool {
    let Type::Reference(reference) = kind else {
        return false;
    };
    let Type::Slice(slice) = reference.elem.as_ref() else {
        return false;
    };
    let Type::Path(element) = slice.elem.as_ref() else {
        return false;
    };
    reference.lifetime.is_none() && reference.mutability.is_none() && element.path.is_ident("u8")
}

#[must_use]
pub fn resolved(from: &str, relative: &str) -> Option<String> {
    let steps: Vec<&str> = relative.split('/').collect();
    let plain = !relative.is_empty()
        && !relative.starts_with('/')
        && !relative.contains(['\\', ':', '\0'])
        && steps.iter().all(|step| !step.is_empty() && *step != ".");
    let climbs_first = steps
        .iter()
        .skip_while(|step| **step == "..")
        .all(|step| *step != "..");
    if !(plain && climbs_first) {
        return None;
    }
    let directory = from.rsplit_once('/').map_or("", |(directory, _)| directory);
    let mut parts: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for step in steps {
        if step == ".." {
            parts.pop()?;
        } else {
            parts.push(step);
        }
    }
    Some(parts.join("/"))
}
