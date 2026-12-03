use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprCall, ExprClosure, ExprPath, File, Item, ItemExternCrate, ItemFn,
    ItemMacro, ItemMod, ItemUse, Lit, Macro, Meta, Pat, StmtMacro, UseTree,
};

use crate::lint_tables::LintTableFinding;

const SETUP_LINTS: [&str; 3] = [
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
];
const ENTRY_LINT: &str = "clippy::disallowed_types";
const ENTRY_MODULE: &str = "entry";
const ENTRY_MACRO: &str = "fuzz_target";
const ENTRY_CALLEE: [&str; 2] = ["super", "fuzzed"];
const ATTRIBUTES_THAT_STEER_THE_LINTS_OR_THE_SOURCE: [&str; 6] =
    ["allow", "expect", "warn", "cfg", "cfg_attr", "path"];
const MACROS_THAT_PULL_IN_FILES: [&str; 3] = ["include", "include_str", "include_bytes"];
const MACROS_THAT_ONLY_PRODUCE_A_VALUE_OR_A_PANIC: [&str; 14] = [
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "unreachable",
    "todo",
    "unimplemented",
    "print",
    "println",
    "eprint",
    "eprintln",
];

pub struct FuzzSource {
    pub path: String,
    pub text: String,
}

#[must_use]
pub fn is_fuzz_source(path: &str) -> bool {
    let is_rust = std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs");
    is_rust && (path.starts_with("fuzz/") || path.contains("/fuzz_targets/"))
}

pub fn fuzz_allowance_findings(
    roots: &[FuzzSource],
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<LintTableFinding> {
    let mut findings = Vec::new();
    let mut seen: BTreeSet<String> = roots.iter().map(|root| root.path.clone()).collect();
    let mut pending: Vec<(String, String)> = roots
        .iter()
        .map(|root| (root.path.clone(), root.text.clone()))
        .collect();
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
            let readable: Vec<(String, String)> = candidates
                .iter()
                .filter_map(|candidate| read(candidate).map(|text| (candidate.clone(), text)))
                .collect();
            match readable.as_slice() {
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
}

impl Reading {
    fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            crate_root: is_a_crate_root(path),
            findings: Vec::new(),
            included: Vec::new(),
            nesting: 0,
        }
    }

    fn file(&mut self, file: &File) {
        for attribute in &file.attrs {
            self.attribute(attribute, false);
        }
        for item in &file.items {
            self.visit_item(item);
        }
    }

    fn refuse(&mut self, relaxation: &str) {
        self.findings.push(finding(&self.path, relaxation));
    }

    fn attribute(&mut self, attribute: &Attribute, the_entry_allowance: bool) {
        if attribute
            .path()
            .segments
            .iter()
            .any(|segment| is_raw(&segment.ident))
        {
            self.refuse("carries an attribute named with a raw identifier");
            return;
        }
        let Some(name) = attribute.path().get_ident().map(ToString::to_string) else {
            return;
        };
        match name.as_str() {
            "allow" | "warn" | "expect" => {
                let Some(lints) = lints_of(attribute) else {
                    self.refuse(&format!("carries a `{name}` that cannot be read"));
                    return;
                };
                let inner = matches!(attribute.style, syn::AttrStyle::Inner(_));
                let stands = match name.as_str() {
                    "expect" => {
                        !inner
                            && lints
                                .iter()
                                .all(|lint| SETUP_LINTS.contains(&lint.as_str()))
                    }
                    "allow" => !inner && the_entry_allowance && lints == [ENTRY_LINT],
                    _ => false,
                };
                if !stands {
                    let style = if inner { "inner " } else { "" };
                    self.refuse(&format!(
                        "carries the {style}`{name}({})`",
                        lints.join(", ")
                    ));
                }
            }
            "cfg" | "cfg_attr" => {
                self.refuse(&format!(
                    "carries a `{name}`, which can select source the check does not read"
                ));
            }
            _ => {}
        }
    }

    fn out_of_line_module(&mut self, module: &ItemMod) {
        if self.nesting > 0 || !self.crate_root {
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
                let candidates: Option<Vec<String>> = [format!("{name}.rs"), format!("{name}/mod.rs")]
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
                    Some(placed) => self.included.push(vec![placed]),
                    None => self.refuse(
                        "carries a `path` that is absolute, empty-stepped or leaves the repository, which the check does not resolve as the compiler does",
                    ),
                },
                None => self.refuse("carries a `path` attribute that is not a plain string"),
            },
            _ => self.refuse("carries more than one `path` attribute"),
        }
    }
}

impl<'ast> Visit<'ast> for Reading {
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        self.attribute(attribute, false);
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let is_the_entry = self.nesting == 0 && is_the_entry_module(module);
        let inline = module.content.is_some();
        for attribute in &module.attrs {
            if inline && is_a_bare_cfg_test(attribute) {
                continue;
            }
            if attribute.path().is_ident("expect") {
                self.refuse("carries an `expect` on a module, which would cover its whole body");
            }
            self.attribute(attribute, is_the_entry);
        }
        let Some((_, items)) = &module.content else {
            self.out_of_line_module(module);
            return;
        };
        if is_the_entry {
            if let Some(Item::Macro(call)) = items.first()
                && names_an_attribute_that_steers(call.mac.tokens.clone())
            {
                self.refuse("holds an attribute inside the fuzz_target! call");
            }
            return;
        }
        self.nesting = self.nesting.saturating_add(1);
        for item in items {
            self.visit_item(item);
        }
        self.nesting = self.nesting.saturating_sub(1);
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        if function.sig.ident == "fuzzed"
            && function
                .attrs
                .iter()
                .any(|attribute| attribute.path().is_ident("expect"))
        {
            self.refuse("carries an `expect` on `fn fuzzed`, which would cover its whole body");
        }
        visit::visit_item_fn(self, function);
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        if renames_something(&item.tree) {
            self.refuse("renames an import with `as`, which could hide a macro under another name");
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, _item: &'ast ItemExternCrate) {
        self.refuse("declares an `extern crate`, which could rename a crate's macros");
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        let what = if item.mac.path.is_ident("macro_rules") {
            "defines a macro, which could build a lint attribute"
        } else {
            "invokes a macro where items go, which could build a lint attribute"
        };
        self.refuse(what);
    }

    fn visit_stmt_macro(&mut self, statement: &'ast StmtMacro) {
        let produces_only_a_value_or_a_panic = statement.mac.path.get_ident().is_some_and(|name| {
            MACROS_THAT_ONLY_PRODUCE_A_VALUE_OR_A_PANIC.contains(&name.to_string().as_str())
        });
        if !produces_only_a_value_or_a_panic {
            self.refuse(
                "invokes a macro as a statement, which could expand to items with lint attributes",
            );
        }
        visit::visit_stmt_macro(self, statement);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac.path.segments.last().is_some_and(|segment| {
            let name = segment.ident.to_string();
            MACROS_THAT_PULL_IN_FILES.contains(&name.trim_start_matches("r#"))
        }) {
            self.refuse("invokes a macro that pulls in a file the check does not read");
        }
        if names_an_attribute_that_steers(mac.tokens.clone()) {
            self.refuse("holds a lint, `cfg` or `path` attribute inside a macro invocation");
        }
        visit::visit_macro(self, mac);
    }
}

fn names_an_attribute_that_steers(tokens: TokenStream) -> bool {
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            TokenTree::Punct(hash) if hash.as_char() == '#' => {
                if matches!(tokens.peek(), Some(TokenTree::Punct(bang)) if bang.as_char() == '!') {
                    tokens.next();
                }
                if let Some(TokenTree::Group(group)) = tokens.peek()
                    && group.delimiter() == Delimiter::Bracket
                    && matches!(
                        group.stream().into_iter().next(),
                        Some(TokenTree::Ident(name))
                            if name.to_string().starts_with("r#")
                                || ATTRIBUTES_THAT_STEER_THE_LINTS_OR_THE_SOURCE
                                    .contains(&name.to_string().as_str())
                    )
                {
                    return true;
                }
            }
            TokenTree::Group(group) if names_an_attribute_that_steers(group.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_a_bare_cfg_test(attribute: &Attribute) -> bool {
    matches!(attribute.style, syn::AttrStyle::Outer)
        && attribute.path().is_ident("cfg")
        && attribute
            .parse_args::<syn::Ident>()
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

fn is_the_entry_module(module: &ItemMod) -> bool {
    if module.ident != ENTRY_MODULE {
        return false;
    }
    let Some((_, items)) = &module.content else {
        return false;
    };
    let [Item::Macro(call)] = items.as_slice() else {
        return false;
    };
    let names_the_macro = {
        let segments: Vec<String> = call
            .mac
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        segments == [ENTRY_MACRO] || segments == ["libfuzzer_sys", ENTRY_MACRO]
    };
    names_the_macro
        && call.attrs.is_empty()
        && syn::parse2::<Expr>(call.mac.tokens.clone())
            .is_ok_and(|expression| is_a_closure_handing_its_input_to_fuzzed(&expression))
}

fn is_a_closure_handing_its_input_to_fuzzed(expression: &Expr) -> bool {
    let Expr::Closure(ExprClosure { inputs, body, .. }) = expression else {
        return false;
    };
    let mut inputs = inputs.iter();
    let (Some(Pat::Type(input)), None) = (inputs.next(), inputs.next()) else {
        return false;
    };
    let Pat::Ident(parameter) = input.pat.as_ref() else {
        return false;
    };
    let Expr::Call(ExprCall { func, args, .. }) = body.as_ref() else {
        return false;
    };
    let Expr::Path(ExprPath { path, .. }) = func.as_ref() else {
        return false;
    };
    let mut arguments = args.iter();
    let (Some(Expr::Path(argument)), None) = (arguments.next(), arguments.next()) else {
        return false;
    };
    let callee: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    callee == ENTRY_CALLEE && argument.attrs.is_empty() && argument.path.is_ident(&parameter.ident)
}

fn is_raw(identifier: &syn::Ident) -> bool {
    identifier.to_string().starts_with("r#")
}

fn renames_something(tree: &UseTree) -> bool {
    match tree {
        UseTree::Rename(_) => true,
        UseTree::Path(path) => renames_something(&path.tree),
        UseTree::Group(group) => group.items.iter().any(renames_something),
        UseTree::Name(_) | UseTree::Glob(_) => false,
    }
}

fn resolved(from: &str, relative: &str) -> Option<String> {
    let steps: Vec<&str> = relative.split('/').collect();
    let plain = !relative.is_empty()
        && !relative.starts_with('/')
        && !relative.contains(['\\', ':', '\0'])
        && steps.iter().all(|step| !step.is_empty() && *step != ".");
    if !plain {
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
