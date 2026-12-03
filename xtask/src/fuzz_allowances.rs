use std::collections::BTreeSet;

use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{
    Attribute, Expr, ExprCall, ExprClosure, ExprPath, File, Item, ItemMacro, ItemMod, Lit, Meta,
    Pat, Token,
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
const RELAXING: [&str; 3] = ["allow", "expect", "warn"];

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
        for included in reading.included {
            if !seen.insert(included.clone()) {
                continue;
            }
            match read(&included) {
                Some(text) => pending.push((included, text)),
                None => findings.push(finding(
                    &path,
                    &format!("includes {included}, which cannot be read"),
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

struct Reading {
    path: String,
    findings: Vec<LintTableFinding>,
    included: Vec<String>,
    nesting: usize,
}

impl Reading {
    fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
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
            "cfg_attr" if relaxes_through_cfg_attr(attribute) => {
                self.refuse("carries a `cfg_attr` that relaxes a lint");
            }
            _ => {}
        }
    }

    fn out_of_line_module(&mut self, module: &ItemMod) {
        let path_attribute = module
            .attrs
            .iter()
            .find(|attribute| attribute.path().is_ident("path"));
        let named = path_attribute.and_then(|attribute| match &attribute.meta {
            Meta::NameValue(pair) => match &pair.value {
                Expr::Lit(literal) => match &literal.lit {
                    Lit::Str(text) => Some(text.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        });
        match (path_attribute, named) {
            (Some(_), Some(relative)) => {
                self.included.push(joined(&self.path, &relative));
            }
            (Some(_), None) => self.refuse("carries a `path` attribute that is not a string"),
            (None, _) => {
                let name = module.ident.to_string();
                self.included
                    .push(joined(&self.path, &format!("{name}.rs")));
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reading {
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        self.attribute(attribute, false);
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let is_the_entry = self.nesting == 0 && is_the_entry_module(module);
        for attribute in &module.attrs {
            self.attribute(attribute, is_the_entry);
        }
        let Some((_, items)) = &module.content else {
            self.out_of_line_module(module);
            return;
        };
        if is_the_entry {
            return;
        }
        self.nesting = self.nesting.saturating_add(1);
        for item in items {
            self.visit_item(item);
        }
        self.nesting = self.nesting.saturating_sub(1);
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        let what = if item.mac.path.is_ident("macro_rules") {
            "defines a macro, which could build a lint attribute"
        } else {
            "invokes a macro where items go, which could build a lint attribute"
        };
        self.refuse(what);
    }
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

fn relaxes_through_cfg_attr(attribute: &Attribute) -> bool {
    let Meta::List(list) = &attribute.meta else {
        return true;
    };
    let Ok(metas) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return true;
    };
    metas.iter().skip(1).any(relaxes_inside_cfg_attr)
}

fn relaxes_inside_cfg_attr(meta: &Meta) -> bool {
    let Some(name) = meta.path().get_ident().map(ToString::to_string) else {
        return false;
    };
    if RELAXING.contains(&name.as_str()) {
        return true;
    }
    let Meta::List(list) = meta else {
        return false;
    };
    if name != "cfg_attr" {
        return false;
    }
    let Ok(metas) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        return true;
    };
    metas.iter().skip(1).any(relaxes_inside_cfg_attr)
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
    callee == ENTRY_CALLEE && argument.path.is_ident(&parameter.ident)
}

fn joined(from: &str, relative: &str) -> String {
    let directory = from.rsplit_once('/').map_or("", |(directory, _)| directory);
    let mut parts: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}
