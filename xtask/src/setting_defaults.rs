use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{
    ExprPath, ExprStruct, FieldValue, File, ImplItem, Item, ItemUse, Member, Stmt, TraitItem,
    UseTree,
};

use crate::test_only_code::{
    attributes_of_impl_item, attributes_of_item, attributes_of_trait_item, is_only_for_tests,
};

pub const SETTING_DEFAULT_PREFIX: &str = "DEFAULT_";
pub const SETTINGS_TABLE: &str = "crates/interfaces/src/settings_table.rs";
const SETTINGS_TABLE_CRATE: &str = "debar_interfaces";
const SETTING_TYPE: &str = "Setting";
const DEFAULT_FIELD: &str = "default";
const CRATE_ROOT: &str = "crate";
const THIS_MODULE: &str = "self";
const PARENT_MODULE: &str = "super";

pub type ItemPath = Vec<String>;

pub struct Reexport {
    pub module: ItemPath,
    pub written: ItemPath,
    pub exported_as: String,
}

#[must_use]
pub fn setting_default_paths(
    table: &File,
    reexports: &[Reexport],
    crates: &[&str],
) -> BTreeSet<ItemPath> {
    let mut reading = TableReading::default();
    reading.visit_file(table);
    let table_module = vec![SETTINGS_TABLE_CRATE.to_owned()];
    let aliases = reexport_targets(reexports, crates);
    reading
        .named_defaults
        .iter()
        .filter_map(|written| {
            let (first, rest) = written.split_first()?;
            let start = if rest.is_empty() || !crates.contains(&first.as_str()) {
                reading.imports.get(first).cloned()
            } else {
                None
            };
            let path = match start {
                Some(imported) => imported.into_iter().chain(rest.iter().cloned()).collect(),
                None => absolute_path(&table_module, written, crates),
            };
            Some(through_reexports(path, &aliases))
        })
        .collect()
}

#[must_use]
pub fn written_uses(tree: &UseTree) -> Vec<(ItemPath, String)> {
    let mut uses = Vec::new();
    collect_uses(tree, &mut Vec::new(), &mut uses);
    uses
}

#[must_use]
pub fn absolute_path(module: &[String], written: &[String], crates: &[&str]) -> ItemPath {
    let Some((first, rest)) = written.split_first() else {
        return module.to_vec();
    };
    let crate_root = || module.first().cloned().into_iter().collect::<ItemPath>();
    match first.as_str() {
        CRATE_ROOT => crate_root()
            .into_iter()
            .chain(rest.iter().cloned())
            .collect(),
        THIS_MODULE => module.iter().chain(rest).cloned().collect(),
        PARENT_MODULE => {
            let parent = module
                .get(..module.len().saturating_sub(1))
                .unwrap_or(module);
            absolute_path(parent, rest, crates)
        }
        name if crates.contains(&name) => written.to_vec(),
        _ => module.iter().chain(written).cloned().collect(),
    }
}

fn collect_uses(tree: &UseTree, prefix: &mut ItemPath, uses: &mut Vec<(ItemPath, String)>) {
    match tree {
        UseTree::Path(step) => {
            prefix.push(step.ident.to_string());
            collect_uses(&step.tree, prefix, uses);
            prefix.pop();
        }
        UseTree::Name(name) => {
            let name = name.ident.to_string();
            uses.push((prefix.iter().cloned().chain([name.clone()]).collect(), name));
        }
        UseTree::Rename(renamed) => uses.push((
            prefix
                .iter()
                .cloned()
                .chain([renamed.ident.to_string()])
                .collect(),
            renamed.rename.to_string(),
        )),
        UseTree::Group(group) => {
            for inner in &group.items {
                collect_uses(inner, prefix, uses);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn reexport_targets(reexports: &[Reexport], crates: &[&str]) -> BTreeMap<ItemPath, ItemPath> {
    reexports
        .iter()
        .map(|reexport| {
            let public: ItemPath = reexport
                .module
                .iter()
                .cloned()
                .chain([reexport.exported_as.clone()])
                .collect();
            (
                public,
                absolute_path(&reexport.module, &reexport.written, crates),
            )
        })
        .collect()
}

fn through_reexports(mut path: ItemPath, aliases: &BTreeMap<ItemPath, ItemPath>) -> ItemPath {
    for _ in 0..=aliases.len() {
        match aliases.get(&path) {
            Some(target) if *target != path => path.clone_from(target),
            Some(_) | None => break,
        }
    }
    path
}

#[derive(Default)]
struct TableReading {
    imports: BTreeMap<String, ItemPath>,
    named_defaults: Vec<ItemPath>,
    inside_a_setting: bool,
    inside_a_default: bool,
}

impl<'ast> Visit<'ast> for TableReading {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_only_for_tests(attributes_of_item(item)) {
            visit::visit_item(self, item);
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

    fn visit_stmt(&mut self, statement: &'ast Stmt) {
        let attributes = match statement {
            Stmt::Local(local) => local.attrs.as_slice(),
            Stmt::Macro(called) => called.attrs.as_slice(),
            Stmt::Item(_) | Stmt::Expr(..) => &[],
        };
        if !is_only_for_tests(attributes) {
            visit::visit_stmt(self, statement);
        }
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        for (written, bound_as) in written_uses(&item.tree) {
            self.imports.insert(bound_as, written);
        }
    }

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
        let outer = self.inside_a_default;
        self.inside_a_default |= self.inside_a_setting && is_a_default;
        visit::visit_field_value(self, field);
        self.inside_a_default = outer;
    }

    fn visit_expr_path(&mut self, path: &'ast ExprPath) {
        let names_a_default = path
            .path
            .segments
            .last()
            .is_some_and(|last| last.ident.to_string().starts_with(SETTING_DEFAULT_PREFIX));
        if self.inside_a_default && path.qself.is_none() && names_a_default {
            self.named_defaults.push(
                path.path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect(),
            );
        }
        visit::visit_expr_path(self, path);
    }
}
