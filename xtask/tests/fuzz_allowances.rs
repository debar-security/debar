#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use xtask::fuzz_allowances::{
    FuzzSource, FuzzTree, fuzz_allowance_findings, is_fuzz_source, resolved,
};
use xtask::fuzz_roots::{
    WorkspaceMember, fuzz_roots, is_a_recognised_fuzz_target_location, pinned_channel,
};
use xtask::fuzz_tree::{
    FuzzTreeReading, files_on_disk, fuzz_tree_symlinks, lies_under_a_symlink, list_directory,
    read_the_fuzz_tree, the_fuzz_tree_screen,
};

const TARGET_PATH: &str = "crates/formats/fuzz_targets/zip_members.rs";
const A_LIB: &str = "fuzz/src/lib.rs";
const A_ROOT: &str = "crates/scan/fuzz_targets/scan_core.rs";

const NOT_ON_THE_LIST: &str = "which the list does not allow in this place";

const A_TARGET: &str = r"
#[expect(clippy::unwrap_used, clippy::expect_used)]
fn opened_image() {}

fn fuzzed(data: &[u8]) { opened_image(); }

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
";

fn reasons_of(files: &[(&str, &str)], root: &str, symlinks: &[&str]) -> Vec<String> {
    reasons_with_unreadable(files, root, symlinks, &[])
}

fn reasons_with_unreadable(
    files: &[(&str, &str)],
    root: &str,
    symlinks: &[&str],
    unreadable: &[&str],
) -> Vec<String> {
    let texts: BTreeMap<String, String> = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    let sources = [FuzzSource {
        path: root.to_owned(),
        text: texts.get(root).cloned().unwrap_or_default(),
    }];
    let read = |path: &str| texts.get(path).cloned();
    let is_symlinked = |path: &str| {
        symlinks
            .iter()
            .any(|link| path == *link || path.starts_with(&format!("{link}/")))
    };
    fuzz_allowance_findings(
        &sources,
        &FuzzTree {
            read: &read,
            is_symlinked: &is_symlinked,
            list: &|_| Ok(Vec::new()),
            exists: &|path| texts.contains_key(path) || unreadable.contains(&path),
        },
    )
    .iter()
    .map(ToString::to_string)
    .collect()
}

fn reasons_in(text: &str) -> Vec<String> {
    reasons_of(&[(TARGET_PATH, text)], TARGET_PATH, &[])
}

fn reasons_in_a_lib(text: &str, others: &[(&str, &str)]) -> Vec<String> {
    let mut files = vec![(A_LIB, text)];
    files.extend_from_slice(others);
    reasons_of(&files, A_LIB, &[])
}

#[track_caller]
fn assert_refused_only_for(reasons: &[String], why: &str) {
    assert!(!reasons.is_empty(), "nothing was refused; wanted {why}");
    assert!(
        reasons.iter().all(|reason| reason.contains(why)),
        "wanted only {why}, got {reasons:#?}"
    );
}

#[track_caller]
fn assert_refused_for(reasons: &[String], why: &str) {
    assert!(
        reasons.iter().any(|reason| reason.contains(why)),
        "wanted {why}, got {reasons:#?}"
    );
}

#[track_caller]
fn assert_accepted(reasons: &[String]) {
    assert!(reasons.is_empty(), "{reasons:#?}");
}

#[track_caller]
fn assert_the_attribute_is_refused(text: &str, attribute_prefix: &str) {
    let reasons = reasons_in(text);
    assert_refused_for(&reasons, NOT_ON_THE_LIST);
    assert_refused_for(&reasons, &format!("`{attribute_prefix}"));
}

#[test]
fn a_target_in_the_shape_the_list_holds_is_accepted() {
    assert_accepted(&reasons_in(A_TARGET));
    let with_inner_attributes = format!("#![forbid(unsafe_code)]\n#![no_main]\n{A_TARGET}");
    assert_accepted(&reasons_in(&with_inner_attributes));
}

#[test]
fn an_inner_attribute_beyond_forbid_unsafe_code_and_no_main_is_refused() {
    for (attribute, prefix) in [
        (
            "#![forbid(clippy::unwrap_used)]",
            "#![forbid(clippy::unwrap_used)]",
        ),
        ("#![deny(clippy::unwrap_used)]", "#![deny("),
        ("#![warn(dead_code)]", "#![warn("),
        ("#![allow(dead_code)]", "#![allow(dead_code)]"),
        ("#![expect(clippy::unwrap_used)]", "#![expect("),
        ("#![cfg(test)]", "#![cfg"),
        ("#![recursion_limit = \"64\"]", "#![recursion_limit"),
        ("#![no_std]", "#![no_std]"),
    ] {
        let text = format!("{attribute}\n{A_TARGET}");

        assert_the_attribute_is_refused(&text, prefix);
    }
}

#[test]
fn the_allow_of_the_types_stands_only_on_the_entry_module() {
    let on_a_function = A_TARGET.replace(
        "fn fuzzed(data: &[u8]) { opened_image(); }",
        "#[allow(clippy::disallowed_types)]\nfn fuzzed(data: &[u8]) { opened_image(); }",
    );
    let on_another_module =
        format!("#[allow(clippy::disallowed_types)]\nmod elsewhere {{}}\n{A_TARGET}");
    let with_more_lints = A_TARGET.replace(
        "#[allow(clippy::disallowed_types)]",
        "#[allow(clippy::disallowed_types, clippy::indexing_slicing)]",
    );
    let at_the_top = format!("#![allow(clippy::disallowed_types)]\n{A_TARGET}");

    assert_the_attribute_is_refused(&on_a_function, "#[allow(clippy::disallowed_types)]");
    assert_the_attribute_is_refused(&on_another_module, "#[allow(clippy::disallowed_types)]");
    assert_the_attribute_is_refused(&at_the_top, "#![allow(clippy::disallowed_types)]");
    assert_the_attribute_is_refused(
        &with_more_lints,
        "#[allow(clippy::disallowed_types, clippy::indexing_slicing)]",
    );
}

#[test]
fn the_setup_expect_stands_only_on_a_top_level_function_other_than_fuzzed() {
    let unwrapping = "#[expect(clippy::unwrap_used)]";
    for text in [
        A_TARGET.replace(
            "fn fuzzed(data: &[u8]) { opened_image(); }",
            &format!("{unwrapping}\nfn fuzzed(data: &[u8]) {{ opened_image(); }}"),
        ),
        format!("{unwrapping}\nmod helpers {{}}\n{A_TARGET}"),
        format!("struct S;\n{unwrapping}\nimpl S {{}}\n{A_TARGET}"),
        format!("struct S;\nimpl S {{ {unwrapping} fn f(&self) {{}} }}\n{A_TARGET}"),
        format!("fn f() {{ {unwrapping} let x = 1; }}\n{A_TARGET}"),
        A_TARGET.replace(
            "fn fuzzed(data: &[u8]) { opened_image(); }",
            &format!(
                "fn fuzzed(data: &[u8]) {{ {unwrapping} let value = data.first(); opened_image(); }}"
            ),
        ),
        format!("fn f() {{ let _ = {unwrapping} 1; }}\n{A_TARGET}"),
        format!("fn f() {{ let _ = {unwrapping} || 1; }}\n{A_TARGET}"),
        format!("fn f() {{ {unwrapping} {{ }} }}\n{A_TARGET}"),
        format!("fn f() {{ {unwrapping} fn g() {{}} }}\n{A_TARGET}"),
        format!("mod m {{ {unwrapping} fn g() {{}} }}\n{A_TARGET}"),
    ] {
        assert_the_attribute_is_refused(&text, "#[expect(clippy::unwrap_used)]");
    }
    let inner = format!("#![expect(clippy::unwrap_used)]\n{A_TARGET}");
    assert_the_attribute_is_refused(&inner, "#![expect(clippy::unwrap_used)]");
    let raw_name = A_TARGET.replace("fn opened_image", "fn r#opened_image");
    assert_refused_for(&reasons_in(&raw_name), "uses a raw identifier");
}

#[test]
fn the_setup_expect_names_only_the_panicking_lints() {
    for lint in [
        "clippy::indexing_slicing",
        "clippy::arithmetic_side_effects",
        "clippy::as_conversions",
        "clippy::too_many_lines",
        "dead_code",
    ] {
        let text = A_TARGET.replace("clippy::expect_used", lint);

        assert_the_attribute_is_refused(&text, &format!("#[expect(clippy::unwrap_used, {lint})]"));
    }
    let with_a_reason = A_TARGET.replace(
        "#[expect(clippy::unwrap_used, clippy::expect_used)]",
        "#[expect(clippy::unwrap_used, reason = \"a fixed image opens\")]",
    );
    assert_accepted(&reasons_in(&with_a_reason));
}

#[test]
fn a_cfg_stands_only_as_a_bare_test_on_an_inline_module() {
    let shared = ("fuzz/src/shared.rs", "fn x() {}");
    let out_of_line = ("fuzz/src/out_of_line.rs", "fn x() {}");
    for (conditional, prefix, others) in [
        (
            "#[cfg(feature = \"other\")]\nfn selected() {}",
            "#[cfg",
            vec![],
        ),
        ("#[cfg(not(test))]\nmod elsewhere {}", "#[cfg", vec![]),
        ("#[cfg(test)]\nfn selected() {}", "#[cfg", vec![]),
        ("#[cfg(test)]\nmod out_of_line;", "#[cfg", vec![out_of_line]),
        (
            "#[cfg_attr(feature = \"other\", path = \"other.rs\")]\nmod shared;",
            "#[cfg_attr",
            vec![shared],
        ),
        (
            "#[cfg_attr(test, derive(Debug))]\nstruct S;",
            "#[cfg_attr",
            vec![],
        ),
    ] {
        let text = format!("{conditional}\n{A_TARGET}");
        let reasons = reasons_in_a_lib(&text, &others);

        assert_refused_only_for(&reasons, NOT_ON_THE_LIST);
        assert_refused_for(&reasons, &format!("`{prefix}"));
    }
    let accepted =
        format!("#[cfg(test)]\nmod tests {{\n    #[test]\n    fn it_works() {{}}\n}}\n{A_TARGET}");
    assert_accepted(&reasons_in(&accepted));
}

#[test]
fn a_test_attribute_stands_only_on_a_function_inside_a_test_module() {
    let outside = format!("#[test]\nfn it_works() {{}}\n{A_TARGET}");
    let in_a_plain_module = format!("mod plain {{ #[test] fn it_works() {{}} }}\n{A_TARGET}");
    let on_a_struct = format!("#[cfg(test)]\nmod tests {{ #[test] struct S; }}\n{A_TARGET}");

    assert_the_attribute_is_refused(&outside, "#[test]");
    assert_the_attribute_is_refused(&in_a_plain_module, "#[test]");
    assert_the_attribute_is_refused(&on_a_struct, "#[test]");
}

#[test]
fn derives_stand_only_as_standard_ones_on_a_struct_or_an_enum() {
    let accepted = format!(
        "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]\nstruct S;\n#[derive(Debug)]\nenum E {{ A }}\n{A_TARGET}"
    );
    assert_accepted(&reasons_in(&accepted));

    let custom = format!("#[derive(Serialize)]\nstruct S;\n{A_TARGET}");
    let on_a_function = format!("#[derive(Debug)]\nfn f() {{}}\n{A_TARGET}");
    let on_a_field = format!("struct S {{ #[derive(Debug)] a: u8 }}\n{A_TARGET}");
    assert_the_attribute_is_refused(&custom, "#[derive");
    assert_the_attribute_is_refused(&on_a_function, "#[derive");
    assert_the_attribute_is_refused(&on_a_field, "#[derive");
}

#[test]
fn must_use_and_the_global_allocator_stand_only_where_listed() {
    let accepted = format!(
        "#[must_use]\nfn f() -> u8 {{ 1 }}\nstruct S;\nimpl S {{ #[must_use] fn g(&self) -> u8 {{ 1 }} }}\n#[global_allocator]\nstatic ALLOCATOR: Allocator = Allocator;\n{A_TARGET}"
    );
    assert_accepted(&reasons_in(&accepted));

    let on_a_trait_method = format!("trait T {{ #[must_use] fn m(&self) -> u8; }}\n{A_TARGET}");
    assert_accepted(&reasons_in(&on_a_trait_method));
    let on_a_trait_const = format!("trait T {{ #[must_use] const C: u8; }}\n{A_TARGET}");
    assert_the_attribute_is_refused(&on_a_trait_const, "#[must_use");

    let with_an_argument = format!("#[must_use = \"why\"]\nfn f() -> u8 {{ 1 }}\n{A_TARGET}");
    let allocator_on_a_function = format!("#[global_allocator]\nfn f() {{}}\n{A_TARGET}");
    let must_use_on_a_struct = format!("#[must_use]\nstruct S;\n{A_TARGET}");
    assert_the_attribute_is_refused(&with_an_argument, "#[must_use");
    assert_the_attribute_is_refused(&allocator_on_a_function, "#[global_allocator]");
    assert_the_attribute_is_refused(&must_use_on_a_struct, "#[must_use");
}

#[test]
fn every_attribute_off_the_list_is_refused_in_any_position() {
    for (text, prefix) in [
        (format!("#[inline]\nfn f() {{}}\n{A_TARGET}"), "#[inline]"),
        (
            format!("#[macro_use]\nmod m {{}}\n{A_TARGET}"),
            "#[macro_use]",
        ),
        (format!("#[doc(hidden)]\nfn f() {{}}\n{A_TARGET}"), "#[doc"),
        (
            format!("#[deprecated]\nfn f() {{}}\n{A_TARGET}"),
            "#[deprecated]",
        ),
        (
            format!("#[rustfmt::skip]\nfn f() {{}}\n{A_TARGET}"),
            "#[rustfmt::skip]",
        ),
        (
            format!("#[clippy::cognitive_complexity = \"1\"]\nfn f() {{}}\n{A_TARGET}"),
            "#[clippy::cognitive_complexity",
        ),
        (
            format!("struct S {{ #[allow(dead_code)] a: u8 }}\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
        (
            format!("fn f(#[allow(dead_code)] a: u8) {{}}\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
        (
            format!("enum E {{ #[allow(dead_code)] A }}\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
        (
            format!("fn f() {{ match 1 {{ #[allow(dead_code)] _ => {{}} }} }}\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
        (
            format!("fn f<#[allow(dead_code)] T>() {{}}\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
        (
            format!("#[allow(dead_code)]\nuse std::io::Write;\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
        (
            format!("#[allow(dead_code)]\nconst X: u8 = 1;\n{A_TARGET}"),
            "#[allow(dead_code)]",
        ),
    ] {
        assert_the_attribute_is_refused(&text, prefix);
    }
}

#[test]
fn a_raw_identifier_is_refused_wherever_it_stands() {
    for (text, why) in [
        (
            format!("#[r#allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"),
            "`#[r#allow(clippy::indexing_slicing)]`",
        ),
        (
            format!("#[r#cfg(test)]\nmod m {{}}\n{A_TARGET}"),
            "`#[r#cfg",
        ),
        (format!("#[r#test]\nfn f() {{}}\n{A_TARGET}"), "`#[r#test]`"),
        (
            format!("fn r#loop() {{}}\n{A_TARGET}"),
            "uses a raw identifier",
        ),
        (format!("struct r#S;\n{A_TARGET}"), "uses a raw identifier"),
        (
            format!("pub(in crate::r#type) mod m {{}}\n{A_TARGET}"),
            "uses a raw identifier",
        ),
    ] {
        assert_refused_for(&reasons_in(&text), why);
    }
    assert_accepted(&reasons_in(&format!(
        "pub(in crate::outer) mod m {{}}\n{A_TARGET}"
    )));
}

#[test]
fn only_the_listed_std_macros_are_allowed_and_only_as_expressions_or_statements() {
    let accepted = format!(
        "fn f() {{ let v = vec![1, 2]; let w = vec![0u8; 4]; assert!(v.len() == 2, \"{{}}\", 1); assert_eq!(v, v); debug_assert!(true); \
         let s = format!(\"{{}}\", 1); let _ = matches!(v.len(), 1 | 2 if true); write!(s, \"x\").ok(); println!(\"x\"); eprintln!(\"x\"); \
         if false {{ panic!(\"x\"); }} if false {{ unreachable!(); }} let _ = (w, s); }}\n{A_TARGET}"
    );
    assert_accepted(&reasons_in(&accepted));

    let not_held = "which the list of macros does not hold";
    let not_plain = "with arguments that are not plain expressions";
    for (call, why) in [
        ("elsewhere::generate!();", not_held),
        ("std::vec![1];", not_held),
        ("thread_local! { static X: u8 = 0; }", not_held),
        ("include!(\"x.in\");", not_held),
        ("let _ = include_str!(\"x.in\");", not_held),
        ("let _ = r#include!(\"x.in\");", not_held),
        ("let _ = cfg!(test);", not_held),
        ("let _ = vec![evil!()];", not_held),
        ("assert!(include!(\"x.in\"));", not_held),
        ("assert!(a => b);", not_plain),
        ("let _ = matches!(1);", not_plain),
    ] {
        let text = format!("fn f() {{ {call} }}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), why);
    }
}

#[test]
fn an_attribute_among_the_arguments_of_an_allowed_macro_is_refused_as_an_attribute() {
    for hidden in [
        "let _ = vec![{ #[allow(clippy::indexing_slicing)] 1 }];",
        "let _ = vec![{ #[expect(clippy::indexing_slicing)] 1 }];",
        "assert!({ #![allow(clippy::indexing_slicing)] true });",
        "let _ = format!(\"{}\", { #[cfg(test)] 1 });",
        "let _ = matches!(1, 1 if { #[allow(dead_code)] true });",
    ] {
        let text = format!("fn hiding() {{ {hidden} }}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), NOT_ON_THE_LIST);
    }
}

#[test]
fn a_macro_is_refused_where_items_impl_items_trait_items_patterns_and_types_go() {
    for (text, why) in [
        ("macro_rules! m { () => {}; }", "where items go"),
        ("m!();", "where items go"),
        ("vec![1];", "where items go"),
        ("struct S; impl S { m!(); }", "inside an impl block"),
        ("trait T { m!(); }", "inside a trait"),
        ("fn f() { let m!() = 1; }", "in a pattern"),
        ("fn f(_x: m!()) {}", "in a type"),
    ] {
        let text = format!("{text}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), why);
    }
}

#[test]
fn an_import_stands_only_when_it_binds_plain_names_the_check_does_not_reserve() {
    assert_accepted(&reasons_in(&format!(
        "use std::io::{{Read, Write}};\n{A_TARGET}"
    )));
    let why = "imports with a glob, a rename or a name the check reserves";
    for import in [
        "use std::include as inc;",
        "use std::include as assert;",
        "use std::io::Write as _;",
        "use std::{assert_eq, include as inc};",
        "use evil::*;",
        "use evil::assert;",
        "use evil::{vec, other};",
        "use evil::libfuzzer_sys;",
        "use evil::fuzz_target;",
        "use evil::fuzzed;",
        "use evil::matches;",
    ] {
        let text = format!("{import}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), why);
    }
}

#[test]
fn an_extern_crate_a_union_and_an_extern_block_are_refused() {
    for item in [
        "extern crate std as elsewhere;",
        "extern crate alloc;",
        "union U { a: u8 }",
        "extern \"C\" { fn f(); }",
    ] {
        let text = format!("{item}\n{A_TARGET}");

        assert_refused_only_for(
            &reasons_in(&text),
            "declares an item the list does not allow",
        );
    }
}

#[test]
fn the_entry_module_is_exactly_the_fuzz_target_call_by_its_full_path() {
    let call = "libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));";
    for (changed, replacement) in [
        ("mod entry {", "mod entryway {"),
        ("libfuzzer_sys::fuzz_target!", "fuzz_target!"),
        (
            "libfuzzer_sys::fuzz_target!",
            "::libfuzzer_sys::fuzz_target!",
        ),
        ("libfuzzer_sys::fuzz_target!", "evil::fuzz_target!"),
        ("|data: &[u8]|", "|data: &'static [u8]|"),
        ("|data: &[u8]|", "|data: &mut [u8]|"),
        ("|data: &[u8]|", "|data: &[u8; 4]|"),
        ("|data: &[u8]|", "|data: &[i8]|"),
        ("|data: &[u8]|", "|data: &Vec<u8>|"),
        ("|data: &[u8]|", "move |data: &[u8]|"),
        ("|data: &[u8]|", "|mut data: &[u8]|"),
        ("|data: &[u8]|", "|data: &[u8], more: u8|"),
        (
            "|data: &[u8]|",
            "|#[allow(clippy::indexing_slicing)] data: &[u8]|",
        ),
        ("|data: &[u8]|", "|data|"),
        ("|data: &[u8]|", "async |data: &[u8]|"),
        ("|data: &[u8]|", "static |data: &[u8]|"),
        ("|data: &[u8]|", "const |data: &[u8]|"),
        ("|data: &[u8]|", "|ref data: &[u8]|"),
        ("super::fuzzed(data)", "<u8 as super>::fuzzed(data)"),
        ("super::fuzzed(data)", "::fuzzed(data)"),
        ("super::fuzzed(data)", "super::fuzzed(<u8>::data)"),
        ("|data: &[u8]|", "|data: &[<u8>::u8]|"),
        ("|data: &[u8]|", "for<'a> |data: &[u8]|"),
        ("|data: &[u8]|", "|data @ _: &[u8]|"),
        (
            "|data: &[u8]| super::fuzzed(data)",
            "|r#data: &[u8]| super::fuzzed(r#data)",
        ),
        (
            "|data: &[u8]| super::fuzzed(data)",
            "#[allow(clippy::indexing_slicing)] |data: &[u8]| super::fuzzed(data)",
        ),
        (
            "|data: &[u8]| super::fuzzed(data)",
            "|data: &[u8]| #[allow(clippy::indexing_slicing)] super::fuzzed(data)",
        ),
        ("mod entry {", "unsafe mod entry {"),
        (
            "libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));",
            "libfuzzer_sys::fuzz_target!{|data: &[u8]| super::fuzzed(data)}",
        ),
        (
            "libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));",
            "libfuzzer_sys::fuzz_target![|data: &[u8]| super::fuzzed(data)];",
        ),
        (
            "libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));",
            "libfuzzer_sys::fuzz_target! named (|data: &[u8]| super::fuzzed(data));",
        ),
        (
            "libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));",
            "#[allow(clippy::indexing_slicing)]\n    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));",
        ),
        ("super::fuzzed(data)", "super::elsewhere(data)"),
        ("super::fuzzed(data)", "super::fuzzed(&data)"),
        ("super::fuzzed(data)", "super::fuzzed(other)"),
        ("super::fuzzed(data)", "{ super::fuzzed(data) }"),
        (
            "super::fuzzed(data)",
            "super::fuzzed(#[allow(clippy::indexing_slicing)] data)",
        ),
        ("super::fuzzed(data)", "crate::fuzzed(data)"),
        ("super::fuzzed(data)", "fuzzed(data)"),
        ("super::fuzzed(data)", "self::fuzzed(data)"),
        ("super::fuzzed(data)", "super::fuzzed(data, data)"),
        (
            call,
            "libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));\n    fn smuggled() {}",
        ),
        (
            "#[allow(clippy::disallowed_types)]\nmod entry",
            "#[allow(clippy::disallowed_types)]\n#[expect(clippy::unwrap_used)]\nmod entry",
        ),
        (
            "#[allow(clippy::disallowed_types)]\nmod entry",
            "#[allow(clippy::disallowed_types)]\npub mod entry",
        ),
    ] {
        let text = A_TARGET.replace(changed, replacement);
        let reasons = reasons_in(&text);

        assert!(!reasons.is_empty(), "{replacement}");
        assert_refused_for(&reasons, "which the list does not allow");
    }
    assert_accepted(&reasons_in(&A_TARGET.replace("data", "bytes")));
}

#[test]
fn only_an_entry_module_at_the_top_of_the_file_counts() {
    let entry = "#[allow(clippy::disallowed_types)]\nmod entry {\n    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));\n}\n";
    for text in [
        format!("fn fuzzed(data: &[u8]) {{ {entry} }}\n"),
        format!("fn fuzzed(data: &[u8]) {{ if data.is_empty() {{ {entry} }} }}\n"),
        format!(
            "struct Holder;\nimpl Holder {{ fn method() {{ {entry} }} }}\nfn fuzzed(data: &[u8]) {{}}\n"
        ),
        format!("mod outer {{ {entry} }}\nfn fuzzed(data: &[u8]) {{}}\n"),
    ] {
        assert_refused_for(
            &reasons_in(&text),
            "declares no `mod entry` of the exact form the list allows",
        );
    }
}

#[test]
fn a_nested_or_out_of_line_entry_module_is_refused() {
    let nested = A_TARGET.replace(
        "#[allow(clippy::disallowed_types)]\nmod entry {",
        "mod outer {\n#[allow(clippy::disallowed_types)]\nmod entry {",
    ) + "}\n";
    let out_of_line_entry = format!("#[allow(clippy::disallowed_types)]\nmod entry;\n{A_TARGET}");

    assert_refused_for(&reasons_in(&nested), NOT_ON_THE_LIST);
    assert_refused_for(
        &reasons_in(&out_of_line_entry),
        "that is not exactly the `fuzz_target!` call",
    );
}

#[test]
fn a_bracket_hash_inside_a_string_or_a_comment_hides_nothing_after_it() {
    let in_a_string = format!(
        "const HIDING: &str = \"#[\";\n#[allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"
    );
    let in_a_comment = format!(
        "// #[ is only a comment\n/* and #![ here */\n#[allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"
    );

    for text in [in_a_string, in_a_comment] {
        assert_the_attribute_is_refused(&text, "#[allow(clippy::indexing_slicing)]");
    }
}

fn root_including(declaration: &str) -> String {
    format!("{declaration}\n{A_TARGET}")
}

#[test]
fn a_module_a_crate_root_includes_by_a_plain_path_is_read_too() {
    let root = root_including("#[path = \"../tests/modules/shared.rs\"]\nmod shared;");
    let shared_path = "crates/scan/tests/modules/shared.rs";

    let relaxed = reasons_of(
        &[
            (A_ROOT, &root),
            (shared_path, "#![allow(dead_code)]\npub fn used() {}"),
        ],
        A_ROOT,
        &[],
    );
    let clean = reasons_of(
        &[(A_ROOT, &root), (shared_path, "pub fn used() {}")],
        A_ROOT,
        &[],
    );

    assert_refused_only_for(&relaxed, "`#![allow(dead_code)]`");
    assert_refused_only_for(&relaxed, shared_path);
    assert_accepted(&clean);
}

#[test]
fn a_module_a_crate_root_declares_without_a_path_is_read_from_the_file_the_compiler_picks() {
    let root = root_including("mod shared;");

    for shared_path in ["fuzz/src/shared.rs", "fuzz/src/shared/mod.rs"] {
        assert_accepted(&reasons_in_a_lib(&root, &[(shared_path, "fn x() {}")]));
        let relaxing = "#[allow(clippy::indexing_slicing)]\nfn x() {}";
        let reasons = reasons_in_a_lib(&root, &[(shared_path, relaxing)]);
        assert_refused_only_for(&reasons, "`#[allow(clippy::indexing_slicing)]`");
        assert_refused_only_for(&reasons, shared_path);
    }
}

#[test]
fn an_include_that_cannot_be_resolved_exactly_is_refused_for_that() {
    let both = reasons_in_a_lib(
        &root_including("mod shared;"),
        &[
            ("fuzz/src/shared.rs", "fn x() {}"),
            ("fuzz/src/shared/mod.rs", "fn x() {}"),
        ],
    );
    let neither = reasons_in_a_lib(&root_including("mod shared;"), &[]);
    let one_unreadable = reasons_with_unreadable(
        &[
            (A_LIB, &root_including("mod shared;")),
            ("fuzz/src/shared/mod.rs", "fn x() {}"),
        ],
        A_LIB,
        &[],
        &["fuzz/src/shared.rs"],
    );
    let the_other_unreadable = reasons_with_unreadable(
        &[
            (A_LIB, &root_including("mod shared;")),
            ("fuzz/src/shared.rs", "fn x() {}"),
        ],
        A_LIB,
        &[],
        &["fuzz/src/shared/mod.rs"],
    );
    let one_alone = reasons_in_a_lib(
        &root_including("mod shared;"),
        &[("fuzz/src/shared/mod.rs", "fn x() {}")],
    );
    let not_a_string = reasons_in_a_lib(
        &root_including("#[path = concat!(\"a\", \".rs\")]\nmod shared;"),
        &[
            ("fuzz/src/a.rs", "fn x() {}"),
            ("fuzz/src/shared.rs", "fn x() {}"),
        ],
    );
    let twice = reasons_in_a_lib(
        &root_including("#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod shared;"),
        &[
            ("fuzz/src/a.rs", "fn x() {}"),
            ("fuzz/src/b.rs", "fn x() {}"),
        ],
    );

    assert_refused_only_for(&both, "which is ambiguous");
    assert_refused_only_for(&neither, "which cannot be read");
    assert_refused_only_for(&one_unreadable, "which is ambiguous");
    assert_refused_only_for(&the_other_unreadable, "which is ambiguous");
    assert_accepted(&one_alone);
    assert_refused_only_for(&not_a_string, "is not a plain string");
    assert_refused_only_for(&twice, "more than one `path` attribute");
}

#[test]
fn an_out_of_line_module_inside_an_inline_one_or_outside_a_crate_root_is_refused_for_that() {
    let inside_an_inline_module = root_including("mod outer {\n#[path = \"a.rs\"]\nmod shared;\n}");
    let why = "declares an out-of-line module outside the top level of a crate root";

    let inside = reasons_of(
        &[
            (A_ROOT, &inside_an_inline_module),
            ("crates/scan/fuzz_targets/a.rs", "fn x() {}"),
        ],
        A_ROOT,
        &[],
    );
    let outside = reasons_of(
        &[
            ("fuzz/src/helper.rs", "mod shared;"),
            ("fuzz/src/shared.rs", "fn x() {}"),
        ],
        "fuzz/src/helper.rs",
        &[],
    );

    assert_refused_for(&inside, why);
    assert_refused_only_for(&outside, why);
    for block in [
        "fn f() { mod shared; }",
        "fn f() { #[path = \"a.rs\"] mod shared; }",
        "const C: u8 = { #[path = \"a.rs\"] mod shared; 0 };",
        "fn f() { if true { mod shared; } }",
        "fn f() { let _ = || { mod shared; }; }",
        "struct S; impl S { fn m() { mod shared; } }",
    ] {
        let reasons = reasons_of(
            &[
                (A_ROOT, &root_including(block)),
                ("crates/scan/fuzz_targets/shared.rs", "fn x() {}"),
                ("crates/scan/fuzz_targets/a.rs", "fn x() {}"),
            ],
            A_ROOT,
            &[],
        );

        assert_refused_for(&reasons, why);
    }
}

#[test]
fn a_file_a_crate_root_includes_cannot_include_another_or_be_a_crate_root_itself() {
    let root = root_including("#[path = \"../helpers/one.rs\"]\nmod one;");
    let transitive = reasons_in_a_lib(
        &root,
        &[
            ("fuzz/helpers/one.rs", "#[path = \"two.rs\"]\nmod two;"),
            ("fuzz/helpers/two.rs", "fn x() {}"),
        ],
    );
    let a_root_as_the_include = reasons_in_a_lib(
        &root_including("#[path = \"../fuzz_targets/one.rs\"]\nmod one;"),
        &[("fuzz/fuzz_targets/one.rs", "fn x() {}")],
    );

    assert_refused_only_for(
        &transitive,
        "declares an out-of-line module outside the top level of a crate root",
    );
    assert_refused_only_for(&a_root_as_the_include, "which is itself a crate root");
}

#[test]
fn a_path_the_check_resolves_exactly_is_followed_and_any_other_is_refused_for_that() {
    let including = |path: &str| format!("#[path = \"{path}\"]\nmod shared;\n{A_TARGET}");
    assert_accepted(&reasons_in_a_lib(
        &including("../../acceptance/src/shared.rs"),
        &[("acceptance/src/shared.rs", "fn x() {}")],
    ));

    for refused in [
        "/etc/shared.rs",
        "../../../shared.rs",
        "../../../../shared.rs",
        "./shared.rs",
        "dir//shared.rs",
        "dir\\\\shared.rs",
        "dir/../shared.rs",
        "../dir/../shared.rs",
        "",
    ] {
        let reasons = reasons_in_a_lib(
            &including(refused),
            &[("shared.rs", "fn x() {}"), ("fuzz/shared.rs", "fn x() {}")],
        );

        assert_refused_only_for(
            &reasons,
            "carries a `path` that is absolute, empty-stepped, climbs after a plain step or leaves the repository",
        );
    }
    assert_eq!(
        resolved("fuzz/src/lib.rs", "../x.rs").as_deref(),
        Some("fuzz/x.rs")
    );
    assert_eq!(resolved("fuzz/src/lib.rs", "a/../x.rs"), None);
}

#[test]
fn a_root_or_an_include_that_is_or_lies_under_a_symlink_is_refused_for_that() {
    let root_text = root_including("#[path = \"../../acceptance/src/shared.rs\"]\nmod shared;");
    let files = [
        (A_LIB, root_text.as_str()),
        ("acceptance/src/shared.rs", "fn x() {}"),
    ];

    assert_refused_only_for(
        &reasons_of(&files, A_LIB, &["acceptance"]),
        "which is, or lies under, a symlink",
    );
    assert_refused_only_for(
        &reasons_of(&files, A_LIB, &["fuzz/src"]),
        "is, or lies under, a symlink",
    );
    assert_accepted(&reasons_of(&files, A_LIB, &[]));
}

#[test]
fn a_source_that_does_not_parse_is_refused() {
    assert_refused_only_for(&reasons_in("fn ("), "does not parse");
}

#[test]
fn fuzz_sources_are_the_fuzz_library_and_every_fuzz_target_file() {
    assert!(is_fuzz_source("fuzz/src/produced_bytes_oracle.rs"));
    assert!(is_fuzz_source("fuzz/fuzz_targets/image_open.rs"));
    assert!(is_fuzz_source("crates/scan/fuzz_targets/scan_core.rs"));
    assert!(!is_fuzz_source("crates/scan/src/scan.rs"));
    assert!(!is_fuzz_source("fuzz/Cargo.toml"));
}

const A_MANIFEST: &str = r#"
[package]
name = "debar-fuzz"
version = "0.0.0"
edition = "2024"
license = "MPL-2.0"
publish = false

[package.metadata]
cargo-fuzz = true

[dependencies]
cap = { version = "=0.1.2", default-features = false }
debar-image = { path = "../crates/image" }
flate2 = { version = "=1.1.11", default-features = false, features = ["rust_backend"] }
libfuzzer-sys = "=0.4.13"

[workspace]
members = ["."]

[lints.rust]
unsafe_code = "forbid"

[[bin]]
name = "image_open"
path = "fuzz_targets/image_open.rs"
test = false
doc = false
bench = false

[[bin]]
name = "scan_core"
path = "../crates/scan/fuzz_targets/scan_core.rs"
test = false
doc = false
bench = false
"#;

fn roots_of(manifest: &str, tracked: &[&str]) -> (Vec<String>, Vec<String>) {
    let tracked: Vec<String> = tracked.iter().map(|path| (*path).to_owned()).collect();
    let members = [
        WorkspaceMember {
            name: "debar-image".to_owned(),
            directory: "crates/image".to_owned(),
        },
        WorkspaceMember {
            name: "debar-scan".to_owned(),
            directory: "crates/scan".to_owned(),
        },
    ];
    let (roots, findings) = fuzz_roots(manifest, &tracked, &members);
    (roots, findings.iter().map(ToString::to_string).collect())
}

const THE_DECLARED_TARGETS: [&str; 3] = [
    "fuzz/src/lib.rs",
    "fuzz/fuzz_targets/image_open.rs",
    "crates/scan/fuzz_targets/scan_core.rs",
];

#[test]
fn the_roots_are_the_library_and_every_declared_target_in_a_recognised_location() {
    let (roots, findings) = roots_of(A_MANIFEST, &THE_DECLARED_TARGETS);

    assert_accepted(&findings);
    assert_eq!(
        roots,
        [
            "crates/scan/fuzz_targets/scan_core.rs",
            "fuzz/fuzz_targets/image_open.rs",
            "fuzz/src/lib.rs",
        ]
    );
}

#[test]
fn a_declared_target_outside_the_recognised_locations_is_refused() {
    let unrecognised = "which is not in a recognised fuzz-target location";
    for (declaration, why) in [
        (
            "[[bin]]\nname = \"x\"\npath = \"src/bin/x.rs\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        (
            "[[bin]]\nname = \"x\"\npath = \"../acceptance/src/x.rs\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        (
            "[[bin]]\nname = \"x\"\npath = \"fuzz_targets/x.txt\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        (
            "[[bin]]\nname = \"x\"\npath = \"fuzz_targets/a/b.rs\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        (
            "[[bin]]\nname = \"x\"\npath = \"/etc/x.rs\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        (
            "[[bin]]\nname = \"x\"\npath = \"fuzz_targets/../src/x.rs\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        (
            "[[bin]]\nname = \"x\"\npath = \"src/lib.rs\"\ntest = false\ndoc = false\nbench = false",
            unrecognised,
        ),
        ("[lib]\npath = \"src/other.rs\"", unrecognised),
        ("[lib]\npath = \"fuzz_targets/x.rs\"", unrecognised),
        (
            "[[bin]]\nname = \"x\"\ntest = false\ndoc = false\nbench = false",
            "declares a target without a plain `path`",
        ),
    ] {
        let manifest = format!("{A_MANIFEST}\n{declaration}\n");
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, why);
    }
}

#[test]
fn a_target_kind_or_key_the_schema_does_not_hold_is_refused() {
    for declaration in [
        "[[example]]\nname = \"x\"\npath = \"fuzz_targets/x.rs\"",
        "[[test]]\nname = \"x\"\npath = \"fuzz_targets/x.rs\"",
        "[[bench]]\nname = \"x\"\npath = \"fuzz_targets/x.rs\"",
    ] {
        let manifest = format!("{A_MANIFEST}\n{declaration}\n");
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "which the manifest schema does not hold");
    }
    for key in [
        "required-features = [\"x\"]",
        "harness = false",
        "crate-type = [\"cdylib\"]",
        "edition = \"2015\"",
        "proc-macro = true",
    ] {
        let manifest = format!(
            "{A_MANIFEST}\n[[bin]]\nname = \"x\"\npath = \"fuzz_targets/x.rs\"\ntest = false\ndoc = false\nbench = false\n{key}\n"
        );
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "declares a target with `");
        assert_refused_for(&findings, "which the manifest schema does not hold");
    }
}

#[test]
fn a_manifest_key_the_schema_does_not_hold_is_refused() {
    for declaration in [
        "cargo-features = [\"edition2024\"]",
        "[profile.dev]\nopt-level = 1",
        "[patch.crates-io]\ncap = { path = \"../x\" }",
        "[replace]\n\"cap:0.1.2\" = { path = \"../x\" }",
        "[target.'cfg(unix)'.dependencies]\nx = \"=1.0.0\"",
        "[build-dependencies]\nx = \"=1.0.0\"",
        "[dev-dependencies]\nx = \"=1.0.0\"",
        "[features]\ndefault = []",
    ] {
        let manifest = format!("{declaration}\n{A_MANIFEST}");
        let manifest = if declaration.starts_with("cargo-features") {
            manifest
        } else {
            format!("{A_MANIFEST}\n{declaration}\n")
        };
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "which the manifest schema does not hold");
    }
}

#[test]
fn a_package_key_the_schema_does_not_hold_or_other_package_metadata_is_refused() {
    for key in [
        "build = \"build.rs\"",
        "links = \"x\"",
        "autobins = true",
        "default-run = \"x\"",
        "rust-version = \"1.0\"",
        "resolver = \"2\"",
    ] {
        let manifest = A_MANIFEST.replace("publish = false", &format!("publish = false\n{key}"));
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "which the manifest schema does not hold");
        assert_refused_for(&findings, "declares `package.");
    }
    let without_metadata = A_MANIFEST.replace("[package.metadata]\ncargo-fuzz = true\n", "");
    let (_, findings) = roots_of(&without_metadata, &[]);
    assert_refused_only_for(&findings, "declares no `package.metadata`");
    let other_metadata = A_MANIFEST.replace("cargo-fuzz = true", "cargo-fuzz = true\nother = 1");
    let (_, findings) = roots_of(&other_metadata, &[]);
    assert_refused_only_for(&findings, "declares `package.metadata` other than");
}

#[test]
fn a_manifest_without_a_workspace_is_refused() {
    let manifest = A_MANIFEST.replace("[workspace]\nmembers = [\".\"]\n", "");
    let (_, findings) = roots_of(&manifest, &[]);

    assert_refused_only_for(&findings, "declares no `workspace`");
}

#[test]
fn a_workspace_other_than_itself_is_refused() {
    for workspace in [
        "members = [\".\", \"../crates/image\"]",
        "members = [\".\"]\nexclude = [\"x\"]",
        "members = [\"other\"]",
    ] {
        let manifest = A_MANIFEST.replace("members = [\".\"]", workspace);
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "declares a `workspace` other than");
    }
}

#[test]
fn a_dependency_stands_only_as_an_exact_crates_io_version_or_a_workspace_member_path() {
    let accepted = A_MANIFEST.replace(
        "libfuzzer-sys = \"=0.4.13\"",
        "libfuzzer-sys = \"=0.4.13\"\ndebar-scan = { path = \"../crates/scan\" }\nmd-5 = { version = \"=0.11.0\", default-features = false, features = [\"std\"] }",
    );
    let (_, findings) = roots_of(&accepted, &[]);
    assert_accepted(&findings);

    for dependency in [
        "evil = \"1.0.0\"",
        "evil = \"^1.0.0\"",
        "evil = \"=1.0\"",
        "evil = \"=1.0.0-beta\"",
        "evil = \"*\"",
        "evil = { version = \"=1.0.0\", package = \"cap\" }",
        "evil = { git = \"https://example.invalid/x\" }",
        "evil = { version = \"=1.0.0\", registry = \"other\" }",
        "evil = { version = \"=1.0.0\", optional = true }",
        "evil = { path = \"../crates/image\" }",
        "debar-scan = { path = \"../crates/elsewhere\" }",
        "debar-scan = { path = \"/work/crates/scan\" }",
        "debar-scan = { path = \"../crates/scan\", version = \"=1.0.0\" }",
        "evil = { version = \"=1.0.0\", artifact = \"bin\" }",
        "debar-scan = { path = \"../crates/scan\", features = [\"x\"] }",
        "debar-scan = { path = \"../crates/scan\", default-features = false }",
        "evil = { workspace = true }",
        "evil = 1",
        "md-5 = { version = \"=0.11.0\", features = false }",
        "md-5 = { version = \"=0.11.0\", features = [1] }",
        "md-5 = { version = \"=0.11.0\", features = \"std\" }",
        "md-5 = { version = \"=0.11.0\", default-features = \"no\" }",
    ] {
        let manifest = A_MANIFEST.replace(
            "libfuzzer-sys = \"=0.4.13\"",
            &format!("libfuzzer-sys = \"=0.4.13\"\n{dependency}"),
        );
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "declares the dependency");
    }
}

#[test]
fn a_target_cargo_would_discover_or_a_build_script_is_refused() {
    for tracked in [
        "fuzz/src/main.rs",
        "fuzz/src/bin/x.rs",
        "fuzz/src/bin/x/main.rs",
        "fuzz/examples/x.rs",
        "fuzz/tests/x.rs",
        "fuzz/benches/x.rs",
        "fuzz/build.rs",
    ] {
        let (_, findings) = roots_of(A_MANIFEST, &[tracked]);

        assert_refused_only_for(&findings, "which Cargo would discover as a target");
    }
}

#[test]
fn a_cargo_configuration_or_a_toolchain_file_under_the_fuzz_tree_is_refused() {
    for tracked in [
        "fuzz/.cargo/config.toml",
        "fuzz/.cargo/config",
        "fuzz/src/.cargo/config.toml",
    ] {
        let (_, findings) = roots_of(A_MANIFEST, &[tracked]);

        assert_refused_only_for(&findings, "a Cargo configuration that could change");
    }
    for tracked in [
        "fuzz/rust-toolchain",
        "fuzz/rust-toolchain.toml",
        "fuzz/src/rust-toolchain.toml",
    ] {
        let (_, findings) = roots_of(A_MANIFEST, &[tracked]);

        assert_refused_only_for(
            &findings,
            "a toolchain file that could pick another compiler",
        );
    }
    let (_, findings) = roots_of(
        A_MANIFEST,
        &[
            ".cargo/config.toml",
            "rust-toolchain.toml",
            "fuzz/src/lib.rs",
        ],
    );
    assert_accepted(&findings);
}

#[test]
fn a_tracked_file_in_a_fuzz_targets_directory_the_manifest_does_not_declare_is_refused() {
    for tracked in [
        "fuzz/fuzz_targets/extra.rs",
        "crates/scan/fuzz_targets/extra.rs",
        "fuzz/fuzz_targets/sub/x.rs",
        "crates/scan/fuzz_targets/sub/x.rs",
    ] {
        let (_, findings) = roots_of(A_MANIFEST, &[tracked]);

        assert_refused_only_for(
            &findings,
            "in a fuzz_targets directory, which fuzz/Cargo.toml does not declare",
        );
    }
    let (_, findings) = roots_of(A_MANIFEST, &THE_DECLARED_TARGETS);
    assert_accepted(&findings);
}

#[test]
fn the_pinned_channel_is_the_plain_version_the_toolchain_file_names() {
    assert_eq!(
        pinned_channel("[toolchain]\nchannel = \"1.100.0\"\nprofile = \"minimal\"\n").as_deref(),
        Some("1.100.0")
    );
    for refused in [
        "[toolchain]\nchannel = \"nightly\"\n",
        "[toolchain]\nchannel = \"stable\"\n",
        "[toolchain]\nchannel = \"1.100.0-x86_64\"\n",
        "[toolchain]\nchannel = \"1.100\"\n",
        "[toolchain]\nchannel = \"1\"\n",
        "[toolchain]\nchannel = \"1.100.0.1\"\n",
        "[toolchain]\nchannel = \"1..0\"\n",
        "[toolchain]\nchannel = \"1.100.x\"\n",
        "[toolchain]\nchannel = \"1.100.0-beta\"\n",
        "[toolchain]\nchannel = \".1.2\"\n",
        "[toolchain]\nprofile = \"minimal\"\n",
        "channel = \"1.100.0\"\n",
        "[toolchain\n",
    ] {
        assert_eq!(pinned_channel(refused), None, "{refused}");
    }
}

#[test]
fn the_recognised_locations_are_the_fuzz_library_and_the_fuzz_targets_directories() {
    assert!(is_a_recognised_fuzz_target_location("fuzz/src/lib.rs"));
    assert!(is_a_recognised_fuzz_target_location(
        "fuzz/fuzz_targets/a.rs"
    ));
    assert!(is_a_recognised_fuzz_target_location(
        "crates/scan/fuzz_targets/a.rs"
    ));
    assert!(!is_a_recognised_fuzz_target_location("fuzz/src/other.rs"));
    assert!(!is_a_recognised_fuzz_target_location(
        "crates/scan/src/a.rs"
    ));
    assert!(!is_a_recognised_fuzz_target_location(
        "fuzz/fuzz_targets/a.txt"
    ));
}

#[test]
fn an_attribute_accepted_inside_one_macro_is_not_a_cover_for_a_refused_one_in_the_next() {
    let pair = |index: usize| {
        format!(
            "fn pair_{index}() {{ let _ = vec![{{ #[must_use] fn g() -> u8 {{ 1 }} g() }}]; let _ = vec![{{ #[inline] fn g() -> u8 {{ 1 }} g() }}]; }}\n"
        )
    };
    let pairs: String = (0..64).map(pair).collect();
    let text = format!("{pairs}{A_TARGET}");

    let reasons = reasons_in(&text);

    assert_eq!(
        reasons
            .iter()
            .filter(|reason| reason.contains("`#[inline]`"))
            .count(),
        64,
        "{reasons:#?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|reason| reason.contains("`#[must_use]`"))
    );
}

fn reading_the_fuzz_tree(
    symlinks: &[&str],
    files: &[(&str, &str)],
    on_disk_only: &[&str],
    second_read_of_the_library: Option<&str>,
) -> (FuzzTreeReading, Vec<String>) {
    let texts: BTreeMap<String, String> = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    let tracked: Vec<String> = files.iter().map(|(path, _)| (*path).to_owned()).collect();
    let on_disk: Vec<String> = tracked
        .iter()
        .cloned()
        .chain(on_disk_only.iter().map(|path| (*path).to_owned()))
        .collect();
    let members = [WorkspaceMember {
        name: "debar-image".to_owned(),
        directory: "crates/image".to_owned(),
    }];
    let read_paths = std::cell::RefCell::new(Vec::new());
    let reads_of_the_manifest = std::cell::Cell::new(0_u32);
    let read = |path: &str| {
        read_paths.borrow_mut().push(path.to_owned());
        let text = texts.get(path).cloned().or_else(|| {
            on_disk_only.contains(&path).then(|| {
                if std::path::Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension == "rs")
                {
                    A_TARGET
                } else {
                    ""
                }
                .to_owned()
            })
        })?;
        if let Some(second) = second_read_of_the_library
            && path == "fuzz/src/lib.rs"
        {
            reads_of_the_manifest.set(reads_of_the_manifest.get().saturating_add(1));
            if reads_of_the_manifest.get().is_multiple_of(2) {
                return Some(second.to_owned());
            }
        }
        Some(text)
    };
    let is_symlinked = |path: &str| {
        symlinks
            .iter()
            .any(|link| path == *link || path.starts_with(&format!("{link}/")))
    };
    let list = |directory: &str| {
        let prefix = format!("{directory}/");
        let mut names: Vec<String> = on_disk
            .iter()
            .filter_map(|path| path.strip_prefix(&prefix))
            .map(|rest| match rest.split_once('/') {
                Some((first, _)) => format!("{first}/"),
                None => rest.to_owned(),
            })
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    };
    let reading = read_the_fuzz_tree(
        &tracked,
        &members,
        &FuzzTree {
            read: &read,
            is_symlinked: &is_symlinked,
            list: &list,
            exists: &|path| on_disk.iter().any(|found| found == path),
        },
    );
    (reading, read_paths.into_inner())
}

fn the_fuzz_files() -> Vec<(&'static str, &'static str)> {
    vec![
        ("fuzz/Cargo.toml", A_MANIFEST),
        ("fuzz/src/lib.rs", A_TARGET),
        ("fuzz/fuzz_targets/image_open.rs", A_TARGET),
        ("crates/scan/fuzz_targets/scan_core.rs", A_TARGET),
    ]
}

fn texts_of(reading: &FuzzTreeReading) -> Vec<String> {
    reading.findings.iter().map(ToString::to_string).collect()
}

#[test]
fn a_symlink_in_the_fuzz_tree_is_refused_before_any_file_is_read() {
    for link in [
        "fuzz/src/lib.rs",
        "fuzz/fuzz_targets",
        "fuzz/Cargo.toml",
        "crates/scan/fuzz_targets",
    ] {
        let (reading, reads) = reading_the_fuzz_tree(&[link], &the_fuzz_files(), &[], None);

        assert!(reading.manifest.is_none(), "{link}");
        assert_refused_only_for(
            &texts_of(&reading),
            "is, or lies under, a symlink in the fuzz tree",
        );
        assert_eq!(reads, Vec::<String>::new(), "{link}");
    }
    let (reading, reads) = reading_the_fuzz_tree(&[], &the_fuzz_files(), &[], None);
    assert_accepted(&texts_of(&reading));
    assert!(reading.manifest.is_some());
    assert!(reads.contains(&"fuzz/Cargo.toml".to_owned()));
    let tracked: Vec<String> = the_fuzz_files()
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect();
    assert_eq!(fuzz_tree_symlinks(&tracked, &|_| false).len(), 0);
}

#[test]
fn a_root_the_manifest_names_that_lies_under_a_symlink_is_refused_before_any_root_is_read() {
    let files = [
        ("fuzz/Cargo.toml", A_MANIFEST),
        ("fuzz/src/lib.rs", A_TARGET),
        ("fuzz/fuzz_targets/image_open.rs", A_TARGET),
    ];

    let (reading, reads) = reading_the_fuzz_tree(&["crates/scan"], &files, &[], None);

    assert!(reading.manifest.is_none());
    assert_refused_only_for(
        &texts_of(&reading),
        "crates/scan/fuzz_targets/scan_core.rs is, or lies under, a symlink in the fuzz tree",
    );
    assert!(
        reads.iter().all(|path| path == "fuzz/Cargo.toml"),
        "{reads:#?}"
    );
}

#[test]
fn a_file_cargo_would_pick_up_that_is_on_disk_but_not_tracked_is_refused() {
    let discovered =
        "which Cargo would discover as a target outside the recognised fuzz-target locations";
    let undeclared = "in a fuzz_targets directory, which fuzz/Cargo.toml does not declare";
    for (on_disk, why) in [
        ("fuzz/src/bin/x.rs", discovered),
        ("fuzz/examples/x.rs", discovered),
        ("fuzz/tests/x.rs", discovered),
        ("fuzz/benches/x.rs", discovered),
        ("fuzz/src/main.rs", discovered),
        ("fuzz/build.rs", discovered),
        ("fuzz/fuzz_targets/extra.rs", undeclared),
        ("crates/scan/fuzz_targets/extra.rs", undeclared),
        (
            "fuzz/.cargo/config.toml",
            "a Cargo configuration that could change what the fuzz build runs",
        ),
        (
            "fuzz/rust-toolchain.toml",
            "a toolchain file that could pick another compiler for the fuzz build",
        ),
    ] {
        let (reading, _) = reading_the_fuzz_tree(&[], &the_fuzz_files(), &[on_disk], None);

        assert_refused_only_for(&texts_of(&reading), &format!("has {on_disk}"));
        assert_refused_for(&texts_of(&reading), why);
    }
    let (reading, _) = reading_the_fuzz_tree(
        &[],
        &the_fuzz_files(),
        &["fuzz/target/debug/build.rs", "fuzz/target/x/y.rs"],
        None,
    );
    assert_accepted(&texts_of(&reading));
}

#[test]
fn a_file_that_changes_while_the_check_runs_is_refused_by_name() {
    let second = format!("{A_TARGET}\nfn another() {{}}");
    let (reading, _) = reading_the_fuzz_tree(&[], &the_fuzz_files(), &[], Some(second.as_str()));

    assert_refused_only_for(
        &texts_of(&reading),
        "fuzz/src/lib.rs changed while the check ran",
    );
}

#[test]
fn the_text_the_analysis_uses_is_the_first_read_not_a_later_one() {
    let files = [
        ("fuzz/Cargo.toml", A_MANIFEST),
        (
            "fuzz/src/lib.rs",
            "#[allow(clippy::indexing_slicing)]\nfn relaxed() {}",
        ),
        ("fuzz/fuzz_targets/image_open.rs", A_TARGET),
        ("crates/scan/fuzz_targets/scan_core.rs", A_TARGET),
    ];

    let (reading, _) = reading_the_fuzz_tree(&[], &files, &[], Some("fn clean() {}"));

    let reasons = texts_of(&reading);
    assert_eq!(reasons.len(), 2, "{reasons:#?}");
    assert_refused_for(
        &reasons,
        "fuzz/src/lib.rs carries `#[allow(clippy::indexing_slicing)]`",
    );
    assert_refused_for(&reasons, "fuzz/src/lib.rs changed while the check ran");
}

#[test]
fn a_directory_that_is_absent_is_no_problem_and_one_that_cannot_be_inspected_is_refused() {
    let tree = |absent: bool| {
        move |directory: &str| -> Result<Vec<String>, String> {
            if directory == "crates" {
                if absent {
                    Ok(Vec::new())
                } else {
                    Err("cannot list crates: permission denied".to_owned())
                }
            } else {
                Ok(Vec::new())
            }
        }
    };
    let read = |_: &str| None;
    let not_linked = |_: &str| false;

    let absent = tree(true);
    let denied = tree(false);
    let when_absent = files_on_disk(&FuzzTree {
        read: &read,
        is_symlinked: &not_linked,
        list: &absent,
        exists: &|_| false,
    });
    let when_denied = files_on_disk(&FuzzTree {
        read: &read,
        is_symlinked: &not_linked,
        list: &denied,
        exists: &|_| false,
    });

    assert_eq!(when_absent.map(|found| found.len()), Ok(0));
    let refusals: Vec<String> = when_denied
        .err()
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_refused_only_for(
        &refusals,
        "crates cannot be inspected: cannot list crates: permission denied",
    );
}

#[test]
fn a_directory_root_that_crosses_a_symlink_is_refused_by_name_and_never_listed() {
    let layout = |directory: &str| -> Result<Vec<String>, String> {
        Ok(match directory {
            "crates" => vec!["scan/".to_owned()],
            "fuzz" => vec!["src/".to_owned(), "Cargo.toml".to_owned()],
            "fuzz/src" | "crates/scan/fuzz_targets" => vec!["hidden_entry.rs".to_owned()],
            _ => Vec::new(),
        })
    };
    let read = |_: &str| None;
    for linked in ["fuzz", "crates", "crates/scan/fuzz_targets", "fuzz/src"] {
        let listed = std::cell::RefCell::new(Vec::<String>::new());
        let list = |directory: &str| {
            listed.borrow_mut().push(directory.to_owned());
            layout(directory)
        };
        let is_symlinked = |path: &str| path == linked || path.starts_with(&format!("{linked}/"));

        let inventory = files_on_disk(&FuzzTree {
            read: &read,
            is_symlinked: &is_symlinked,
            list: &list,
            exists: &|_| false,
        });

        let refusals: Vec<String> = inventory
            .as_ref()
            .err()
            .map_or_default(|findings| findings.iter().map(ToString::to_string).collect());
        assert_refused_only_for(&refusals, &format!("{linked} is, or lies under, a symlink"));
        assert!(
            !listed.borrow().iter().any(|directory| {
                directory == linked || directory.starts_with(&format!("{linked}/"))
            }),
            "{linked} was listed: {:?}",
            listed.borrow()
        );
        assert!(
            refusals
                .iter()
                .all(|reason| !reason.contains("hidden_entry")),
            "{refusals:?}"
        );
    }
}

#[test]
fn the_fuzz_tree_is_not_read_at_all_when_a_directory_cannot_be_inspected() {
    let files = the_fuzz_files();
    let tracked: Vec<String> = files.iter().map(|(path, _)| (*path).to_owned()).collect();
    let reads = std::cell::RefCell::new(Vec::<String>::new());
    let read = |path: &str| {
        reads.borrow_mut().push(path.to_owned());
        None
    };
    let not_linked = |_: &str| false;
    let list = |directory: &str| -> Result<Vec<String>, String> {
        if directory == "fuzz" {
            Err("cannot list fuzz: input/output error".to_owned())
        } else {
            Ok(Vec::new())
        }
    };

    let reading = read_the_fuzz_tree(
        &tracked,
        &[],
        &FuzzTree {
            read: &read,
            is_symlinked: &not_linked,
            list: &list,
            exists: &|_| false,
        },
    );

    assert!(reading.manifest.is_none());
    assert_refused_only_for(&texts_of(&reading), "fuzz cannot be inspected");
    assert_eq!(reads.into_inner(), Vec::<String>::new());
}

struct Scratch(std::path::PathBuf);

impl std::ops::Deref for Scratch {
    type Target = std::path::Path;

    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch_directory(name: &str) -> std::io::Result<Scratch> {
    let mut attempt = 0_u32;
    loop {
        let directory = std::env::temp_dir().join(format!(
            "debar-xtask-{}-{attempt}-{name}",
            std::process::id()
        ));
        match std::fs::create_dir(&directory) {
            Ok(()) => return Ok(Scratch(directory)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempt < 1000 => {
                attempt = attempt.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
}

#[test]
fn a_scratch_directory_is_new_and_a_taken_name_is_left_alone() -> std::io::Result<()> {
    let first = scratch_directory("taken")?;
    std::fs::write(first.join("kept"), "")?;

    let second = scratch_directory("taken")?;

    assert_ne!(*first, *second);
    assert!(first.join("kept").exists());
    assert_eq!(std::fs::read_dir(&*second)?.count(), 0);
    Ok(())
}

#[test]
fn listing_a_directory_tells_an_absent_one_from_one_that_cannot_be_listed() -> std::io::Result<()> {
    let root = scratch_directory("listing")?;
    std::fs::create_dir_all(root.join("fuzz/src"))?;
    std::fs::write(root.join("fuzz/Cargo.toml"), "")?;
    std::fs::write(root.join("a_file"), "")?;

    let mut names = list_directory(&root, "fuzz").unwrap();
    names.sort();
    assert_eq!(names, ["Cargo.toml", "src/"]);
    assert_eq!(list_directory(&root, "absent"), Ok(Vec::new()));
    let not_a_directory = list_directory(&root, "a_file").unwrap_err();
    assert!(
        not_a_directory.contains("cannot list a_file"),
        "{not_a_directory}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_path_under_a_symlink_is_found_and_one_that_cannot_be_inspected_counts_as_one()
-> std::io::Result<()> {
    let root = scratch_directory("symlinks")?;
    std::fs::create_dir_all(root.join("real"))?;
    std::fs::write(root.join("real/file.rs"), "")?;
    std::os::unix::fs::symlink(root.join("real"), root.join("link"))?;
    std::fs::write(root.join("plain"), "")?;

    assert!(!lies_under_a_symlink(&root, "real/file.rs"));
    assert!(lies_under_a_symlink(&root, "link"));
    assert!(lies_under_a_symlink(&root, "link/file.rs"));
    assert!(!lies_under_a_symlink(&root, "absent/file.rs"));
    assert!(lies_under_a_symlink(&root, "plain/file.rs"));
    Ok(())
}

#[test]
fn only_a_rust_source_that_is_not_a_dot_file_is_refused_in_a_fuzz_targets_directory() {
    for on_disk in [
        "fuzz/fuzz_targets/.DS_Store",
        "fuzz/fuzz_targets/extra.rs.swp",
        "fuzz/fuzz_targets/extra.rs~",
        "fuzz/fuzz_targets/.hidden.rs",
        "fuzz/fuzz_targets/data.txt",
        "crates/scan/fuzz_targets/.DS_Store",
        "fuzz/src/bin/.DS_Store",
        "fuzz/examples/notes.md",
    ] {
        let (_, findings) = roots_of(A_MANIFEST, &THE_DECLARED_TARGETS);
        assert_accepted(&findings);
        let (_, findings) = roots_of(
            A_MANIFEST,
            &[THE_DECLARED_TARGETS.as_slice(), &[on_disk]].concat(),
        );

        assert_accepted(&findings);
    }
    for refused in [
        "fuzz/fuzz_targets/extra.rs",
        "crates/scan/fuzz_targets/sub/extra.rs",
    ] {
        let (_, findings) = roots_of(
            A_MANIFEST,
            &[THE_DECLARED_TARGETS.as_slice(), &[refused]].concat(),
        );

        assert_refused_only_for(
            &findings,
            "in a fuzz_targets directory, which fuzz/Cargo.toml does not declare",
        );
    }
}

#[test]
fn the_functions_of_the_fuzzer_crate_are_reachable_only_from_the_entry_module() {
    for (text, why) in [
        (
            "fn f() { libfuzzer_sys::rust_libfuzzer_debug_path(); }",
            "names `libfuzzer_sys`",
        ),
        (
            "fn f() { ::libfuzzer_sys::initialize(); }",
            "names `libfuzzer_sys`",
        ),
        ("fn f(_x: libfuzzer_sys::Thing) {}", "names `libfuzzer_sys`"),
        (
            "fn f() { let libfuzzer_sys::Thing = 1; }",
            "names `libfuzzer_sys`",
        ),
        (
            "fn f() { let _ = libfuzzer_sys::Thing { a: 1 }; }",
            "names `libfuzzer_sys`",
        ),
        (
            "fn f() { let _ = vec![libfuzzer_sys::initialize()]; }",
            "names `libfuzzer_sys`",
        ),
        (
            "fn f() { assert!(libfuzzer_sys::initialize() == 1); }",
            "names `libfuzzer_sys`",
        ),
        (
            "use libfuzzer_sys::rust_libfuzzer_debug_path;",
            "imports from `libfuzzer_sys`",
        ),
        (
            "use libfuzzer_sys::initialize as init;",
            "imports from `libfuzzer_sys`",
        ),
        (
            "use {libfuzzer_sys::initialize, std::io::Write};",
            "imports from `libfuzzer_sys`",
        ),
        (
            "use ::libfuzzer_sys::initialize;",
            "imports from `libfuzzer_sys`",
        ),
        ("use libfuzzer_sys::*;", "imports from `libfuzzer_sys`"),
        ("use libfuzzer_sys::{self};", "imports from `libfuzzer_sys`"),
        ("use libfuzzer_sys;", "imports from `libfuzzer_sys`"),
    ] {
        let reasons = reasons_in(&format!("{text}\n{A_TARGET}"));

        assert_refused_for(&reasons, why);
    }
    let only_by_use = reasons_in(&format!(
        "use libfuzzer_sys::rust_libfuzzer_debug_path;\n{A_TARGET}"
    ));
    assert_refused_only_for(&only_by_use, "imports from `libfuzzer_sys`");
    let only_by_path = reasons_in(&format!(
        "fn f() {{ libfuzzer_sys::rust_libfuzzer_debug_path(); }}\n{A_TARGET}"
    ));
    assert_refused_only_for(&only_by_path, "names `libfuzzer_sys`");
    assert_accepted(&reasons_in(A_TARGET));
}

#[test]
fn a_file_that_is_both_a_root_and_an_include_is_read_from_the_disk_once_for_the_analysis() {
    let lib = format!("mod shared;\n{A_TARGET}");
    let files = [
        ("fuzz/Cargo.toml", A_MANIFEST),
        ("fuzz/src/lib.rs", lib.as_str()),
        ("fuzz/src/shared.rs", "fn x() {}"),
        ("fuzz/fuzz_targets/image_open.rs", A_TARGET),
        ("crates/scan/fuzz_targets/scan_core.rs", A_TARGET),
    ];

    let (reading, reads) = reading_the_fuzz_tree(&[], &files, &[], None);

    assert_accepted(&texts_of(&reading));
    assert_eq!(
        reads
            .iter()
            .filter(|path| *path == "fuzz/src/shared.rs")
            .count(),
        2,
        "once for the analysis, once for the final comparison"
    );
}

const THE_ENTRY: &str = "#[allow(clippy::disallowed_types)]\nmod entry {\n    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));\n}\n";

#[test]
fn a_fuzz_target_file_without_the_exact_entry_module_is_refused_and_the_library_needs_none() {
    for text in [
        "fn main() {}",
        "fn fuzzed(data: &[u8]) {}",
        "#[allow(clippy::disallowed_types)]\nmod elsewhere {}",
    ] {
        assert_refused_for(
            &reasons_in(text),
            "declares no `mod entry` of the exact form the list allows",
        );
    }
    assert_accepted(&reasons_in_a_lib("fn main() {}", &[]));
    assert_accepted(&reasons_of(
        &[("crates/formats/fuzz_targets/.hidden.rs", "fn main() {}")],
        "crates/formats/fuzz_targets/.hidden.rs",
        &[],
    ));
}

#[test]
fn an_expect_stands_only_on_a_top_level_function_that_fuzzed_reaches() {
    let helper = "#[expect(clippy::unwrap_used)]\nfn helper() {}\n";
    let fuzzed = |body: &str| format!("fn fuzzed(data: &[u8]) {{ {body} }}\n");
    let accepted = [
        format!("{helper}{}{THE_ENTRY}", fuzzed("helper();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("let _ = vec![helper()];")),
        format!(
            "{helper}{}{THE_ENTRY}",
            fuzzed("let reference = helper; reference();")
        ),
        format!(
            "{helper}#[expect(clippy::expect_used)]\nfn outer() {{ helper(); }}\n{}{THE_ENTRY}",
            fuzzed("outer();")
        ),
        format!("{helper}{}{THE_ENTRY}", fuzzed("crate::helper();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("self::helper();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("helper::<u8>();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("crate::helper::<u8>();")),
        format!(
            "{helper}{}{THE_ENTRY}",
            fuzzed("self::helper::<Vec<u8>>();")
        ),
    ];
    for text in &accepted {
        assert_accepted(&reasons_in(text));
    }
    let not_reached = [
        format!("{helper}{}{THE_ENTRY}", fuzzed("")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("let _ = \"helper\";")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("data.helper();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("other::helper();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("other::helper::<u8>();")),
        format!(
            "{helper}{}{THE_ENTRY}",
            fuzzed("crate::other::helper::<u8>();")
        ),
        format!("{helper}{}{THE_ENTRY}", fuzzed("super::helper();")),
        format!("{helper}{}{THE_ENTRY}", fuzzed("crate::other::helper();")),
        format!(
            "{helper}#[expect(clippy::expect_used)]\nfn orphan() {{ helper(); }}\n{}{THE_ENTRY}",
            fuzzed("")
        ),
        format!(
            "{helper}fn caller() {{ helper(); }}\n{}{THE_ENTRY}",
            fuzzed("")
        ),
    ];
    for text in &not_reached {
        let reasons = reasons_in(text);

        assert_refused_for(&reasons, NOT_ON_THE_LIST);
        assert_refused_for(&reasons, "`#[expect(clippy::unwrap_used)]`");
    }
}

#[test]
fn each_fuzz_bin_sets_test_doc_and_bench_to_false_explicitly() {
    for key in ["test", "doc", "bench"] {
        let without = A_MANIFEST.replacen(&format!("{key} = false\n"), "", 1);
        let (_, findings) = roots_of(&without, &[]);
        assert_refused_only_for(
            &findings,
            &format!("declares a `bin` without `{key} = false`"),
        );
        let wrongly_true =
            A_MANIFEST.replacen(&format!("{key} = false\n"), &format!("{key} = true\n"), 1);
        let (_, findings) = roots_of(&wrongly_true, &[]);
        assert_refused_only_for(
            &findings,
            &format!("declares a `bin` without `{key} = false`"),
        );
    }
    let (_, findings) = roots_of(A_MANIFEST, &[]);
    assert_accepted(&findings);
}

#[test]
fn a_name_a_top_level_function_has_is_not_bound_anywhere_else_in_a_fuzz_target() {
    let helper = "#[expect(clippy::unwrap_used)]\nfn helper() {}\n";
    for (shadow, how) in [
        ("let helper = 1; let _ = helper;", "a let binding"),
        ("let _ = |helper: u8| helper;", "a closure parameter"),
        (
            "let _ = |_: u8| { let helper = 2; helper };",
            "a binding in a closure",
        ),
        ("fn helper() {}", "a nested function"),
        ("const helper: u8 = 1;", "a nested constant"),
        (
            "fn generic<const helper: usize>() {}",
            "a const generic parameter",
        ),
        (
            "struct Holder<const helper: usize>;",
            "a const generic parameter of a struct",
        ),
        ("static helper: u8 = 1;", "a nested static"),
        ("struct helper;", "a nested unit struct"),
        ("use std::convert::identity as helper;", "a nested import"),
        (
            "use std::convert::identity;\nfn f() { let _ = identity; }\nuse std::mem::drop as helper;",
            "a nested renamed import",
        ),
        (
            "match data.len() { helper => { let _ = helper; } }",
            "a match binding",
        ),
        ("for helper in data { let _ = helper; }", "a loop binding"),
        (
            "if let Some(helper) = data.first() { let _ = helper; }",
            "a pattern binding",
        ),
        (
            "let _ = matches!(data.len(), helper);",
            "a binding in a macro's pattern",
        ),
    ] {
        let text = format!("{helper}fn fuzzed(data: &[u8]) {{ helper(); {shadow} }}\n{THE_ENTRY}");
        let reasons = reasons_in(&text);

        assert_refused_for(&reasons, "binds `helper`, the name of a top-level function");
        assert!(!reasons.is_empty(), "{how}");
    }
    let by_a_parameter = format!(
        "{helper}fn fuzzed(data: &[u8]) {{ helper(); }}\nfn takes(helper: u8) {{}}\n{THE_ENTRY}"
    );
    assert_refused_for(
        &reasons_in(&by_a_parameter),
        "binds `helper`, the name of a top-level function",
    );
    let by_a_const_generic = format!(
        "{helper}fn fuzzed(data: &[u8]) {{ helper(); }}\nfn takes<const helper: usize>() {{}}\n{THE_ENTRY}"
    );
    assert_refused_for(
        &reasons_in(&by_a_const_generic),
        "binds `helper`, the name of a top-level function",
    );
    let other_names = format!(
        "{helper}fn fuzzed(data: &[u8]) {{ helper(); let other = 1; let _ = |value: u8| value + other; }}\n{THE_ENTRY}"
    );
    assert_accepted(&reasons_in(&other_names));
    let in_the_library = reasons_in_a_lib(
        "fn helper() {}\nfn other() { let helper = 1; let _ = helper; }\n",
        &[],
    );
    assert_accepted(&in_the_library);
}

#[test]
fn the_fuzz_tree_screen_refuses_a_linked_manifest_whether_or_not_it_is_tracked() {
    let linked = |path: &str| path == "fuzz/Cargo.toml";
    let tracked = vec!["fuzz/Cargo.toml".to_owned()];
    let untracked: Vec<String> = Vec::new();

    for paths in [&tracked, &untracked] {
        let findings: Vec<String> = the_fuzz_tree_screen(paths, &linked)
            .iter()
            .map(ToString::to_string)
            .collect();

        assert_refused_only_for(&findings, "fuzz/Cargo.toml is, or lies under, a symlink");
        assert_eq!(findings.len(), 1, "{findings:?}");
    }
    assert_eq!(the_fuzz_tree_screen(&tracked, &|_| false).len(), 0);
}

#[test]
fn a_dot_file_is_no_fuzz_source_for_the_reader_and_the_undeclared_source_check_alike() {
    let mut files = the_fuzz_files();
    files.push(("fuzz/fuzz_targets/.hidden.rs", "this is not { rust"));
    let (reading, reads) = reading_the_fuzz_tree(&[], &files, &[], None);

    assert_accepted(&texts_of(&reading));
    assert!(
        !reads.iter().any(|path| path.ends_with(".hidden.rs")),
        "{reads:?}"
    );
    assert!(!is_fuzz_source("fuzz/fuzz_targets/.hidden.rs"));
    assert!(!is_fuzz_source("crates/scan/fuzz_targets/.hidden.rs"));

    let mut files = the_fuzz_files();
    files.push(("fuzz/fuzz_targets/extra.rs", A_TARGET));
    let (reading, _) = reading_the_fuzz_tree(&[], &files, &[], None);

    assert_refused_only_for(
        &texts_of(&reading),
        "in a fuzz_targets directory, which fuzz/Cargo.toml does not declare",
    );
}

#[test]
fn a_manifest_without_a_package_table_is_refused() {
    let (_, rest) = A_MANIFEST
        .split_once("[dependencies]")
        .unwrap_or(("", A_MANIFEST));
    let without_a_package = format!("[dependencies]{rest}");

    let (_, findings) = roots_of(&without_a_package, &[]);

    assert_refused_only_for(&findings, "declares no `package`");
}

#[test]
fn a_bin_needs_a_non_empty_string_name() {
    let (_, named) = roots_of(A_MANIFEST, &[]);
    assert_accepted(&named);
    for replacement in ["", "name = \"\"\n", "name = 1\n"] {
        let manifest = A_MANIFEST.replacen("name = \"image_open\"\n", replacement, 1);
        let (_, findings) = roots_of(&manifest, &[]);

        assert_refused_only_for(&findings, "without a non-empty string `name`");
    }
}

#[cfg(unix)]
#[test]
fn a_file_name_that_is_not_utf_8_is_refused_by_name_in_escaped_form() -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let root = scratch_directory("non-utf-8")?;
    std::fs::create_dir_all(root.join("fuzz"))?;
    std::fs::write(root.join("fuzz/good.rs"), "")?;
    assert_eq!(
        list_directory(&root, "fuzz"),
        Ok(vec!["good.rs".to_owned()])
    );

    std::fs::write(
        root.join("fuzz")
            .join(std::ffi::OsStr::from_bytes(b"bad\xff.rs")),
        "",
    )?;
    let refused = list_directory(&root, "fuzz").unwrap_err();

    assert!(
        refused.contains("cannot list fuzz:")
            && refused.contains("bad\\xff.rs")
            && refused.contains("is not a UTF-8 file name"),
        "{refused}"
    );
    Ok(())
}
