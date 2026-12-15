#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use xtask::library_interface::{
    ForeignItem, HiddenForTheCratesOwnTests, InterfaceFinding, foreign_items, interface_findings,
};

const ROOT: u64 = 0;
const PLATFORM_KIND: u64 = 100;
const SCAN_REPORT: u64 = 101;
const STRING: u64 = 102;

fn documentation(root_items: &[u64], local: &[(u64, Value)]) -> Value {
    let mut index = serde_json::Map::new();
    index.insert(
        ROOT.to_string(),
        json!({"crate_id": 0, "name": "debar", "visibility": "public", "attrs": [],
               "inner": {"module": {"items": root_items}}}),
    );
    for (id, item) in local {
        index.insert(id.to_string(), item.clone());
    }
    json!({
        "root": ROOT,
        "index": index,
        "paths": {
            "0": {"crate_id": 0, "path": ["debar"], "kind": "module"},
            "100": {"crate_id": 1, "path": ["debar_platform", "directory", "EntryKind"], "kind": "enum"},
            "101": {"crate_id": 2, "path": ["debar_scan", "ScanReport"], "kind": "struct"},
            "102": {"crate_id": 3, "path": ["alloc", "string", "String"], "kind": "struct"},
        },
        "external_crates": {
            "1": {"name": "debar_platform"},
            "2": {"name": "debar_scan"},
            "3": {"name": "alloc"},
        },
    })
}

fn re_export(name: &str, target: u64) -> Value {
    json!({"crate_id": 0, "name": name, "visibility": "public", "attrs": [],
           "inner": {"use": {"source": name, "name": name, "id": target, "is_glob": false}}})
}

fn function_taking(name: &str, parameter: u64, attributes: &Value) -> Value {
    json!({"crate_id": 0, "name": name, "visibility": "public", "attrs": attributes,
           "inner": {"function": {"sig": {"inputs": [["report", {"resolved_path": {"path": "T", "id": parameter, "args": null}}]], "output": null},
                                   "generics": {"params": [], "where_predicates": []}}}})
}

fn hidden_module(name: &str, items: &[u64]) -> Value {
    json!({"crate_id": 0, "name": name, "visibility": "public", "attrs": [{"other": "#[doc(hidden)]"}],
           "inner": {"module": {"items": items}}})
}

#[test]
fn a_re_export_of_another_debar_crates_item_is_found() {
    let found = foreign_items(&documentation(
        &[1],
        &[(1, re_export("EntryKind", PLATFORM_KIND))],
    ))
    .unwrap();

    assert_eq!(
        found,
        vec![ForeignItem {
            foreign: "debar_platform::directory::EntryKind".to_owned(),
            reached_through: "debar::EntryKind".to_owned(),
            hidden_under: None,
        }]
    );
    assert_eq!(
        interface_findings(&found, &[]),
        vec![InterfaceFinding::ForeignItemInTheInterface {
            foreign: "debar_platform::directory::EntryKind".to_owned(),
            reached_through: "debar::EntryKind".to_owned(),
        }]
    );
}

#[test]
fn a_foreign_item_named_only_in_a_signature_is_found() {
    let found = foreign_items(&documentation(
        &[1],
        &[(1, function_taking("file_result", SCAN_REPORT, &json!([])))],
    ))
    .unwrap();

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].foreign, "debar_scan::ScanReport");
}

#[test]
fn the_standard_librarys_items_are_not_foreign() {
    let found = foreign_items(&documentation(
        &[1],
        &[(1, function_taking("named", STRING, &json!([])))],
    ))
    .unwrap();

    assert_eq!(found, Vec::new());
}

#[test]
fn an_item_no_path_from_the_root_reaches_is_not_in_the_interface() {
    let found = foreign_items(&documentation(
        &[],
        &[(1, function_taking("unreachable", SCAN_REPORT, &json!([])))],
    ))
    .unwrap();

    assert_eq!(found, Vec::new());
}

#[test]
fn a_foreign_item_under_a_listed_hidden_item_is_allowed_and_an_unlisted_one_is_not() {
    let found = foreign_items(&documentation(
        &[1],
        &[
            (1, hidden_module("for_the_crates_own_tests", &[2])),
            (2, function_taking("file_result", SCAN_REPORT, &json!([]))),
        ],
    ))
    .unwrap();
    let listed = [HiddenForTheCratesOwnTests {
        path: "debar::for_the_crates_own_tests",
        why: "tests",
    }];

    assert_eq!(interface_findings(&found, &listed), Vec::new());
    assert_eq!(
        interface_findings(&found, &[]),
        vec![InterfaceFinding::ForeignItemUnderAnUnlistedHiddenItem {
            foreign: "debar_scan::ScanReport".to_owned(),
            hidden_under: "debar::for_the_crates_own_tests".to_owned(),
        }]
    );
}

#[test]
fn a_listed_hidden_item_that_names_nothing_foreign_is_refused() {
    let listed = [HiddenForTheCratesOwnTests {
        path: "debar::for_the_crates_own_tests",
        why: "tests",
    }];

    assert_eq!(
        interface_findings(&[], &listed),
        vec![InterfaceFinding::ListedHiddenItemNamesNothingForeign {
            path: "debar::for_the_crates_own_tests"
        }]
    );
}

#[test]
fn documentation_without_a_root_is_unreadable() {
    assert!(foreign_items(&json!({"index": {}, "paths": {}, "external_crates": {}})).is_err());
}

fn glob_re_export_of(module: u64) -> Value {
    json!({"crate_id": 0, "name": null, "visibility": "public", "attrs": [],
           "inner": {"use": {"source": "api", "name": "api", "id": module, "is_glob": true}}})
}

fn private_module(name: &str, items: &[u64]) -> Value {
    json!({"crate_id": 0, "name": name, "visibility": "crate", "attrs": [],
           "inner": {"module": {"is_crate": false, "items": items, "is_stripped": true}}})
}

fn opaque_wrapper(name: &str) -> Value {
    json!({"crate_id": 0, "name": name, "visibility": "public", "attrs": [],
           "inner": {"struct": {"kind": {"tuple": [null]}, "generics": {"params": [], "where_predicates": []}, "impls": []}}})
}

fn public_trait(name: &str, implementations: &[u64]) -> Value {
    json!({"crate_id": 0, "name": name, "visibility": "public", "attrs": [],
           "inner": {"trait": {"is_auto": false, "is_unsafe": false, "items": [], "bounds": [],
                               "generics": {"params": [], "where_predicates": []},
                               "implementations": implementations}}})
}

fn implementation_of(trait_id: u64, implementor: u64) -> Value {
    json!({"crate_id": 0, "name": null, "visibility": "default", "attrs": [],
           "inner": {"impl": {"is_unsafe": false, "generics": {"params": [], "where_predicates": []},
                              "provided_trait_methods": [], "trait": {"path": "Marked", "id": trait_id, "args": null},
                              "for": {"resolved_path": {"path": "T", "id": implementor, "args": null}},
                              "items": [], "is_negative": false, "is_synthetic": false, "blanket_impl": null}}})
}

#[test]
fn a_public_glob_re_export_of_a_private_module_is_followed_to_its_public_items() {
    let found = foreign_items(&documentation(
        &[1, 4],
        &[
            (1, glob_re_export_of(2)),
            (2, private_module("api", &[3])),
            (3, function_taking("through_glob", SCAN_REPORT, &json!([]))),
            (4, opaque_wrapper("Wrapper")),
        ],
    ))
    .unwrap();

    assert_eq!(
        found
            .iter()
            .map(|item| item.foreign.as_str())
            .collect::<Vec<_>>(),
        vec!["debar_scan::ScanReport"]
    );
}

#[test]
fn a_private_module_reached_only_as_a_child_is_not_in_the_interface() {
    let found = foreign_items(&documentation(
        &[2],
        &[
            (2, private_module("api", &[3])),
            (3, function_taking("unreachable", SCAN_REPORT, &json!([]))),
        ],
    ))
    .unwrap();

    assert_eq!(found, Vec::new());
}

#[test]
fn a_public_trait_implemented_for_a_foreign_type_is_found_and_for_a_standard_one_is_not() {
    let found = foreign_items(&documentation(
        &[1],
        &[
            (1, public_trait("Marked", &[2, 3])),
            (2, implementation_of(1, SCAN_REPORT)),
            (3, implementation_of(1, STRING)),
        ],
    ))
    .unwrap();

    assert_eq!(
        found
            .iter()
            .map(|item| item.foreign.as_str())
            .collect::<Vec<_>>(),
        vec!["debar_scan::ScanReport"]
    );
}
