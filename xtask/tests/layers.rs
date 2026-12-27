#![forbid(unsafe_code)]

use xtask::fuzz_roots::WorkspaceMember;
use xtask::layers::{
    LayerFinding, deny_wrapper_findings, fuzz_dependency_findings, layer_findings,
};
use xtask::workspace::{Dependency, DependencyKind, DependencySource, Member, Workspace};

fn member(name: &str, uses: &[(&str, DependencyKind)]) -> Member {
    Member {
        name: name.to_owned(),
        manifest_path: format!("/work/{name}/Cargo.toml"),
        dependencies: uses
            .iter()
            .map(|(used, kind)| Dependency {
                name: (*used).to_owned(),
                requirement: "*".to_owned(),
                source: DependencySource::Path,
                kind: *kind,
            })
            .collect(),
    }
}

fn workspace(members: Vec<Member>) -> Workspace {
    Workspace { members }
}

#[test]
fn a_layer_may_use_any_layer_below_it() {
    let workspace = workspace(vec![
        member(
            "debar-scan",
            &[
                ("debar-formats", DependencyKind::Normal),
                ("debar-platform", DependencyKind::Normal),
            ],
        ),
        member("debar-formats", &[]),
        member("debar-platform", &[]),
    ]);

    assert_eq!(layer_findings(&workspace), vec![]);
}

#[test]
fn a_crate_outside_the_product_may_link_the_library_and_nothing_beneath_it() {
    let workspace = workspace(vec![
        member(
            "acceptance",
            &[
                ("debar", DependencyKind::Development),
                ("debar-scan", DependencyKind::Development),
            ],
        ),
        member("debar", &[]),
        member("debar-scan", &[]),
    ]);

    assert_eq!(
        layer_findings(&workspace),
        vec![LayerFinding::ForbiddenDependency {
            user: "acceptance".to_owned(),
            used: "debar-scan".to_owned(),
        }]
    );
}

#[test]
fn every_command_is_built_on_the_library_alone() {
    let workspace = workspace(vec![
        member(
            "debar-command-line",
            &[
                ("debar", DependencyKind::Normal),
                ("debar-scan", DependencyKind::Normal),
                ("debar-platform", DependencyKind::Normal),
                ("debar-updater", DependencyKind::Normal),
            ],
        ),
        member("debar", &[]),
        member("debar-scan", &[]),
        member("debar-platform", &[]),
        member("debar-updater", &[]),
    ]);

    assert_eq!(
        layer_findings(&workspace),
        ["debar-scan", "debar-platform", "debar-updater"]
            .into_iter()
            .map(|used| LayerFinding::ForbiddenDependency {
                user: "debar-command-line".to_owned(),
                used: used.to_owned(),
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_layer_using_the_layer_above_it_is_reported() {
    let workspace = workspace(vec![
        member("debar-image", &[]),
        member("debar-platform", &[("debar-image", DependencyKind::Normal)]),
    ]);

    assert_eq!(
        layer_findings(&workspace),
        vec![LayerFinding::ForbiddenDependency {
            user: "debar-platform".to_owned(),
            used: "debar-image".to_owned(),
        }]
    );
}

#[test]
fn an_upward_dependency_for_tests_alone_is_reported() {
    let workspace = workspace(vec![
        member("debar-scan", &[]),
        member(
            "debar-matching",
            &[("debar-scan", DependencyKind::Development)],
        ),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

#[test]
fn the_signature_compiler_may_use_the_image_and_the_platform() {
    let workspace = workspace(vec![
        member(
            "debar-compiler",
            &[
                ("debar-image", DependencyKind::Normal),
                ("debar-platform", DependencyKind::Normal),
            ],
        ),
        member("debar-image", &[]),
        member("debar-platform", &[]),
    ]);

    assert_eq!(layer_findings(&workspace), vec![]);
}

#[test]
fn the_signature_compiler_using_the_matching_engine_is_reported() {
    let workspace = workspace(vec![
        member(
            "debar-compiler",
            &[("debar-matching", DependencyKind::Normal)],
        ),
        member("debar-matching", &[]),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

#[test]
fn the_cost_search_may_scan_and_borrow_the_acceptance_tests_builders() {
    let workspace = workspace(vec![
        member(
            "cost-search",
            &[
                ("acceptance", DependencyKind::Normal),
                ("debar-scan", DependencyKind::Normal),
            ],
        ),
        member("acceptance", &[]),
        member("debar-scan", &[]),
    ]);

    assert_eq!(layer_findings(&workspace), vec![]);
}

#[test]
fn a_product_crate_using_the_cost_search_is_reported() {
    let workspace = workspace(vec![
        member("debar-scan", &[("cost-search", DependencyKind::Normal)]),
        member("cost-search", &[]),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

#[test]
fn a_layer_using_a_tool_beside_the_layers_is_reported() {
    let workspace = workspace(vec![
        member("debar", &[("debar-compiler", DependencyKind::Normal)]),
        member("debar-compiler", &[]),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

#[test]
fn a_product_crate_using_the_build_tasks_is_reported() {
    let workspace = workspace(vec![
        member("debar-platform", &[("xtask", DependencyKind::Build)]),
        member("xtask", &[]),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

#[test]
fn a_crate_missing_from_the_layer_table_is_reported() {
    let workspace = workspace(vec![member("debar-everything", &[])]);

    assert_eq!(
        layer_findings(&workspace),
        vec![LayerFinding::Unplaced {
            member: "debar-everything".to_owned(),
        }]
    );
}

#[test]
fn dependencies_from_outside_the_workspace_are_not_layer_edges() {
    let mut platform = member("debar-platform", &[]);
    platform.dependencies.push(Dependency {
        name: "memmap2".to_owned(),
        requirement: "=0.9.8".to_owned(),
        source: DependencySource::Registry,
        kind: DependencyKind::Normal,
    });

    assert_eq!(layer_findings(&workspace(vec![platform])), vec![]);
}

#[test]
fn the_committed_cargo_deny_wrappers_follow_the_layer_table() {
    assert_eq!(
        deny_wrapper_findings(include_str!("../../deny.toml")).unwrap(),
        vec![]
    );
}

#[test]
fn a_cargo_deny_wrapper_letting_a_lower_layer_use_a_higher_one_is_reported() {
    let deny = r#"
[bans]
deny = [
    { crate = "debar-image", wrappers = ["debar-platform"] },
]
"#;

    let findings = deny_wrapper_findings(deny).unwrap();

    assert!(findings.contains(&LayerFinding::DenyWrappersDisagree {
        crate_name: "debar-image".to_owned(),
        expected: vec![
            "cost-search".to_owned(),
            "debar".to_owned(),
            "debar-certificates".to_owned(),
            "debar-clamav-signatures".to_owned(),
            "debar-compiler".to_owned(),
            "debar-formats".to_owned(),
            "debar-fuzz".to_owned(),
            "debar-matching".to_owned(),
            "debar-scan".to_owned(),
            "debar-updater".to_owned(),
        ],
        found: Some(vec!["debar-platform".to_owned()]),
    }));
}

#[test]
fn a_layer_crate_missing_from_the_cargo_deny_bans_is_reported() {
    let findings = deny_wrapper_findings("[bans]\ndeny = []\n").unwrap();

    assert!(findings.contains(&LayerFinding::DenyWrappersDisagree {
        crate_name: "debar-scan".to_owned(),
        expected: vec![
            "cost-search".to_owned(),
            "debar".to_owned(),
            "debar-fuzz".to_owned(),
        ],
        found: None,
    }));
}

#[test]
fn a_crate_no_other_crate_may_use_is_left_out_of_the_cargo_deny_bans() {
    let findings = deny_wrapper_findings("[bans]\ndeny = []\n").unwrap();

    assert!(!findings.iter().any(|finding| matches!(
        finding,
        LayerFinding::DenyWrappersDisagree { crate_name, .. } if crate_name == "debar"
    )));
}

#[test]
fn a_cargo_deny_ban_on_a_crate_no_other_crate_may_use_is_reported() {
    let deny = "[bans]\ndeny = [{ crate = \"debar\", wrappers = [] }]\n";

    assert!(
        deny_wrapper_findings(deny)
            .unwrap()
            .contains(&LayerFinding::DenyWrappersDisagree {
                crate_name: "debar".to_owned(),
                expected: vec![],
                found: Some(vec![]),
            })
    );
}

#[test]
fn the_signature_compiler_may_use_a_signature_format_part() {
    let part = xtask::layers::SIGNATURE_FORMAT_PARTS[0].name;
    let workspace = workspace(vec![
        member("debar-compiler", &[(part, DependencyKind::Normal)]),
        member(part, &[("debar-image", DependencyKind::Normal)]),
        member("debar-image", &[]),
    ]);

    assert_eq!(layer_findings(&workspace), vec![]);
}

#[test]
fn a_signature_format_part_using_the_platform_is_reported() {
    let part = xtask::layers::SIGNATURE_FORMAT_PARTS[0].name;
    let workspace = workspace(vec![
        member(part, &[("debar-platform", DependencyKind::Normal)]),
        member("debar-platform", &[]),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

#[test]
fn a_layer_using_a_signature_format_part_is_reported() {
    let part = xtask::layers::SIGNATURE_FORMAT_PARTS[0].name;
    let workspace = workspace(vec![
        member("debar-matching", &[(part, DependencyKind::Normal)]),
        member(part, &[]),
    ]);

    assert_eq!(layer_findings(&workspace).len(), 1);
}

fn fuzz_members() -> Vec<WorkspaceMember> {
    [
        ("debar-certificates", "crates/certificates"),
        ("debar-clamav-signatures", "crates/clamav-signatures"),
        ("debar-clamav-update-rules", "crates/clamav-update-rules"),
        ("debar-formats", "crates/formats"),
        ("debar-image", "crates/image"),
        ("debar-matching", "crates/matching"),
        ("debar-platform", "crates/platform"),
        ("debar-scan", "crates/scan"),
    ]
    .into_iter()
    .map(|(name, directory)| WorkspaceMember {
        name: name.to_owned(),
        directory: directory.to_owned(),
    })
    .collect()
}

const FUZZ_MANIFEST_WITH: &str = r#"
[package]
name = "debar-fuzz"

[dependencies]
cap = { version = "=0.1.2", default-features = false }
debar-formats = { path = "../crates/formats" }
libfuzzer-sys = "=0.4.13"
"#;

#[test]
fn the_fuzz_crate_may_depend_only_on_the_crates_its_entry_lists() {
    assert_eq!(
        fuzz_dependency_findings(FUZZ_MANIFEST_WITH, &fuzz_members()).unwrap(),
        vec![]
    );
    assert_eq!(
        fuzz_dependency_findings(include_str!("../../fuzz/Cargo.toml"), &fuzz_members()).unwrap(),
        vec![]
    );
}

#[test]
fn a_crate_the_fuzz_entry_does_not_list_is_refused_wherever_it_comes_from() {
    for used in [
        "acceptance",
        "xtask",
        "debar-updater",
        "debar-compiler",
        "debar",
        "evil",
    ] {
        let manifest = format!("{FUZZ_MANIFEST_WITH}{used} = {{ path = \"../{used}\" }}\n");

        assert_eq!(
            fuzz_dependency_findings(&manifest, &fuzz_members()).unwrap(),
            vec![LayerFinding::FuzzDependencyNotAllowed {
                used: used.to_owned()
            }],
            "{used}"
        );
    }
}

#[test]
fn a_fuzz_manifest_that_is_not_toml_is_an_error() {
    assert!(fuzz_dependency_findings("[dependencies", &fuzz_members()).is_err());
}

#[test]
fn a_product_crate_must_be_a_path_and_a_crates_io_crate_an_exact_version() {
    let mut cases = Vec::new();
    for used in ["debar-scan", "debar-formats", "debar-platform"] {
        cases.push((
            format!("{used} = \"=0.0.1\""),
            used,
            "a path dependency on the root workspace member of that name",
        ));
        cases.push((
            format!("{used} = {{ version = \"=0.0.1\" }}"),
            used,
            "a path dependency on the root workspace member of that name",
        ));
    }
    for used in ["cap", "flate2", "libfuzzer-sys", "md-5"] {
        cases.push((
            format!("{used} = {{ path = \"../crates/{used}\" }}"),
            used,
            "an exact crates.io version",
        ));
    }
    for (line, used, expected) in cases {
        let manifest = format!("[dependencies]\n{line}\n");

        assert_eq!(
            fuzz_dependency_findings(&manifest, &fuzz_members()).unwrap(),
            vec![LayerFinding::FuzzDependencyInTheWrongForm {
                used: used.to_owned(),
                expected
            }],
            "{line}"
        );
    }
}

#[test]
fn a_crates_io_crate_in_the_fuzz_manifest_must_name_one_exact_version() {
    for line in [
        "cap = \"0.1.2\"",
        "cap = \"*\"",
        "cap = \"^0.1.2\"",
        "cap = \"=0.1\"",
        "cap = { version = \"^0.1.2\" }",
        "cap = { version = \"=0.1\" }",
        "cap = { default-features = false }",
        "cap = 1",
    ] {
        let manifest = format!("[dependencies]\n{line}\n");

        assert_eq!(
            fuzz_dependency_findings(&manifest, &fuzz_members()).unwrap(),
            vec![LayerFinding::FuzzDependencyInTheWrongForm {
                used: "cap".to_owned(),
                expected: "an exact crates.io version"
            }],
            "{line}"
        );
    }
    assert_eq!(
        fuzz_dependency_findings("[dependencies]\ncap = { version = \"=0.1.2\", default-features = false }\nflate2 = \"=1.1.11\"\n", &fuzz_members())
            .unwrap(),
        vec![]
    );
}

#[test]
fn a_fuzz_dependency_is_held_to_the_whole_form_the_manifest_schema_allows() {
    for (line, used) in [
        (
            "debar-formats = { path = \"../crates/matching\" }",
            "debar-formats",
        ),
        (
            "debar-formats = { path = \"../crates/formats\", features = [\"x\"] }",
            "debar-formats",
        ),
        (
            "debar-formats = { path = \"../crates/formats\", default-features = false }",
            "debar-formats",
        ),
        (
            "debar-formats = { path = \"../crates/formats\", package = \"other\" }",
            "debar-formats",
        ),
        (
            "cap = { version = \"=0.1.2\", git = \"https://example.invalid/cap\" }",
            "cap",
        ),
        (
            "cap = { version = \"=0.1.2\", registry = \"elsewhere\" }",
            "cap",
        ),
        ("cap = { version = \"=0.1.2\", optional = true }", "cap"),
    ] {
        let manifest = format!("[dependencies]\n{line}\n");

        let findings = fuzz_dependency_findings(&manifest, &fuzz_members()).unwrap();

        assert!(
            matches!(
                findings.as_slice(),
                [LayerFinding::FuzzDependencyRefused { used: refused, .. }] if refused == used
            ),
            "{line}: {findings:?}"
        );
    }
}

#[test]
fn a_dependency_table_the_fuzz_manifest_schema_does_not_hold_is_refused_by_standalone_layers() {
    for table in [
        "[dev-dependencies]\ncap = \"=0.1.2\"",
        "[dev_dependencies]\ncap = \"=0.1.2\"",
        "[build-dependencies]\ncap = \"=0.1.2\"",
        "[build_dependencies]\ncap = \"=0.1.2\"",
        "[target.'cfg(unix)'.dependencies]\ncap = \"=0.1.2\"",
    ] {
        let manifest = format!("[dependencies]\nlibfuzzer-sys = \"=0.4.13\"\n\n{table}\n");

        let findings = fuzz_dependency_findings(&manifest, &fuzz_members()).unwrap();

        assert!(
            matches!(
                findings.as_slice(),
                [LayerFinding::FuzzDependencyTableRefused { .. }]
            ),
            "{table}: {findings:?}"
        );
    }
}

#[test]
fn the_updater_verifies_by_the_update_rules_and_the_interfaces_never_link_the_compiler_or_its_format_part()
 {
    let workspace = workspace(vec![
        member(
            "debar",
            &[
                ("debar-updater", DependencyKind::Normal),
                ("debar-compiler", DependencyKind::Normal),
                ("debar-clamav-signatures", DependencyKind::Normal),
                ("debar-clamav-update-rules", DependencyKind::Normal),
            ],
        ),
        member(
            "debar-updater",
            &[
                ("debar-platform", DependencyKind::Normal),
                ("debar-clamav-update-rules", DependencyKind::Normal),
                ("debar-compiler", DependencyKind::Normal),
                ("debar-clamav-signatures", DependencyKind::Normal),
            ],
        ),
        member("debar-compiler", &[]),
        member("debar-clamav-signatures", &[]),
        member("debar-clamav-update-rules", &[]),
        member("debar-platform", &[]),
    ]);

    assert_eq!(
        layer_findings(&workspace),
        vec![
            LayerFinding::ForbiddenDependency {
                user: "debar".to_owned(),
                used: "debar-compiler".to_owned(),
            },
            LayerFinding::ForbiddenDependency {
                user: "debar".to_owned(),
                used: "debar-clamav-signatures".to_owned(),
            },
            LayerFinding::ForbiddenDependency {
                user: "debar".to_owned(),
                used: "debar-clamav-update-rules".to_owned(),
            },
            LayerFinding::ForbiddenDependency {
                user: "debar-updater".to_owned(),
                used: "debar-compiler".to_owned(),
            },
            LayerFinding::ForbiddenDependency {
                user: "debar-updater".to_owned(),
                used: "debar-clamav-signatures".to_owned(),
            },
        ]
    );
}

#[test]
fn a_crate_inside_a_layer_is_used_only_by_the_crates_it_names() {
    let workspace = workspace(vec![
        member(
            "debar-formats",
            &[("debar-image-decoding", DependencyKind::Normal)],
        ),
        member(
            "debar-scan",
            &[("debar-image-decoding", DependencyKind::Normal)],
        ),
        member("debar-image-decoding", &[]),
    ]);

    assert_eq!(
        layer_findings(&workspace),
        vec![LayerFinding::ForbiddenDependency {
            user: "debar-scan".to_owned(),
            used: "debar-image-decoding".to_owned(),
        }]
    );
}
