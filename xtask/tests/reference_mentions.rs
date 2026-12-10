#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use xtask::reference_mentions::{
    MAY_HOLD_THE_REFERENCE_SCANNERS_OWN_BYTES, REFERENCE_SCANNER_NAMES, mentions,
};

fn every_name() -> impl Iterator<Item = &'static str> {
    REFERENCE_SCANNER_NAMES.iter().copied()
}

#[test]
fn a_file_naming_the_reference_scanner_outside_the_allowed_paths_is_reported() {
    for name in every_name() {
        let content = format!("first line\nwe behave like {name} here\n");

        let found = mentions("crates/scan/src/verdict.rs", content.as_bytes());

        assert_eq!(found.len(), 1, "{name}");
        assert_eq!(found[0].path, "crates/scan/src/verdict.rs");
        assert_eq!(found[0].line, Some(2));
    }
}

#[test]
fn a_mention_is_found_whatever_its_case() {
    for name in every_name() {
        let content = name.to_uppercase();

        assert_eq!(
            mentions("architecture-overview/ROADMAP.md", content.as_bytes()).len(),
            1,
            "{name}"
        );
    }
}

#[test]
fn a_file_whose_path_names_the_reference_scanner_is_reported() {
    for name in every_name() {
        let path = format!("crates/{name}/src/lib.rs");
        let found = mentions(&path, b"");

        assert!(found.iter().any(|mention| mention.line.is_none()), "{path}");
    }
}

#[test]
fn a_file_without_a_mention_is_accepted() {
    assert_eq!(mentions("README.md", b"Debar scans files."), vec![]);
    assert_eq!(
        mentions("crates/platform/src/lib.rs", b"pub fn open() {}"),
        vec![]
    );
}

#[test]
fn the_product_description_may_name_the_supported_format_and_interface() {
    for name in every_name() {
        assert_eq!(mentions("PRODUCT.md", name.as_bytes()), vec![]);
        assert_eq!(mentions("README.md", name.as_bytes()), vec![]);
    }
}

#[test]
fn a_specification_may_name_the_compatibility_surface() {
    for name in every_name() {
        assert_eq!(
            mentions("specs/commands.lazyspec.md", name.as_bytes()),
            vec![]
        );
    }
}

#[test]
fn the_compatibility_part_may_name_the_scanner_it_translates() {
    let compatibility_part = format!("crates/compat-{}/src/lib.rs", REFERENCE_SCANNER_NAMES[0]);

    for name in every_name() {
        assert_eq!(mentions(&compatibility_part, name.as_bytes()), vec![]);
    }
}

#[test]
fn a_file_merely_beside_an_allowed_path_is_still_checked() {
    let name = REFERENCE_SCANNER_NAMES[0];

    assert_eq!(mentions("PRODUCT.md.orig", name.as_bytes()).len(), 1);
    assert_eq!(mentions("specs-old/notes.md", name.as_bytes()).len(), 1);
    assert_eq!(mentions("docs/specs/notes.md", name.as_bytes()).len(), 1);
}

#[test]
fn a_binary_file_naming_the_reference_scanner_is_reported() {
    let mut content = vec![0x00, 0xff, 0xfe];
    content.extend_from_slice(REFERENCE_SCANNER_NAMES[0].as_bytes());

    assert_eq!(mentions("crates/image/tests/sample.bin", &content).len(), 1);
}

#[test]
fn naming_the_part_that_supports_the_format_is_not_a_mention() {
    let part = format!("{}-signatures", REFERENCE_SCANNER_NAMES[0]);
    let lines = [
        format!("members = [\"crates/{part}\"]"),
        format!("{{ crate = \"debar-{part}\", wrappers = [] }}"),
        format!("use debar_{}::read;", part.replace('-', "_")),
    ];

    for line in lines {
        assert_eq!(mentions("Cargo.toml", line.as_bytes()), vec![], "{line}");
    }
}

#[test]
fn a_mention_beside_the_part_name_is_still_reported() {
    let name = REFERENCE_SCANNER_NAMES[0];
    let line = format!("debar-{name}-signatures reads what {name} reads");

    assert_eq!(mentions("Cargo.toml", line.as_bytes()).len(), 1);
}

#[test]
fn no_workflow_may_name_the_reference_scanner() {
    let line = format!(
        "uses: mkhanal/debar-{}-harness/.github/workflows/compare.yml@0123abcd",
        REFERENCE_SCANNER_NAMES[0]
    );

    for workflow in [
        ".github/workflows/checks.yml",
        ".github/workflows/comparison.yml",
    ] {
        assert_eq!(mentions(workflow, line.as_bytes()).len(), 1, "{workflow}");
    }
}

#[test]
fn a_name_overlapping_the_allowed_bytes_is_still_reported() {
    let named_after_the_library = REFERENCE_SCANNER_NAMES
        .into_iter()
        .find(|name| name.len() > 3 && name.starts_with("lib"))
        .unwrap();
    for allowed in MAY_HOLD_THE_REFERENCE_SCANNERS_OWN_BYTES {
        let library_prefix = &named_after_the_library.as_bytes()[..3];
        if !allowed
            .bytes
            .to_ascii_lowercase()
            .starts_with(&named_after_the_library.as_bytes()[3..])
        {
            continue;
        }
        let mut overlapping = library_prefix.to_vec();
        overlapping.extend_from_slice(allowed.bytes);
        assert_eq!(
            mentions(allowed.path, allowed.bytes),
            vec![],
            "{}",
            allowed.path
        );
        assert_eq!(
            mentions(allowed.path, &overlapping)
                .iter()
                .map(|mention| mention.name)
                .collect::<Vec<_>>(),
            vec![named_after_the_library],
            "{}: a name reaching past the allowed bytes is still reported",
            allowed.path
        );
    }
}

#[test]
fn a_file_may_hold_exactly_the_reference_scanners_own_bytes_it_reproduces_and_no_other_mention() {
    for allowed in MAY_HOLD_THE_REFERENCE_SCANNERS_OWN_BYTES {
        let mut line = b"const MESSAGE: &[u8] = b\"".to_vec();
        line.extend_from_slice(allowed.bytes);
        line.extend_from_slice(b"\";");
        assert_eq!(mentions(allowed.path, &line), vec![], "{}", allowed.path);

        let mut with_another = line.clone();
        with_another
            .extend_from_slice(format!(" // as {} does", REFERENCE_SCANNER_NAMES[2]).as_bytes());
        assert_eq!(
            mentions(allowed.path, &with_another).len(),
            1,
            "{}",
            allowed.path
        );

        let elsewhere = "crates/scan/src/verdict.rs";
        assert_eq!(mentions(elsewhere, &line).len(), 1, "{elsewhere}");

        let mut cut_short = allowed.bytes.to_vec();
        cut_short.pop();
        assert_eq!(
            mentions(allowed.path, &cut_short).len(),
            1,
            "{}",
            allowed.path
        );
    }
}
