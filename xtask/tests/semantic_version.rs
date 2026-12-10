#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use xtask::semantic_version::{
    LibraryVersion, NoBaseline, ReleaseCheck, Revisions, VersionLowered, release_check,
    semantic_version_baseline,
};

fn version(written: &str) -> LibraryVersion {
    LibraryVersion::parse(written).unwrap()
}

fn revisions(
    main: Option<&str>,
    merge_base: Option<&str>,
    first_parent: Option<&str>,
) -> Revisions {
    Revisions {
        head: "head".to_owned(),
        main: main.map(str::to_owned),
        merge_base: merge_base.map(str::to_owned),
        first_parent: first_parent.map(str::to_owned),
    }
}

#[test]
fn an_unchanged_version_is_checked_as_a_patch_release() {
    assert_eq!(
        release_check(version("0.1.0"), version("0.1.0")),
        Ok(ReleaseCheck::AsAPatch)
    );
}

#[test]
fn a_raised_version_is_checked_as_its_change_says() {
    for raised in ["0.1.1", "0.2.0", "1.0.0"] {
        assert_eq!(
            release_check(version("0.1.0"), version(raised)),
            Ok(ReleaseCheck::AsTheVersionChangeSays),
            "{raised}"
        );
    }
}

#[test]
fn a_lowered_version_is_refused() {
    for lowered in ["0.0.0", "0.0.9", "0.0.10"] {
        assert_eq!(
            release_check(version("0.1.0"), version(lowered)),
            Err(VersionLowered {
                then: version("0.1.0"),
                now: version(lowered)
            }),
            "{lowered}"
        );
    }
    assert!(release_check(version("0.10.0"), version("0.9.0")).is_err());
}

#[test]
fn a_version_that_is_not_plain_is_refused() {
    for written in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "1.2.3-alpha",
        "1.x.3",
        "+1.2.3",
        "1..3",
    ] {
        assert!(LibraryVersion::parse(written).is_err(), "{written:?}");
    }
}

#[test]
fn a_branch_is_checked_against_where_it_left_main() {
    assert_eq!(
        semantic_version_baseline(revisions(Some("main"), Some("base"), Some("parent"))),
        Ok("base".to_owned())
    );
}

#[test]
fn main_itself_is_checked_against_its_first_parent() {
    assert_eq!(
        semantic_version_baseline(revisions(Some("head"), Some("head"), Some("parent"))),
        Ok("parent".to_owned())
    );
    assert_eq!(
        semantic_version_baseline(revisions(Some("head"), Some("head"), None)),
        Err(NoBaseline::FirstParentMissing)
    );
}

#[test]
fn without_main_or_a_merge_base_the_check_fails_instead_of_using_the_last_commit() {
    assert_eq!(
        semantic_version_baseline(revisions(None, None, Some("parent"))),
        Err(NoBaseline::MainMissing)
    );
    assert_eq!(
        semantic_version_baseline(revisions(Some("main"), None, Some("parent"))),
        Err(NoBaseline::NoMergeBase)
    );
}
