#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use xtask::semantic_version::{
    LibraryVersion, PublishedRelease, ReleaseCheck, VersionLowered, last_release, release_check,
};

fn version(written: &str) -> LibraryVersion {
    LibraryVersion::parse(written).unwrap()
}

fn tags(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn published(tag: &str, written: &str) -> PublishedRelease {
    PublishedRelease {
        tag: tag.to_owned(),
        version: version(written),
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
fn a_change_is_checked_against_the_newest_release_it_descends_from() {
    assert_eq!(
        last_release(&tags(&["v0.1.0", "v0.10.0", "v0.9.0"]), &[]),
        Some(published("v0.10.0", "0.10.0"))
    );
}

#[test]
fn before_anything_is_published_there_is_nothing_to_compare_with() {
    assert_eq!(last_release(&[], &[]), None);
}

#[test]
fn a_release_is_checked_against_the_release_before_it() {
    assert_eq!(
        last_release(&tags(&["v0.1.0", "v0.2.0"]), &tags(&["v0.2.0"])),
        Some(published("v0.1.0", "0.1.0"))
    );
}

#[test]
fn the_first_release_has_no_release_before_it() {
    assert_eq!(last_release(&tags(&["v0.1.0"]), &tags(&["v0.1.0"])), None);
}

#[test]
fn a_tag_that_names_no_plain_version_is_not_a_release() {
    assert_eq!(
        last_release(&tags(&["v0.1.0", "v0.2.0-rc.1", "vendor", "v"]), &[]),
        Some(published("v0.1.0", "0.1.0"))
    );
}
