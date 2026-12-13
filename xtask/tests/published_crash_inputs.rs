#![forbid(unsafe_code)]

use xtask::published_crash_inputs::{CrashInputsPublished, no_crash_inputs_published};

#[test]
fn a_release_may_be_cut_when_only_corpora_and_expired_crash_inputs_remain() {
    let listing = r#"[
        {"name": "cifuzz-corpus-scan_core", "expired": false},
        {"name": "crashes-scan_core", "expired": true}
    ]
    [{"name": "official-image-sha256-amd64-1", "expired": false}]"#;

    assert_eq!(no_crash_inputs_published(listing), Ok(()));
}

#[test]
fn a_downloadable_crash_input_blocks_a_release_on_any_page_of_the_listing() {
    let listing = r#"[{"name": "cifuzz-corpus-scan_core", "expired": false}]
    [{"name": "crashes-zip_members", "expired": false},
     {"name": "crashes-scan_core", "expired": false}]"#;

    assert_eq!(
        no_crash_inputs_published(listing),
        Err(CrashInputsPublished::StillDownloadable {
            artifacts: vec![
                "crashes-scan_core".to_owned(),
                "crashes-zip_members".to_owned()
            ],
        })
    );
}

#[test]
fn a_listing_that_cannot_be_read_blocks_a_release() {
    for listing in [
        "not json",
        r#"{"artifacts": []}"#,
        r#"[{"name": "crashes-x"}]"#,
    ] {
        assert!(matches!(
            no_crash_inputs_published(listing),
            Err(CrashInputsPublished::ListingUnreadable(_))
        ));
    }
}
