#![forbid(unsafe_code)]

use xtask::claim_label::{CLAIMED_LABEL, claim_comment, claimed_branch};

#[test]
fn the_claim_comment_names_its_branch_in_a_marker_the_dashboard_reads_back() {
    let comment = claim_comment("t3/goal-progress-plumbing");
    assert_eq!(claimed_branch(&comment), Some("t3/goal-progress-plumbing"));
    assert!(comment.contains("`t3/goal-progress-plumbing`"));
}

#[test]
fn a_comment_without_the_marker_on_its_first_line_names_no_branch() {
    assert_eq!(claimed_branch("Thanks, picking this up."), None);
    assert_eq!(
        claimed_branch("Remember this:\n<!-- debar-claim: a-branch -->"),
        None
    );
    assert_eq!(claimed_branch("<!-- debar-claim:  -->"), None);
    assert_eq!(claimed_branch(""), None);
}

#[test]
fn the_label_is_the_one_the_dashboard_script_reads() {
    assert_eq!(CLAIMED_LABEL, "claimed");
}
