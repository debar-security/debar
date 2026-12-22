#![forbid(unsafe_code)]

use xtask::claim_label::{
    CLAIMED_LABEL, ClaimMarker, MarkPlan, ReleasePlan, claim_comment, claimed_branch, mark_plan,
    release_plan, written_by_a_member,
};

fn marker(comment_id: u64, branch: &str) -> ClaimMarker {
    ClaimMarker {
        comment_id,
        branch: branch.to_owned(),
        body: claim_comment(branch),
    }
}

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

#[test]
fn only_owners_members_and_collaborators_write_claims() {
    for trusted in ["OWNER", "MEMBER", "COLLABORATOR"] {
        assert!(written_by_a_member(trusted));
    }
    for untrusted in [
        "CONTRIBUTOR",
        "FIRST_TIMER",
        "FIRST_TIME_CONTRIBUTOR",
        "NONE",
        "MANNEQUIN",
        "",
    ] {
        assert!(!written_by_a_member(untrusted), "{untrusted}");
    }
}

#[test]
fn a_first_claim_creates_the_marker() {
    assert_eq!(
        mark_plan(&[], "t3/work"),
        MarkPlan {
            create: true,
            update: None,
            delete: vec![]
        }
    );
}

#[test]
fn claiming_again_with_the_same_branch_leaves_the_marker_alone() {
    assert_eq!(
        mark_plan(&[marker(5, "t3/work")], "t3/work"),
        MarkPlan {
            create: false,
            update: None,
            delete: vec![]
        }
    );
}

#[test]
fn a_new_claimant_rewrites_the_latest_marker_and_drops_earlier_ones_so_one_remains() {
    assert_eq!(
        mark_plan(&[marker(4, "t3/old"), marker(5, "t3/older")], "t3/new"),
        MarkPlan {
            create: false,
            update: Some(5),
            delete: vec![4]
        }
    );
}

#[test]
fn releasing_a_claim_removes_its_own_marker_and_the_label_when_no_other_claim_remains() {
    assert_eq!(
        release_plan(&[marker(5, "t3/work")], "t3/work"),
        ReleasePlan {
            delete: vec![5],
            remove_label: true
        }
    );
}

#[test]
fn releasing_a_claim_never_touches_a_later_claimants_marker_or_label() {
    assert_eq!(
        release_plan(&[marker(5, "t3/later")], "t3/earlier"),
        ReleasePlan {
            delete: vec![],
            remove_label: false
        }
    );
    assert_eq!(
        release_plan(
            &[marker(4, "t3/earlier"), marker(5, "t3/later")],
            "t3/earlier"
        ),
        ReleasePlan {
            delete: vec![4],
            remove_label: false
        }
    );
}

#[test]
fn releasing_with_no_marker_at_all_removes_the_label_that_names_no_claim() {
    assert_eq!(
        release_plan(&[], "t3/work"),
        ReleasePlan {
            delete: vec![],
            remove_label: true
        }
    );
}
