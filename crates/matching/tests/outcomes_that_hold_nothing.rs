#![forbid(unsafe_code)]

use debar_image::{Indicator, KindCondition, NameId, ObjectKind};
use debar_matching::{
    BacktrackingBound, DetectionsLeftUnlisted, LogicalEvent, LogicalFindings, PatternDetection,
    PatternOutcomes, Recording, TypeFindsHeld, TypeFound,
};

fn holds_something(changed: impl FnOnce(&mut PatternOutcomes)) -> bool {
    let mut outcomes = PatternOutcomes::default();
    changed(&mut outcomes);
    !outcomes.hold_nothing()
}

#[test]
fn an_outcome_that_leads_to_anything_does_not_hold_nothing() {
    assert!(PatternOutcomes::default().hold_nothing());
    assert!(holds_something(|outcomes| {
        outcomes.detections.push(PatternDetection {
            name: NameId(0),
            indicator: Indicator::Weak,
        });
    }));
    assert!(holds_something(|outcomes| {
        outcomes.types_found.push(TypeFound {
            kind: ObjectKind::Zip,
            offset: 1,
            recognised_at: 1,
            recording: Recording::WithinTheCount,
        });
    }));
    assert!(holds_something(|outcomes| {
        outcomes.logical = LogicalFindings {
            events: vec![LogicalEvent::Rescan(KindCondition::Kind(ObjectKind::Zip))],
            ..LogicalFindings::default()
        };
    }));
    assert!(holds_something(|outcomes| {
        outcomes.logical.do_not_cache = true;
    }));
    assert!(holds_something(|outcomes| {
        outcomes.regular_expressions_skipped = true;
    }));
    assert!(holds_something(|outcomes| {
        outcomes.waiting_candidates_given_up = true;
    }));
    for unlisted in [
        DetectionsLeftUnlisted {
            strong: true,
            ..DetectionsLeftUnlisted::default()
        },
        DetectionsLeftUnlisted {
            potentially_unwanted: true,
            ..DetectionsLeftUnlisted::default()
        },
        DetectionsLeftUnlisted {
            weak: true,
            ..DetectionsLeftUnlisted::default()
        },
    ] {
        assert!(holds_something(|outcomes| outcomes.unlisted = unlisted));
        assert!(holds_something(
            |outcomes| outcomes.logical.unlisted = unlisted
        ));
    }
    assert!(holds_something(|outcomes| {
        outcomes.logical.asked_for_past_the_room = true;
    }));
    assert!(holds_something(|outcomes| {
        outcomes.logical.repeated_rescans_left_out = true;
    }));
    for type_finds in [
        TypeFindsHeld {
            bound_reached: true,
            ..TypeFindsHeld::default()
        },
        TypeFindsHeld {
            left_out: true,
            ..TypeFindsHeld::default()
        },
        TypeFindsHeld {
            extra_files_reached: true,
            ..TypeFindsHeld::default()
        },
    ] {
        assert!(holds_something(|outcomes| outcomes.type_finds = type_finds));
    }
    assert!(holds_something(|outcomes| {
        outcomes
            .backtracking_bounds_reached
            .push(BacktrackingBound::Steps);
    }));
}
