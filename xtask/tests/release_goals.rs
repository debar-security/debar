#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use xtask::release_goals::{
    GOAL_LABEL_PREFIX, Goal, GoalError, GoalLabelChange, RELEASE_GOALS_FILE, goal_label,
    goal_label_change, goal_options, goals_in,
};

fn goals() -> Vec<Goal> {
    goals_in(
        r#"{"done": [], "goals": [
            {"id": "speed", "name": "At least 2x the reference's speed", "doneWhen": "Twice as fast."},
            {"id": "process", "name": "Tooling and process", "doneWhen": "Work that serves how we build."}
        ]}"#,
    )
    .unwrap()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn the_committed_goals_file_parses_and_names_a_goal_label_each_github_accepts() {
    let text = std::fs::read_to_string(format!(
        "{}/../{RELEASE_GOALS_FILE}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let goals = goals_in(&text).unwrap();
    assert!(goals.iter().any(|goal| goal.name == "Tooling and process"));
    assert!(
        goals
            .iter()
            .any(|goal| goal.name == "After the first release")
    );
    for goal in &goals {
        let label = goal_label(&goals, &goal.name).unwrap();
        assert!(label.len() <= 50, "{label}");
        assert!(!label.contains(','), "{label}");
    }
}

#[test]
fn a_goal_is_named_by_its_exact_name_as_a_label_with_the_goal_prefix() {
    assert_eq!(
        goal_label(&goals(), "Tooling and process").unwrap(),
        format!("{GOAL_LABEL_PREFIX}Tooling and process")
    );
}

#[test]
fn a_name_that_is_not_a_goal_is_refused_listing_every_goal() {
    let error = goal_label(&goals(), "Speed").unwrap_err();
    assert_eq!(
        error,
        GoalError::Unknown {
            requested: "Speed".to_owned(),
            options: strings(&["At least 2x the reference's speed", "Tooling and process"]),
        }
    );
    let message = error.to_string();
    assert!(message.contains("\"Speed\" is not a goal"));
    assert!(message.contains("Tooling and process"));
}

#[test]
fn a_file_that_is_not_json_or_has_no_goal_list_or_a_goal_without_a_name_is_refused() {
    assert!(matches!(goals_in("not json"), Err(GoalError::NotJson(_))));
    assert_eq!(goals_in("{}"), Err(GoalError::Malformed("list of goals")));
    assert_eq!(
        goals_in(r#"{"goals": [{"doneWhen": "x"}]}"#),
        Err(GoalError::Malformed("goal name"))
    );
}

#[test]
fn the_options_list_each_goal_with_what_done_looks_like() {
    assert_eq!(
        goal_options(&goals()),
        "## Goal\n- At least 2x the reference's speed: Twice as fast.\n- Tooling and process: Work that serves how we build.\n"
    );
}

#[test]
fn naming_a_goal_adds_it_and_removes_only_other_goal_labels() {
    let current = strings(&[
        "bug",
        "goal: Tooling and process",
        "needs-decision",
        "claimed",
    ]);
    assert_eq!(
        goal_label_change(&current, "goal: At least 2x the reference's speed"),
        GoalLabelChange {
            add: Some("goal: At least 2x the reference's speed".to_owned()),
            remove: strings(&["goal: Tooling and process"]),
        }
    );
}

#[test]
fn naming_the_goal_already_set_changes_nothing() {
    let current = strings(&["claimed", "goal: Tooling and process", "agent-blocked"]);
    assert_eq!(
        goal_label_change(&current, "goal: Tooling and process"),
        GoalLabelChange {
            add: None,
            remove: Vec::new(),
        }
    );
}

#[test]
fn naming_a_goal_on_an_issue_with_no_labels_only_adds() {
    assert_eq!(
        goal_label_change(&[], "goal: Tooling and process"),
        GoalLabelChange {
            add: Some("goal: Tooling and process".to_owned()),
            remove: Vec::new(),
        }
    );
}
