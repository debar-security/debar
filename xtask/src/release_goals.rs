use std::fmt;

use serde_json::Value;

use crate::task_outcome::TaskError;

pub const RELEASE_GOALS_FILE: &str = "goals/release-goals.json";
pub const GOAL_LABEL_PREFIX: &str = "goal: ";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Goal {
    pub name: String,
    pub done_when: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GoalError {
    NotJson(String),
    Malformed(&'static str),
    Unknown {
        requested: String,
        options: Vec<String>,
    },
}

impl fmt::Display for GoalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson(reason) => {
                write!(formatter, "{RELEASE_GOALS_FILE} is not JSON: {reason}")
            }
            Self::Malformed(expected) => {
                write!(
                    formatter,
                    "{RELEASE_GOALS_FILE} has no {expected} where one was expected"
                )
            }
            Self::Unknown { requested, options } => write!(
                formatter,
                "\"{requested}\" is not a goal in {RELEASE_GOALS_FILE}; the goals are: {}",
                options.join(", ")
            ),
        }
    }
}

impl From<GoalError> for TaskError {
    fn from(error: GoalError) -> Self {
        Self::Failed(error.to_string())
    }
}

pub fn goals_in(file_text: &str) -> Result<Vec<Goal>, GoalError> {
    let file: Value =
        serde_json::from_str(file_text).map_err(|error| GoalError::NotJson(error.to_string()))?;
    file.get("goals")
        .and_then(Value::as_array)
        .ok_or(GoalError::Malformed("list of goals"))?
        .iter()
        .map(|goal| {
            let text_of = |key, expected| {
                goal.get(key)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or(GoalError::Malformed(expected))
            };
            Ok(Goal {
                name: text_of("name", "goal name")?,
                done_when: text_of("doneWhen", "goal done-when")?,
            })
        })
        .collect()
}

pub fn goal_label(goals: &[Goal], requested: &str) -> Result<String, GoalError> {
    goals
        .iter()
        .find(|goal| goal.name == requested)
        .map(|goal| format!("{GOAL_LABEL_PREFIX}{}", goal.name))
        .ok_or_else(|| GoalError::Unknown {
            requested: requested.to_owned(),
            options: goals.iter().map(|goal| goal.name.clone()).collect(),
        })
}

#[must_use]
pub fn goal_options(goals: &[Goal]) -> String {
    let mut lines = vec!["## Goal".to_owned()];
    lines.extend(
        goals
            .iter()
            .map(|goal| format!("- {}: {}", goal.name, goal.done_when)),
    );
    lines.push(String::new());
    lines.join("\n")
}

#[derive(Debug, PartialEq, Eq)]
pub struct GoalLabelChange {
    pub add: Option<String>,
    pub remove: Vec<String>,
}

#[must_use]
pub fn goal_label_change(current: &[String], goal_label: &str) -> GoalLabelChange {
    GoalLabelChange {
        add: (!current.iter().any(|label| label == goal_label)).then(|| goal_label.to_owned()),
        remove: current
            .iter()
            .filter(|label| label.starts_with(GOAL_LABEL_PREFIX) && label.as_str() != goal_label)
            .cloned()
            .collect(),
    }
}
