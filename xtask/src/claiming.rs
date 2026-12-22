use serde_json::{Value, json};

use crate::board::{
    OpenBoard, find_board, find_issue_item, issues_held_by, item_id, read_issue_item, record_claim,
    replace_select_options, set_fields,
};
use crate::board_items::{Board, FieldType, require_field};
use crate::claim_label::mark_claimed;
use crate::claims::{ClaimCheck, IssueState, check_before_claim, settle_after_claim, work_status};
use crate::github::{
    Repository, add_issue_label, assign_only_claimant, branch_exists, branch_pull_request,
    current_branch, git, mark_ready_for_review, publish_branch, pull_request_files, read_content,
    read_issue, remove_issue_label,
};
use crate::pull_request_size::{pull_request_size, size_updates};
use crate::release_goals::{
    Goal, RELEASE_GOALS_FILE, goal_label, goal_label_change, goal_options, goals_in,
};
use crate::task_arguments::TaskArguments;
use crate::task_outcome::{TaskError, TaskExit, TaskReport, issue_numbers};
use crate::work_classification::{
    AREA_FIELD, Classification, area_options_adding, classification_options, classification_plan,
    classification_updates,
};

struct IssueRead {
    state: IssueState,
    item_id: Option<u64>,
}

fn read_claim(
    repository: &Repository,
    board: &Board,
    number: u64,
    branch: &str,
) -> Result<IssueRead, TaskError> {
    let issue = read_issue(repository, number)?;
    let item = find_issue_item(board, number)?;
    let claiming_branch = item.as_ref().and_then(|item| item.branch.clone());
    let claiming_branch_exists = match claiming_branch.as_deref() {
        None => false,
        Some(claimed) if claimed == branch => true,
        Some(claimed) => branch_exists(repository, claimed)?,
    };
    Ok(IssueRead {
        state: IssueState {
            number: issue.number,
            url: issue.url,
            open: issue.open,
            claiming_branch,
            claiming_branch_exists,
            open_pull_requests: item
                .as_ref()
                .map_or_else(Vec::new, |item| item.open_pull_requests.clone()),
        },
        item_id: item.map(|item| item.item_id),
    })
}

fn checked(url: &str, check: &ClaimCheck) -> Value {
    let mut report = json!({ "issue": url });
    if let (Some(fields), Value::Object(outcome)) = (report.as_object_mut(), check.to_json()) {
        fields.extend(outcome);
    }
    report
}

pub fn claim(arguments: &[String]) -> Result<TaskReport, TaskError> {
    let parsed = TaskArguments::parse(arguments, &["branch"], &[])?;
    let numbers = issue_numbers(&parsed.positionals)?;
    let branch = match parsed.value("branch") {
        Some(branch) => branch.to_owned(),
        None => current_branch()?,
    };
    claim_issues(&numbers, &branch)
}

fn claim_issues(numbers: &[u64], branch: &str) -> Result<TaskReport, TaskError> {
    let repository = Repository::current()?;
    if branch.is_empty() || branch == repository.default_branch {
        return Err(TaskError::Usage(format!(
            "claim from a work branch, not \"{}\"",
            if branch.is_empty() {
                "a detached HEAD"
            } else {
                branch
            }
        )));
    }
    let OpenBoard { board, .. } = find_board(&repository)?;
    let reads = numbers
        .iter()
        .map(|number| read_claim(&repository, &board, *number, branch))
        .collect::<Result<Vec<_>, _>>()?;
    let blocked: Vec<Value> = reads
        .iter()
        .map(|read| (read, check_before_claim(&read.state, branch)))
        .filter(|(_, check)| *check != ClaimCheck::Free)
        .map(|(read, check)| checked(&read.state.url, &check))
        .collect();
    if !blocked.is_empty() {
        return Ok(TaskReport::json(
            TaskExit::NotClaimable,
            &json!({ "branch": branch, "outcome": "not claimed", "blocked": blocked }),
        ));
    }
    if !branch_exists(&repository, branch)? {
        publish_branch(&repository, branch)?;
    }
    let status = work_status(
        branch_pull_request(&repository, branch)?.map(|pull_request| pull_request.readiness),
    );
    for read in &reads {
        let item = match read.item_id {
            Some(known) => known,
            None => item_id(&repository, &board, read.state.number)?,
        };
        record_claim(&board, item, branch, status)?;
        assign_only_claimant(&repository, read.state.number)?;
    }
    let mut claimed = Vec::new();
    let mut lost = Vec::new();
    for number in numbers {
        let after = read_claim(&repository, &board, *number, branch)?;
        match settle_after_claim(&after.state, branch) {
            ClaimCheck::Free => {
                mark_claimed(&repository, *number, branch)?;
                claimed.push(after.state.url);
            }
            check => lost.push(checked(&after.state.url, &check)),
        }
    }
    let exit = if lost.is_empty() {
        TaskExit::Done
    } else {
        TaskExit::NotClaimable
    };
    Ok(TaskReport::json(
        exit,
        &json!({ "branch": branch, "status": status.name(), "claimed": claimed, "lost": lost }),
    ))
}

pub fn check_claim(arguments: &[String]) -> Result<TaskReport, TaskError> {
    let numbers = issue_numbers(&TaskArguments::parse(arguments, &[], &[])?.positionals)?;
    let repository = Repository::current()?;
    let OpenBoard { board, .. } = find_board(&repository)?;
    let branch = current_branch()?;
    let mut lost = Vec::new();
    for number in numbers {
        let check = settle_after_claim(&read_issue_item(&board, number)?.state(|_| true), &branch);
        if check != ClaimCheck::Free {
            let mut report = json!({ "issue": number });
            if let (Some(fields), Value::Object(outcome)) =
                (report.as_object_mut(), check.to_json())
            {
                fields.extend(outcome);
            }
            lost.push(report);
        }
    }
    let exit = if lost.is_empty() {
        TaskExit::Done
    } else {
        TaskExit::NotClaimable
    };
    Ok(TaskReport::json(
        exit,
        &json!({ "branch": branch, "holds": lost.is_empty(), "lost": lost }),
    ))
}

pub fn classify_work(arguments: &[String]) -> Result<TaskReport, TaskError> {
    let parsed = TaskArguments::parse(
        arguments,
        &[
            "theme",
            "kind",
            "area",
            "impact",
            "goal",
            "why",
            "add-area",
            "area-description",
        ],
        &["options"],
    )?;
    let classification = Classification {
        theme: parsed.value("theme").map(str::to_owned),
        kind: parsed.value("kind").map(str::to_owned),
        area: parsed.value("area").map(str::to_owned),
        impact: parsed.value("impact").map(str::to_owned),
        why: parsed.value("why").map(str::to_owned),
    };
    let goal = parsed.value("goal");
    let classifying =
        !parsed.positionals.is_empty() || !classification.is_empty() || goal.is_some();
    let adding = parsed.value("add-area").is_some() || parsed.value("area-description").is_some();
    if parsed.flag("options") {
        if classifying || adding {
            return Err(TaskError::Usage(
                "--options takes no other arguments".to_owned(),
            ));
        }
        let repository = Repository::current()?;
        let board_options = classification_options(&find_board(&repository)?.fields)?;
        return Ok(TaskReport::text(format!(
            "{board_options}\n{}",
            goal_options(&release_goals()?)
        )));
    }
    if adding {
        if classifying {
            return Err(TaskError::Usage(
                "--add-area takes only --area-description".to_owned(),
            ));
        }
        let (Some(name), Some(description)) = (
            parsed
                .value("add-area")
                .map(str::trim)
                .filter(|name| !name.is_empty()),
            parsed
                .value("area-description")
                .map(str::trim)
                .filter(|description| !description.is_empty()),
        ) else {
            return Err(TaskError::Usage(
                "expected both a non-empty --add-area name and --area-description".to_owned(),
            ));
        };
        return add_area(name, description);
    }
    let [item] = parsed.positionals.as_slice() else {
        return Err(TaskError::Usage(
            "expected one issue or pull request number".to_owned(),
        ));
    };
    let number = issue_numbers(std::slice::from_ref(item))?
        .first()
        .copied()
        .ok_or_else(|| TaskError::Usage("expected one issue or pull request number".to_owned()))?;
    if classification.is_empty() && goal.is_none() {
        return Err(TaskError::Usage(
            "expected at least one field to set".to_owned(),
        ));
    }
    let label = match goal {
        Some(requested) => Some(goal_label(&release_goals()?, requested)?),
        None => None,
    };
    let repository = Repository::current()?;
    let content = read_content(&repository, number)?;
    apply_classification(&repository, number, &classification, label.as_deref())?;
    let classified = json!({
        "item": content.url,
        "theme": classification.theme,
        "kind": classification.kind,
        "area": classification.area,
        "impact": classification.impact,
        "goal": label,
        "why": classification.why,
    });
    Ok(TaskReport::json(TaskExit::Done, &classified))
}

fn apply_classification(
    repository: &Repository,
    number: u64,
    classification: &Classification,
    label: Option<&str>,
) -> Result<(), TaskError> {
    let plan = classification_plan(classification, label.is_some());
    if plan.put_on_board {
        let OpenBoard { board, fields } = find_board(repository)?;
        let item = item_id(repository, &board, number)?;
        if plan.write_board_fields {
            set_fields(
                &board,
                item,
                &classification_updates(&fields, classification)?,
            )?;
        }
    }
    if let Some(label) = label.filter(|_| plan.set_goal_label) {
        let change = goal_label_change(&read_issue(repository, number)?.labels, label);
        if let Some(added) = &change.add {
            add_issue_label(repository, number, added)?;
        }
        for removed in &change.remove {
            remove_issue_label(repository, number, removed)?;
        }
    }
    Ok(())
}

fn release_goals() -> Result<Vec<Goal>, TaskError> {
    let root = git(&["rev-parse", "--show-toplevel"])?;
    let file = std::fs::read_to_string(std::path::Path::new(&root).join(RELEASE_GOALS_FILE))
        .map_err(|error| TaskError::Failed(format!("cannot read {RELEASE_GOALS_FILE}: {error}")))?;
    Ok(goals_in(&file)?)
}

fn add_area(name: &str, description: &str) -> Result<TaskReport, TaskError> {
    let repository = Repository::current()?;
    let OpenBoard { fields, .. } = find_board(&repository)?;
    let area = require_field(&fields, AREA_FIELD, &FieldType::SingleSelect)?;
    let updated = replace_select_options(area, &area_options_adding(area, name, description)?)?;
    let kept = area.options.iter().all(|before| {
        updated
            .iter()
            .any(|after| after.id.is_some() && after.id == before.id)
    });
    let added = updated.iter().find(|option| option.name == name);
    match (kept, added) {
        (true, Some(added)) => Ok(TaskReport::json(
            TaskExit::Done,
            &json!({ "added": added.to_json() }),
        )),
        _ => Err(TaskError::Failed(format!(
            "{AREA_FIELD} options after the update do not match: {}",
            updated
                .iter()
                .map(|option| option.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

pub fn record_pull_request_size(arguments: &[String]) -> Result<TaskReport, TaskError> {
    TaskArguments::parse(arguments, &[], &[])?;
    let repository = Repository::current()?;
    let branch = current_branch()?;
    let pull_request = branch_pull_request(&repository, &branch)?.ok_or_else(|| {
        TaskError::Failed(format!("branch \"{branch}\" has no open pull request"))
    })?;
    let OpenBoard { board, fields } = find_board(&repository)?;
    let size = pull_request_size(&pull_request_files(&repository, pull_request.number)?);
    set_fields(
        &board,
        item_id(&repository, &board, pull_request.number)?,
        &size_updates(&fields, size)?,
    )?;
    Ok(TaskReport::json(
        TaskExit::Done,
        &json!({
            "pullRequest": pull_request.number,
            "linesChanged": size.lines_changed,
            "filesChanged": size.files_changed,
        }),
    ))
}

pub fn ready_for_review(arguments: &[String]) -> Result<TaskReport, TaskError> {
    TaskArguments::parse(arguments, &[], &[])?;
    let repository = Repository::current()?;
    let branch = current_branch()?;
    let pull_request = branch_pull_request(&repository, &branch)?.ok_or_else(|| {
        TaskError::Failed(format!("branch \"{branch}\" has no open pull request"))
    })?;
    let OpenBoard { board, fields } = find_board(&repository)?;
    let issues = issues_held_by(&board, &branch)?;
    if issues.is_empty() {
        return Err(TaskError::Failed(format!(
            "branch \"{branch}\" holds no issue on the board"
        )));
    }
    let files = pull_request_files(&repository, pull_request.number)?;
    if pull_request.readiness == crate::claims::PullRequestReadiness::Draft {
        mark_ready_for_review(pull_request.number)?;
    }
    set_fields(
        &board,
        item_id(&repository, &board, pull_request.number)?,
        &size_updates(&fields, pull_request_size(&files))?,
    )?;
    claim_issues(&issues, &branch)
}
