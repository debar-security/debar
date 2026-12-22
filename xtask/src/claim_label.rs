use serde_json::json;

use crate::github::{Repository, add_issue_label, remove_issue_label, rest_pages, rest_send};
use crate::response_fields::{number, optional_text, text};
use crate::task_outcome::TaskError;

pub const CLAIMED_LABEL: &str = "claimed";
pub const TRUSTED_AUTHOR_ASSOCIATIONS: [&str; 3] = ["OWNER", "MEMBER", "COLLABORATOR"];
const CLAIM_MARKER_OPENING: &str = "<!-- debar-claim: ";
const CLAIM_MARKER_CLOSING: &str = " -->";

#[must_use]
pub fn claim_comment(branch: &str) -> String {
    format!(
        "{CLAIM_MARKER_OPENING}{branch}{CLAIM_MARKER_CLOSING}\nClaimed by branch `{branch}`. The claim ends when the branch is handed back, merged or deleted."
    )
}

#[must_use]
pub fn claimed_branch(comment: &str) -> Option<&str> {
    let first_line = comment.lines().next()?;
    first_line
        .strip_prefix(CLAIM_MARKER_OPENING)?
        .strip_suffix(CLAIM_MARKER_CLOSING)
        .filter(|branch| !branch.is_empty())
}

#[must_use]
pub fn written_by_a_member(author_association: &str) -> bool {
    TRUSTED_AUTHOR_ASSOCIATIONS.contains(&author_association)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimMarker {
    pub comment_id: u64,
    pub branch: String,
    pub body: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MarkPlan {
    pub create: bool,
    pub update: Option<u64>,
    pub delete: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReleasePlan {
    pub delete: Vec<u64>,
    pub remove_label: bool,
}

#[must_use]
pub fn mark_plan(markers: &[ClaimMarker], branch: &str) -> MarkPlan {
    let Some((latest, earlier)) = markers.split_last() else {
        return MarkPlan {
            create: true,
            update: None,
            delete: Vec::new(),
        };
    };
    MarkPlan {
        create: false,
        update: (latest.branch != branch || latest.body != claim_comment(branch))
            .then_some(latest.comment_id),
        delete: earlier.iter().map(|marker| marker.comment_id).collect(),
    }
}

#[must_use]
pub fn release_plan(markers: &[ClaimMarker], released_branch: &str) -> ReleasePlan {
    ReleasePlan {
        delete: markers
            .iter()
            .filter(|marker| marker.branch == released_branch)
            .map(|marker| marker.comment_id)
            .collect(),
        remove_label: markers
            .iter()
            .all(|marker| marker.branch == released_branch),
    }
}

fn claim_markers(repository: &Repository, issue: u64) -> Result<Vec<ClaimMarker>, TaskError> {
    let mut found = Vec::new();
    for comment in rest_pages(
        &format!("{}/issues/{issue}/comments", repository.path()),
        &[],
    )? {
        let body = optional_text(&comment, "body")?.unwrap_or_default();
        let author_association = text(&comment, "author_association")?;
        if let Some(branch) = claimed_branch(&body)
            && written_by_a_member(author_association)
        {
            found.push(ClaimMarker {
                comment_id: number(&comment, "id")?,
                branch: branch.to_owned(),
                body,
            });
        }
    }
    Ok(found)
}

fn comment_path(repository: &Repository, id: u64) -> String {
    format!("{}/issues/comments/{id}", repository.path())
}

pub fn mark_claimed(repository: &Repository, number: u64, branch: &str) -> Result<(), TaskError> {
    add_issue_label(repository, number, CLAIMED_LABEL)?;
    let plan = mark_plan(&claim_markers(repository, number)?, branch);
    let body = json!({ "body": claim_comment(branch) });
    if plan.create {
        rest_send(
            "POST",
            &format!("{}/issues/{number}/comments", repository.path()),
            &body,
        )?;
    }
    if let Some(id) = plan.update {
        rest_send("PATCH", &comment_path(repository, id), &body)?;
    }
    for id in plan.delete {
        delete_comment(repository, id)?;
    }
    Ok(())
}

pub fn clear_claim_mark(
    repository: &Repository,
    number: u64,
    released_branch: &str,
) -> Result<(), TaskError> {
    let plan = release_plan(&claim_markers(repository, number)?, released_branch);
    for id in plan.delete {
        delete_comment(repository, id)?;
    }
    if plan.remove_label {
        remove_issue_label(repository, number, CLAIMED_LABEL)?;
    }
    Ok(())
}

fn delete_comment(repository: &Repository, id: u64) -> Result<(), TaskError> {
    match crate::github::gh(
        &["api", "--method", "DELETE", &comment_path(repository, id)],
        None,
    ) {
        Ok(_) => Ok(()),
        Err(failure) if failure.is_not_found() => Ok(()),
        Err(failure) => Err(failure.into()),
    }
}
