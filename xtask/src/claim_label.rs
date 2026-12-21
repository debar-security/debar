use serde_json::json;

use crate::github::{Repository, add_issue_label, gh, rest_pages, rest_send};
use crate::response_fields::{number, optional_text};
use crate::task_outcome::TaskError;

pub const CLAIMED_LABEL: &str = "claimed";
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

struct ClaimComment {
    id: u64,
    body: String,
}

fn claim_comments(repository: &Repository, issue: u64) -> Result<Vec<ClaimComment>, TaskError> {
    let mut found = Vec::new();
    for comment in rest_pages(
        &format!("{}/issues/{issue}/comments", repository.path()),
        &[],
    )? {
        let body = optional_text(&comment, "body")?.unwrap_or_default();
        if claimed_branch(&body).is_some() {
            found.push(ClaimComment {
                id: number(&comment, "id")?,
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
    let body = claim_comment(branch);
    match claim_comments(repository, number)?.as_slice() {
        [] => {
            rest_send(
                "POST",
                &format!("{}/issues/{number}/comments", repository.path()),
                &json!({ "body": body }),
            )?;
        }
        [.., latest] if latest.body != body => {
            rest_send(
                "PATCH",
                &comment_path(repository, latest.id),
                &json!({ "body": body }),
            )?;
        }
        _ => {}
    }
    Ok(())
}

pub fn clear_claim_mark(repository: &Repository, number: u64) -> Result<(), TaskError> {
    for comment in claim_comments(repository, number)? {
        delete_unless_gone(&comment_path(repository, comment.id))?;
    }
    delete_unless_gone(&format!(
        "{}/issues/{number}/labels/{CLAIMED_LABEL}",
        repository.path()
    ))
}

fn delete_unless_gone(path: &str) -> Result<(), TaskError> {
    match gh(&["api", "--method", "DELETE", path], None) {
        Ok(_) => Ok(()),
        Err(failure) if failure.is_not_found() => Ok(()),
        Err(failure) => Err(failure.into()),
    }
}
