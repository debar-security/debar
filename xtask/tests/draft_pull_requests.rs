#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

const EVENTS: &str = "types: [opened, reopened, synchronize, ready_for_review, converted_to_draft]";
const NOT_A_DRAFT: &str = "!github.event.pull_request.draft";
const NAMES_A_MERGE_NEEDS: [&str; 6] = [
    "cargo xtask check (ubuntu-24.04)",
    "cargo xtask check (ubuntu-24.04-arm)",
    "cargo xtask miri",
    "cargo xtask fuzz",
    "the same image on amd64 and arm64",
    "clusterfuzzlite (code change)",
];

const NAMES_OF_JUDGES: [&str; 4] = [
    "cargo xtask check (ubuntu-24.04)",
    "cargo xtask check (ubuntu-24.04-arm)",
    "cargo xtask fuzz",
    "the same image on amd64 and arm64",
];

struct Job {
    workflow: String,
    key: String,
    name: String,
    condition: String,
    waits_for: Vec<String>,
    text: String,
}

fn workflows_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join(".github/workflows")
}

fn workflows_a_pull_request_starts() -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = fs::read_dir(workflows_directory())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            (
                path.file_name().unwrap().to_str().unwrap().to_owned(),
                fs::read_to_string(&path).unwrap(),
            )
        })
        .filter(|(_, text)| text.contains("pull_request"))
        .filter(|(_, text)| triggers(text).contains("pull_request"))
        .collect();
    found.sort();
    assert!(found.len() >= 3);
    found
}

fn triggers(workflow: &str) -> &str {
    let (_, after) = workflow.split_once("\non:").unwrap();
    after.split_once("\npermissions:").unwrap().0
}

fn unwrapped(expression: &str) -> String {
    expression
        .strip_prefix("${{ ")
        .and_then(|rest| rest.strip_suffix(" }}"))
        .unwrap_or(expression)
        .to_owned()
}

fn jobs_a_pull_request_reaches() -> Vec<Job> {
    let mut jobs: Vec<Job> = Vec::new();
    for (workflow, text) in workflows_a_pull_request_starts() {
        let (_, listed) = text.split_once("\njobs:\n").unwrap();
        for line in listed.lines() {
            if let Some(key) = line
                .strip_prefix("  ")
                .filter(|rest| !rest.starts_with([' ', '#']))
                .and_then(|rest| rest.strip_suffix(':'))
            {
                jobs.push(Job {
                    workflow: workflow.clone(),
                    key: key.to_owned(),
                    name: String::new(),
                    condition: String::new(),
                    waits_for: Vec::new(),
                    text: String::new(),
                });
            }
            let Some(job) = jobs.last_mut() else { continue };
            job.text.push_str(line);
            job.text.push('\n');
            if let Some(name) = line.strip_prefix("    name: ") {
                name.clone_into(&mut job.name);
            } else if let Some(condition) = line.strip_prefix("    if: ") {
                job.condition = unwrapped(condition);
            } else if let Some(needs) = line.strip_prefix("    needs: ") {
                job.waits_for = needs
                    .trim_matches(['[', ']'])
                    .split(", ")
                    .map(str::to_owned)
                    .collect();
            }
        }
    }
    jobs.retain(|job| !starts_only_on_another_event(&job.condition));
    assert!(!jobs.is_empty());
    jobs
}

fn starts_only_on_another_event(condition: &str) -> bool {
    !condition.is_empty()
        && condition.split(" || ").all(|alternative| {
            alternative.starts_with("github.event.schedule == '")
                || alternative
                    .strip_prefix("github.event_name == '")
                    .is_some_and(|event| !event.starts_with("pull_request"))
        })
}

fn name_left_out_of_drafts(name: &str) -> String {
    format!(
        "${{{{ github.event.pull_request.draft && '{name}, not run on a draft' || '{name}' }}}}"
    )
}

#[test]
fn marking_a_pull_request_ready_starts_what_its_draft_did_not() {
    for (workflow, text) in workflows_a_pull_request_starts() {
        assert!(
            triggers(&text).contains(&format!("  pull_request:\n    {EVENTS}\n")),
            "{workflow}: pull_request needs `{EVENTS}`"
        );
    }
}

#[test]
fn a_draft_starts_no_job() {
    for job in jobs_a_pull_request_reaches() {
        assert!(
            !job.condition.contains("||")
                && job
                    .condition
                    .split(" && ")
                    .any(|required| required == NOT_A_DRAFT),
            "{} in {} runs on a draft: its `if` is `{}`",
            job.key,
            job.workflow,
            job.condition
        );
    }
}

#[test]
fn a_job_a_draft_leaves_out_never_reports_under_its_own_name() {
    let jobs = jobs_a_pull_request_reaches();

    for job in jobs.iter().filter(|job| !job.name.contains("matrix.")) {
        let own_name = job
            .name
            .rsplit_once(" || '")
            .and_then(|(_, rest)| rest.strip_suffix("' }}"))
            .unwrap_or(&job.name);
        assert_eq!(
            job.name,
            name_left_out_of_drafts(own_name),
            "{} in {}: GitHub counts a skipped job as passed, so its name on a draft must be another",
            job.key,
            job.workflow
        );
    }
    for needed in NAMES_A_MERGE_NEEDS {
        assert!(jobs.iter().all(|job| job.name != needed), "{needed}");
        let reporting = jobs
            .iter()
            .filter(|job| job.name == name_left_out_of_drafts(needed))
            .count();
        assert_eq!(reporting, 1, "{needed}");
    }
}

#[test]
fn a_job_that_judges_others_passes_only_when_each_of_them_succeeded() {
    let judges: Vec<Job> = jobs_a_pull_request_reaches()
        .into_iter()
        .filter(|job| !job.waits_for.is_empty())
        .collect();

    for judge in NAMES_OF_JUDGES {
        let name = name_left_out_of_drafts(judge);
        assert!(judges.iter().any(|job| job.name == name), "{judge}");
    }
    for job in judges {
        let place = format!("{} in {}", job.key, job.workflow);
        assert!(job.condition.starts_with("always() && "), "{place}");
        let judgement = job
            .text
            .lines()
            .find_map(|line| line.trim().strip_prefix("run: "))
            .unwrap();
        let mut expected = Vec::new();
        for judged in &job.waits_for {
            let result = format!(": ${{{{ needs.{judged}.result }}}}");
            let variable = job
                .text
                .lines()
                .find_map(|line| line.trim().strip_suffix(&result))
                .unwrap();
            expected.push(format!("test \"${variable}\" = success"));
        }
        assert_eq!(judgement, expected.join(" && "), "{place}");
    }
}

#[test]
fn no_failure_in_a_pull_requests_jobs_is_let_through() {
    for (workflow, text) in workflows_a_pull_request_starts() {
        assert!(!text.contains("continue-on-error"), "{workflow}");
    }
}
