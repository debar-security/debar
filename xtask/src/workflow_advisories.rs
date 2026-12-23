use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;

const NO_FINDINGS: i32 = 0;
const FINDINGS: RangeInclusive<i32> = 10..=14;
const FAILED_BEFORE_ANY_AUDIT: i32 = 1;
const REQUEST_URL: &str = "for url (https://";
const REFUSED_OVER_THE_LIMIT: [&str; 2] = [
    "HTTP status client error (403 Forbidden)",
    "HTTP status client error (429 Too Many Requests)",
];
const AUDIT_DID_NOT_TAKE_PLACE: &str =
    "the audit of the workflows against GitHub's advisories did not take place";

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Audited,
    NotAudited(String),
}

enum Verdict {
    Clean,
    Findings,
    Refused,
    Broke,
}

fn judge(exit_code: Option<i32>, output: &str) -> Verdict {
    match exit_code {
        Some(NO_FINDINGS) => Verdict::Clean,
        Some(code) if FINDINGS.contains(&code) => Verdict::Findings,
        Some(FAILED_BEFORE_ANY_AUDIT) if ends_in_a_refusal(output) => Verdict::Refused,
        _ => Verdict::Broke,
    }
}

fn ends_in_a_refusal(output: &str) -> bool {
    output
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|cause| {
            cause.contains(REQUEST_URL)
                && REFUSED_OVER_THE_LIMIT
                    .iter()
                    .any(|refusal| cause.contains(refusal))
        })
}

fn workflow_files(workflows: &Path) -> Result<Vec<PathBuf>, String> {
    let listing = fs::read_dir(workflows)
        .map_err(|error| format!("cannot list {}: {error}", workflows.display()))?;
    let mut files = Vec::new();
    for entry in listing {
        let path = entry
            .map_err(|error| format!("cannot list {}: {error}", workflows.display()))?
            .path();
        let is_workflow = path
            .extension()
            .is_some_and(|extension| extension == "yml" || extension == "yaml");
        if is_workflow {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

pub fn audit(
    zizmor: &Path,
    workflows: &Path,
    has_token: bool,
    must_audit: bool,
    limit_is_exhausted: &dyn Fn() -> bool,
) -> Result<Outcome, String> {
    if !has_token {
        return not_audited(
            must_audit,
            "no GH_TOKEN is set, so zizmor runs only its offline audits",
        );
    }
    let mut failures = Vec::new();
    let mut refused = Vec::new();
    for file in workflow_files(workflows)? {
        let run = Command::new(zizmor)
            .arg(&file)
            .output()
            .map_err(|error| format!("cannot run {}: {error}", zizmor.display()))?;
        let stdout = String::from_utf8_lossy(&run.stdout);
        let stderr = String::from_utf8_lossy(&run.stderr);
        print!("{stdout}");
        eprint!("{stderr}");
        match judge(run.status.code(), &stderr) {
            Verdict::Clean => {}
            Verdict::Findings => {
                failures.push(format!("zizmor found problems in {}", file.display()));
            }
            Verdict::Refused => refused.push(file),
            Verdict::Broke => failures.push(format!(
                "zizmor failed on {}: {}",
                file.display(),
                run.status
            )),
        }
    }
    if !refused.is_empty() && !limit_is_exhausted() {
        failures.push(format!(
            "GitHub refused requests while its limit was not used up, so the refusal is not taken for the limit: {}",
            names(&refused)
        ));
        refused.clear();
    }
    if !failures.is_empty() {
        return Err(failures.join("\n"));
    }
    if refused.is_empty() {
        return Ok(Outcome::Audited);
    }
    not_audited(
        must_audit,
        &format!(
            "GitHub refused the requests over its limit, and findings in these workflows may be hidden: {}",
            names(&refused)
        ),
    )
}

fn names(files: &[PathBuf]) -> String {
    files
        .iter()
        .map(|file| file.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn not_audited(must_audit: bool, because: &str) -> Result<Outcome, String> {
    let reason = format!("{AUDIT_DID_NOT_TAKE_PLACE}: {because}");
    if must_audit {
        Err(reason)
    } else {
        Ok(Outcome::NotAudited(reason))
    }
}
