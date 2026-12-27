use std::ops::RangeInclusive;
use std::path::Path;
use std::process::Command;

const NO_FINDINGS: i32 = 0;
const FINDINGS: RangeInclusive<i32> = 10..=14;
const FAILED_BEFORE_ANY_AUDIT: i32 = 1;
const REQUEST_URL: &str = "for url (https://";
const REFUSALS_OVER_THE_LIMIT: [&str; 2] = [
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
                && REFUSALS_OVER_THE_LIMIT
                    .iter()
                    .any(|refusal| cause.contains(refusal))
        })
}

pub fn audit(
    zizmor: &Path,
    workflows: &Path,
    has_token: bool,
    must_audit: bool,
) -> Result<Outcome, String> {
    if !has_token {
        return not_audited(must_audit, "no GH_TOKEN is set");
    }
    let run = Command::new(zizmor)
        .arg(workflows)
        .output()
        .map_err(|error| format!("cannot run {}: {error}", zizmor.display()))?;
    print!("{}", String::from_utf8_lossy(&run.stdout));
    let stderr = String::from_utf8_lossy(&run.stderr);
    eprint!("{stderr}");
    match judge(run.status.code(), &stderr) {
        Verdict::Clean => Ok(Outcome::Audited),
        Verdict::Findings => Err("zizmor found problems in the workflows".to_owned()),
        Verdict::Refused => not_audited(must_audit, "GitHub refused the requests over its limit"),
        Verdict::Broke => Err(format!("zizmor failed: {}", run.status)),
    }
}

fn not_audited(must_audit: bool, because: &str) -> Result<Outcome, String> {
    let reason = format!("{AUDIT_DID_NOT_TAKE_PLACE}: {because}");
    if must_audit {
        Err(reason)
    } else {
        Ok(Outcome::NotAudited(reason))
    }
}
