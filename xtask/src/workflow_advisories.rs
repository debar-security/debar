use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;

const NO_FINDINGS: i32 = 0;
const FINDINGS: RangeInclusive<i32> = 10..=14;
const FAILED_BEFORE_ANY_AUDIT: i32 = 1;
const REQUEST_URL: &str = "for url (https://";
const FORBIDDEN: &str = "HTTP status client error (403 Forbidden)";
const TOO_MANY_REQUESTS: &str = "HTTP status client error (429 Too Many Requests)";
const ACTION_FILES: [&str; 2] = ["action.yml", "action.yaml"];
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
    Refused(Refusal),
    Broke,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Forbidden,
    TooManyRequests,
}

fn judge(exit_code: Option<i32>, output: &str) -> Verdict {
    match exit_code {
        Some(NO_FINDINGS) => Verdict::Clean,
        Some(code) if FINDINGS.contains(&code) => Verdict::Findings,
        Some(FAILED_BEFORE_ANY_AUDIT) => {
            refusal_ending(output).map_or(Verdict::Broke, Verdict::Refused)
        }
        _ => Verdict::Broke,
    }
}

fn refusal_ending(output: &str) -> Option<Refusal> {
    let cause = output.lines().rev().find(|line| !line.trim().is_empty())?;
    if !cause.contains(REQUEST_URL) {
        return None;
    }
    if cause.contains(FORBIDDEN) {
        Some(Refusal::Forbidden)
    } else if cause.contains(TOO_MANY_REQUESTS) {
        Some(Refusal::TooManyRequests)
    } else {
        None
    }
}

fn files_to_audit(workflows: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    collect(workflows, true, &mut files)?;
    if files.is_empty() {
        return Err(format!("{} holds nothing to audit", workflows.display()));
    }
    files.sort();
    Ok(files)
}

fn collect(folder: &Path, is_top: bool, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let cannot_list = |error: std::io::Error| format!("cannot list {}: {error}", folder.display());
    for entry in fs::read_dir(folder).map_err(cannot_list)? {
        let entry = entry.map_err(cannot_list)?;
        let path = entry.path();
        let kind = entry.file_type().map_err(cannot_list)?;
        if kind.is_dir() {
            collect(&path, false, files)?;
            continue;
        }
        if kind.is_symlink() && (path.is_dir() || !path.exists()) {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        let is_action = ACTION_FILES.contains(&name);
        let is_workflow = is_top
            && path
                .extension()
                .is_some_and(|extension| extension == "yml" || extension == "yaml");
        if is_action || is_workflow {
            files.push(path);
        }
    }
    Ok(())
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
            "no GH_TOKEN is set, so the online audits cannot run",
        );
    }
    let mut failures = Vec::new();
    let mut refused = Vec::new();
    let mut forbidden = false;
    for file in files_to_audit(workflows)? {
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
            Verdict::Refused(kind) => {
                forbidden |= kind == Refusal::Forbidden;
                refused.push(file);
            }
            Verdict::Broke => failures.push(format!(
                "zizmor failed on {}: {}",
                file.display(),
                run.status
            )),
        }
    }
    if forbidden && !limit_is_exhausted() {
        failures.push(format!(
            "GitHub refused requests while its limit was not used up, so the refusal is not taken for the limit: {}",
            names(&refused)
        ));
        refused.clear();
    }
    if !failures.is_empty() {
        if !refused.is_empty() {
            failures.push(format!(
                "{AUDIT_DID_NOT_TAKE_PLACE} for: {}",
                names(&refused)
            ));
        }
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
