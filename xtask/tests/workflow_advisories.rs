#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use xtask::workflow_advisories::{Outcome, audit};

const REFUSED: &str = "fatal: no audit was performed\n'known-vulnerable-actions' audit failed on file://.github/workflows/checks.yml\n\nCaused by:\n    0: error in 'known-vulnerable-actions' audit\n    1: request error while accessing GitHub API\n    2: HTTP status client error (403 Forbidden) for url (https://api.github.com/advisories)\n";
const TOO_MANY: &str = "fatal: no audit was performed\n\nCaused by:\n    2: HTTP status client error (429 Too Many Requests) for url (https://api.github.com/advisories)\n";
const BAD_TOKEN: &str = "fatal: no audit was performed\n\nCaused by:\n    2: HTTP status client error (401 Unauthorized) for url (https://api.github.com/advisories)\n";
const NOT_FOUND_IN_A_FILE_NAMED_LIKE_A_REFUSAL: &str = "fatal: no audit was performed\n'x' audit failed on file://.github/workflows/HTTP status client error (403 Forbidden) for url (https://x).yml\n\nCaused by:\n    2: HTTP status client error (404 Not Found) for url (https://github.com/blocked/gone.git)\n";
const FINDING: &str = "error[known-vulnerable-actions]: action has a known vulnerability\n";

fn run(
    name: &str,
    exit: i32,
    printed: &str,
    has_token: bool,
    must_audit: bool,
) -> Result<Outcome, String> {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("advisories-{name}"));
    let _ = fs::remove_dir_all(&folder);
    let workflows = folder.join("workflows");
    fs::create_dir_all(&workflows).unwrap();
    let printed_to = folder.join("printed");
    fs::write(&printed_to, printed).unwrap();
    let program = folder.join("zizmor");
    fs::write(
        &program,
        format!(
            "#!/bin/sh\ncat '{}' >&2\nexit {exit}\n",
            printed_to.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    audit(&program, &workflows, has_token, must_audit)
}

fn reason_not_audited(outcome: Result<Outcome, String>) -> Option<String> {
    match outcome.unwrap() {
        Outcome::NotAudited(reason) => Some(reason),
        Outcome::Audited => None,
    }
}

#[test]
fn an_audit_that_finds_nothing_passes() {
    assert_eq!(run("clean", 0, "", true, false), Ok(Outcome::Audited));
    assert_eq!(run("clean-must", 0, "", true, true), Ok(Outcome::Audited));
}

#[test]
fn a_known_vulnerable_action_fails_the_audit() {
    for exit in 11..=14 {
        assert!(
            run("finding", exit, FINDING, true, false).is_err(),
            "{exit}"
        );
        assert!(
            run("finding-must", exit, FINDING, true, true).is_err(),
            "{exit}"
        );
    }
}

#[test]
fn a_request_refused_over_the_limit_is_said_not_to_have_been_audited_and_does_not_fail() {
    for (name, printed) in [("403", REFUSED), ("429", TOO_MANY)] {
        let reason = reason_not_audited(run(name, 1, printed, true, false)).unwrap();
        assert!(reason.contains("did not take place"), "{reason}");
    }
}

#[test]
fn a_request_refused_over_the_limit_fails_a_run_that_must_audit() {
    for (name, printed) in [("403-must", REFUSED), ("429-must", TOO_MANY)] {
        let reason = run(name, 1, printed, true, true).unwrap_err();
        assert!(reason.contains("did not take place"), "{reason}");
    }
}

#[test]
fn a_run_without_a_token_is_said_not_to_have_been_audited_and_fails_when_it_must_audit() {
    let reason = reason_not_audited(run("no-token", 0, "", false, false)).unwrap();
    assert!(reason.contains("did not take place"), "{reason}");
    assert!(run("no-token-must", 0, "", false, true).is_err());
}

#[test]
fn a_failure_that_is_not_a_refusal_over_the_limit_fails_even_when_the_audit_need_not_take_place() {
    assert!(run("bad-token", 1, BAD_TOKEN, true, false).is_err());
    assert!(run("crash", 101, "", true, false).is_err());
    assert!(run("usage", 2, "", true, false).is_err());
    assert!(run("nothing-collected", 3, "", true, false).is_err());
}

#[test]
fn a_file_named_like_a_refusal_does_not_make_another_failure_one() {
    let printed = NOT_FOUND_IN_A_FILE_NAMED_LIKE_A_REFUSAL;
    assert!(run("named-like-refusal", 1, printed, true, false).is_err());
}

#[test]
fn findings_fail_even_when_their_text_mentions_a_refusal() {
    assert!(run("finding-with-403", 12, REFUSED, true, false).is_err());
}

#[test]
fn a_zizmor_that_cannot_be_started_fails() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("advisories-missing");
    fs::create_dir_all(&folder).unwrap();
    assert!(audit(Path::new("/nonexistent/zizmor"), &folder, true, false).is_err());
}
