#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use xtask::workflow_advisories::{Outcome, audit};

const REFUSED: &str = "fatal: no audit was performed\n'known-vulnerable-actions' audit failed on file://.github/workflows/checks.yml\n\nCaused by:\n    1: request error while accessing GitHub API\n    2: HTTP status client error (403 Forbidden) for url (https://api.github.com/advisories)\n";
const TOO_MANY: &str = "fatal: no audit was performed\n    2: HTTP status client error (429 Too Many Requests) for url (https://api.github.com/advisories)\n";
const BAD_TOKEN: &str = "fatal: no audit was performed\n    2: HTTP status client error (401 Unauthorized) for url (https://api.github.com/advisories)\n";
const FINDING: &str = "error[known-vulnerable-actions]: action has a known vulnerability\n";

fn fake_zizmor(name: &str, exit: i32, printed: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("workflow-advisories-{name}"));
    fs::create_dir_all(&folder).unwrap();
    let program = folder.join("zizmor");
    fs::write(
        &program,
        format!("#!/bin/sh\ncat >&2 <<'END'\n{printed}END\nexit {exit}\n"),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    program
}

fn audited(
    name: &str,
    exit: i32,
    printed: &str,
    has_token: bool,
    must_run: bool,
) -> Result<Outcome, String> {
    audit(
        &fake_zizmor(name, exit, printed),
        Path::new(".github/workflows"),
        has_token,
        must_run,
    )
}

fn reason_not_audited(outcome: Result<Outcome, String>) -> Option<String> {
    match outcome.unwrap() {
        Outcome::NotAudited(reason) => Some(reason),
        Outcome::Audited => None,
    }
}

#[test]
fn an_audit_that_finds_nothing_passes() {
    assert_eq!(audited("clean", 0, "", true, false), Ok(Outcome::Audited));
}

#[test]
fn a_known_vulnerable_action_fails_the_audit() {
    for exit in 10..=14 {
        assert!(
            audited("finding", exit, FINDING, true, false).is_err(),
            "{exit}"
        );
    }
}

#[test]
fn a_request_refused_over_the_limit_is_said_not_to_have_been_audited_and_does_not_fail() {
    for (name, printed) in [("403", REFUSED), ("429", TOO_MANY)] {
        let reason = reason_not_audited(audited(name, 1, printed, true, false)).unwrap();
        assert!(reason.contains("did not take place"), "{reason}");
    }
}

#[test]
fn a_request_refused_over_the_limit_fails_a_run_that_must_audit() {
    for (name, printed) in [("403-must", REFUSED), ("429-must", TOO_MANY)] {
        let reason = audited(name, 1, printed, true, true).unwrap_err();
        assert!(reason.contains("did not take place"), "{reason}");
    }
}

#[test]
fn a_run_without_a_token_is_said_not_to_have_been_audited_and_fails_when_it_must_audit() {
    let reason = reason_not_audited(audited("no-token", 0, "", false, false)).unwrap();
    assert!(reason.contains("did not take place"), "{reason}");
    assert!(audited("no-token-must", 0, "", false, true).is_err());
}

#[test]
fn a_failure_that_is_not_a_refusal_over_the_limit_fails_even_when_the_audit_need_not_take_place() {
    assert!(audited("bad-token", 1, BAD_TOKEN, true, false).is_err());
    assert!(audited("crash", 101, "", true, false).is_err());
}

#[test]
fn findings_fail_even_when_their_text_mentions_a_refusal() {
    assert!(audited("finding-with-403", 12, REFUSED, true, false).is_err());
}

#[test]
fn a_zizmor_that_cannot_be_started_fails() {
    assert!(
        audit(
            Path::new("/nonexistent/zizmor"),
            Path::new("."),
            true,
            false
        )
        .is_err()
    );
}
