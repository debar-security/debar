#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use xtask::workflow_advisories::{Outcome, audit};

const REFUSED: &str = "fatal: no audit was performed\n'known-vulnerable-actions' audit failed on file://.github/workflows/checks.yml\n\nCaused by:\n    0: error in 'known-vulnerable-actions' audit\n    1: request error while accessing GitHub API\n    2: HTTP status client error (403 Forbidden) for url (https://api.github.com/advisories)\n";
const TOO_MANY: &str = "fatal: no audit was performed\n\nCaused by:\n    2: HTTP status client error (429 Too Many Requests) for url (https://api.github.com/advisories)\n";
const BAD_TOKEN: &str = "fatal: no audit was performed\n\nCaused by:\n    2: HTTP status client error (401 Unauthorized) for url (https://api.github.com/advisories)\n";
const NOT_FOUND_IN_A_FILE_NAMED_LIKE_A_REFUSAL: &str = "fatal: no audit was performed\n'x' audit failed on file://.github/workflows/HTTP status client error (403 Forbidden) for url (https://x).yml\n\nCaused by:\n    2: HTTP status client error (404 Not Found) for url (https://github.com/blocked/gone.git)\n";
const FINDING: &str = "error[known-vulnerable-actions]: action has a known vulnerability\n";
const LIMIT_USED_UP: &dyn Fn() -> bool = &|| true;
const LIMIT_NOT_USED_UP: &dyn Fn() -> bool = &|| false;

struct Scenario {
    name: &'static str,
    files: Vec<(&'static str, i32, &'static str)>,
}

impl Scenario {
    fn run(
        &self,
        has_token: bool,
        must_audit: bool,
        limit: &dyn Fn() -> bool,
    ) -> Result<Outcome, String> {
        let folder =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("advisories-{}", self.name));
        let _ = fs::remove_dir_all(&folder);
        let workflows = folder.join("workflows");
        fs::create_dir_all(&workflows).unwrap();
        let mut script = String::from("#!/bin/sh\ncase \"$1\" in\n");
        for (file, exit, printed) in &self.files {
            let written = workflows.join(file);
            fs::create_dir_all(written.parent().unwrap()).unwrap();
            fs::write(&written, "name: x\n").unwrap();
            let printed_to = folder.join(format!("{}.printed", file.replace('/', "-")));
            fs::write(&printed_to, printed).unwrap();
            let case = format!(
                "*/{file}) cat '{}' >&2; exit {exit} ;;\n",
                printed_to.display()
            );
            script.push_str(&case);
        }
        script.push_str("esac\n");
        let program: PathBuf = folder.join("zizmor");
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        audit(&program, &workflows, has_token, must_audit, limit)
    }
}

fn one(name: &'static str, exit: i32, printed: &'static str) -> Scenario {
    Scenario {
        name,
        files: vec![("a.yml", exit, printed)],
    }
}

fn reason_not_audited(outcome: Result<Outcome, String>) -> Option<String> {
    match outcome.unwrap() {
        Outcome::NotAudited(reason) => Some(reason),
        Outcome::Audited => None,
    }
}

#[test]
fn an_audit_that_finds_nothing_passes() {
    assert_eq!(
        one("clean", 0, "").run(true, false, LIMIT_NOT_USED_UP),
        Ok(Outcome::Audited)
    );
}

#[test]
fn a_known_vulnerable_action_fails_the_audit() {
    for exit in 11..=14 {
        let scenario = one("finding", exit, FINDING);
        assert!(scenario.run(true, false, LIMIT_USED_UP).is_err(), "{exit}");
    }
}

#[test]
fn a_request_refused_over_the_limit_is_said_not_to_have_been_audited_and_does_not_fail() {
    for (name, printed) in [("403", REFUSED), ("429", TOO_MANY)] {
        let outcome = one(name, 1, printed).run(true, false, LIMIT_USED_UP);
        let reason = reason_not_audited(outcome).unwrap();
        assert!(reason.contains("did not take place"), "{reason}");
        assert!(reason.contains("a.yml"), "{reason}");
    }
}

#[test]
fn a_request_refused_over_the_limit_fails_a_run_that_must_audit() {
    for (name, printed) in [("403-must", REFUSED), ("429-must", TOO_MANY)] {
        let reason = one(name, 1, printed)
            .run(true, true, LIMIT_USED_UP)
            .unwrap_err();
        assert!(reason.contains("did not take place"), "{reason}");
    }
}

#[test]
fn a_refusal_while_the_limit_is_not_used_up_fails() {
    assert!(
        one("unused-limit", 1, REFUSED)
            .run(true, false, LIMIT_NOT_USED_UP)
            .is_err()
    );
}

#[test]
fn a_known_vulnerable_action_in_one_workflow_fails_though_another_was_refused() {
    let scenario = Scenario {
        name: "partial",
        files: vec![("a.yml", 12, FINDING), ("b.yml", 1, REFUSED)],
    };
    let failure = scenario.run(true, false, LIMIT_USED_UP).unwrap_err();
    assert!(failure.contains("a.yml"), "{failure}");
}

#[test]
fn a_refusal_in_one_workflow_leaves_the_others_audited_and_names_the_refused_one() {
    let scenario = Scenario {
        name: "refused-beside-clean",
        files: vec![("a.yml", 0, ""), ("b.yml", 1, REFUSED)],
    };
    let reason = reason_not_audited(scenario.run(true, false, LIMIT_USED_UP)).unwrap();
    assert!(
        reason.contains("b.yml") && !reason.contains("a.yml"),
        "{reason}"
    );
}

#[test]
fn a_run_without_a_token_is_said_not_to_have_been_audited_and_fails_when_it_must_audit() {
    let scenario = one("no-token", 0, "");
    let reason = reason_not_audited(scenario.run(false, false, LIMIT_USED_UP)).unwrap();
    assert!(reason.contains("did not take place"), "{reason}");
    assert!(scenario.run(false, true, LIMIT_USED_UP).is_err());
}

#[test]
fn a_failure_that_is_not_a_refusal_over_the_limit_fails_even_when_the_audit_need_not_take_place() {
    assert!(
        one("bad-token", 1, BAD_TOKEN)
            .run(true, false, LIMIT_USED_UP)
            .is_err()
    );
    assert!(
        one("crash", 101, "")
            .run(true, false, LIMIT_USED_UP)
            .is_err()
    );
    assert!(one("usage", 2, "").run(true, false, LIMIT_USED_UP).is_err());
}

#[test]
fn a_file_named_like_a_refusal_does_not_make_another_failure_one() {
    let scenario = one(
        "named-like-refusal",
        1,
        NOT_FOUND_IN_A_FILE_NAMED_LIKE_A_REFUSAL,
    );
    assert!(scenario.run(true, false, LIMIT_USED_UP).is_err());
}

#[test]
fn findings_fail_even_when_their_text_mentions_a_refusal() {
    assert!(
        one("finding-with-403", 12, REFUSED)
            .run(true, false, LIMIT_USED_UP)
            .is_err()
    );
}

#[test]
fn a_zizmor_that_cannot_be_started_fails() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("advisories-missing");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.yml"), "name: x\n").unwrap();
    let missing = Path::new("/nonexistent/zizmor");
    assert!(audit(missing, &folder, true, false, LIMIT_USED_UP).is_err());
}

#[test]
fn a_too_many_requests_refusal_is_not_taken_for_a_refusal_of_something_else_when_the_core_limit_is_not_used_up()
 {
    let outcome = one("429-unused", 1, TOO_MANY).run(true, false, LIMIT_NOT_USED_UP);
    assert!(reason_not_audited(outcome).is_some());
}

#[test]
fn a_composite_action_in_a_folder_of_the_workflows_is_audited() {
    let scenario = Scenario {
        name: "composite",
        files: vec![("ok.yml", 0, ""), ("sub/action.yml", 14, FINDING)],
    };
    let failure = scenario.run(true, false, LIMIT_USED_UP).unwrap_err();
    assert!(failure.contains("action.yml"), "{failure}");
    let yaml = Scenario {
        name: "composite-yaml",
        files: vec![("deep/er/action.yaml", 14, FINDING)],
    };
    assert!(yaml.run(true, false, LIMIT_USED_UP).is_err());
}

#[test]
fn a_folder_with_nothing_to_audit_fails_instead_of_passing_as_audited() {
    let scenario = Scenario {
        name: "empty",
        files: vec![],
    };
    assert!(scenario.run(true, false, LIMIT_USED_UP).is_err());
}

#[test]
fn a_failure_names_the_workflows_whose_audit_was_refused_as_well() {
    let scenario = Scenario {
        name: "failure-and-refusal",
        files: vec![("a.yml", 12, FINDING), ("b.yml", 1, REFUSED)],
    };
    let failure = scenario.run(true, false, LIMIT_USED_UP).unwrap_err();
    assert!(
        failure.contains("a.yml") && failure.contains("b.yml"),
        "{failure}"
    );
}

#[test]
fn links_to_folders_and_to_nothing_are_not_followed_or_audited() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("advisories-links");
    let _ = fs::remove_dir_all(&folder);
    let workflows = folder.join("workflows");
    fs::create_dir_all(&workflows).unwrap();
    fs::write(workflows.join("ok.yml"), "name: x\n").unwrap();
    std::os::unix::fs::symlink(".", workflows.join("a")).unwrap();
    std::os::unix::fs::symlink(".", workflows.join("b")).unwrap();
    std::os::unix::fs::symlink(".", workflows.join("folder.yml")).unwrap();
    std::os::unix::fs::symlink("nowhere", workflows.join("dangling.yml")).unwrap();
    let counter = folder.join("runs");
    let program = folder.join("zizmor");
    fs::write(
        &program,
        format!("#!/bin/sh\necho \"$1\" >> '{}'\n", counter.display()),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();

    let outcome = audit(&program, &workflows, true, false, LIMIT_USED_UP);

    assert_eq!(outcome, Ok(Outcome::Audited));
    assert_eq!(fs::read_to_string(counter).unwrap().lines().count(), 1);
}
