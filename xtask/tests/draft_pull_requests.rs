#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

const EVENTS: &str = "types: [opened, reopened, synchronize, ready_for_review, converted_to_draft]";
const NOT_A_DRAFT: &str = "!github.event.pull_request.draft";
const NAMES_A_MERGE_NEEDS: [&str; 5] = [
    "cargo xtask check (ubuntu-24.04)",
    "cargo xtask check (ubuntu-24.04-arm)",
    "cargo xtask miri",
    "cargo xtask fuzz",
    "the same image on amd64 and arm64",
];

const EARLIER_PROOF: &str = "earlier-proof";
const NOTHING_PROVED_EARLIER: &str = "!needs.earlier-proof.outputs.run";
const CHECKS: &str = "checks.yml";
const STARTS_UNLESS_CANCELLED: &str = "!cancelled() && ";
const EXPECTED: &str = "EXPECTED: ${{ needs.earlier-proof.outputs.run && 'skipped' || 'success' }}";

const UPLOADS: &str = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2";
const JUDGE_OF_AMD64: &str = "check-amd64";
const TESTS_THE_SCRIPTS_ONCE: &str =
    "      - name: Test the goals dashboard's script and those of the workflows
        run: python3 -I -m unittest discover -s goals -t goals
";

const WHEN_CHECKS_RUN: &str = r#"on:
  push:
    branches: [main]
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review, converted_to_draft]
  schedule:
    - cron: "41 4 * * *"

permissions: {}

concurrency:
  group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.event_name }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
"#;

const THE_JOB_THAT_LOOKS_FOR_AN_EARLIER_PROOF: &str = r"  earlier-proof:
    name: an earlier run that checked these files
    if: github.event_name == 'push'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      actions: read # reads the run of Checks on the branch merged
      pull-requests: read # reads which branch was merged, and into what it was ever proposed
    outputs:
      run: ${{ steps.look.outputs.run }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Look for a run that checked exactly the files main now holds
        id: look
        env:
          GH_TOKEN: ${{ github.token }}
        run: python3 -I .github/scripts/earlier_proof.py";

const COMPARES_WHAT_THE_JOB_BEFORE_IT_MADE: [(&str, &str); 1] =
    [("release-archives.yml", "build-again")];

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
    assert!(found.len() >= 2);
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
        .filter(|job| job.waits_for.iter().any(|needed| needed != EARLIER_PROOF))
        .filter(|job| job.workflow != CHECKS || !job.condition.starts_with(STARTS_UNLESS_CANCELLED))
        .filter(|job| {
            !COMPARES_WHAT_THE_JOB_BEFORE_IT_MADE
                .contains(&(job.workflow.as_str(), job.key.as_str()))
        })
        .collect();

    for judge in NAMES_A_MERGE_NEEDS {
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
        assert!(job.text.contains(EXPECTED), "{place}");
        for judged in job.waits_for.iter().filter(|job| *job != EARLIER_PROOF) {
            let result = format!(": ${{{{ needs.{judged}.result }}}}");
            let variable = job
                .text
                .lines()
                .find_map(|line| line.trim().strip_suffix(&result))
                .unwrap();
            expected.push(format!("test \"${variable}\" = \"$EXPECTED\""));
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

#[test]
fn a_pull_request_leaves_fuzzing_from_the_kept_corpus_and_codeql_for_rust_to_main() {
    let started: Vec<String> = workflows_a_pull_request_starts()
        .into_iter()
        .map(|(workflow, _)| workflow)
        .collect();
    let scanning = fs::read_to_string(workflows_directory().join("code-scanning.yml")).unwrap();

    assert!(!started.contains(&"continuous-fuzzing.yml".to_owned()));
    assert!(started.contains(&"code-scanning.yml".to_owned()));
    assert!(scanning.contains(
        "language: ${{ fromJSON(github.event_name == 'pull_request' && '[\"actions\"]' || '[\"rust\", \"actions\"]') }}"
    ));
    assert!(scanning.contains(
        "\n    name: codeql (${{ matrix.language }})\n    if: ${{ !github.event.pull_request.draft }}\n"
    ));
    assert!(triggers(&scanning).contains("  push:\n    branches: [main]\n"));
    assert!(triggers(&scanning).contains("  schedule:\n"));
}

fn jobs_of_the_checks() -> Vec<Job> {
    jobs_a_pull_request_reaches()
        .into_iter()
        .filter(|job| job.workflow == CHECKS)
        .collect()
}

#[test]
fn every_job_of_the_checks_is_judged_by_one_a_merge_needs() {
    let jobs = jobs_of_the_checks();
    let (judges, workers): (Vec<&Job>, Vec<&Job>) = jobs
        .iter()
        .partition(|job| job.condition.starts_with("always() && "));

    assert_eq!(judges.len(), NAMES_A_MERGE_NEEDS.len());
    assert!(workers.len() >= 10);
    for worker in workers {
        assert!(
            judges
                .iter()
                .any(|judge| judge.waits_for.contains(&worker.key)),
            "nothing a merge needs waits for {}",
            worker.key
        );
    }
}

#[test]
fn the_jobs_that_share_work_hold_every_share_of_it() {
    let sharing: Vec<Job> = jobs_of_the_checks()
        .into_iter()
        .filter(|job| job.text.contains("matrix"))
        .collect();

    assert_eq!(sharing.len(), 3);
    for job in sharing {
        let parts: Vec<&str> = job
            .text
            .lines()
            .find_map(|line| line.strip_prefix("        part: [")?.strip_suffix(']'))
            .unwrap()
            .split(", ")
            .collect();
        let every_part: Vec<String> = (1..=parts.len())
            .map(|part| format!("{part}/{}", parts.len()))
            .collect();
        assert_eq!(parts, every_part, "{}", job.key);
        assert!(
            job.text.contains("      matrix:\n        part: [") && !job.text.contains("clude:"),
            "{}",
            job.key
        );
        assert_eq!(
            job.text.matches("PART: ${{ matrix.part }}\n").count(),
            1,
            "{}",
            job.key
        );
        assert_eq!(job.text.matches(" --shard \"$PART\"").count(), 1);
    }
}

fn shares_of(job: &Job) -> &str {
    job.text
        .lines()
        .find(|line| line.starts_with("        part: ["))
        .unwrap_or("no shares")
}

#[test]
fn both_architectures_run_the_same_steps_each_on_its_own_machines() {
    let jobs = jobs_of_the_checks();
    let on = |architecture: &str| -> Vec<&Job> {
        jobs.iter()
            .filter(|job| job.key.ends_with(architecture))
            .collect()
    };
    let (amd64, arm64) = (on("-amd64"), on("-arm64"));

    assert_eq!(amd64.len(), 6);
    assert_eq!(arm64.len(), amd64.len());
    for (one, other) in amd64.into_iter().zip(arm64) {
        let expected = one
            .text
            .replace(TESTS_THE_SCRIPTS_ONCE, "")
            .replace(shares_of(one), shares_of(other))
            .replace("ubuntu-24.04", "ubuntu-24.04-arm")
            .replace("amd64", "arm64");
        let expected = if one.key == JUDGE_OF_AMD64 {
            expected.replace("runs-on: ubuntu-24.04-arm", "runs-on: ubuntu-24.04")
        } else {
            expected
        };
        assert_eq!(other.text.trim_end(), expected.trim_end());
    }
}

#[test]
fn a_test_that_fails_is_not_tried_again() {
    let settings =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.config/nextest.toml"))
            .unwrap();

    assert!(!settings.contains("retries"));
    assert!(
        jobs_of_the_checks()
            .iter()
            .all(|job| !job.text.contains("--retries") && !job.text.contains("NEXTEST_"))
    );
}

#[test]
fn the_images_of_both_architectures_are_compared_last() {
    let jobs = jobs_of_the_checks();
    let compares = jobs
        .iter()
        .find(|job| job.name.contains("the same image on amd64 and arm64"))
        .unwrap();

    assert!(
        compares
            .text
            .trim_end()
            .ends_with("\n          test \"$amd64\" = \"$arm64\"")
    );
}

#[test]
fn a_merge_needs_every_test_to_have_run_in_exactly_one_share() {
    for (runner, architecture) in [("ubuntu-24.04", "amd64"), ("ubuntu-24.04-arm", "arm64")] {
        let jobs = jobs_of_the_checks();
        let job = |key: String| jobs.iter().find(|job| job.key == key).unwrap();
        let shares = job(format!("tests-{architecture}"));
        let judge = job(format!("check-{architecture}"));

        assert_eq!(
            judge.name,
            name_left_out_of_drafts(&format!("cargo xtask check ({runner})"))
        );
        assert!(judge.waits_for.contains(&shares.key));
        let others = job(format!("other-tests-{architecture}"));
        assert!(judge.waits_for.contains(&others.key));
        assert!(others.text.trim_end().ends_with(&format!(
            "      - run: ./in-toolchain cargo xtask tests --but-those-of-acceptance\n      - uses: {UPLOADS}\n        with:\n          name: tests-of-the-share-{architecture}-others\n          path: |\n            target/tests-of-the-share/listed.json\n            target/tests-of-the-share/junit.xml\n          if-no-files-found: error"
        )));
        assert!(shares.text.contains(&format!(
            "          name: tests-of-the-share-{architecture}-${{{{ strategy.job-index }}}}\n          path: |\n            target/tests-of-the-share/listed.json\n            target/tests-of-the-share/junit.xml\n          if-no-files-found: error\n"
        )));
        assert!(judge.text.contains(&format!(
            "          pattern: tests-of-the-share-{architecture}-*\n          path: shares\n"
        )));
        assert!(judge.text.contains(
            "        run: python3 -I .github/scripts/every_test_ran.py shares test-seconds.json\n"
        ));
    }
}

#[test]
fn no_step_of_the_required_checks_is_skipped_or_run_in_a_shell_that_hides_failure() {
    let unless_proved = format!("if: ${{{{ {NOTHING_PROVED_EARLIER} }}}}");
    for job in jobs_of_the_checks() {
        for condition in job.text.lines().filter(|line| {
            line.starts_with("      ") && line.trim_start_matches([' ', '-']).starts_with("if: ")
        }) {
            assert_eq!(condition.trim(), unless_proved, "{}", job.key);
            assert!(job.condition.starts_with("always() && "), "{}", job.key);
        }
        for line in job.text.lines().map(str::trim) {
            assert!(!line.contains("shell: "), "{}", job.key);
            assert!(!line.contains("|| true"), "{}", job.key);
            assert!(
                !line.ends_with("run: |") || job.key == "same-image-on-every-platform",
                "{}",
                job.key
            );
        }
    }
}

#[test]
fn only_a_push_to_main_believes_an_earlier_run_and_the_night_repeats_everything() {
    let workflow = fs::read_to_string(workflows_directory().join("checks.yml")).unwrap();
    let (before_the_jobs, jobs) = workflow.split_once("\njobs:\n").unwrap();
    let (looks, others) = jobs.split_once("\n\n").unwrap();

    assert_eq!(looks, THE_JOB_THAT_LOOKS_FOR_AN_EARLIER_PROOF);
    assert_eq!(
        before_the_jobs,
        format!("name: Checks\n\n{WHEN_CHECKS_RUN}")
    );
    for job in others.split("\n\n").filter(|job| job.starts_with("  ")) {
        let condition = job
            .lines()
            .find_map(|line| line.strip_prefix("    if: "))
            .unwrap();
        let worker = format!(
            "${{{{ {STARTS_UNLESS_CANCELLED}{NOT_A_DRAFT} && {NOTHING_PROVED_EARLIER} }}}}"
        );
        let once_built = ["amd64", "arm64"].map(|architecture| {
            format!("${{{{ {STARTS_UNLESS_CANCELLED}{NOT_A_DRAFT} && {NOTHING_PROVED_EARLIER} && needs.build-tests-{architecture}.result == 'success' && needs.build-programs-{architecture}.result == 'success' }}}}")
        });
        let judge = format!("${{{{ always() && {NOT_A_DRAFT} }}}}");
        assert!(
            condition == worker
                || condition == judge
                || once_built.iter().any(|once_built| condition == once_built),
            "{job}"
        );
        assert!(
            job.contains("\n    needs: earlier-proof\n")
                || job.contains("\n    needs: [earlier-proof, "),
            "{job}"
        );
    }
}
