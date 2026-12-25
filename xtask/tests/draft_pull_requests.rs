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
const UNCHANGED_INPUTS: &str = "unchanged-inputs";
const LEFT_OUT_WHEN_ITS_INPUTS_ARE_UNCHANGED: [(&str, &str, &str); 2] = [
    ("miri-tests", "miri", "miri"),
    ("fuzz-targets", "fuzz", "fuzz"),
];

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

const THE_JOB_THAT_COMPARES_WHAT_CHECKS_READ: &str = r#"  unchanged-inputs:
    name: ${{ github.event.pull_request.draft && 'what main proved and this change leaves alone, not run on a draft' || 'what main proved and this change leaves alone' }}
    if: ${{ github.event_name == 'pull_request' && !github.event.pull_request.draft && github.event.pull_request.base.ref == 'main' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      actions: read # reads main's runs of Checks
      pull-requests: read # reads which branch each commit of main merged
    outputs:
      miri: ${{ steps.look.outputs.miri }}
      fuzz: ${{ steps.look.outputs.fuzz }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Look, by main's own rule, for its last run of each check whose inputs are the same
        id: look
        env:
          GH_TOKEN: ${{ github.token }}
          OF_MAIN: ${{ runner.temp }}/of-main
        run: |
          mkdir "$OF_MAIN"
          git archive HEAD^1 .github/scripts | tar -x -C "$OF_MAIN"
          if [ -e "$OF_MAIN/.github/scripts/unchanged_inputs.py" ]; then
            python3 -I "$OF_MAIN/.github/scripts/unchanged_inputs.py" look
          fi"#;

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

fn only_looks_for_an_earlier_run(job: &str) -> bool {
    job == EARLIER_PROOF || job == UNCHANGED_INPUTS
}

fn unchanged_inputs_of(job: &str) -> Option<String> {
    LEFT_OUT_WHEN_ITS_INPUTS_ARE_UNCHANGED
        .iter()
        .find(|(worker, judge, _)| job == *worker || job == *judge)
        .map(|(_, _, check)| format!("needs.{UNCHANGED_INPUTS}.outputs.{check}"))
}

fn what_a_judge_expects(judge: &str) -> String {
    let proved = "needs.earlier-proof.outputs.run";
    let proved = unchanged_inputs_of(judge).map_or_else(
        || proved.to_owned(),
        |unchanged| format!("({proved} || {unchanged})"),
    );
    format!("EXPECTED: ${{{{ {proved} && 'skipped' || 'success' }}}}\n")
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
        .filter(|job| {
            job.waits_for
                .iter()
                .any(|needed| !only_looks_for_an_earlier_run(needed))
        })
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
        assert!(
            job.text.contains(&what_a_judge_expects(&job.key)),
            "{place}"
        );
        for judged in job
            .waits_for
            .iter()
            .filter(|job| !only_looks_for_an_earlier_run(job))
        {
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

#[test]
fn no_step_of_the_required_checks_is_skipped_or_run_in_a_shell_that_hides_failure() {
    let workflow = fs::read_to_string(workflows_directory().join("checks.yml")).unwrap();
    let steps_with_conditions: Vec<&str> = workflow
        .lines()
        .filter(|line| {
            line.starts_with("      ") && line.trim_start_matches([' ', '-']).starts_with("if: ")
        })
        .map(str::trim)
        .collect();

    let unless_proved = format!("if: ${{{{ {NOTHING_PROVED_EARLIER} }}}}");
    assert_eq!(
        steps_with_conditions,
        [
            "if: ${{ matrix.part == '1/2' }}",
            &unless_proved,
            &unless_proved
        ]
    );
    assert!(
        workflow
            .lines()
            .filter_map(|line| line.trim().strip_prefix("shell: "))
            .all(|shell| shell == "bash")
    );
    assert_eq!(
        workflow.matches("failed=0\n").count(),
        workflow.matches("exit \"$failed\"\n").count()
    );
    for line in workflow.lines().map(str::trim) {
        if let Some(part) = line.strip_prefix("PART: ") {
            assert_eq!(part, "${{ matrix.part }}");
        }
    }
}

#[test]
fn only_a_push_to_main_believes_an_earlier_run_and_the_night_repeats_everything() {
    let workflow = fs::read_to_string(workflows_directory().join("checks.yml")).unwrap();
    let (before_the_jobs, jobs) = workflow.split_once("\njobs:\n").unwrap();
    let (looks, others) = jobs.split_once("\n\n").unwrap();
    let (compares, others) = others.split_once("\n\n").unwrap();

    assert_eq!(looks, THE_JOB_THAT_LOOKS_FOR_AN_EARLIER_PROOF);
    assert_eq!(
        before_the_jobs,
        format!("name: Checks\n\n{WHEN_CHECKS_RUN}")
    );
    assert_eq!(compares, THE_JOB_THAT_COMPARES_WHAT_CHECKS_READ);
    for job in others.split("\n\n").filter(|job| job.starts_with("  ")) {
        let condition = job
            .lines()
            .find_map(|line| line.strip_prefix("    if: "))
            .unwrap();
        let (key, _) = job.trim_start().split_once(':').unwrap();
        let unless_unchanged = unchanged_inputs_of(key)
            .map_or_else(String::new, |unchanged| format!(" && !{unchanged}"));
        let worker = format!(
            "${{{{ !cancelled() && {NOT_A_DRAFT} && {NOTHING_PROVED_EARLIER}{unless_unchanged} }}}}"
        );
        let judge = format!("${{{{ always() && {NOT_A_DRAFT} }}}}");
        assert!(condition == worker || condition == judge, "{job}");
        assert!(
            job.contains("\n    needs: earlier-proof\n")
                || job.contains("\n    needs: [earlier-proof, "),
            "{job}"
        );
    }
}

#[test]
fn a_check_left_out_for_unchanged_inputs_runs_on_nothing_but_those_inputs() {
    let workflow = fs::read_to_string(workflows_directory().join("checks.yml")).unwrap();

    for (worker, _, check) in LEFT_OUT_WHEN_ITS_INPUTS_ARE_UNCHANGED {
        let (_, job) = workflow.split_once(&format!("\n  {worker}:\n")).unwrap();
        let (job, _) = job.split_once("\n\n").unwrap();
        let (_, after_checkout) = job.split_once("persist-credentials: false\n").unwrap();
        let (removes, runs) = after_checkout.split_once("      - run: ").unwrap();
        assert!(
            removes.ends_with(&format!(
                "\n        run: python3 -I .github/scripts/unchanged_inputs.py leave-only-the-inputs-of {check}\n"
            )) && !removes.contains("if: "),
            "{worker}"
        );
        assert!(
            runs.starts_with(&format!("./in-toolchain cargo xtask {check}")),
            "{worker}"
        );
        assert_eq!(runs.lines().count(), 1, "{worker}");
    }
}
