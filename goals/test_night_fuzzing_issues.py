import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "continuous-fuzzing.yml"
GOAL = "goal: Scan time and memory bounded"
LABELLED = [{"name": "bug"}, {"name": GOAL}]
FINDS_JOB_BEFORE_ITS_SCRIPT = """\
    name: list what the night run found
    needs: batch
    if: always() && github.ref == 'refs/heads/main' && needs.batch.result != 'skipped'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      actions: read # lists the crash inputs the run kept
    outputs:
      targets: ${{ steps.list.outputs.targets }}
    steps:
      - name: List each target that failed
        id: list
        shell: bash
        env:
          GH_TOKEN: ${{ github.token }}
          REPOSITORY: ${{ github.repository }}
          RUN: ${{ github.run_id }}
"""
REPORT_JOB_BEFORE_ITS_SCRIPT = """\
    name: open an issue for what the night run found
    needs: [batch, finds]
    if: always() && needs.finds.result == 'success'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      actions: read # reads when the run began
      issues: write # opens an issue for each target that failed, or adds to its open one
    steps:
      - name: Open an issue for each target that failed
        shell: bash
        env:
          GH_TOKEN: ${{ github.token }}
          REPOSITORY: ${{ github.repository }}
          RUN: ${{ github.run_id }}
          RUN_PAGE: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
          COMMIT: ${{ github.sha }}
          BATCH: ${{ needs.batch.result }}
          FOUND: ${{ needs.finds.outputs.targets }}
          ATTEMPT: ${{ github.run_attempt }}
          GOAL_LABEL: "goal: Scan time and memory bounded"
"""

FAKE_GH = """#!{python}
import json, os, subprocess, sys
arguments = sys.argv[1:]
directory = os.environ["FAKE_GH"]
scenario = json.load(open(directory + "/scenario.json"))
def record(arguments, body, kind):
    with open(directory + "/calls", "a") as calls:
        calls.write(json.dumps({{"arguments": arguments, "body": body}}) + "\\n")
    if kind in scenario["refused"]:
        sys.exit(1)
def answer_with(document):
    sys.stdout.write(subprocess.run(["jq", "-r", arguments[arguments.index("--jq") + 1]], input=json.dumps(document), capture_output=True, text=True, check=True).stdout)
    sys.exit()
if arguments[0] == "api":
    path = next(argument for argument in arguments if argument.startswith("repos/"))
    if "-F" in arguments:
        field, _, file = arguments[arguments.index("-F") + 1].partition("=@")
        body = open(file).read() if field == "body" else sys.exit("unexpected field")
        if path == "repos/o/r/issues/comments/77" and arguments[1:3] == ["-X", "PATCH"]:
            record(["issue", "mark", "77"], body, "mark")
            sys.exit()
        if path == "repos/o/r/issues/5/comments":
            record(["issue", "comment", "5"], body, "comment")
            answer_with({{"id": 77}})
        sys.exit("unexpected " + path)
    if path == "repos/o/r/issues/6":
        answer_with({{"state": "closed"}})
    if path == "repos/o/r/issues/5":
        print(scenario["state_after_the_comment"])
        sys.exit("state" in scenario["refused"])
    if path == "repos/o/r/actions/runs/7" and path not in scenario["refused"]:
        answer_with({{"created_at": "2026-12-20T01:23:00Z", "run_started_at": "2026-12-20T09:00:00Z"}})
    if "--paginate" not in arguments or path in scenario["refused"]:
        sys.exit(1)
    if path.startswith("repos/o/r/actions/runs/7/artifacts?"):
        answer_with({{"artifacts": [{{"name": name}} for name in scenario["artifacts"]]}})
    elif path.startswith("repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D"):
        sys.stdout.write(json.dumps(scenario["open_issues"]))
    elif path == "repos/o/r/issues?state=all&creator=github-actions%5Bbot%5D&since=2026-12-20T01:23:00Z&per_page=100":
        sys.stdout.write(json.dumps(scenario["touched_issues"]))
    elif path == "repos/o/r/issues/comments?since=2026-12-20T01:23:00Z&per_page=100":
        sys.stdout.write(json.dumps(scenario["comments"]))
    else:
        sys.exit("unexpected " + path)
else:
    body = open(arguments[arguments.index("--body-file") + 1]).read() if "--body-file" in arguments else ""
    record(arguments, body, arguments[1] if arguments[1] != "create" else "labelled" if "--label" in arguments else "unlabelled")
"""


def finds_job():
    return WORKFLOW.read_text().split("\n  finds:\n", 1)[1].split("\n\n  report:\n", 1)[0]


def report_job():
    return WORKFLOW.read_text().split("\n  report:\n", 1)[1].split("\n\n  prune:\n", 1)[0]


def script_of(job):
    block = job.split("        run: |\n", 1)[1]
    return "\n".join(line.removeprefix(" " * 10) for line in block.splitlines()) + "\n"


class NightFuzzingIssues(unittest.TestCase):
    def report(self, artifacts, open_issues=(), refused=(), state_after_the_comment="open", batch="failure", attempt=1, touched_issues=(), comments=(), found_before=None):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)
            scenario = {"artifacts": list(artifacts), "open_issues": list(open_issues), "refused": list(refused), "state_after_the_comment": state_after_the_comment, "touched_issues": list(touched_issues), "comments": list(comments)}
            (fake / "scenario.json").write_text(json.dumps(scenario))
            (fake / "gh").write_text(FAKE_GH.format(python=sys.executable))
            (fake / "gh").chmod(0o755)
            (fake / "finds.sh").write_text(script_of(finds_job()))
            (fake / "report.sh").write_text(script_of(report_job()))
            environment = {
                **os.environ,
                "PATH": f"{directory}:{os.environ['PATH']}",
                "FAKE_GH": directory,
                "REPOSITORY": "o/r",
                "RUN": "7",
                "RUN_PAGE": "https://example.org/o/r/actions/runs/7",
                "COMMIT": "abc123",
                "BATCH": batch,
                "ATTEMPT": str(attempt),
                "GOAL_LABEL": GOAL,
                "GITHUB_OUTPUT": str(fake / "output"),
            }
            if found_before is None:
                done = subprocess.run(["bash", "-e", "-o", "pipefail", str(fake / "finds.sh")], env=environment, cwd=directory, capture_output=True, text=True)
                if done.returncode != 0:
                    return done, []
                name, _, found = (fake / "output").read_text().removesuffix("\n").partition("=")
                self.assertEqual(name, "targets")
                self.assertNotIn("\n", found)
            else:
                found = found_before
            done = subprocess.run(["bash", "-e", "-o", "pipefail", str(fake / "report.sh")], env={**environment, "FOUND": found}, cwd=directory, capture_output=True, text=True)
            calls = [json.loads(line) for line in (fake / "calls").read_text().splitlines()] if (fake / "calls").exists() else []
        return done, calls

    def test_each_target_that_failed_gets_an_issue_of_its_own(self):
        done, calls = self.report(["cifuzz-corpus-zip_members", "crashes-scan_core", "crashes-flash_files", "crashes-flash_files"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["arguments"][:2] for call in calls], [["issue", "create"]] * 2)
        for call, target in zip(calls, ["flash_files", "scan_core"], strict=True):
            arguments = call["arguments"]
            self.assertIn(target, arguments[arguments.index("--title") + 1])
            self.assertEqual([arguments[place + 1] for place, argument in enumerate(arguments) if argument == "--label"], ["bug", GOAL])
            self.assertIn(f"`{target}`", call["body"])
            self.assertIn("https://example.org/o/r/actions/runs/7", call["body"])
            self.assertIn("abc123", call["body"])
            self.assertIn("SECURITY.md", call["body"])
            self.assertIn(f"<!-- night-fuzzing: {target} -->", call["body"])

    def test_a_target_whose_issue_is_open_gets_a_comment_there_and_no_second_issue(self):
        _, first = self.report(["crashes-flash_files"])
        done, calls = self.report(["crashes-flash_files"], [{"number": 4, "body": None, "labels": []}, {"number": 5, "body": first[0]["body"], "labels": LABELLED}])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["arguments"][:3] for call in calls], [["issue", "comment", "5"], ["issue", "mark", "77"]])
        self.assertNotIn("night-fuzzing-run", calls[0]["body"])
        self.assertEqual(calls[1]["body"], calls[0]["body"] + "<!-- night-fuzzing-run: 7 flash_files -->\n")

    def test_an_open_issue_left_without_a_label_gets_it_after_a_clean_night_too(self):
        _, first = self.report(["crashes-a"])
        for labels in [[], LABELLED[:1], LABELLED[1:]]:
            unlabelled = {"number": 5, "body": first[0]["body"], "labels": labels}
            for artifacts, batch, before in [([], "success", 0), (["crashes-a"], "failure", 2)]:
                done, calls = self.report(artifacts, [{"number": 4, "body": "another", "labels": []}, unlabelled], batch=batch)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual([call["arguments"] for call in calls[before:]], [["issue", "edit", "5", "--repo", "o/r", "--add-label", "bug", "--add-label", GOAL]])
            done, _ = self.report([], [unlabelled], batch="success", refused=["edit"])
            self.assertNotEqual(done.returncode, 0)

    def test_every_issue_without_its_labels_is_repaired_though_one_repair_is_refused(self):
        _, first = self.report(["crashes-a"])
        unlabelled = [{"number": number, "body": first[0]["body"], "labels": []} for number in [5, 6]]
        done, calls = self.report([], [{"number": 4, "body": None, "labels": []}, *unlabelled], batch="success", refused=["edit"])
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual([call["arguments"][:3] for call in calls], [["issue", "edit", "5"], ["issue", "edit", "6"]])

    def test_an_input_a_night_kept_is_reported_whatever_its_batch_says(self):
        done, calls = self.report(["crashes-a"], batch="success")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["arguments"][:2] for call in calls], [["issue", "create"]])

    def test_a_report_run_again_delivers_only_what_the_first_did_not(self):
        _, first = self.report(["crashes-a"])
        body = first[0]["body"]
        bot = {"login": "github-actions[bot]"}
        for name, touched, comments, targets in [
            ("a new issue", [{"user": bot, "body": body}], [], ["b"]),
            ("a comment on an issue found open", [], [{"user": bot, "body": body}], ["b"]),
            ("a comment on an issue not found open", [], [{"user": bot, "body": body.replace("<!-- night-fuzzing-run: 7 a -->", "")}], ["a", "b"]),
            ("another person's words", [], [{"user": {"login": "somebody"}, "body": body}], ["a", "b"]),
            ("an entry without words", [{"user": bot, "body": None}, {"user": bot, "body": body}], [{"user": bot, "body": None, "issue_url": "issues/5"}], ["b"]),
            ("another run", [{"user": bot, "body": body.replace("run: 7 a", "run: 77 a")}], [], ["a", "b"]),
            ("nothing", [], [], ["a", "b"]),
        ]:
            done, calls = self.report(["crashes-a", "crashes-b"], attempt=2, touched_issues=touched, comments=comments)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual([call["arguments"][:2] for call in calls], [["issue", "create"]] * len(targets), name)
            for call, target in zip(calls, targets, strict=True):
                self.assertIn(f"`{target}`", call["body"], name)

    def test_a_comment_the_first_run_could_not_mark_is_marked_and_not_made_again(self):
        _, first = self.report(["crashes-a"])
        known = [{"number": 5, "body": first[0]["body"], "labels": LABELLED}]
        _, unmarked = self.report(["crashes-a"], known, refused=["mark"])
        bot = {"login": "github-actions[bot]"}
        comment = {"user": bot, "id": 77, "issue_url": "https://api.github.com/repos/o/r/issues/5", "body": unmarked[0]["body"]}
        on_a_closed_issue = {**comment, "id": 66, "issue_url": "https://api.github.com/repos/o/r/issues/6"}
        for name, made_before, state, expected in [
            ("its issue is open", [comment], "open", ["mark 77"]),
            ("its issue is closed", [comment], "closed", ["comment 5", "create --repo"]),
            ("its issue is closed and another is open", [on_a_closed_issue], "open", ["comment 5", "mark 77"]),
            ("an older one is on a closed issue", [on_a_closed_issue, comment], "open", ["mark 77"]),
            ("another run's comment", [{**comment, "body": comment["body"].replace(": 7 a", ": 77 a")}], "open", ["comment 5", "mark 77"]),
            ("another person's comment", [{**comment, "user": {"login": "somebody"}}], "open", ["comment 5", "mark 77"]),
        ]:
            done, calls = self.report(["crashes-a"], known, attempt=2, comments=made_before, state_after_the_comment=state)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual([" ".join(call["arguments"][1:3]) for call in calls], expected, name)
            self.assertIn("<!-- night-fuzzing-run: 7 a -->", calls[-1]["body"], name)

    def test_a_report_run_again_after_its_crash_inputs_were_deleted_still_delivers_the_rest(self):
        _, first = self.report(["crashes-a"])
        delivered = {"user": {"login": "github-actions[bot]"}, "body": first[0]["body"]}
        artifacts = "repos/o/r/actions/runs/7/artifacts?per_page=100"
        for found, targets in [("a", []), ("a b", ["b"])]:
            done, calls = self.report([], attempt=2, touched_issues=[delivered], found_before=found, refused=[artifacts])
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual([call["arguments"][:2] for call in calls], [["issue", "create"]] * len(targets))
            for call, target in zip(calls, targets, strict=True):
                self.assertIn(f"`{target}`", call["body"])

    def test_a_report_run_again_fails_when_it_cannot_tell_what_was_delivered(self):
        since = "since=2026-12-20T01:23:00Z&per_page=100"
        for path in ["repos/o/r/actions/runs/7", f"repos/o/r/issues?state=all&creator=github-actions%5Bbot%5D&{since}", f"repos/o/r/issues/comments?{since}"]:
            done, calls = self.report(["crashes-a"], attempt=2, refused=[path])
            self.assertNotEqual(done.returncode, 0, path)
            self.assertEqual(calls, [])

    def test_a_clean_night_with_nothing_to_repair_touches_no_issue(self):
        _, first = self.report(["crashes-a"])
        done, calls = self.report([], [{"number": 5, "body": first[0]["body"], "labels": LABELLED}], batch="success")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(calls, [])

    def test_an_open_issue_of_another_target_is_not_taken_for_this_ones(self):
        _, first = self.report(["crashes-picture_tiff_files"])
        done, calls = self.report(["crashes-picture_tiff"], [{"number": 5, "body": first[0]["body"], "labels": LABELLED}])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["arguments"][:2] for call in calls], [["issue", "create"]])

    def test_a_night_that_failed_with_no_crash_input_is_reported_too(self):
        done, calls = self.report(["cifuzz-corpus-zip_members"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("did not finish", " ".join(calls[0]["arguments"]))

    def test_a_find_whose_issue_is_closed_meanwhile_or_refuses_a_comment_gets_a_new_one(self):
        _, first = self.report(["crashes-a"])
        for circumstance in [{"state_after_the_comment": "closed"}, {"refused": ["comment"]}]:
            done, calls = self.report(["crashes-a", "crashes-b"], [{"number": 5, "body": first[0]["body"], "labels": LABELLED}], **circumstance)
            self.assertEqual(done.returncode, 0, done.stderr)
            created = [call["body"] for call in calls if call["arguments"][1] == "create"]
            self.assertEqual(len(created), 2)
            self.assertNotIn("mark", [call["arguments"][1] for call in calls])
            self.assertIn("`a`", created[0])
            self.assertIn("`b`", created[1])

    def test_whatever_is_refused_fails_the_job_and_the_other_target_is_still_reported(self):
        _, first = self.report(["crashes-a"])
        known = [{"number": 5, "body": first[0]["body"], "labels": LABELLED}]
        for refused, expected in [
            (["state"], ["comment 5", "create labelled"]),
            (["mark"], ["comment 5", "mark 77", "create labelled"]),
            (["labelled"], ["comment 5", "mark 77", "create labelled", "create"]),
            (["comment", "labelled", "unlabelled"], ["comment 5", "create labelled", "create", "create labelled", "create"]),
        ]:
            done, calls = self.report(["crashes-a", "crashes-b"], known, refused=refused)
            self.assertNotEqual(done.returncode, 0, refused)
            made = [" ".join([call["arguments"][1], "labelled" if "--label" in call["arguments"] else ""]).strip() if call["arguments"][1] == "create" else " ".join(call["arguments"][1:3]) for call in calls]
            self.assertEqual(made, expected, refused)
            self.assertIn("`b`", calls[-1]["body"])
            for call in calls:
                if call["arguments"][1] == "create":
                    self.assertIn("<!-- night-fuzzing-run: 7 ", call["body"])

    def test_it_fails_rather_than_guess_when_github_does_not_answer(self):
        for path in ["repos/o/r/actions/runs/7/artifacts?per_page=100", "repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100"]:
            done, calls = self.report(["crashes-flash_files"], refused=[path])
            self.assertNotEqual(done.returncode, 0, path)
            self.assertEqual(calls, [])

    def test_it_runs_after_every_night_of_main(self):
        self.assertEqual(finds_job().split("        run: |\n", 1)[0], FINDS_JOB_BEFORE_ITS_SCRIPT)
        self.assertEqual(report_job().split("        run: |\n", 1)[0], REPORT_JOB_BEFORE_ITS_SCRIPT)

    def test_the_night_starts_the_long_fuzzing_whose_failure_counts(self):
        workflow = WORKFLOW.read_text()
        self.assertEqual(
            workflow.split("\non:\n", 1)[1].split("\npermissions:", 1)[0],
            '  schedule:\n    - cron: "23 1 * * *"\n    - cron: "53 6 * * 0"\n  workflow_dispatch:\n',
        )
        self.assertIn("    if: github.event_name == 'workflow_dispatch' || github.event.schedule == '23 1 * * *'\n", workflow)
        self.assertIn("          mode: batch\n          fuzz-seconds: 16200\n", workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertEqual(workflow.count('REPORT_TIMEOUTS: "true"'), workflow.count("actions/run_fuzzers@"))

    def test_the_night_fuzzes_every_target_whatever_it_compiles(self):
        with tempfile.TemporaryDirectory() as directory:
            source, out, tools = (Path(directory) / name for name in ["source", "out", "tools"])
            built = source / "debar/fuzz/target/x86_64-unknown-linux-gnu/release"
            for folder in [built, out, tools]:
                folder.mkdir(parents=True)
            (source / "rust-toolchain-nightly").write_text("nightly")
            targets = re.findall(r'\[\[bin\]\]\nname = "(\w+)"', (ROOT / "fuzz" / "Cargo.toml").read_text())
            self.assertGreater(len(targets), 40)
            for target in targets:
                (built / target).write_text("")
            (tools / "cargo").write_text("#!/bin/sh\n[ \"$2\" != list ] || echo '" + " ".join(targets) + "'\n")
            (tools / "cargo").chmod(0o755)
            environment = {"PATH": f"{tools}:{os.environ['PATH']}", "SRC": str(source), "OUT": str(out)}
            subprocess.run(["bash", "-eu", str(ROOT / ".clusterfuzzlite" / "build.sh")], env=environment, check=True)
            self.assertEqual(sorted(path.name for path in out.iterdir()), sorted(targets))


if __name__ == "__main__":
    unittest.main()
