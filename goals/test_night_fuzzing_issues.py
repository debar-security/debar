import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "continuous-fuzzing.yml"
GOAL = "goal: Scan time and memory bounded"
REPORT_JOB_BEFORE_ITS_SCRIPT = """\
    name: open an issue for what the night run found
    needs: batch
    if: always() && github.ref == 'refs/heads/main' && needs.batch.result != 'success' && needs.batch.result != 'skipped'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      actions: read # lists the crash inputs the run kept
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
          GOAL_LABEL: "goal: Scan time and memory bounded"
"""

FAKE_GH = """#!{python}
import json, os, subprocess, sys
arguments = sys.argv[1:]
directory = os.environ["FAKE_GH"]
scenario = json.load(open(directory + "/scenario.json"))
if arguments[0] == "api":
    path = next(argument for argument in arguments if argument.startswith("repos/"))
    if "--paginate" not in arguments or path in scenario["refused"]:
        sys.exit(1)
    if path.startswith("repos/o/r/actions/runs/7/artifacts?"):
        answer = json.dumps({{"artifacts": [{{"name": name}} for name in scenario["artifacts"]]}})
        sys.stdout.write(subprocess.run(["jq", "-r", arguments[arguments.index("--jq") + 1]], input=answer, capture_output=True, text=True, check=True).stdout)
    elif path.startswith("repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D"):
        sys.stdout.write(json.dumps(scenario["open_issues"]))
    else:
        sys.exit("unexpected " + path)
else:
    body = open(arguments[arguments.index("--body-file") + 1]).read()
    with open(directory + "/calls", "a") as calls:
        calls.write(json.dumps({{"arguments": arguments, "body": body}}) + "\\n")
    if arguments[1] == "comment" and scenario["comments_refused"]:
        sys.exit(1)
    sys.exit("--label" in arguments and scenario["labels_missing"])
"""


def report_job():
    return WORKFLOW.read_text().split("\n  report:\n", 1)[1].split("\n\n  prune:\n", 1)[0]


def report_script():
    block = report_job().split("        run: |\n", 1)[1]
    return "\n".join(line.removeprefix(" " * 10) for line in block.splitlines()) + "\n"


class NightFuzzingIssues(unittest.TestCase):
    def report(self, artifacts, open_issues=(), refused=(), labels_missing=False, comments_refused=False):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)
            scenario = {"artifacts": list(artifacts), "open_issues": list(open_issues), "refused": list(refused), "labels_missing": labels_missing, "comments_refused": comments_refused}
            (fake / "scenario.json").write_text(json.dumps(scenario))
            (fake / "gh").write_text(FAKE_GH.format(python=sys.executable))
            (fake / "gh").chmod(0o755)
            (fake / "script.sh").write_text(report_script())
            environment = {
                **os.environ,
                "PATH": f"{directory}:{os.environ['PATH']}",
                "FAKE_GH": directory,
                "REPOSITORY": "o/r",
                "RUN": "7",
                "RUN_PAGE": "https://example.org/o/r/actions/runs/7",
                "COMMIT": "abc123",
                "GOAL_LABEL": GOAL,
            }
            done = subprocess.run(["bash", "-e", "-o", "pipefail", str(fake / "script.sh")], env=environment, cwd=directory, capture_output=True, text=True)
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
        done, calls = self.report(["crashes-flash_files"], [{"number": 4, "body": None}, {"number": 5, "body": first[0]["body"]}])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["arguments"][:3] for call in calls], [["issue", "comment", "5"]])

    def test_an_open_issue_of_another_target_is_not_taken_for_this_ones(self):
        _, first = self.report(["crashes-picture_tiff_files"])
        done, calls = self.report(["crashes-picture_tiff"], [{"number": 5, "body": first[0]["body"]}])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["arguments"][:2] for call in calls], [["issue", "create"]])

    def test_a_night_that_failed_with_no_crash_input_is_reported_too(self):
        done, calls = self.report(["cifuzz-corpus-zip_members"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("did not finish", " ".join(calls[0]["arguments"]))

    def test_a_find_that_cannot_be_reported_fails_the_job_and_the_others_still_are(self):
        _, first = self.report(["crashes-a"])
        done, calls = self.report(["crashes-a", "crashes-b"], [{"number": 5, "body": first[0]["body"]}], comments_refused=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(calls[-1]["arguments"][:2], ["issue", "create"])
        self.assertIn("`b`", calls[-1]["body"])

    def test_a_missing_label_does_not_lose_the_find(self):
        done, calls = self.report(["crashes-flash_files"], labels_missing=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("--label", calls[-1]["arguments"])

    def test_it_fails_rather_than_guess_when_github_does_not_answer(self):
        for path in ["repos/o/r/actions/runs/7/artifacts?per_page=100", "repos/o/r/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100"]:
            done, calls = self.report(["crashes-flash_files"], refused=[path])
            self.assertNotEqual(done.returncode, 0, path)
            self.assertEqual(calls, [])

    def test_it_runs_for_every_night_of_main_that_did_not_succeed(self):
        self.assertEqual(report_job().split("        run: |\n", 1)[0], REPORT_JOB_BEFORE_ITS_SCRIPT)

    def test_the_night_starts_the_long_fuzzing_whose_failure_counts(self):
        workflow = WORKFLOW.read_text()
        self.assertIn('  schedule:\n    - cron: "23 1 * * *"\n', workflow)
        self.assertIn("    if: github.event_name == 'workflow_dispatch' || github.event.schedule == '23 1 * * *'\n", workflow)
        self.assertIn("          mode: batch\n          fuzz-seconds: 16200\n", workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertEqual(workflow.count('REPORT_TIMEOUTS: "true"'), workflow.count("actions/run_fuzzers@"))


if __name__ == "__main__":
    unittest.main()
