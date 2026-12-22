import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "comparison-issues.yml"
SPEED = "goal: At least 2x the reference's speed"
PARITY = "goal: Same detections proven by the harness"
PARITY_TITLE = "Debar's main differs from the reference scanner in ways the harness does not yet know"
HARNESS_URL = "https://github.com/h/h/issues/9"

FAKE_GH = """#!{python}
import json, os, subprocess, sys
arguments = sys.argv[1:]
directory = os.environ["FAKE_GH"]
scenario = json.load(open(directory + "/scenario.json"))
with open(directory + "/calls", "a") as calls:
    calls.write(" ".join(arguments) + "\\n")
if arguments[0] == "api":
    path = next(argument for argument in arguments if argument.startswith("repos/"))
    if "/labels/" in path:
        from urllib.parse import unquote
        sys.exit(0 if unquote(path.split("/labels/", 1)[1]) in scenario["labels_that_exist"] else 1)
    if path.startswith("repos/h/h/issues"):
        sys.stdout.write(json.dumps(scenario["harness_issues"]))
    elif "/issues?" in path:
        sys.stdout.write(json.dumps(scenario["mirrors"]))
    else:
        number = path.rsplit("/", 1)[1]
        names = scenario["mirror_labels"][number]
        output = json.dumps({{"labels": [{{"name": name}} for name in names]}})
        sys.stdout.write(subprocess.run(["jq", "-c", arguments[arguments.index("--jq") + 1]], input=output, capture_output=True, text=True).stdout)
"""


def mirror_script():
    text = WORKFLOW.read_text()
    after = text.split("        run: |\n", 1)[1]
    return "\n".join(line[10:] if line.startswith(" " * 10) else line for line in after.splitlines()) + "\n"


def mirror(number, state, labels=()):
    return {"number": number, "state": state, "body": f"text\n<!-- comparison-issue: {HARNESS_URL} -->", "labels": [{"name": label} for label in labels]}


class MirrorGoalLabels(unittest.TestCase):
    def run_mirror(self, harness_state, mirrors=(), existing_labels=(SPEED, PARITY), title=PARITY_TITLE):
        harness_issue = {"html_url": HARNESS_URL, "state": harness_state, "title": title, "body": "difference"}
        scenario = {
            "labels_that_exist": list(existing_labels),
            "harness_issues": [harness_issue],
            "mirrors": list(mirrors),
            "mirror_labels": {str(m["number"]): [label["name"] for label in m["labels"]] for m in mirrors},
        }
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)
            (fake / "scenario.json").write_text(json.dumps(scenario))
            (fake / "gh").write_text(FAKE_GH.format(python=sys.executable))
            (fake / "gh").chmod(0o755)
            (fake / "script.sh").write_text(mirror_script())
            environment = {
                **os.environ,
                "PATH": f"{directory}:{os.environ['PATH']}",
                "FAKE_GH": directory,
                "HARNESS": "h/h",
                "DEBAR": "o/r",
                "SPEED_GOAL_LABEL": SPEED,
                "PARITY_GOAL_LABEL": PARITY,
            }
            done = subprocess.run(["bash", "-e", "-o", "pipefail", str(fake / "script.sh")], env=environment, cwd=directory, capture_output=True, text=True)
            calls = (fake / "calls").read_text().splitlines() if (fake / "calls").exists() else []
        return done, [call for call in calls if call.startswith("issue ")]

    def test_a_new_mirror_of_a_detection_difference_is_created_with_the_parity_goal_label(self):
        done, issue_calls = self.run_mirror("open")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(issue_calls), 1)
        self.assertIn("issue create", issue_calls[0])
        self.assertIn(f"--label {PARITY}", issue_calls[0])

    def test_a_new_mirror_of_a_speed_issue_gets_the_speed_goal_label(self):
        done, issue_calls = self.run_mirror("open", title="Debar scans html slower than twice the reference")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"--label {SPEED}", issue_calls[0])

    def test_a_new_mirror_is_created_even_when_its_label_is_missing_with_a_visible_warning(self):
        done, issue_calls = self.run_mirror("open", existing_labels=())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(issue_calls), 1)
        self.assertIn("issue create", issue_calls[0])
        self.assertNotIn("--label", issue_calls[0])
        self.assertIn("::warning title=Goal label missing::", done.stdout)

    def test_an_open_mirror_with_no_goal_label_gets_exactly_one(self):
        done, issue_calls = self.run_mirror("open", mirrors=[mirror(5, "open", ["bug"])])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(issue_calls, [f"issue edit 5 --repo o/r --add-label {PARITY}"])

    def test_an_open_mirror_with_the_right_label_is_left_alone(self):
        done, issue_calls = self.run_mirror("open", mirrors=[mirror(5, "open", [PARITY, "claimed"])])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(issue_calls, [])

    def test_an_open_mirror_with_another_goal_label_has_it_replaced_so_one_remains(self):
        done, issue_calls = self.run_mirror("open", mirrors=[mirror(5, "open", ["goal: Release gates", SPEED])])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            sorted(issue_calls),
            sorted([f"issue edit 5 --repo o/r --add-label {PARITY}", f"issue edit 5 --repo o/r --remove-label goal: Release gates", f"issue edit 5 --repo o/r --remove-label {SPEED}"]),
        )

    def test_a_reopened_mirror_gets_its_goal_label_too(self):
        done, issue_calls = self.run_mirror("open", mirrors=[mirror(5, "closed", [])])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(issue_calls[0].startswith("issue reopen 5"))
        self.assertIn(f"issue edit 5 --repo o/r --add-label {PARITY}", issue_calls)

    def test_an_existing_mirror_whose_label_is_missing_warns_and_changes_nothing(self):
        done, issue_calls = self.run_mirror("open", mirrors=[mirror(5, "open", [])], existing_labels=())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(issue_calls, [])
        self.assertIn("::warning title=Goal label missing::", done.stdout)

    def test_a_mirror_of_a_closed_harness_issue_is_closed_without_touching_labels(self):
        done, issue_calls = self.run_mirror("closed", mirrors=[mirror(5, "open", ["bug"])])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(issue_calls), 1)
        self.assertTrue(issue_calls[0].startswith("issue close 5"))


if __name__ == "__main__":
    unittest.main()
