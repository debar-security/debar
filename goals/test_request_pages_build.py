import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / ".github" / "scripts" / "request-pages-build.sh"
REPOSITORY = "o/r"
SITE = f"GET repos/{REPOSITORY}/pages"
BRANCH = f"GET repos/{REPOSITORY}/branches/gh-pages"
BUILDS_LATEST = f"GET repos/{REPOSITORY}/pages/builds/latest"
BUILDS_REQUEST = f"POST repos/{REPOSITORY}/pages/builds"

FAKE_GH = """#!{python}
import json, os, subprocess, sys
arguments = sys.argv[1:]
directory = os.environ["FAKE_GH"]
with open(directory + "/calls", "a") as calls:
    calls.write(" ".join(arguments) + "\\n")
method = arguments[arguments.index("--method") + 1] if "--method" in arguments else "GET"
path = next(argument for argument in arguments if argument.startswith("repos/"))
key = method + " " + path
scenario = json.load(open(directory + "/scenario.json"))
response = scenario[key]
if isinstance(response, list):
    counter = directory + "/counter-" + key.replace("/", "_").replace(" ", "_")
    index = int(open(counter).read()) if os.path.exists(counter) else 0
    open(counter, "w").write(str(index + 1))
    response = response[min(index, len(response) - 1)]
sys.stderr.write(response.get("stderr", ""))
output = response.get("stdout", "")
if "--jq" in arguments:
    output = subprocess.run(["jq", "-r", arguments[arguments.index("--jq") + 1]], input=output, capture_output=True, text=True).stdout
sys.stdout.write(output)
sys.exit(response.get("exit", 0))
"""


def site(build_type="legacy", branch="gh-pages"):
    return {"stdout": json.dumps({"build_type": build_type, "source": {"branch": branch, "path": "/"}})}


def build(commit, status, message=None):
    return {"stdout": json.dumps({"commit": commit, "status": status, "error": {"message": message}})}


NOT_FOUND = {"exit": 1, "stderr": "gh: Not Found (HTTP 404)"}


class RequestPagesBuild(unittest.TestCase):
    def run_script(self, scenario):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)
            (fake / "scenario.json").write_text(json.dumps(scenario))
            (fake / "gh").write_text(FAKE_GH.format(python=sys.executable))
            (fake / "gh").chmod(0o755)
            environment = {
                **os.environ,
                "PATH": f"{directory}:{os.environ['PATH']}",
                "FAKE_GH": directory,
                "GITHUB_REPOSITORY": REPOSITORY,
                "PAGES_BUILD_INTERVAL": "0",
                "PAGES_BUILD_ATTEMPTS": "3",
            }
            done = subprocess.run(["sh", str(SCRIPT)], env=environment, capture_output=True, text=True)
            calls = (fake / "calls").read_text().splitlines() if (fake / "calls").exists() else []
        return done, calls

    def test_pages_not_enabled_says_so_plainly_and_does_not_fail(self):
        done, calls = self.run_script({SITE: NOT_FOUND})
        self.assertEqual(done.returncode, 0)
        self.assertIn("::warning title=GitHub Pages is not enabled::", done.stdout)
        self.assertIn("Enable Pages", done.stdout)
        self.assertFalse([call for call in calls if "--method POST" in call])

    def test_a_site_that_deploys_from_actions_warns_and_requests_nothing(self):
        done, calls = self.run_script({SITE: site(build_type="workflow")})
        self.assertEqual(done.returncode, 0)
        self.assertIn("does not deploy from a branch", done.stdout)
        self.assertFalse([call for call in calls if "--method POST" in call])

    def test_a_site_that_serves_another_branch_warns_and_requests_nothing(self):
        done, calls = self.run_script({SITE: site(branch="main")})
        self.assertEqual(done.returncode, 0)
        self.assertIn("serves main, not gh-pages", done.stdout)
        self.assertFalse([call for call in calls if "--method POST" in call])

    def test_another_failure_reading_the_site_fails_the_job(self):
        done, _ = self.run_script({SITE: {"exit": 1, "stderr": "gh: Server Error (HTTP 500)"}})
        self.assertEqual(done.returncode, 1)
        self.assertIn("Could not read the Pages site", done.stderr)

    def test_a_build_requested_and_built_for_the_pushed_commit_succeeds(self):
        done, calls = self.run_script({
            SITE: site(), BRANCH: {"stdout": json.dumps({"commit": {"sha": "abc"}})},
            BUILDS_LATEST: [build("old", "built"), build("abc", "building"), build("abc", "built")],
            BUILDS_REQUEST: {"stdout": "{}"},
        })
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Requested a Pages build of gh-pages at abc", done.stdout)
        self.assertEqual(len([call for call in calls if "--method POST" in call]), 1)
        self.assertIn("Pages built abc", done.stdout)

    def test_a_build_that_errors_fails_the_job_with_its_reason(self):
        done, _ = self.run_script({
            SITE: site(), BRANCH: {"stdout": json.dumps({"commit": {"sha": "abc"}})},
            BUILDS_LATEST: [build("old", "built"), build("abc", "errored", "Page build failed")],
            BUILDS_REQUEST: {"stdout": "{}"},
        })
        self.assertEqual(done.returncode, 1)
        self.assertIn("Pages failed to build abc: Page build failed", done.stderr)

    def test_a_build_that_never_reaches_the_pushed_commit_fails_the_job(self):
        done, _ = self.run_script({
            SITE: site(), BRANCH: {"stdout": json.dumps({"commit": {"sha": "abc"}})},
            BUILDS_LATEST: [build("old", "built")],
            BUILDS_REQUEST: {"stdout": "{}"},
        })
        self.assertEqual(done.returncode, 1)
        self.assertIn("did not finish building abc", done.stderr)

    def test_a_branch_already_built_requests_nothing_again(self):
        done, calls = self.run_script({
            SITE: site(), BRANCH: {"stdout": json.dumps({"commit": {"sha": "abc"}})},
            BUILDS_LATEST: [build("abc", "built")],
        })
        self.assertEqual(done.returncode, 0)
        self.assertIn("already built abc", done.stdout)
        self.assertFalse([call for call in calls if "--method POST" in call])

    def test_a_site_never_built_gets_a_build_requested(self):
        done, calls = self.run_script({
            SITE: site(), BRANCH: {"stdout": json.dumps({"commit": {"sha": "abc"}})},
            BUILDS_LATEST: [NOT_FOUND, build("abc", "built")],
            BUILDS_REQUEST: {"stdout": "{}"},
        })
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len([call for call in calls if "--method POST" in call]), 1)

    def test_a_build_already_running_for_the_commit_is_waited_for_not_requested_again(self):
        done, calls = self.run_script({
            SITE: site(), BRANCH: {"stdout": json.dumps({"commit": {"sha": "abc"}})},
            BUILDS_LATEST: [build("abc", "building"), build("abc", "built")],
        })
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse([call for call in calls if "--method POST" in call])


if __name__ == "__main__":
    unittest.main()
