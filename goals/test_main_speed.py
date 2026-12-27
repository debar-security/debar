import copy
import importlib.util
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / ".github" / "scripts" / "main_speed.py"
WORKFLOW = ROOT / ".github" / "workflows" / "main-speed.yml"
specification = importlib.util.spec_from_file_location("main_speed", SCRIPT)
speed = importlib.util.module_from_spec(specification)
specification.loader.exec_module(speed)

HERE = {"full_name": "o/r"}
MEASURED = {"acceptance/best-scan-speed.json": {"html": {"measured": 1021, "record": 1000}}}
RUN = {
    "id": 11, "event": "workflow_dispatch", "path": ".github/workflows/main-speed.yml", "head_branch": "main", "head_sha": "base",
    "repository": HERE, "head_repository": HERE,
}
MERGED = {"ref": "refs/heads/main", "after": "base"}
PLANTED = json.dumps({"commit": "base", "figures": {"acceptance/best-scan-speed.json": {"html": {"measured": 9999, "record": 1000}}}})


def zipped(name, text):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as files:
        files.writestr(name, text)
    return archive.getvalue()


class WhatMainCost(unittest.TestCase):
    def setUp(self):
        self.event = "pull_request"
        self.run = copy.deepcopy(RUN)
        self.artifact = {"id": 5, "name": "main-speed-x86_64", "expired": False}
        self.others = []
        self.kept = None
        self.moves = [{"ref": "refs/heads/main", "after": "newer"}, MERGED]
        self.archives = {5: zipped("main-speed.json", json.dumps(MEASURED))}
        self.refused = None

    def github(self, path):
        place = path.removeprefix("repos/o/r/")
        if place == self.refused:
            raise speed.Unknown("GitHub did not answer")
        if place.endswith("/zip"):
            return self.archives[int(place.split("/")[2])]
        return json.dumps({
            "compare/main...change?per_page=1": {"merge_base_commit": {"sha": "base"}},
            "git/commits/change": {"parents": [{"sha": "base"}, {"sha": "branch"}]},
            "activity?ref=refs/heads/main&per_page=100": self.moves,
            "actions/workflows/main-speed.yml/runs?event=workflow_dispatch&branch=main&head_sha=base&per_page=100": {"workflow_runs": [self.run, *self.others]},
            "actions/runs/12/artifacts?name=main-speed-x86_64&per_page=100": {"artifacts": []},
            "actions/runs/11/artifacts?name=main-speed-x86_64&per_page=100": {"artifacts": self.kept or [self.artifact]},
        }[place]).encode()

    def written(self):
        environment = {"GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_NAME": self.event, "GITHUB_SHA": "change"}
        with tempfile.TemporaryDirectory() as directory:
            into = Path(directory) / "target" / "main-speed.json"
            into.parent.mkdir()
            into.write_text(PLANTED, encoding="utf-8")
            with mock.patch.dict(os.environ, environment), mock.patch.object(speed, "github", side_effect=self.github), \
                    mock.patch.object(speed, "INTO", into), mock.patch("platform.machine", return_value="x86_64"), \
                    mock.patch("builtins.print"):
                speed.main()
            return json.loads(into.read_text(encoding="utf-8"))

    def assert_unknown(self, reason):
        written = self.written()
        self.assertEqual(list(written), ["unknown"])
        self.assertIn(reason, written["unknown"])

    def test_a_pull_request_counts_from_its_merge_base_with_main(self):
        self.refused = "git/commits/change"
        self.assertEqual(self.written(), {"commit": "base", "figures": MEASURED})

    def test_a_commit_of_main_counts_from_its_first_parent(self):
        for self.event in ("push", "schedule"):
            self.refused = "compare/main...change?per_page=1"
            self.assertEqual(self.written(), {"commit": "base", "figures": MEASURED})

    def test_a_newer_run_without_figures_hides_none_of_an_earlier_one(self):
        self.run, self.others = RUN | {"id": 12}, [RUN]
        self.assertEqual(self.written(), {"commit": "base", "figures": MEASURED})

    def test_only_a_run_started_on_main_for_that_very_commit_is_believed(self):
        for field, value in {
            "event": "pull_request", "path": ".github/workflows/checks.yml", "head_branch": "work", "head_sha": "other",
            "repository": {"full_name": "fork/r"}, "head_repository": {"full_name": "fork/r"},
        }.items():
            self.run = RUN | {field: value}
            self.assert_unknown("no run of main-speed.yml on main has figures of base")

    def test_a_commit_main_never_stood_at_is_not_believed_whatever_ran_on_it(self):
        for self.moves in ([], [MERGED | {"after": "other"}], [MERGED | {"ref": "refs/tags/main"}]):
            self.assert_unknown("commits main stood at")

    def test_the_newest_figures_of_a_run_count(self):
        self.kept = [self.artifact, self.artifact | {"id": 6}, self.artifact | {"id": 4}]
        self.archives = {4: b"", 5: b"", 6: self.archives[5]}
        self.assertEqual(self.written(), {"commit": "base", "figures": MEASURED})

    def test_an_answer_that_cannot_be_read_gives_no_figures_and_stops_no_check(self):
        for archive in (b"", b"no archive", zipped("other.json", "{}"), zipped("main-speed.json", "{")):
            self.archives = {5: archive}
            self.assert_unknown("cannot be read")
        del self.run["path"]
        self.assert_unknown("cannot be read")

    def test_a_commit_built_on_nothing_has_no_figures(self):
        with mock.patch.object(speed, "github", return_value=b'{"parents": []}'), self.assertRaises(speed.Unknown):
            speed.built_on("o/r", "push", "change")

    def test_a_refusal_or_silence_of_github_is_no_answer(self):
        refused = subprocess.CompletedProcess([], 1, b"{}", b"Not Found")
        for outcome in ({"return_value": refused}, {"side_effect": subprocess.TimeoutExpired("gh", 60)}):
            with mock.patch.object(subprocess, "run", **outcome), self.assertRaises(speed.Unknown):
                speed.github("path")

    def test_figures_that_are_not_there_are_unknown(self):
        for change in ({"expired": True}, {"name": "main-speed-aarch64"}):
            self.artifact = {"id": 5, "name": "main-speed-x86_64", "expired": False} | change
            self.assert_unknown("start one with `gh workflow run main-speed.yml --ref main`")

    def test_a_file_the_change_brings_is_never_read_when_github_does_not_answer(self):
        self.refused = "compare/main...change?per_page=1"
        self.assert_unknown("GitHub did not answer")

    def test_the_workflow_measures_main_only_and_only_when_someone_starts_it(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("\non:\n  workflow_dispatch:\n\npermissions: {}\n\njobs:\n", workflow)
        self.assertIn("\n    if: github.ref == 'refs/heads/main'\n", workflow)
        for architecture in ("x86_64", "aarch64"):
            self.assertIn(f"- architecture: {architecture}\n", workflow)
        self.assertIn("name: main-speed-${{ matrix.architecture }}\n          path: target/main-speed.json\n          if-no-files-found: error\n", workflow)
        self.assertEqual(re.findall(r"permissions:\n((?: {6}.*\n)+)", workflow), ["      contents: read\n"])

    def test_every_share_of_the_checks_fetches_the_figures_before_it_runs(self):
        checks = (ROOT / ".github" / "workflows" / "checks.yml").read_text(encoding="utf-8")
        fetched = "        env:\n          GH_TOKEN: ${{ github.token }}\n        run: python3 -I .github/scripts/main_speed.py\n      - name: Run this share of the tests\n"
        self.assertEqual(checks.count(fetched), checks.count("cargo xtask tests --shard"))
        self.assertEqual(checks.count(fetched), 2)
        allowed = "    permissions:\n      contents: read\n      actions: read # reads what main's own run measured\n    steps:\n"
        self.assertEqual(checks.count(allowed), checks.count(fetched))


if __name__ == "__main__":
    unittest.main()
