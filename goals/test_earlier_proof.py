import copy
import importlib.util
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / ".github" / "scripts" / "earlier_proof.py"
CHECKS = ROOT / ".github" / "workflows" / "checks.yml"
specification = importlib.util.spec_from_file_location("earlier_proof", SCRIPT)
proof = importlib.util.module_from_spec(specification)
specification.loader.exec_module(proof)

REPOSITORY = "o/r"
MERGE, BEFORE, HEAD, FILES = "merge", "before", "head", "tree-of-the-branch"
BRANCH = {"ref": "work", "sha": HEAD, "repo": {"id": 7, "owner": {"login": "o"}}}
INTO_MAIN = {"ref": "main", "repo": {"full_name": REPOSITORY}}
PULL_REQUEST = {"number": 5, "created_at": "2026-01-02T00:00:00Z", "merged_at": "a time", "merge_commit_sha": MERGE, "head": BRANCH, "base": INTO_MAIN}
RUN = {
    "id": 11, "event": "pull_request", "path": ".github/workflows/checks.yml", "head_sha": HEAD, "head_branch": "work",
    "head_repository": {"id": 7}, "status": "completed", "conclusion": "success", "run_attempt": 1, "html_url": "the run's page",
    "created_at": "2026-01-02T00:00:01Z",
}


def night(number, status, conclusion, attempt=1):
    return {"id": number, "status": status, "conclusion": conclusion, "run_attempt": attempt}


def jobs_that_end(**conclusions):
    return [{"name": name, "conclusion": conclusions.get("every", "success")} for name in proof.JUDGES]


class AnEarlierProof(unittest.TestCase):
    def setUp(self):
        self.answers = {
            "git/commits/merge": {"tree": {"sha": FILES}, "parents": [{"sha": BEFORE}, {"sha": HEAD}]},
            "git/commits/head": {"tree": {"sha": FILES}, "parents": [{"sha": BEFORE}]},
            "compare/before...head": {"merge_base_commit": {"sha": BEFORE}},
            "commits/merge/pulls": [PULL_REQUEST],
            "pulls": [PULL_REQUEST],
            "issues/5/timeline": [{"event": "committed"}, {"event": "merged"}, {}],
            "actions/workflows/checks.yml/runs": {"workflow_runs": [RUN]},
            "actions/runs/11/jobs": {"jobs": jobs_that_end()},
        }
        self.answers = copy.deepcopy(self.answers)
        self.nights = [{"id": 90, "status": "completed", "conclusion": "success", "run_attempt": 1}]

    def github(self, path):
        place = path.removeprefix(f"repos/{REPOSITORY}/")
        place, _, query = place.partition("?")
        asked = {name: values[0] for name, values in parse_qs(query, strict_parsing=bool(query)).items()}
        if place == "pulls" and isinstance(self.answers[place], list):
            answer = [
                pull_request for pull_request in self.answers[place]
                if asked.get("state") == "all" or pull_request["merged_at"] is None
                if asked.get("head") == f"{pull_request['head']['repo']['owner']['login']}:{pull_request['head']['ref']}"
            ]
        elif asked.get("event") == "schedule":
            self.assertEqual(asked["branch"], "main")
            answer = {"workflow_runs": self.nights}
        else:
            answer = self.answers[place]
        if isinstance(answer, Exception):
            raise answer
        page = re.search(r"\bpage=(\d+)", query.replace("per_page", "size"))
        if page is None:
            return answer
        start = (int(page[1]) - 1) * proof.PAGE
        if isinstance(answer, list):
            return answer[start:start + proof.PAGE]
        return {field: listed[start:start + proof.PAGE] for field, listed in answer.items()}

    def proven_by(self):
        with mock.patch.object(proof, "github", side_effect=self.github):
            return proof.earlier_proof(REPOSITORY, MERGE)["id"]

    def assert_everything_runs(self, reason):
        with self.assertRaisesRegex(proof.NotProven, reason):
            self.proven_by()

    @property
    def runs(self):
        return self.answers["actions/workflows/checks.yml/runs"]["workflow_runs"]

    @property
    def jobs(self):
        return self.answers["actions/runs/11/jobs"]["jobs"]

    def test_the_run_that_checked_the_files_main_now_holds_proves_them(self):
        self.assertEqual(self.proven_by(), 11)

    def test_a_merge_that_holds_other_files_than_the_branch_is_checked(self):
        self.answers["git/commits/merge"]["tree"]["sha"] = "other files"
        self.assert_everything_runs("holds other files")

    def test_a_branch_behind_main_is_checked_even_when_the_files_are_the_same(self):
        self.answers["compare/before...head"]["merge_base_commit"]["sha"] = "older"
        self.assert_everything_runs("lacks commits main had")

    def test_a_commit_that_merges_no_branch_is_checked(self):
        for parents in ([], [{"sha": BEFORE}], [{"sha": BEFORE}, {"sha": HEAD}, {"sha": "third"}]):
            self.answers["git/commits/merge"]["parents"] = parents
            self.assert_everything_runs("not a merge of one branch")

    def test_only_the_pull_request_merged_as_this_commit_names_the_branch(self):
        for changed in (
            {"merged_at": None},
            {"merge_commit_sha": "another"},
            {"head": {**BRANCH, "sha": "a commit pushed after the run"}},
            {"head": {**BRANCH, "repo": None}},
            {"base": {**INTO_MAIN, "ref": "another"}},
            {"base": {"ref": "main", "repo": {"full_name": "a/fork"}}},
        ):
            self.answers["commits/merge/pulls"] = [{**PULL_REQUEST, **changed}]
            self.assert_everything_runs("0 pull requests merged")

    def test_a_branch_ever_proposed_to_another_base_is_checked(self):
        another = {**PULL_REQUEST, "number": 6, "merged_at": None, "base": {**INTO_MAIN, "ref": "another"}}
        self.answers["issues/6/timeline"] = []
        self.answers["pulls"].append(another)
        self.assert_everything_runs("#6 proposed work to another branch")
        self.answers["pulls"].remove(another)
        for event in ("base_ref_changed", "automatic_base_change_succeeded"):
            self.answers["issues/5/timeline"] = [{"event": "labeled"}] * 150 + [{"event": event}]
            self.assert_everything_runs("#5 proposed work to another branch")

    def test_a_branch_of_any_name_is_asked_after_by_that_name(self):
        for name in ("fix/c++-names", "work&state=open", "work#1", "work%261", "work name", "tra\u00eene"):
            branch = {**BRANCH, "ref": name}
            merged = {**PULL_REQUEST, "head": branch}
            another = {**merged, "number": 6, "base": {**INTO_MAIN, "ref": "another"}}
            self.answers["issues/6/timeline"] = []
            self.answers["commits/merge/pulls"] = [merged]
            self.runs[:] = [{**RUN, "head_branch": name}]
            self.answers["pulls"] = [merged]
            self.assertEqual(self.proven_by(), 11)
            self.answers["pulls"] = [merged, another]
            self.assert_everything_runs("#6 proposed")

    def test_an_answer_that_leaves_out_the_pull_request_merged_is_not_believed(self):
        for listed in ([], [{**PULL_REQUEST, "number": 6}]):
            self.answers["issues/6/timeline"] = []
            self.answers["pulls"] = listed
            self.assert_everything_runs("does not list #5")

    def test_a_run_older_than_the_pull_request_merged_was_of_another_one(self):
        self.runs[:] = [{**RUN, "created_at": "2026-01-01T23:59:59Z"}]
        self.assert_everything_runs("no finished run")

    def test_nothing_is_believed_after_a_night_that_did_not_succeed(self):
        for conclusion in ("failure", "cancelled", "timed_out"):
            self.nights = [night(90, "completed", conclusion), night(89, "completed", "success")]
            self.assert_everything_runs(f"last night's run, 90, ended {conclusion}")
            self.nights.insert(0, night(91, "in_progress", None))
            self.assert_everything_runs(f"last night's run, 90, ended {conclusion}")
        self.nights = [night(90, "queued", None, 2), night(89, "completed", "success")]
        self.assert_everything_runs("last night's run, 90, ended in doubt")
        for nights in ([], [night(91, "in_progress", None), night(90, "completed", "success", 2), night(89, "completed", "failure")]):
            self.nights = nights
            self.assertEqual(self.proven_by(), 11)

    def test_a_run_of_anything_else_proves_nothing(self):
        for changed in (
            {"event": "push"},
            {"event": "workflow_dispatch"},
            {"path": ".github/workflows/planted.yml"},
            {"head_sha": "another"},
            {"head_branch": "another"},
            {"head_repository": {"id": 8}},
            {"head_repository": None},
            {"conclusion": "skipped"},
            {"conclusion": "cancelled"},
        ):
            self.runs[:] = [{**RUN, **changed}]
            self.assert_everything_runs("no finished run")

    def test_a_run_that_did_not_succeed_is_not_outweighed_by_one_that_did(self):
        for status, conclusion in (("completed", "failure"), ("completed", "timed_out"), ("completed", "neutral"), ("in_progress", None), ("queued", None)):
            for number in (10, 12):
                self.runs[:] = [RUN, {**RUN, "id": number, "status": status, "conclusion": conclusion}]
                self.assert_everything_runs(f"run {number} on head is {conclusion or status}")

    def test_a_draft_skipped_or_a_run_replaced_takes_nothing_from_the_run_that_succeeded(self):
        self.runs[:] = [{**RUN, "id": 12, "conclusion": "skipped"}, RUN, {**RUN, "id": 10, "conclusion": "cancelled"}]
        self.assertEqual(self.proven_by(), 11)

    def test_every_required_check_must_have_succeeded_by_its_own_name(self):
        for position, name in enumerate(proof.JUDGES):
            for conclusion in ("skipped", "failure", "cancelled", None):
                self.jobs[:] = jobs_that_end()
                self.jobs[position]["conclusion"] = conclusion
                self.assert_everything_runs(re.escape(f"`{name}` in run 11 ended {conclusion}"))
            self.jobs[:] = jobs_that_end()
            self.jobs[position]["name"] = f"{name}, not run on a draft"
            self.assert_everything_runs(re.escape(f"0 jobs `{name}`"))
            self.jobs[:] = jobs_that_end() + [{"name": name, "conclusion": "success"}]
            self.assert_everything_runs(re.escape(f"2 jobs `{name}`"))

    def test_the_checks_named_are_all_that_judge_in_the_workflow(self):
        judges = re.findall(r"^    name: \$\{\{ .* \|\| '(.+)' \}\}\n    needs: .*\n    if: \$\{\{ always\(\) ", CHECKS.read_text(), re.MULTILINE)
        self.assertEqual(sorted(judges), sorted(proof.JUDGES))

    def test_an_answer_github_does_not_give_runs_everything(self):
        for place in list(self.answers):
            given = self.answers[place]
            self.answers[place] = proof.NotProven("GitHub did not answer")
            self.assert_everything_runs("GitHub did not answer")
            self.answers[place] = given


class WhatTheJobHandsOn(unittest.TestCase):
    def hand_on(self, outcome):
        with tempfile.TemporaryDirectory() as directory:
            written = {name: Path(directory) / name for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
            environment = {name: str(path) for name, path in written.items()}
            environment |= {"GITHUB_REPOSITORY": REPOSITORY, "GITHUB_SHA": MERGE}
            with mock.patch.dict(os.environ, environment), mock.patch.object(proof, "earlier_proof", side_effect=[outcome]), \
                    mock.patch("builtins.print"):
                self.assertIsNone(proof.main())
            return written["GITHUB_OUTPUT"].read_text(), written["GITHUB_STEP_SUMMARY"].read_text()

    def test_a_proof_is_handed_on_with_the_run_that_gave_it(self):
        output, summary = self.hand_on(RUN)
        self.assertEqual(output, "run=11\n")
        self.assertIn("the run's page, attempt 1", summary)

    def test_without_a_proof_nothing_is_handed_on_and_the_reason_is_said(self):
        output, summary = self.hand_on(proof.NotProven("the reason"))
        self.assertEqual(output, "run=\n")
        self.assertEqual(summary, "Every check runs: the reason.\n")

    def test_a_refused_request_is_no_answer(self):
        refused = mock.Mock(returncode=1, stdout=json.dumps([PULL_REQUEST]), stderr="HTTP 502")
        with mock.patch.object(proof.subprocess, "run", return_value=refused):
            with self.assertRaisesRegex(proof.NotProven, "HTTP 502"):
                proof.github("repos/o/r/pulls")


if __name__ == "__main__":
    unittest.main()
