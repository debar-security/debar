import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import compute_snapshot as snapshot

ROOT = Path(__file__).resolve().parent.parent
DEFINITIONS = snapshot.read_definitions(ROOT)
LONGEST_LABEL = 50


class GoalDefinitions(unittest.TestCase):
    def test_every_goal_label_is_one_github_accepts_and_is_unique(self):
        labels = [snapshot.goal_label(goal["name"]) for goal in DEFINITIONS["goals"]]
        self.assertEqual(len(labels), len(set(labels)))
        for label in labels:
            self.assertLessEqual(len(label), LONGEST_LABEL, label)
            self.assertNotIn(",", label)

    def test_every_goal_names_what_it_is_for(self):
        for goal in DEFINITIONS["goals"]:
            for key in ("id", "name", "area", "release", "doneWhen", "have", "gaps"):
                self.assertIn(key, goal, goal.get("id"))

    def test_every_folder_of_what_is_in_place_and_missing_belongs_to_a_goal_that_lists_neither(self):
        written = json.loads((ROOT / "goals" / "release-goals.json").read_text())["goals"]
        folders = {path.name for path in (ROOT / "goals").iterdir() if path.is_dir() and path.name != "__pycache__"}
        self.assertEqual(folders, {goal["id"] for goal in written if "have" not in goal})
        for goal in written:
            self.assertEqual("have" in goal, "gaps" in goal, goal["id"])
        self.assertEqual([path.name for path in (ROOT / "goals").glob("*.json")], ["release-goals.json"])

    def test_every_file_of_a_goal_says_what_is_in_place_or_missing_and_nothing_else(self):
        written = json.loads((ROOT / "goals" / "release-goals.json").read_text())["goals"]
        folders = [ROOT / "goals" / goal["id"] for goal in written if "have" not in goal]
        for path in (path for folder in folders for path in folder.iterdir()):
            self.assertEqual(path.suffix, ".json", path)
            fields = json.loads(path.read_text(), object_pairs_hook=list)
            self.assertEqual(sorted(name for name, _ in fields), ["gaps", "have"], path)
            self.assertTrue(any(lines for _, lines in fields), path)
            for _, lines in fields:
                self.assertIsInstance(lines, list, path)
                for line in lines:
                    self.assertIsInstance(line, str, path)
                    self.assertTrue(line.strip(), path)

    def test_no_line_of_a_goal_stands_twice(self):
        for goal in DEFINITIONS["goals"]:
            lines = goal["have"] + goal["gaps"]
            self.assertEqual(sorted(set(lines)), sorted(lines), goal["id"])

    def test_a_goal_that_lists_neither_takes_both_from_its_folder_in_the_order_of_the_file_names(self):
        with tempfile.TemporaryDirectory() as directory:
            goals = Path(directory) / "goals"
            (goals / "detect").mkdir(parents=True)
            written = [{"id": "detect"}, {"id": "speed", "have": ["fast"], "gaps": []}]
            (goals / "release-goals.json").write_text(json.dumps({"goals": written}))
            (goals / "detect" / "zip.json").write_text(json.dumps({"have": ["ZIP"], "gaps": ["ZIP64"]}))
            (goals / "detect" / "arj.json").write_text(json.dumps({"have": ["ARJ"], "gaps": []}))
            read = snapshot.read_definitions(Path(directory))["goals"]
        self.assertEqual(read[0], {"id": "detect", "have": ["ARJ", "ZIP"], "gaps": ["ZIP64"]})
        self.assertEqual(read[1], written[1])

    def test_a_goal_that_lists_neither_and_has_no_files_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            goals = Path(directory) / "goals"
            goals.mkdir()
            (goals / "release-goals.json").write_text(json.dumps({"goals": [{"id": "detect"}]}))
            with self.assertRaisesRegex(ValueError, "detect"):
                snapshot.read_definitions(Path(directory))
            (goals / "detect").mkdir()
            with self.assertRaisesRegex(ValueError, "detect"):
                snapshot.read_definitions(Path(directory))

    def test_the_labels_the_comparison_mirror_applies_name_goals(self):
        workflow = (ROOT / ".github" / "workflows" / "comparison-issues.yml").read_text()
        mirrored = re.findall(r"^\s+(?:SPEED|PARITY)_GOAL_LABEL: (.+)$", workflow, re.MULTILINE)
        self.assertEqual(len(mirrored), 2)
        known = {snapshot.goal_label(goal["name"]) for goal in DEFINITIONS["goals"]}
        for label in mirrored:
            self.assertIn(label.strip("\"'"), known)

    def test_every_measured_budget_names_requirements_that_exist(self):
        for goal in DEFINITIONS["goals"]:
            definition = goal.get("measure")
            if definition and definition["kind"] == "budget-tests":
                headings = snapshot.requirement_headings((ROOT / definition["specification"]).read_text())
                for name in definition["requirements"]:
                    self.assertIn(name, headings)


class ScanSpeed(unittest.TestCase):
    def test_every_recorded_kind_has_a_calibration_on_both_architectures(self):
        calibrations = snapshot.parse_speed_calibrations((ROOT / snapshot.SPEED_CALIBRATIONS).read_text())
        records = json.loads((ROOT / snapshot.SPEED_RECORDS).read_text())
        for architecture, kinds in records.items():
            for kind in kinds:
                self.assertIn(architecture, calibrations[kind])

    def test_the_target_is_the_one_the_acceptance_crate_requires(self):
        self.assertEqual(snapshot.parse_speed_target((ROOT / snapshot.SPEED_CALIBRATIONS).read_text()), 2.0)

    def test_a_record_that_runs_at_twice_the_reference_rate_measures_twice(self):
        reference_mebibytes_per_second, instructions_per_nanosecond = 10.0, 5.0
        instructions_per_mebibyte = 1e9 * instructions_per_nanosecond / (2 * reference_mebibytes_per_second)
        self.assertAlmostEqual(
            snapshot.times_the_reference(instructions_per_mebibyte, reference_mebibytes_per_second, instructions_per_nanosecond),
            2.0,
        )

    def test_a_kind_recorded_slower_than_the_target_is_not_met_and_says_by_how_much(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "acceptance" / "src").mkdir(parents=True)
            (root / "acceptance" / "src" / "scan_speed.rs").write_text((ROOT / snapshot.SPEED_CALIBRATIONS).read_text())
            records = json.loads((ROOT / snapshot.SPEED_RECORDS).read_text())
            records["x86_64"]["html"] *= 1000
            (root / snapshot.SPEED_RECORDS).write_text(json.dumps(records))
            measured = snapshot.measure_scan_speed(root)
        self.assertFalse(measured["met"])
        self.assertEqual((measured["weakest"]["kind"], measured["weakest"]["architecture"]), ("html", "x86_64"))
        self.assertGreater(measured["shortfallPercent"], 90)

    def test_a_recorded_kind_without_a_calibration_fails_loudly(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "acceptance" / "src").mkdir(parents=True)
            (root / "acceptance" / "src" / "scan_speed.rs").write_text((ROOT / snapshot.SPEED_CALIBRATIONS).read_text())
            records = json.loads((ROOT / snapshot.SPEED_RECORDS).read_text())
            records["x86_64"]["gif"] = 1
            (root / snapshot.SPEED_RECORDS).write_text(json.dumps(records))
            with self.assertRaises(ValueError):
                snapshot.measure_scan_speed(root)


def labeled(name, created_at):
    return {"__typename": "LabeledEvent", "createdAt": created_at, "label": {"name": name}}


def force_push(created_at):
    return {"__typename": "HeadRefForcePushedEvent", "createdAt": created_at}


def commit(committed_at, merge=False):
    return {"committedDate": committed_at, "parents": {"totalCount": 2 if merge else 1}}


class PassedGatesGoStale(unittest.TestCase):
    def test_a_label_applied_after_the_last_commit_is_fresh(self):
        commits = [commit("2026-12-20T08:00:00Z"), commit("2026-12-20T09:00:00Z")]
        self.assertEqual(snapshot.passed_gate("2026-12-20T10:00:00Z", commits, None), "pass")

    def test_a_commit_after_the_label_makes_it_passed_before_the_latest_push(self):
        commits = [commit("2026-12-20T08:00:00Z"), commit("2026-12-20T11:00:00Z")]
        self.assertEqual(snapshot.passed_gate("2026-12-20T10:00:00Z", commits, None), "stale")

    def test_only_merge_commits_after_the_label_say_so(self):
        commits = [commit("2026-12-20T08:00:00Z"), commit("2026-12-20T11:00:00Z", merge=True), commit("2026-12-20T12:00:00Z", merge=True)]
        self.assertEqual(snapshot.passed_gate("2026-12-20T10:00:00Z", commits, None), "pass-merges")

    def test_a_real_commit_among_merges_after_the_label_is_stale(self):
        commits = [commit("2026-12-20T11:00:00Z", merge=True), commit("2026-12-20T12:00:00Z")]
        self.assertEqual(snapshot.passed_gate("2026-12-20T10:00:00Z", commits, None), "stale")

    def test_a_force_push_after_the_label_is_stale_even_when_the_head_commit_is_older(self):
        commits = [commit("2026-12-20T08:00:00Z")]
        self.assertEqual(snapshot.passed_gate("2026-12-20T10:00:00Z", commits, "2026-12-20T11:00:00Z"), "stale")

    def test_a_force_push_before_the_label_does_not_matter(self):
        commits = [commit("2026-12-20T08:00:00Z")]
        self.assertEqual(snapshot.passed_gate("2026-12-20T10:00:00Z", commits, "2026-12-20T09:00:00Z"), "pass")

    def test_a_label_with_no_recorded_application_time_is_never_fresh(self):
        self.assertEqual(snapshot.passed_gate(None, [commit("2026-12-20T08:00:00Z")], None), "stale")

    def test_the_latest_application_of_a_label_counts(self):
        timeline = [labeled("review: passed", "2026-12-19T10:00:00Z"), labeled("bug", "2026-12-21T10:00:00Z"), labeled("review: passed", "2026-12-20T10:00:00Z")]
        self.assertEqual(snapshot.label_applied_at(timeline, "review: passed"), "2026-12-20T10:00:00Z")
        self.assertIsNone(snapshot.label_applied_at(timeline, "harness: passed"))

    def test_a_label_gate_reads_the_timeline_of_the_pull_request(self):
        timeline = [labeled("review: passed", "2026-12-20T10:00:00Z"), force_push("2026-12-20T12:00:00Z")]
        commits = [commit("2026-12-20T08:00:00Z")]
        self.assertEqual(snapshot.label_gate({"review: passed"}, snapshot.REVIEW_LABELS, timeline, commits), "stale")


class Gates(unittest.TestCase):
    required = ["checks one", "checks two"]

    def run_context(self, name, conclusion, status="COMPLETED"):
        return {"__typename": "CheckRun", "name": name, "status": status, "conclusion": conclusion}

    def test_every_required_check_passing_is_a_passing_gate(self):
        contexts = [self.run_context("checks one", "SUCCESS"), self.run_context("checks two", "SUCCESS"), self.run_context("other", "FAILURE")]
        self.assertEqual(snapshot.ci_gate(contexts, self.required), "pass")

    def test_a_failing_required_check_fails_the_gate_even_while_another_runs(self):
        contexts = [self.run_context("checks one", "FAILURE"), self.run_context("checks two", None, "IN_PROGRESS")]
        self.assertEqual(snapshot.ci_gate(contexts, self.required), "fail")

    def test_a_required_check_that_has_not_reported_is_pending(self):
        self.assertEqual(snapshot.ci_gate([self.run_context("checks one", "SUCCESS")], self.required), "pending")

    def test_no_checks_at_all_is_none(self):
        self.assertEqual(snapshot.ci_gate([], self.required), "none")

    def test_the_review_and_harness_gates_follow_their_labels(self):
        timeline = [labeled("review: passed", "2026-12-20T10:00:00Z"), labeled("harness: passed", "2026-12-20T10:00:00Z")]
        commits = [commit("2026-12-20T09:00:00Z")]
        self.assertEqual(snapshot.label_gate({"review: passed"}, snapshot.REVIEW_LABELS, timeline, commits), "pass")
        self.assertEqual(snapshot.label_gate({"review: needed"}, snapshot.REVIEW_LABELS, timeline, commits), "pending")
        self.assertEqual(snapshot.label_gate({"bug"}, snapshot.REVIEW_LABELS, timeline, commits), "none")
        self.assertEqual(snapshot.label_gate({"harness: passed"}, snapshot.HARNESS_LABELS, timeline, commits), "pass")


class GoalStates(unittest.TestCase):
    ungapped = {"gaps": []}

    def test_a_goal_with_nothing_open_and_no_gap_is_done(self):
        self.assertEqual(snapshot.goal_state(self.ungapped, [], None), "done")

    def test_a_gap_keeps_a_goal_from_being_done(self):
        self.assertEqual(snapshot.goal_state({"gaps": ["something"]}, [], None), "not-started")

    def test_a_measured_goal_whose_target_is_not_met_is_not_done(self):
        self.assertEqual(snapshot.goal_state(self.ungapped, [], {"met": False}), "not-started")
        self.assertEqual(snapshot.goal_state(self.ungapped, [], {"met": True}), "done")

    def test_work_in_progress_makes_a_goal_active_before_waiting(self):
        self.assertEqual(snapshot.goal_state(self.ungapped, ["In Review", "In Progress", "Open"], None), "active")
        self.assertEqual(snapshot.goal_state(self.ungapped, ["In Review", "Open"], None), "waiting")
        self.assertEqual(snapshot.goal_state(self.ungapped, ["Open"], None), "not-started")


class IssueRows(unittest.TestCase):
    issue = {"number": 7, "title": "t", "html_url": "https://example.test/7", "state": "open", "closed_at": None}

    def pull_request(self, number, draft):
        return {"number": number, "title": "p", "url": "u", "draft": draft, "conflicts": False, "gates": {}}

    def test_an_issue_a_ready_pull_request_closes_is_in_review_even_with_a_draft_beside_it(self):
        row = snapshot.issue_row(self.issue, [self.pull_request(1, True), self.pull_request(2, False)])
        self.assertEqual((row["progress"], row["pr"]["number"]), ("In Review", 2))

    def test_an_issue_only_a_draft_closes_is_in_progress(self):
        self.assertEqual(snapshot.issue_row(self.issue, [self.pull_request(1, True)])["progress"], "In Progress")

    def test_an_issue_no_pull_request_closes_is_open(self):
        self.assertEqual(snapshot.issue_row(self.issue, [])["progress"], "Open")

    def test_a_closed_issue_is_done(self):
        self.assertEqual(snapshot.issue_row({**self.issue, "state": "closed"}, [self.pull_request(1, False)])["progress"], "Done")


class Claims(unittest.TestCase):
    issue = IssueRows.issue

    def test_a_claim_comment_names_the_branch_on_its_first_line_only(self):
        self.assertEqual(snapshot.claimed_branch("<!-- debar-claim: t3/some-work -->\nClaimed by branch `t3/some-work`."), "t3/some-work")
        self.assertIsNone(snapshot.claimed_branch("note\n<!-- debar-claim: t3/some-work -->"))
        self.assertIsNone(snapshot.claimed_branch("<!-- debar-claim:  -->"))
        self.assertIsNone(snapshot.claimed_branch(None))

    def test_a_claim_whose_branch_still_exists_is_live(self):
        state = snapshot.claim_state(["<!-- debar-claim: t3/some-work -->"], {"main", "t3/some-work"})
        self.assertEqual(state, {"branch": "t3/some-work", "stale": False})

    def test_a_claim_whose_branch_is_gone_is_stale(self):
        state = snapshot.claim_state(["<!-- debar-claim: t3/some-work -->"], {"main"})
        self.assertEqual(state, {"branch": "t3/some-work", "stale": True})

    def test_the_latest_claim_comment_decides(self):
        bodies = ["<!-- debar-claim: t3/old -->", "talk", "<!-- debar-claim: t3/new -->"]
        self.assertEqual(snapshot.claim_state(bodies, {"t3/new"})["stale"], False)
        self.assertEqual(snapshot.claim_state(bodies, {"t3/old"})["stale"], True)

    def test_a_claimed_label_with_no_comment_naming_a_branch_is_stale(self):
        self.assertEqual(snapshot.claim_state(["unrelated"], {"main"}), {"branch": None, "stale": True})

    def test_an_open_issue_with_a_live_claim_and_no_pull_request_is_in_progress(self):
        row = snapshot.issue_row(self.issue, [], {"branch": "t3/some-work", "stale": False})
        self.assertEqual(row["progress"], "In Progress")
        self.assertEqual(row["claim"]["branch"], "t3/some-work")

    def test_an_open_issue_with_a_stale_claim_stays_open_and_says_so(self):
        row = snapshot.issue_row(self.issue, [], {"branch": "t3/gone", "stale": True})
        self.assertEqual(row["progress"], "Open")
        self.assertTrue(row["claim"]["stale"])

    def test_a_closed_issue_ignores_its_claim(self):
        row = snapshot.issue_row({**self.issue, "state": "closed"}, [], {"branch": "t3/some-work", "stale": False})
        self.assertEqual((row["progress"], row["claim"]), ("Done", None))

    def test_a_claimed_issue_makes_its_goal_active(self):
        self.assertEqual(snapshot.goal_state({"gaps": []}, ["In Progress"], None), "active")

    def test_a_claim_reads_the_live_branches_once_and_each_issues_comments(self):
        listings = {
            "repos/o/r/branches?per_page=100": [{"name": "t3/live"}],
            "repos/o/r/issues/5/comments?per_page=100": [{"body": "<!-- debar-claim: t3/live -->", "author_association": "MEMBER"}],
            "repos/o/r/issues/6/comments?per_page=100": [{"body": "<!-- debar-claim: t3/gone -->", "author_association": "MEMBER"}],
        }
        with mock.patch.object(snapshot, "github_pages", side_effect=lambda path: listings[path]):
            claims = snapshot.read_claims("o/r", [5, 6])
        self.assertEqual((claims[5]["stale"], claims[6]["stale"]), (False, True))

    def test_a_claim_comment_from_someone_outside_the_repository_is_ignored(self):
        listings = {
            "repos/o/r/branches?per_page=100": [{"name": "t3/live"}],
            "repos/o/r/issues/5/comments?per_page=100": [
                {"body": "<!-- debar-claim: t3/live -->", "author_association": "NONE"},
                {"body": "<!-- debar-claim: t3/live -->", "author_association": "CONTRIBUTOR"},
            ],
            "repos/o/r/issues/6/comments?per_page=100": [
                {"body": "<!-- debar-claim: t3/live -->", "author_association": "NONE"},
                {"body": "<!-- debar-claim: t3/live -->", "author_association": "MEMBER"},
            ],
            "repos/o/r/issues/7/comments?per_page=100": [{"body": "<!-- debar-claim: t3/live -->", "author_association": "COLLABORATOR"}],
            "repos/o/r/issues/8/comments?per_page=100": [{"body": "<!-- debar-claim: t3/live -->", "author_association": "OWNER"}],
        }
        with mock.patch.object(snapshot, "github_pages", side_effect=lambda path: listings[path]):
            claims = snapshot.read_claims("o/r", [5, 6, 7, 8])
        self.assertEqual(claims[5], {"branch": None, "stale": True})
        self.assertEqual([claims[n]["stale"] for n in (6, 7, 8)], [False, False, False])

    def test_no_claimed_issue_reads_nothing(self):
        with mock.patch.object(snapshot, "github_pages", side_effect=AssertionError):
            self.assertEqual(snapshot.read_claims("o/r", []), {})


class MainChecksFreshness(unittest.TestCase):
    commits = [
        {"sha": "head", "commit": {"committer": {"date": "2026-12-22T01:00:00Z"}}},
        {"sha": "older", "commit": {"committer": {"date": "2026-12-21T20:00:00Z"}}},
    ]

    def settle(self, conclusions_by_sha, required=("a",)):
        with mock.patch.object(snapshot, "github", return_value=self.commits), \
                mock.patch.object(snapshot, "check_run_conclusions", side_effect=lambda repository, sha: conclusions_by_sha[sha]):
            return snapshot.latest_main_checks("o/r", list(required))

    def test_the_head_commit_settled_is_the_head(self):
        commit, conclusions = self.settle({"head": {"a": "success"}, "older": {"a": "success"}})
        self.assertEqual((commit["sha"], commit["commitsBehindMain"], commit["mainHead"]), ("head", 0, "head"))
        self.assertEqual(conclusions, {"a": "success"})

    def test_a_head_still_running_falls_back_to_the_latest_settled_commit_and_says_how_far_behind(self):
        commit, _ = self.settle({"head": {"a": None}, "older": {"a": "success"}})
        self.assertEqual((commit["sha"], commit["commitsBehindMain"], commit["mainHead"]), ("older", 1, "head"))
        self.assertEqual(commit["committedAt"], "2026-12-21T20:00:00Z")

    def test_a_cancelled_run_says_nothing_of_its_commit_and_a_failed_one_does(self):
        commit, _ = self.settle({"head": {"a": "cancelled"}, "older": {"a": "success"}})
        self.assertEqual(commit["sha"], "older")
        commit, conclusions = self.settle({"head": {"a": "failure"}, "older": {"a": "success"}})
        self.assertEqual((commit["sha"], conclusions), ("head", {"a": "failure"}))

    def test_of_two_runs_on_one_commit_the_later_that_says_something_counts(self):
        for later, counted in (("failure", "failure"), ("cancelled", "success"), ("skipped", "success"), (None, "success")):
            runs = [
                {"id": 2, "name": "a", "status": "completed" if later else "in_progress", "conclusion": later},
                {"id": 1, "name": "a", "status": "completed", "conclusion": "success"},
            ]
            for order in (runs, runs[::-1]):
                with mock.patch.object(snapshot, "github", return_value={"check_runs": order}):
                    self.assertEqual(snapshot.check_run_conclusions("o/r", "head"), {"a": counted})

    def test_no_settled_commit_reports_none(self):
        self.assertEqual(self.settle({"head": {}, "older": {}}), (None, {}))


if __name__ == "__main__":
    unittest.main()
