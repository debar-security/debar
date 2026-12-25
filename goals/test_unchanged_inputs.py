import importlib.util
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / ".github" / "scripts" / "unchanged_inputs.py"
CHECKS = (ROOT / ".github" / "workflows" / "checks.yml").read_text(encoding="utf-8")
specification = importlib.util.spec_from_file_location("unchanged_inputs", SCRIPT)
unchanged = importlib.util.module_from_spec(specification)
specification.loader.exec_module(unchanged)

REPOSITORY = "o/r"


def path_dependency(name, kind=None, **more):
    return {"name": name, "kind": kind, "path": f"/somewhere/{name}", **more}


PACKAGES = {
    "xtask": {"folder": "xtask/", "dependencies": []},
    "debar": {"folder": "crates/interfaces/", "dependencies": [path_dependency("scan"), path_dependency("tested-with", "dev")]},
    "debar-platform": {"folder": "crates/platform/", "dependencies": [
        {"name": "libc", "kind": None}, path_dependency("sometimes", optional=True), path_dependency("elsewhere", target="cfg(windows)"),
        path_dependency("renamed", rename="another")]},
    "scan": {"folder": "crates/scan/", "dependencies": [path_dependency("built-with", "build"), path_dependency("scan-tests-only", "dev")]},
    "tested-with": {"folder": "crates/tested-with/", "dependencies": []},
    "built-with": {"folder": "crates/built-with/", "dependencies": []},
    "scan-tests-only": {"folder": "crates/scan-tests-only/", "dependencies": []},
    "debar-fuzz": {"folder": "fuzz/", "dependencies": [path_dependency("scan")]},
    "sometimes": {"folder": "crates/sometimes/", "dependencies": []},
    "elsewhere": {"folder": "crates/elsewhere/", "dependencies": []},
    "renamed": {"folder": "crates/renamed/", "dependencies": []},
    "acceptance": {"folder": "acceptance/", "dependencies": [path_dependency("debar")]},
}
FILES = (
    "AGENTS.md", "Cargo.lock", "a-new-tool", "docs/page.md", "acceptance/Cargo.toml", "acceptance/src/lib.rs", "acceptance/tests/a.rs",
    "acceptance/record.json", "crates/scan/README.md", "crates/scan/src/lib.rs", "fuzz/src/lib.rs", "xtask/src/main.rs",
    ".github/workflows/checks.yml", ".github/scripts/unchanged_inputs.py",
)


class WhatACheckReads(unittest.TestCase):
    def test_a_check_compiles_its_packages_their_tests_and_all_those_are_built_from(self):
        self.assertEqual(
            unchanged.compiled(PACKAGES, ("debar",)), {"debar", "scan", "built-with", "tested-with"})
        self.assertEqual(unchanged.compiled(PACKAGES, ("debar-fuzz", "xtask")), {"debar-fuzz", "xtask", "scan", "built-with"})

    def test_a_package_compiled_only_sometimes_or_under_another_name_is_compiled(self):
        self.assertEqual(
            unchanged.compiled(PACKAGES, ("debar-platform",)), {"debar-platform", "sometimes", "elsewhere", "renamed"})

    def test_nothing_is_a_document_but_these_folders(self):
        self.assertEqual(unchanged.DOCUMENTATION, ("docs/", "specs/", "architecture-overview/", "goals/", ".claude/"))

    def test_all_is_read_but_documents_and_the_packages_a_check_does_not_compile(self):
        def left(check):
            not_read = unchanged.not_read_by(check, PACKAGES)
            return {path for path in FILES if not unchanged.is_input(path, check, not_read)}

        self.assertEqual(
            left("fuzz"), {"AGENTS.md", "docs/page.md", "acceptance/tests/a.rs", "acceptance/record.json"})
        self.assertEqual(left("miri"), left("fuzz") | {"fuzz/src/lib.rs", "acceptance/src/lib.rs"})

    def test_the_packages_are_read_from_the_repositorys_own_manifests(self):
        known = unchanged.packages(ROOT)
        for check in unchanged.CHECKS_OF_CODE:
            needed = unchanged.compiled(known, unchanged.CHECKS_OF_CODE[check]["packages"])
            self.assertLess({"xtask", "debar-platform", "debar-formats"}, needed)
            self.assertNotIn("acceptance", needed)
        for file in ROOT.glob("fuzz/src/**/*.rs"):
            for included in re.findall(r'^#\[path = "(.+)"\]', file.read_text(encoding="utf-8"), re.M):
                path = os.path.relpath(os.path.normpath(file.parent / included), ROOT)
                self.assertTrue(unchanged.is_input(path, "fuzz", unchanged.not_read_by("fuzz", known)), path)

    def test_each_check_is_the_job_that_runs_it(self):
        for check, described in unchanged.CHECKS_OF_CODE.items():
            self.assertEqual(CHECKS.count(f" || '{described['job']}' }}}}\n"), 1)
            _, job = CHECKS.split(f" || '{described['job']}' }}}}\n")
            self.assertIn(f"cargo xtask {check}", job.split("\n\n")[0])


class InARepository(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.git("init", "-q", "-b", "main")
        self.runs, self.jobs, self.proofs, self.night_failed = {}, {}, {}, False
        for path in FILES:
            self.write(path, "first")
        self.first = self.commit()
        for replaced in (
            mock.patch.object(unchanged, "packages", return_value=PACKAGES),
            mock.patch.object(unchanged, "every_page", side_effect=self.every_page),
            mock.patch.object(unchanged.earlier_proof, "refuse_after_a_night_that_did_not_succeed", side_effect=self.night),
            mock.patch.object(unchanged.earlier_proof, "earlier_proof", side_effect=self.earlier_proof),
        ):
            replaced.start()
            self.addCleanup(replaced.stop)

    def git(self, *arguments):
        return subprocess.run(
            ("git", "-C", self.root, "-c", "user.name=a", "-c", "user.email=a@b", "-c", "commit.gpgsign=false", *arguments),
            capture_output=True, text=True, check=True).stdout.strip()

    def write(self, path, text):
        file = Path(self.root, path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def commit(self, **files):
        for path, text in files.items():
            self.write(path, text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "a change")
        return self.git("rev-parse", "HEAD")

    def every_page(self, path, field):
        place, _, query = path.removeprefix(f"repos/{REPOSITORY}/").partition("?")
        if place == "actions/workflows/checks.yml/runs":
            self.assertIn("branch=main", query)
            return self.runs.get(query.rpartition("head_sha=")[2], [])
        return self.jobs[place]

    def earlier_proof(self, _, commit):
        if commit not in self.proofs:
            raise unchanged.NotProven("nothing")
        return self.proofs[commit]

    def night(self, _):
        if self.night_failed:
            raise unchanged.NotProven("the last night failed")

    def ran_on_main(self, commit, number, conclusion, **changed):
        run = {
            "id": number, "event": "push", "path": ".github/workflows/checks.yml", "head_sha": commit, "head_branch": "main",
            "head_repository": {"full_name": REPOSITORY}, "html_url": "a page",
            "status": "completed", "run_attempt": 1, **changed,
        }
        self.runs.setdefault(commit, []).append(run)
        self.jobs[f"actions/runs/{number}/jobs"] = [{"name": "every fuzz target", "conclusion": conclusion}, {"name": "another", "conclusion": "success"}]
        return run

    def run_believed(self):
        return unchanged.last_run_of_the_check(REPOSITORY, self.root, "fuzz", PACKAGES)["id"]

    def assert_it_runs(self, reason):
        with self.assertRaisesRegex(unchanged.NotProven, reason):
            self.run_believed()

    def test_a_change_to_documents_alone_believes_mains_last_run(self):
        self.ran_on_main(self.first, 3, "success")
        self.commit(**{"docs/page.md": "second", "acceptance/tests/a.rs": "second"})
        self.assertEqual(self.run_believed(), 3)

    def test_a_change_to_anything_the_check_reads_runs_it(self):
        self.ran_on_main(self.first, 3, "success")
        for path in ("Cargo.lock", "a-new-tool", "acceptance/Cargo.toml", "acceptance/src/lib.rs", "crates/scan/README.md", "xtask/src/main.rs",
                     ".github/workflows/checks.yml", ".github/scripts/unchanged_inputs.py", "one-more-file"):
            self.commit(**{path: "second"})
            self.assert_it_runs("is not what it was")
            self.git("reset", "-q", "--hard", self.first)
        Path(self.root, "crates/scan/src/lib.rs").unlink()
        self.commit()
        self.assert_it_runs("is not what it was")

    def test_a_file_made_executable_is_another_file(self):
        self.ran_on_main(self.first, 3, "success")
        Path(self.root, "a-new-tool").chmod(0o755)
        self.commit()
        self.assert_it_runs("is not what it was")

    def test_mains_older_run_counts_only_while_nothing_read_changed_since(self):
        self.ran_on_main(self.first, 3, "success")
        self.commit(**{"docs/page.md": "second"})
        self.commit(**{"docs/page.md": "third"})
        self.assertEqual(self.run_believed(), 3)
        self.commit(**{"Cargo.lock": "second"})
        self.commit(**{"Cargo.lock": "first"})
        self.assert_it_runs("is not what it was")

    def test_a_run_that_left_the_check_out_is_no_run_of_it(self):
        self.ran_on_main(self.first, 3, "success")
        second = self.commit(**{"docs/page.md": "second"})
        for number, conclusion in ((4, "skipped"), (5, "cancelled"), (6, "skipped")):
            self.ran_on_main(second, number, conclusion)
        self.commit(**{"docs/page.md": "third"})
        self.assertEqual(self.run_believed(), 3)
        del self.runs[self.first]
        self.assert_it_runs("no run of `every fuzz target`")

    def test_a_failure_is_not_outweighed_by_an_older_success(self):
        for conclusion in ("failure", "timed_out", "neutral", "action_required"):
            self.runs.clear()
            self.ran_on_main(self.first, 3, "success")
            self.ran_on_main(self.first, 4, conclusion, event="schedule")
            self.commit()
            self.assert_it_runs(f"ended {conclusion} in run 4")

    def test_a_failure_is_not_forgotten_while_it_runs_again_or_once_that_is_cancelled(self):
        for changed, conclusion, reason in (
            ({"status": "in_progress"}, None, "has not ended"),
            ({"status": "queued", "run_attempt": 2}, None, "has not ended"),
            ({"run_attempt": 2}, "cancelled", "ended cancelled in run 4"),
        ):
            self.runs.clear()
            self.ran_on_main(self.first, 3, "success")
            self.ran_on_main(self.first, 4, conclusion, **changed)
            self.commit()
            self.assert_it_runs(reason)

    def test_nothing_is_left_out_after_a_night_that_did_not_succeed(self):
        self.ran_on_main(self.first, 3, "success")
        self.commit()
        self.night_failed = True
        self.assert_it_runs("the last night failed")

    def test_a_merge_is_vouched_for_by_the_run_that_checked_its_files(self):
        self.proofs[self.first] = {"id": 9, "html_url": "a page", "status": "completed", "run_attempt": 1}
        self.jobs["actions/runs/9/jobs"] = [{"name": "every fuzz target", "conclusion": "success"}]
        self.commit()
        self.assertEqual(self.run_believed(), 9)
        self.jobs["actions/runs/9/jobs"] = [{"name": "every fuzz target", "conclusion": "skipped"}]
        self.assert_it_runs("no run of `every fuzz target`")

    def test_a_run_of_anything_but_main_proves_nothing(self):
        for changed in (
            {"event": "pull_request"}, {"event": "workflow_dispatch"}, {"path": ".github/workflows/planted.yml"},
            {"head_sha": "another"}, {"head_branch": "another"}, {"head_repository": {"full_name": "a/fork"}}, {"head_repository": None},
        ):
            self.runs.clear()
            self.ran_on_main(self.first, 3, "success", **changed)
            self.commit()
            self.assert_it_runs("no run of `every fuzz target`")

    def test_two_jobs_of_one_name_are_not_believed(self):
        self.ran_on_main(self.first, 3, "success")
        self.jobs["actions/runs/3/jobs"] *= 2
        self.commit()
        self.assert_it_runs("2 jobs")

    def test_a_base_whose_commits_are_too_many_is_looked_at_no_further(self):
        self.ran_on_main(self.first, 3, "success")
        for _ in range(unchanged.COMMITS_LOOKED_AT + 1):
            self.commit()
        self.assert_it_runs("on the last 10 commits")

    def test_what_is_not_read_is_gone_and_its_code_no_longer_compiles(self):
        unchanged.leave_only_the_inputs(self.root, "miri")
        self.assertIn("compile_error!", Path(self.root, "fuzz/src/lib.rs").read_text(encoding="utf-8"))
        self.git("checkout", "-q", ".")
        unchanged.leave_only_the_inputs(self.root, "fuzz")
        self.assertFalse(Path(self.root, "docs/page.md").exists())
        self.assertFalse(Path(self.root, "AGENTS.md").exists())
        self.assertFalse(Path(self.root, "acceptance/record.json").exists())
        self.assertIn("compile_error!", Path(self.root, "acceptance/tests/a.rs").read_text(encoding="utf-8"))
        for path in ("Cargo.lock", "a-new-tool", "acceptance/Cargo.toml", "crates/scan/src/lib.rs", "fuzz/src/lib.rs"):
            self.assertEqual(Path(self.root, path).read_text(encoding="utf-8"), "first")

    def test_what_was_found_is_told_to_the_workflow_and_its_reader(self):
        self.ran_on_main(self.first, 3, "success")
        self.commit(**{"fuzz/src/lib.rs": "second"})
        self.jobs["actions/runs/3/jobs"].append({"name": "every test under Miri", "conclusion": "success"})
        told, summary = Path(self.root, "told"), Path(self.root, "summary")
        settings = {"GITHUB_REPOSITORY": REPOSITORY, "GITHUB_OUTPUT": str(told), "GITHUB_STEP_SUMMARY": str(summary)}
        with mock.patch.dict(os.environ, settings), mock.patch.object(os, "getcwd", return_value=self.root):
            unchanged.look()
        self.assertEqual(told.read_text(encoding="utf-8"), "miri=3\nfuzz=\n")
        self.assertIn("miri is left out", summary.read_text(encoding="utf-8"))
        self.assertIn("fuzz runs: ", summary.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
