import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("every_test_ran", ROOT / ".github" / "scripts" / "every_test_ran.py")
judge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(judge)

QUICK_ALONE = {"scan": {"quick": False}}
WHOLE = {"scan": {"quick": False, "slow": False, "left_out": True}, "debar::limits": {"quick": False}, "empty": {}}


def listing(programs):
    return json.dumps({"rust-suites": {
        program: {"testcases": {test: {"ignored": ignored} for test, ignored in tests.items()}}
        for program, tests in programs.items()
    }})


def report(tests):
    suites = "".join(
        f'<testsuite name="{program}"><testcase name="{test}" classname="{program}" time="{seconds}">{inside}</testcase></testsuite>'
        for program, test, seconds, inside in tests)
    return f'<?xml version="1.0" encoding="UTF-8"?><testsuites name="nextest-run">{suites}</testsuites>'


SLOW = ("scan", "slow", "61.250", "")
QUICK = ("scan", "quick", "0.010", "")
OTHER = ("debar::limits", "quick", "1.4", "<system-out>said</system-out>")


class EveryTestRan(unittest.TestCase):
    def judged(self, *shares):
        with tempfile.TemporaryDirectory() as folder:
            for number, (programs, tests) in enumerate(shares):
                share = Path(folder) / "shares" / f"share-{number}"
                share.mkdir(parents=True)
                (share / "listed.json").write_text(listing(programs), encoding="utf-8")
                (share / "junit.xml").write_text(report(tests), encoding="utf-8")
            (Path(folder) / "shares").mkdir(exist_ok=True)
            into = Path(folder) / "seconds.json"
            said = io.StringIO()
            with redirect_stdout(said):
                verdict = judge.main(str(Path(folder) / "shares"), str(into))
            return verdict, json.loads(into.read_text(encoding="utf-8")) if into.exists() else said.getvalue()

    def assert_refused(self, reason, *shares):
        verdict, said = self.judged(*shares)
        self.assertIn(reason, str(verdict))
        self.assertEqual(said, "")

    def test_shares_that_ran_every_test_once_pass_and_say_how_long_the_longer_took(self):
        verdict, seconds = self.judged((WHOLE, [SLOW]), (WHOLE, [OTHER, QUICK]))
        self.assertEqual(verdict, 0)
        self.assertEqual(seconds, {"debar::limits": {"quick": 1}, "scan": {"slow": 61}})

    def test_a_program_of_short_tests_is_named_too_so_that_one_never_measured_is_known_as_such(self):
        self.assertEqual(self.judged((QUICK_ALONE, [QUICK])), (0, {"scan": {}}))

    def test_a_test_no_share_ran_fails_and_is_named(self):
        self.assert_refused("1 tests: no share ran debar::limits quick", (WHOLE, [SLOW]), (WHOLE, [QUICK]))

    def test_a_test_two_shares_ran_or_one_ran_twice_fails(self):
        self.assert_refused("more than one share ran scan quick", (WHOLE, [SLOW, QUICK]), (WHOLE, [OTHER, QUICK]))
        self.assert_refused("more than one share ran scan quick", (WHOLE, [SLOW, QUICK, QUICK, OTHER]))

    def test_a_test_the_list_lacks_fails(self):
        self.assert_refused("not in the list, yet run: scan gone",
                            (WHOLE, [SLOW, QUICK, OTHER, ("scan", "gone", "1", "")]))

    def test_shares_that_list_different_tests_fail(self):
        self.assert_refused("share-1 and share-0 list different tests",
                            (WHOLE, [SLOW, QUICK, OTHER]), ({"scan": {"quick": False}}, []))

    def test_programs_built_apart_are_judged_together(self):
        apart = {"debar-scan": {"quick": False}}
        ran = ("debar-scan", "quick", "2", "")
        self.assertEqual(self.judged((WHOLE, [SLOW, QUICK]), (WHOLE, [OTHER]), (apart, [ran]))[0], 0)
        self.assert_refused("no share ran debar-scan quick", (WHOLE, [SLOW, QUICK, OTHER]), (apart, []))
        self.assert_refused("no share ran debar::limits quick", (WHOLE, [SLOW, QUICK]), (apart, [ran]))

    def test_a_test_that_did_not_pass_fails(self):
        for ending in ("<failure/>", "<error/>", "<skipped/>"):
            self.assert_refused("share-0 did not pass scan slow", (WHOLE, [("scan", "slow", "1", ending)]))

    def test_no_share_or_an_empty_list_is_no_run_of_every_test(self):
        self.assert_refused("no share says what it ran")
        self.assert_refused("the list of the tests is empty", ({"scan": {}}, []))

    def test_the_step_that_starts_the_script_fails_when_it_refuses_and_passes_when_it_does_not(self):
        script = ROOT / ".github" / "scripts" / "every_test_ran.py"
        for tests, code in (([], 1), ([QUICK], 0)):
            with tempfile.TemporaryDirectory() as folder:
                share = Path(folder) / "shares" / "share-0"
                share.mkdir(parents=True)
                (share / "listed.json").write_text(listing(QUICK_ALONE), encoding="utf-8")
                (share / "junit.xml").write_text(report(tests), encoding="utf-8")
                ran = subprocess.run([sys.executable, "-I", script, share.parent, Path(folder) / "seconds.json"],
                                     capture_output=True, check=False)
                self.assertEqual(ran.returncode, code, ran)


if __name__ == "__main__":
    unittest.main()
