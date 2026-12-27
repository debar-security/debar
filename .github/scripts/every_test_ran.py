import json
import sys
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree

LISTED = "listed.json"
RAN = "junit.xml"
SECONDS_WORTH_A_LINE = 1
LISTS = 2


class NotAll(Exception):
    pass


def listed(share):
    programs = json.loads((share / LISTED).read_text(encoding="utf-8"))["rust-suites"]
    return {
        (program, test)
        for program, found in programs.items()
        for test, about in found["testcases"].items()
        if not about["ignored"]
    }


def ran(share):
    tests = []
    for program in ElementTree.parse(share / RAN).getroot().iter("testsuite"):
        for test in program.iter("testcase"):
            name = (program.attrib["name"], test.attrib["name"])
            if any(test.find(ending) is not None for ending in ("failure", "error", "skipped")):
                raise NotAll(f"{share.name} did not pass {' '.join(name)}")
            tests.append((name, float(test.attrib["time"])))
    return tests


def some(tests):
    return ", ".join(" ".join(test) for test in sorted(tests)[:5])


def every_test_ran_once(shares):
    if not shares:
        raise NotAll("no share says what it ran")
    lists = {}
    for share in shares:
        tests = frozenset(listed(share))
        if not tests:
            raise NotAll("the list of the tests is empty")
        for others, first in lists.items():
            if tests != others and tests & others:
                raise NotAll(f"{share.name} and {first} list different tests")
        lists.setdefault(tests, share.name)
    if len(lists) != LISTS:
        raise NotAll(f"the shares hold {len(lists)} lists of tests, not that of acceptance and that of all the others")
    whole = frozenset().union(*lists)
    seconds = [test for share in shares for test in ran(share)]
    times = Counter(name for name, _ in seconds)
    for what, tests in (
        ("no share ran", whole - times.keys()),
        ("not in the list, yet run:", times.keys() - whole),
        ("more than one share ran", {name for name, count in times.items() if count > 1}),
    ):
        if tests:
            raise NotAll(f"{len(tests)} tests: {what} {some(tests)}")
    return dict(seconds)


def worth_a_line(seconds):
    programs = {}
    for (program, test), took in sorted(seconds.items()):
        measured = programs.setdefault(program, {})
        if took >= SECONDS_WORTH_A_LINE:
            measured[test] = round(took)
    return programs


def main(folder, into):
    try:
        seconds = every_test_ran_once(sorted(path for path in Path(folder).iterdir() if path.is_dir()))
    except NotAll as reason:
        return f"Not every test ran in exactly one share: {reason}"
    Path(into).write_text(json.dumps(worth_a_line(seconds), indent=1) + "\n", encoding="utf-8")
    print(f"Each of the {len(seconds)} tests passed in exactly one share.")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
