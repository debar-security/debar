import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import earlier_proof
from earlier_proof import CHECKS, MAIN, NotProven, every_page, only

CHECKS_OF_CODE = {
    "miri": {"job": "every test under Miri", "packages": ("debar-platform", "debar", "xtask"), "folders": ()},
    "fuzz": {"job": "every fuzz target", "packages": ("debar-fuzz", "xtask"), "folders": ("acceptance/src/",)},
}
WORKSPACES = ("Cargo.toml", "fuzz/Cargo.toml")
DOCUMENTATION = ("docs/", "specs/", "architecture-overview/", "goals/", ".claude/")
COMMITS_LOOKED_AT = 10
REFUSES_TO_COMPILE = 'compile_error!("this file is not among the inputs .github/scripts/unchanged_inputs.py derives for this check");\n'


def output(*command):
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout


def packages(root):
    found = {}
    for manifest in WORKSPACES:
        described = json.loads(output(
            "cargo", "metadata", "--no-deps", "--offline", "--format-version", "1", "--manifest-path", os.path.join(root, manifest)))
        for package in described["packages"]:
            folder = os.path.relpath(os.path.dirname(package["manifest_path"]), os.path.realpath(root))
            found[package["name"]] = {"folder": folder + "/", "dependencies": package["dependencies"]}
    return found


def compiled(known, roots):
    reached = set(roots)
    waiting = [(name, True) for name in roots]
    while waiting:
        name, with_tests = waiting.pop()
        for dependency in known[name]["dependencies"]:
            wanted = dependency["name"]
            if dependency.get("path") and (with_tests or dependency["kind"] != "dev") and wanted not in reached:
                reached.add(wanted)
                waiting.append((wanted, False))
    return reached


def not_read_by(check, known):
    needed = compiled(known, CHECKS_OF_CODE[check]["packages"])
    return DOCUMENTATION + tuple(package["folder"] for name, package in known.items() if name not in needed)


def is_input(path, check, not_read):
    if os.path.basename(path) == "Cargo.toml" or path.startswith(CHECKS_OF_CODE[check]["folders"]):
        return True
    return not (path.startswith(not_read) or ("/" not in path and path.endswith(".md")))


def inputs(root, commit, check, not_read):
    entries = output("git", "-C", root, "ls-tree", "-r", "-z", "--full-tree", commit).split("\0")
    described = (entry.split("\t", 1) for entry in entries if entry)
    return {path: identity for identity, path in described if is_input(path, check, not_read)}


def runs_on_main(repository, commit):
    return sorted((
        run
        for run in every_page(
            f"repos/{repository}/actions/workflows/{CHECKS}/runs?branch={MAIN}&head_sha={commit}", "workflow_runs")
        if run["event"] in {"push", "schedule"}
        and run["path"] == earlier_proof.CHECKS_PATH
        and run["head_sha"] == commit
        and run["head_branch"] == MAIN
        and (run["head_repository"] or {}).get("full_name") == repository
    ), key=lambda run: run["id"], reverse=True)


def runs_that_checked(repository, commit):
    yield from runs_on_main(repository, commit)
    try:
        yield earlier_proof.earlier_proof(repository, commit)
    except NotProven:
        return


def what_the_check_said(repository, run, job):
    jobs = every_page(f"repos/{repository}/actions/runs/{run['id']}/jobs?filter=latest", "jobs")
    named = [found["conclusion"] for found in jobs if found["name"] == job]
    return only(named, f"jobs `{job}` in run {run['id']}") if named else None


def last_run_of_the_check(repository, root, check, known):
    earlier_proof.refuse_after_a_night_that_did_not_succeed(repository)
    job, not_read = CHECKS_OF_CODE[check]["job"], not_read_by(check, known)
    here = inputs(root, "HEAD", check, not_read)
    commits = output("git", "-C", root, "rev-list", "--first-parent", f"--max-count={COMMITS_LOOKED_AT}", "HEAD^1").split()
    for commit in commits:
        if inputs(root, commit, check, not_read) != here:
            raise NotProven(f"what {check} reads is not what it was in {commit}")
        for run in runs_that_checked(repository, commit):
            if run["status"] != "completed":
                raise NotProven(f"run {run['id']} on {commit} has not ended")
            said = what_the_check_said(repository, run, job)
            if said == "success":
                return run
            if said not in {None, "skipped", "cancelled"} or (said != "skipped" and run["run_attempt"] > 1):
                raise NotProven(f"`{job}` ended {said} in run {run['id']}")
    raise NotProven(f"no run of `{job}` on the last {len(commits)} commits of {MAIN}")


def look():
    repository, root = os.environ["GITHUB_REPOSITORY"], os.getcwd()
    proofs = []
    known = packages(root)
    for check in CHECKS_OF_CODE:
        try:
            run = last_run_of_the_check(repository, root, check, known)
        except NotProven as reason:
            said, proof = f"{check} runs: {reason}.", ""
        else:
            said = f"{check} is left out: nothing it reads has changed since it passed in {run['html_url']}."
            proof = str(int(run["id"]))
        print(said)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(said + "\n\n")
        proofs.append(f"{check}={proof}\n")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as written:
        written.writelines(proofs)


def leave_only_the_inputs(root, check):
    not_read = not_read_by(check, packages(root))
    for path in output("git", "-C", root, "ls-files", "-z").split("\0"):
        if path and not is_input(path, check, not_read):
            os.remove(os.path.join(root, path))
            if path.endswith(".rs"):
                with open(os.path.join(root, path), "w", encoding="utf-8") as source:
                    source.write(REFUSES_TO_COMPILE)


if __name__ == "__main__":
    if sys.argv[1:] == ["look"]:
        look()
    elif len(sys.argv) == 3 and sys.argv[1] == "leave-only-the-inputs-of" and sys.argv[2] in CHECKS_OF_CODE:
        leave_only_the_inputs(os.getcwd(), sys.argv[2])
    else:
        sys.exit("usage: unchanged_inputs.py look | leave-only-the-inputs-of (miri | fuzz)")
