import json
import os
import subprocess
import sys
from urllib.parse import quote

MAIN = "main"
CHECKS = "checks.yml"
CHECKS_PATH = f".github/workflows/{CHECKS}"
JUDGES = (
    "cargo xtask check (ubuntu-24.04)",
    "cargo xtask check (ubuntu-24.04-arm)",
    "cargo xtask miri",
    "cargo xtask fuzz",
    "the same image on amd64 and arm64",
)
SAYS_NOTHING_OF_THE_FILES = {"skipped", "cancelled"}
BASE_CHANGES = {"base_ref_changed", "automatic_base_change_succeeded"}
PAGE = 100


class NotProven(Exception):
    pass


def github(path):
    answer = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if answer.returncode != 0:
        raise NotProven(f"GitHub did not answer {path}: {answer.stderr.strip()}")
    return json.loads(answer.stdout)


def every_page(path, field=None):
    joined = "&" if "?" in path else "?"
    found, number = [], 1
    while True:
        answer = github(f"{path}{joined}per_page={PAGE}&page={number}")
        page = answer[field] if field else answer
        found += page
        if len(page) < PAGE:
            return found
        number += 1


def only(found, what):
    if len(found) != 1:
        raise NotProven(f"{len(found)} {what}, not one")
    return found[0]


def merged_head(repository, merge):
    commit = github(f"repos/{repository}/git/commits/{merge}")
    parents = [parent["sha"] for parent in commit["parents"]]
    if len(parents) != 2:
        raise NotProven(f"{merge} is not a merge of one branch into {MAIN}")
    before, head = parents
    if github(f"repos/{repository}/git/commits/{head}")["tree"]["sha"] != commit["tree"]["sha"]:
        raise NotProven(f"{merge} holds other files than the branch merged, {head}")
    if github(f"repos/{repository}/compare/{before}...{head}?per_page=1")["merge_base_commit"]["sha"] != before:
        raise NotProven(f"{head} lacks commits {MAIN} had, so its run may have checked other files")
    return head


def is_into_main(repository, pull_request):
    base = pull_request["base"]
    return base["ref"] == MAIN and base["repo"]["full_name"] == repository


def merged_pull_request(repository, merge, head):
    return only([
        pull_request
        for pull_request in every_page(f"repos/{repository}/commits/{merge}/pulls")
        if pull_request["merged_at"]
        and pull_request["merge_commit_sha"] == merge
        and pull_request["head"]["sha"] == head
        and pull_request["head"]["repo"]
        and is_into_main(repository, pull_request)
    ], f"pull requests merged as {merge}")


def refuse_a_branch_checked_against_another_base(repository, merged):
    branch = merged["head"]
    head = quote(f"{branch['repo']['owner']['login']}:{branch['ref']}", safe="")
    proposed = every_page(f"repos/{repository}/pulls?state=all&head={head}")
    if merged["number"] not in {pull_request["number"] for pull_request in proposed}:
        raise NotProven(f"GitHub does not list #{merged['number']} among the pull requests of {branch['ref']}")
    for pull_request in proposed:
        number = pull_request["number"]
        events = {event.get("event") for event in every_page(f"repos/{repository}/issues/{number}/timeline")}
        if not is_into_main(repository, pull_request) or events & BASE_CHANGES:
            raise NotProven(f"#{number} proposed {branch['ref']} to another branch than {MAIN}, whose files its run would have checked")


def refuse_after_a_night_that_did_not_succeed(repository):
    nights = github(f"repos/{repository}/actions/workflows/{CHECKS}/runs?event=schedule&branch={MAIN}&per_page=10")
    for night in nights["workflow_runs"]:
        if night["status"] == "completed" and night["conclusion"] == "success":
            return
        if night["status"] == "completed" or night["run_attempt"] > 1:
            raise NotProven(f"the last night's run, {night['id']}, ended {night['conclusion'] or 'in doubt and runs again'}")


def successful_run(repository, merged):
    branch, head = merged["head"], merged["head"]["sha"]
    runs = [
        run
        for run in every_page(
            f"repos/{repository}/actions/workflows/{CHECKS}/runs?event=pull_request&head_sha={head}", "workflow_runs")
        if run["event"] == "pull_request"
        and run["path"] == CHECKS_PATH
        and run["head_sha"] == head
        and run["head_branch"] == branch["ref"]
        and (run["head_repository"] or {}).get("id") == branch["repo"]["id"]
        and run["created_at"] >= merged["created_at"]
        and run["conclusion"] not in SAYS_NOTHING_OF_THE_FILES
    ]
    if not runs:
        raise NotProven(f"no finished run of {CHECKS} on {head} since #{merged['number']} was opened")
    for run in runs:
        if (run["status"], run["conclusion"]) != ("completed", "success"):
            raise NotProven(f"run {run['id']} on {head} is {run['conclusion'] or run['status']}")
    run = max(runs, key=lambda run: run["id"])
    jobs = every_page(f"repos/{repository}/actions/runs/{run['id']}/jobs?filter=latest", "jobs")
    for judge in JUDGES:
        verdict = only([job["conclusion"] for job in jobs if job["name"] == judge], f"jobs `{judge}` in run {run['id']}")
        if verdict != "success":
            raise NotProven(f"`{judge}` in run {run['id']} ended {verdict}")
    return run


def earlier_proof(repository, merge):
    head = merged_head(repository, merge)
    merged = merged_pull_request(repository, merge, head)
    refuse_a_branch_checked_against_another_base(repository, merged)
    refuse_after_a_night_that_did_not_succeed(repository)
    return successful_run(repository, merged)


def main():
    repository, merge = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    try:
        run = earlier_proof(repository, merge)
    except NotProven as reason:
        said = f"Every check runs: {reason}."
        proof = ""
    else:
        said = f"Every check of these files passed before the merge, in {run['html_url']}, attempt {run['run_attempt']}."
        proof = str(int(run["id"]))
    print(said)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(said + "\n")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"run={proof}\n")


if __name__ == "__main__":
    sys.exit(main())
