import io
import json
import os
import platform
import subprocess
import sys
import zipfile
from pathlib import Path

MAIN = "main"
MEASURES = "main-speed.yml"
MEASURES_PATH = f".github/workflows/{MEASURES}"
FIGURES = "main-speed.json"
INTO = Path("target") / FIGURES


class Unknown(Exception):
    pass


def github(path):
    answer = subprocess.run(["gh", "api", path], capture_output=True)
    if answer.returncode != 0:
        raise Unknown(f"GitHub did not answer {path}: {answer.stderr.decode(errors='replace').strip()}")
    return answer.stdout


def recorded(path):
    return json.loads(github(path))


def built_on(repository, event, commit):
    if event == "pull_request":
        return recorded(f"repos/{repository}/compare/{MAIN}...{commit}?per_page=1")["merge_base_commit"]["sha"]
    parents = recorded(f"repos/{repository}/git/commits/{commit}")["parents"]
    if not parents:
        raise Unknown(f"{commit} is built on nothing")
    return parents[0]["sha"]


def runs_that_measured(repository, commit):
    runs = recorded(
        f"repos/{repository}/actions/workflows/{MEASURES}/runs?event=workflow_dispatch&branch={MAIN}&head_sha={commit}&per_page=100")
    return [
        run["id"]
        for run in runs["workflow_runs"]
        if run["event"] == "workflow_dispatch"
        and run["path"] == MEASURES_PATH
        and run["head_branch"] == MAIN
        and run["head_sha"] == commit
        and run["repository"]["full_name"] == repository
        and run["head_repository"]["full_name"] == repository
    ]


def mains_speed(repository, event, commit, architecture):
    base = built_on(repository, event, commit)
    name = f"main-speed-{architecture}"
    kept = [
        artifact
        for run in runs_that_measured(repository, base)
        for artifact in recorded(f"repos/{repository}/actions/runs/{run}/artifacts?name={name}&per_page=100")["artifacts"]
        if artifact["name"] == name and not artifact["expired"]
    ]
    if not kept:
        raise Unknown(
            f"no run of {MEASURES} on {MAIN} has figures of {base} for {architecture}. If that is {MAIN}'s newest commit, "
            f"start one with `gh workflow run {MEASURES} --ref {MAIN}`, else merge {MAIN} in first; "
            "then run these checks again")
    newest = max(kept, key=lambda artifact: artifact["id"])
    archive = github(f"repos/{repository}/actions/artifacts/{newest['id']}/zip")
    with zipfile.ZipFile(io.BytesIO(archive)) as files:
        return {"commit": base, "figures": json.loads(files.read(FIGURES))}


def main():
    INTO.unlink(missing_ok=True)
    try:
        found = mains_speed(
            os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_SHA"], platform.machine())
        print(f"Main's figures are those of {found['commit']}.")
    except Unknown as reason:
        found = {"unknown": str(reason)}
        print(f"Main's figures are not known: {reason}.")
    INTO.parent.mkdir(exist_ok=True)
    INTO.write_text(json.dumps(found), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
