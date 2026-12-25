import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

GOAL_LABEL_PREFIX = "goal: "
REVIEW_LABELS = {"review: passed": "pass", "review: needed": "pending"}
HARNESS_LABELS = {"harness: passed": "pass", "harness: needed": "pending"}
CLAIMED_LABEL = "claimed"
TRUSTED_AUTHOR_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
COMMITS_READ_PER_PULL_REQUEST = 10
TIMELINE_EVENTS_READ_PER_PULL_REQUEST = 60
CLAIM_MARKER = re.compile(r"<!-- debar-claim: (.+) -->$")
RECENTLY_CLOSED_DAYS = 14
MAIN_COMMITS_TRIED = 60
SAYS_NOTHING_OF_THE_COMMIT = {None, "cancelled", "skipped", "stale"}
SPEED_RECORDS = "acceptance/best-scan-speed.json"
SPEED_CALIBRATIONS = "acceptance/src/scan_speed.rs"
NANOSECONDS_PER_SECOND = 1e9
FAILED_ROLLUP = {"FAILURE", "ERROR", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE"}
PASSED_ROLLUP = {"SUCCESS", "SKIPPED", "NEUTRAL"}

PULL_REQUESTS_QUERY = """
query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: OPEN, first: 50, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number title url isDraft headRefName mergeable
        labels(first: 30) { nodes { name } }
        closingIssuesReferences(first: 20) { nodes { number repository { nameWithOwner } } }
        commits(last: 10) { nodes { commit {
          committedDate
          parents { totalCount }
          statusCheckRollup { contexts(first: 100) { nodes {
            __typename
            ... on CheckRun { name status conclusion }
            ... on StatusContext { context state }
          } } }
        } } }
        timelineItems(last: 60, itemTypes: [LABELED_EVENT, HEAD_REF_FORCE_PUSHED_EVENT]) { nodes {
          __typename
          ... on LabeledEvent { createdAt label { name } }
          ... on HeadRefForcePushedEvent { createdAt }
        } }
      }
    }
  }
}
"""

SPEED_CALIBRATION_ROW = re.compile(
    r'kind:\s*"(?P<kind>[^"]+)",\s*'
    r"x86_64:\s*RunnerRates\s*\{\s*reference_mebibytes_per_second:\s*(?P<x86_reference>[\d.]+),\s*"
    r"instructions_per_nanosecond:\s*(?P<x86_rate>[\d.]+),\s*\},\s*"
    r"aarch64:\s*RunnerRates\s*\{\s*reference_mebibytes_per_second:\s*(?P<arm_reference>[\d.]+),\s*"
    r"instructions_per_nanosecond:\s*(?P<arm_rate>[\d.]+),\s*\}"
)
SPEED_TARGET = re.compile(r"TIMES_THE_REFERENCE_REQUIRED:\s*f64\s*=\s*([\d.]+);")


class GitHubFailure(Exception):
    pass


def github(*arguments):
    done = subprocess.run(["gh", *arguments], capture_output=True, text=True)
    if done.returncode != 0:
        raise GitHubFailure(f"gh {' '.join(arguments[:3])} failed: {done.stderr.strip()}")
    return json.loads(done.stdout)


def github_pages(path):
    return [item for page in github("api", "--method", "GET", "--paginate", "--slurp", path) for item in page]


def goal_label(goal_name):
    return GOAL_LABEL_PREFIX + goal_name


def goal_names_by_label(definitions):
    return {goal_label(goal["name"]): goal["name"] for goal in definitions["goals"]}


def parse_speed_calibrations(source):
    calibrations = {
        row["kind"]: {
            "x86_64": (float(row["x86_reference"]), float(row["x86_rate"])),
            "aarch64": (float(row["arm_reference"]), float(row["arm_rate"])),
        }
        for row in (match.groupdict() for match in SPEED_CALIBRATION_ROW.finditer(source))
    }
    if not calibrations:
        raise ValueError(f"no scan speed calibrations found in {SPEED_CALIBRATIONS}")
    return calibrations


def parse_speed_target(source):
    found = SPEED_TARGET.search(source)
    if not found:
        raise ValueError(f"no TIMES_THE_REFERENCE_REQUIRED found in {SPEED_CALIBRATIONS}")
    return float(found.group(1))


def times_the_reference(instructions_per_mebibyte, reference_mebibytes_per_second, instructions_per_nanosecond):
    debar_mebibytes_per_second = NANOSECONDS_PER_SECOND * instructions_per_nanosecond / instructions_per_mebibyte
    return debar_mebibytes_per_second / reference_mebibytes_per_second


def measure_scan_speed(root):
    records = json.loads((root / SPEED_RECORDS).read_text())
    source = (root / SPEED_CALIBRATIONS).read_text()
    calibrations = parse_speed_calibrations(source)
    target = parse_speed_target(source)
    cells = {}
    for architecture, kinds in records.items():
        for kind, instructions_per_mebibyte in kinds.items():
            if kind not in calibrations or architecture not in calibrations[kind]:
                raise ValueError(f"{SPEED_RECORDS} has {kind} on {architecture} but {SPEED_CALIBRATIONS} does not")
            reference_rate, instruction_rate = calibrations[kind][architecture]
            cells.setdefault(kind, {})[architecture] = times_the_reference(
                instructions_per_mebibyte, reference_rate, instruction_rate
            )
    unrecorded = sorted(set(calibrations) - set(cells))
    if unrecorded:
        raise ValueError(f"{SPEED_CALIBRATIONS} calibrates {unrecorded}, which {SPEED_RECORDS} does not record")
    weakest_value, weakest_kind, weakest_architecture = min(
        (value, kind, architecture) for kind, row in cells.items() for architecture, value in row.items()
    )
    return {
        "kind": "scan-speed",
        "target": target,
        "met": weakest_value >= target,
        "shortfallPercent": max(0.0, (target - weakest_value) / target * 100),
        "weakest": {"kind": weakest_kind, "architecture": weakest_architecture, "value": weakest_value},
        "cells": [{"kind": kind, **row} for kind, row in sorted(cells.items())],
    }


def requirement_headings(specification_text):
    return {line[3:].split("<!--")[0].strip() for line in specification_text.splitlines() if line.startswith("## ")}


def check_run_conclusions(repository, sha):
    runs = github("api", f"repos/{repository}/commits/{sha}/check-runs?per_page=100&filter=latest")["check_runs"]
    conclusions = {}
    for run in sorted(runs, key=lambda run: run["id"]):
        conclusion = run["conclusion"] if run["status"] == "completed" else None
        if run["name"] not in conclusions or conclusion not in SAYS_NOTHING_OF_THE_COMMIT:
            conclusions[run["name"]] = conclusion
    return conclusions


def required_checks(repository):
    rules = github("api", f"repos/{repository}/rules/branches/main")
    return sorted({
        check["context"]
        for rule in rules
        if rule["type"] == "required_status_checks"
        for check in rule["parameters"]["required_status_checks"]
    })


def latest_main_checks(repository, required):
    commits = github("api", f"repos/{repository}/commits?sha=main&per_page={MAIN_COMMITS_TRIED}")
    for behind, commit in enumerate(commits):
        conclusions = check_run_conclusions(repository, commit["sha"])
        settled = {name: conclusions.get(name) for name in required}
        if SAYS_NOTHING_OF_THE_COMMIT.isdisjoint(settled.values()):
            return {
                "sha": commit["sha"],
                "committedAt": commit["commit"]["committer"]["date"],
                "commitsBehindMain": behind,
                "mainHead": commits[0]["sha"],
            }, settled
    return None, {}


def measure_budget_tests(root, repository, required, definition):
    specification = (root / definition["specification"]).read_text()
    headings = requirement_headings(specification)
    missing = [name for name in definition["requirements"] if name not in headings]
    settled_commit, conclusions = latest_main_checks(repository, required)
    passing = bool(conclusions) and all(conclusion == "success" for conclusion in conclusions.values())
    return {
        "kind": "budget-tests",
        "met": passing and not missing,
        "requirements": definition["requirements"],
        "missingRequirements": missing,
        "commit": settled_commit,
        "checks": conclusions,
    }


def rollup_verdicts(contexts):
    verdicts = {}
    for context in contexts:
        if context["__typename"] == "CheckRun":
            verdicts[context["name"]] = (context["conclusion"] or "PENDING") if context["status"] == "COMPLETED" else "PENDING"
        else:
            verdicts[context["context"]] = context["state"]
    return verdicts


def ci_gate(contexts, required):
    verdicts = rollup_verdicts(contexts)
    if not verdicts:
        return "none"
    considered = [verdicts.get(name, "PENDING") for name in required] if required else list(verdicts.values())
    if any(verdict in FAILED_ROLLUP for verdict in considered):
        return "fail"
    if any(verdict not in PASSED_ROLLUP for verdict in considered):
        return "pending"
    return "pass"


def label_applied_at(timeline, label_name):
    times = [
        event["createdAt"]
        for event in timeline
        if event["__typename"] == "LabeledEvent" and event["label"]["name"] == label_name
    ]
    return max(times, default=None)


def last_force_push_at(timeline):
    return max((event["createdAt"] for event in timeline if event["__typename"] == "HeadRefForcePushedEvent"), default=None)


def passed_gate(applied_at, commits, force_pushed_at):
    if applied_at is None or not commits:
        return "stale"
    head_committed_at = commits[-1]["committedDate"]
    last_push_at = max(head_committed_at, force_pushed_at or "")
    if applied_at >= last_push_at:
        return "pass"
    later = [commit for commit in commits if commit["committedDate"] > applied_at]
    only_merges_since = (
        later
        and not (force_pushed_at and force_pushed_at > applied_at)
        and all(commit["parents"]["totalCount"] > 1 for commit in later)
    )
    return "pass-merges" if only_merges_since else "stale"


def label_gate(label_names, gate_labels, timeline, commits):
    for label, gate in gate_labels.items():
        if label in label_names:
            if gate != "pass":
                return gate
            return passed_gate(label_applied_at(timeline, label), commits, last_force_push_at(timeline))
    return "none"


def open_pull_requests(repository, required):
    owner, name = repository.split("/")
    pull_requests, after = [], None
    while True:
        arguments = ["api", "graphql", "-f", f"query={PULL_REQUESTS_QUERY}", "-f", f"owner={owner}", "-f", f"name={name}"]
        if after:
            arguments += ["-f", f"after={after}"]
        page = github(*arguments)
        if page.get("errors"):
            raise GitHubFailure(f"pull request query failed: {page['errors']}")
        connection = page["data"]["repository"]["pullRequests"]
        for node in connection["nodes"]:
            labels = {label["name"] for label in node["labels"]["nodes"]}
            commits = [entry["commit"] for entry in node["commits"]["nodes"]]
            timeline = node["timelineItems"]["nodes"]
            rollup = commits[-1]["statusCheckRollup"] if commits else None
            pull_requests.append({
                "number": node["number"],
                "title": node["title"],
                "url": node["url"],
                "draft": node["isDraft"],
                "branch": node["headRefName"],
                "conflicts": node["mergeable"] == "CONFLICTING",
                "labels": sorted(labels),
                "closes": [
                    reference["number"]
                    for reference in node["closingIssuesReferences"]["nodes"]
                    if reference["repository"]["nameWithOwner"] == repository
                ],
                "gates": {
                    "ci": ci_gate(rollup["contexts"]["nodes"] if rollup else [], required),
                    "review": label_gate(labels, REVIEW_LABELS, timeline, commits),
                    "harness": label_gate(labels, HARNESS_LABELS, timeline, commits),
                },
            })
        if not connection["pageInfo"]["hasNextPage"]:
            return pull_requests
        after = connection["pageInfo"]["endCursor"]


def claimed_branch(comment_body):
    first_line = (comment_body or "").split("\n", 1)[0]
    found = CLAIM_MARKER.match(first_line)
    return found.group(1) if found else None


def claim_state(comment_bodies, live_branches):
    named = [branch for branch in map(claimed_branch, comment_bodies) if branch]
    if not named:
        return {"branch": None, "stale": True}
    return {"branch": named[-1], "stale": named[-1] not in live_branches}


def read_claims(repository, claimed_numbers):
    if not claimed_numbers:
        return {}
    live_branches = {branch["name"] for branch in github_pages(f"repos/{repository}/branches?per_page=100")}
    return {
        number: claim_state(
            [
                comment["body"]
                for comment in github_pages(f"repos/{repository}/issues/{number}/comments?per_page=100")
                if comment["author_association"] in TRUSTED_AUTHOR_ASSOCIATIONS
            ],
            live_branches,
        )
        for number in claimed_numbers
    }


def pull_request_shape(pull_request):
    return {key: pull_request[key] for key in ("number", "title", "url", "draft", "conflicts", "gates")}


def pull_request_progress(pull_request):
    return "In Progress" if pull_request["draft"] else "In Review"


def issue_row(issue, closing_pull_requests, claim=None):
    closed = issue["state"] == "closed"
    serving = None if closed else min(closing_pull_requests, key=lambda pr: pr["draft"], default=None)
    if closed:
        progress = "Done"
    elif serving:
        progress = pull_request_progress(serving)
    elif claim and not claim["stale"]:
        progress = "In Progress"
    else:
        progress = "Open"
    return {
        "number": issue["number"],
        "title": issue["title"],
        "url": issue["html_url"],
        "state": issue["state"],
        "closedAt": issue["closed_at"],
        "progress": progress,
        "claim": claim if claim and not closed and not serving else None,
        "pr": pull_request_shape(serving) if serving else None,
    }


def goal_state(goal, open_progresses, measurement):
    unmet = bool(measurement) and not measurement["met"]
    if not open_progresses and not goal["gaps"] and not unmet:
        return "done"
    if "In Progress" in open_progresses:
        return "active"
    if "In Review" in open_progresses:
        return "waiting"
    return "not-started"


def read_issues(repository, cutoff):
    open_issues = github_pages(f"repos/{repository}/issues?state=open&per_page=100")
    closed_issues = github_pages(f"repos/{repository}/issues?state=closed&since={cutoff}&per_page=100")
    issues = [issue for issue in open_issues + closed_issues if "pull_request" not in issue]
    return [issue for issue in issues if issue["state"] == "open" or (issue["closed_at"] or "") >= cutoff]


def goal_of(labels, known_labels):
    named = [known_labels[label] for label in labels if label in known_labels]
    return named[0] if len(named) == 1 else None


def measurement_for(goal, root, repository, required):
    definition = goal.get("measure")
    if not definition:
        return None
    if definition["kind"] == "scan-speed":
        return measure_scan_speed(root)
    if definition["kind"] == "budget-tests":
        return measure_budget_tests(root, repository, required, definition)
    raise ValueError(f"goal {goal['id']} has an unknown measure {definition['kind']}")


def read_definitions(root):
    definitions = json.loads((root / "goals" / "release-goals.json").read_text())
    for goal in definitions["goals"]:
        if "have" in goal or "gaps" in goal:
            continue
        parts = [json.loads(path.read_text()) for path in sorted((root / "goals" / goal["id"]).glob("*.json"))]
        if not parts:
            raise ValueError(f"goal {goal['id']} lists nothing and has no files in goals/{goal['id']}")
        goal["have"] = [line for part in parts for line in part["have"]]
        goal["gaps"] = [line for part in parts for line in part["gaps"]]
    return definitions


def build_snapshot(root, repository, now):
    definitions = read_definitions(root)
    known_labels = goal_names_by_label(definitions)
    cutoff = (now - datetime.timedelta(days=RECENTLY_CLOSED_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    required = required_checks(repository)
    pull_requests = open_pull_requests(repository, required)
    closing = {}
    for pull_request in pull_requests:
        for number in pull_request["closes"]:
            closing.setdefault(number, []).append(pull_request)

    issues = read_issues(repository, cutoff)
    claimed_numbers = [
        issue["number"]
        for issue in issues
        if issue["state"] == "open"
        and issue["number"] not in closing
        and CLAIMED_LABEL in [label["name"] for label in issue["labels"]]
    ]
    claims = read_claims(repository, claimed_numbers)
    problems = [
        f"#{number} is labelled {CLAIMED_LABEL} but "
        + (f"its branch {claim['branch']} no longer exists" if claim["branch"] else "no comment names its branch")
        + ", so it reads as unclaimed"
        for number, claim in claims.items()
        if claim["stale"]
    ]
    rows_by_goal, no_goal = {}, []
    for issue in issues:
        labels = [label["name"] for label in issue["labels"]]
        goal_labels = [label for label in labels if label.startswith(GOAL_LABEL_PREFIX)]
        unknown = [label for label in goal_labels if label not in known_labels]
        if unknown:
            problems.append(f"#{issue['number']} has goal labels that name no goal: {unknown}")
        if len([label for label in goal_labels if label in known_labels]) > 1:
            problems.append(f"#{issue['number']} has more than one goal label")
        row = issue_row(issue, closing.get(issue["number"], []), claims.get(issue["number"]))
        goal_name = goal_of(labels, known_labels)
        if goal_name:
            rows_by_goal.setdefault(goal_name, []).append(row)
        elif row["state"] == "open":
            no_goal.append(row)

    issue_numbers_with_goal = {row["number"] for rows in rows_by_goal.values() for row in rows}
    pull_requests_by_goal, pull_requests_without_goal = {}, []
    for pull_request in pull_requests:
        own = goal_of(pull_request["labels"], known_labels)
        if own:
            pull_requests_by_goal.setdefault(own, []).append(pull_request)
        elif not any(number in issue_numbers_with_goal for number in pull_request["closes"]):
            pull_requests_without_goal.append(pull_request)

    goals = []
    for goal in definitions["goals"]:
        rows = sorted(rows_by_goal.get(goal["name"], []), key=lambda row: (row["state"] != "open", row["number"]))
        open_rows = [row for row in rows if row["state"] == "open"]
        shown = {row["pr"]["number"] for row in rows if row["pr"]}
        own_pull_requests = [pr for pr in pull_requests_by_goal.get(goal["name"], []) if pr["number"] not in shown]
        progresses = [row["progress"] for row in open_rows] + [pull_request_progress(pr) for pr in own_pull_requests]
        measurement = measurement_for(goal, root, repository, required)
        goals.append({
            **{key: goal[key] for key in ("id", "name", "area", "release", "doneWhen", "have", "gaps")},
            "label": goal_label(goal["name"]),
            "state": goal_state(goal, progresses, measurement),
            "counts": {
                "open": len(progresses),
                "closed14d": len(rows) - len(open_rows),
                "active": progresses.count("In Progress"),
                "waiting": progresses.count("In Review"),
            },
            "measurement": measurement,
            "issues": rows,
            "pullRequests": [pull_request_shape(pr) for pr in own_pull_requests],
        })

    return {
        "generatedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": repository,
        "requiredChecks": required,
        "done": definitions["done"],
        "goals": goals,
        "issuesWithoutGoal": sorted(no_goal, key=lambda row: row["number"]),
        "pullRequestsWithoutGoal": [pull_request_shape(pr) for pr in pull_requests_without_goal],
        "problems": problems,
    }


def main():
    parser = argparse.ArgumentParser(description="Compute the release goals snapshot from this checkout and GitHub.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()
    if not arguments.repository:
        sys.exit("name the repository with --repository or GITHUB_REPOSITORY")
    now = datetime.datetime.now(datetime.timezone.utc)
    snapshot = build_snapshot(arguments.root, arguments.repository, now)
    arguments.out.mkdir(parents=True, exist_ok=True)
    (arguments.out / "snapshot.json").write_text(json.dumps(snapshot, indent=1) + "\n")
    for goal in snapshot["goals"]:
        measured = goal["measurement"]
        note = "" if not measured else ("  measured: met" if measured["met"] else "  measured: NOT MET")
        print(f"{goal['state']:<12} {goal['id']:<20} {goal['counts']}{note}")
    print("issues without a goal:", len(snapshot["issuesWithoutGoal"]))
    print("pull requests without a goal:", [pr["number"] for pr in snapshot["pullRequestsWithoutGoal"]])
    for problem in snapshot["problems"]:
        print("problem:", problem)


if __name__ == "__main__":
    main()
