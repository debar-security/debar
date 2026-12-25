# Debar: agent tooling

The catalogue of this repository's skills, agents and board tasks. The shared contract every agent reads is [`AGENTS.md`](../AGENTS.md); this file only lists what exists and where.

`/skills` lists everything, this repository's skills mixed with plugins and built-ins. **Ours are the ones whose description begins with `Debar:`**; they are the only ones that know this repository's constitution, checks and board.

## Skills: type `/<name>`

| Skill | What it does |
| --- | --- |
| `/work <anything>` | Front door: classifies the task (understand, fix, build, decide) and routes it to its lane |
| `/explore <area>` | Read-only investigation of the code, roadmap, product, specifications and study notes; routes any change to a lane |
| `/fix <what is broken>` | A defect: claim, failing test, named root cause, fix at the cause, targeted checks, hand in |
| `/build <what>` | Net-new behaviour inside an agreed design: claim, requirement through `/lazyspec`, failing test, code, targeted checks and comparison, hand in |
| `/claim <the work \| issue>` | Find or create the issue (problem, evidence, done when; never the solution) and claim it before changing anything; stops when someone else holds it |
| `/pr [draft \| ready \| merge \| <n>]` | Hand in the branch's claimed work as a pull request that closes its issues and moves them to In Review when ready; `main` takes no direct pushes |
| `/autofix [--unattended] [<issue>]` | Take the next Open issue on the board (or a named one) and deliver it through its lane as a pull request, or hand it back on the issue with questions, labelled `agent-blocked`; never merges |
| `/autofix-schedule [nightly \| every <n> hours \| HH:MM \| remove] [<n> issues]` | Set up, change or remove this machine's schedule of unattended `/autofix` runs, through T3 Code or launchd/cron |
| `/worktree <name>` | A new worktree beside the main checkout, on its own branch from the latest `main`, sharing the machine's databases and caches; `./finish-work` removes it once its work lands |
| `/work-status` | Snapshot of your in-flight worktrees, branches, held issues, pull requests and conversations, and of finished work still on disk |
| `/lazyspec`, `/lazyspec-validate` | Change a requirement with its married test; check every requirement is still married (plugin skills, named in `AGENTS.md`) |

## Agents

| Agent | Role |
| --- | --- |
| `signature-expert` | Answers how a reference scanner behaves from `study/`, and writes down what it learns there with its evidence. Writes no product code |

## Board tasks: `./in-toolchain cargo xtask <task>`

They need `GH_TOKEN` exported (`export GH_TOKEN="$(gh auth token)"`, with the `project` scope), and `gh` in the toolchain image.

| Task | Used by |
| --- | --- |
| `claim <issue>... [--branch <b>]` | `claim`, `pr` |
| `classify-work <issue> [--theme …] [--kind …] [--area …] [--impact …] [--goal …] [--why …]`, `--options`, `--add-area` | `claim`, `pr` |
| `record-pull-request-size`, `ready-for-review` | `pr` |
| `claim-next [<issue> [--include-blocked]]`, `claim-next --peek` | `autofix`, `run-unattended` |
| `check-claim <issue>...`, `issue-brief <issue>`, `hand-back <issue> (--body-file <f> \| --release-only)` | `autofix` |

`.claude/skills/autofix/run-unattended` is the host-side runner a launchd or cron schedule starts. `./finish-work`, at the repository's root, is the host-side cleanup the `pr`, `worktree`, `work-status` and `autofix` skills end with (AGENTS.md, Commands).

## The board

The "Debar" project, https://github.com/orgs/debar-security/projects/1, linked to this repository and to the comparison harness's.

- **Status**: Open (not yet claimed), In Progress (held by the branch in **Branch** or an open pull request), In Review (pull request ready), Done (merged or closed). The board's workflows set Open when an item is added and Done when it closes or its pull request merges.
- **Classification**: Theme, Kind, Area, Impact and Why it matters, chosen by [`skills/claim/work-classification.md`](./skills/claim/work-classification.md); **Lines changed** and **Files changed** for pull requests.
- **Goal**: not a board field. A label `goal: <name>` on the issue (or on a pull request that closes none), one per release goal in `goals/release-goals.json`, plus "Tooling and process" and "After the first release"; `classify-work --goal "<name>"` sets it, refusing a name not in that file. What is in place and missing for a detection goal is one file for each format in `goals/<goal id>/`, `have` and `gaps`: a change that opens a format adds or edits that file.
- **Claimed**: the label `claimed` and a comment whose first line is `<!-- debar-claim: <branch> -->` mark an issue a branch holds, so the goals dashboard can show active work without reading the board. `claim` and `claim-next` set them; `hand-back` and an undone claim remove only the marker of the branch they release, and the label only when no other claim remains, and only once the board shows the issue unclaimed. Only markers written by the repository's owner, members and collaborators count. A claim whose branch no longer exists reads as stale on the dashboard until the label is removed or the issue is claimed again.
- **Issue types**: Task, Bug, Feature. **Labels** the workflow reads: `agent-blocked` (an agent handed it back), `needs-decision` (a person must decide first); scheduled runs pass both over.
- **Adding issues**: a user-owned project cannot be set to add a repository's issues by itself from the API, so create issues with `--project Debar` (the `claim` skill does); a claim or classification adds any issue that is missing. The `assign-issue-creator` workflow assigns every new issue to whoever opened it.
- Harness issues live in the harness repository and on the same board, under the same rules. Its checkout has no `xtask`: claim a harness issue by checking on the board that no live branch or open pull request holds it, then setting its Branch and Status (In Progress) there and assigning yourself.

## The goals dashboard

`https://debar-security.github.io/debar/goals/` shows each first-release goal with its issues, its pull requests and their gates, read from GitHub with the workflow's own token and nothing else. `.github/workflows/goals-dashboard.yml` runs `goals/compute_snapshot.py` on every issue event, every finished `Checks` run (not a cancelled one, nor a draft's, which runs nothing), every push to `main` and every 30 minutes, and replaces only the `goals/` folder of the `gh-pages` branch, then requests a Pages build (`.github/scripts/request-pages-build.sh`, with `pages: write`), because a push made with `GITHUB_TOKEN` does not trigger one. The goals and their done-whens are `goals/release-goals.json`; what is in place and missing for a goal stands there too, or for a detection goal in its folder `goals/<goal id>/`; a goal is done only when it has no open issue, no gap and, where it is measured, its target is met.

- **Measured goals** take their state from the repository's own records, not from issues: the scan speed goal from `acceptance/best-scan-speed.json` and the calibration in `acceptance/src/scan_speed.rs` (every corpus kind, on both architectures, at least the required times the reference's speed); the start and memory goal from the requirements it names in `specs/start-and-memory.lazyspec.md` and the latest main commit whose required checks have all finished.
- **Claimed work with no pull request yet** shows as In Progress when the issue carries the `claimed` label and the branch its claim comment names still exists.
- **Gates on a pull request**: CI (the required checks of the `main` ruleset), review (label `review: needed` while an independent review is pending, `review: passed` once it passes) and harness (label `harness: needed` for a change a signature can observe, `harness: passed` once the comparison harness has judged it). The supervisor sets the review and harness labels. A `passed` label counts as passed only when it was applied after the pull request's last push (its head commit's date or its last force-push, whichever is later); otherwise the chip reads "passed before the latest push", or "passed; only merge commits since" when every later commit is a merge.
- **Mirrored harness issues** get their goal label when the mirror creates them (`comparison-issues.yml`): the speed goal for a speed difference, otherwise the detections goal.
