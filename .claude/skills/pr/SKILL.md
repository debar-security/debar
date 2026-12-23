---
name: pr
description: "Debar: hand in the branch's claimed work as a pull request, closing its issues and moving them to In Review when ready. TRIGGER on every pull-request action (opening one, changing its title or body, marking it ready, merging it) and on landing claimed work on main, however the request is worded, or on /pr."
argument-hint: '[draft | ready | merge | <pull request number to update>]'
---

# Pull request

A pull request delivers the issues its branch holds, and tells its reviewers what changed, how it was proven, and what they must decide, no more. Every pull-request action runs through this skill, each step in order, however the request is worded. Work from the branch's own worktree; never open, edit or push to a pull request on someone else's branch without their say-so.

Work reaches `main` only through a pull request whose required checks pass: `main` refuses direct pushes, force-pushes and deletion, for everyone, and the ruleset requires review threads resolved.

### The checks a merge needs

By the names GitHub reports. Each that blocks must run and pass on the head commit, but for a loosening the owner accepted (step 5, "Merging"), whether or not the ruleset requires it yet; the ruleset gains each name once the open pull requests report it.

| Check | Reported by | Blocks |
| --- | --- | --- |
| `cargo xtask check (ubuntu-24.04)`, `cargo xtask check (ubuntu-24.04-arm)`, `cargo xtask miri`, `cargo xtask fuzz` | GitHub Actions (app 15368), `checks.yml`; in the ruleset | yes |
| `the same image on amd64 and arm64` (Constitution §16) | GitHub Actions, `checks.yml` | yes |
| `release archive (amd64)`, `release archive (arm64)`, `a release built again is the same (amd64)`, `a release built again is the same (arm64)` | GitHub Actions, `release-archives.yml`; reported only for a pull request that changes one of that workflow's `pull_request` `paths`, and owed only then | yes, when reported |
| `codeql (actions)`, CodeQL over the workflows, which fails when it finds anything | GitHub Actions, `code-scanning.yml` | yes |
| `CodeQL` | GitHub Advanced Security (app 57789); reads `neutral`, "configuration not found", on every pull request, since only `main` has the analysis of the Rust code | no |
| `CodeRabbit`, its finished review of the head commit | CodeRabbit (app 347564) | yes |
| `CodeRabbit / 3f6aa5d43426` (protections not weakened), `CodeRabbit / f96835ed7673` (no secrets or hidden instructions), `CodeRabbit / 44a6c8c21ab3` (dependencies and provenance) | CodeRabbit, `error` mode; a path-limited check reports `skipped`, which passes, when none of its paths changed | yes |
| `CodeRabbit / 560a8f07e24c` (hostile input, unsafe code and borrowed code), `CodeRabbit / f1b60281f50e` (verdicts never fail open) | CodeRabbit, `warning` mode, `neutral` when they find something | no, advisory |

CodeQL for Rust runs on `main` and every night, not on a pull request, and so does fuzzing from the kept corpus (ClusterFuzzLite, every night): neither is owed before a merge. What the night's fuzzing finds becomes an issue by itself; what CodeQL finds in the Rust code is an alert under the repository's Security tab. A false positive of `codeql (actions)` is left out in `code-scanning.yml`, with the owner's approval like any change there: dismissing its alert does not clear the job.

A draft starts none of the GitHub Actions jobs above: each shows as skipped under another name, one that says `not run on a draft` or holds the unfilled `matrix` expression, its own name is not reported, and the merge is blocked until the pull request is marked ready and the jobs have run.

A CodeRabbit check reports under a hash of its `id`: editing its definition keeps the hash, and renaming its file or `id` is renaming a required check (below). CodeRabbit reviews every push on its own except one that only merges `main` in; after such a push, comment `@coderabbitai full review`.

## 1. Check the claim

List the issues this branch holds:

```bash
gh project item-list 1 --owner debar-security --format json --limit 1000 \
  | jq --arg b "$(git branch --show-current)" '[.items[] | select(.branch == $b) | .content.number]'
```

None: the work was never claimed; run the `claim` skill first. Then re-claim every issue the work will close, which also proves no one else holds them and sets their board status from the pull request (In Progress while there is none or it is a draft, In Review once it is ready):

```bash
./in-toolchain cargo xtask claim <issue>...
```

Exit 3: stop and report the holder (`claim` skill, step 4). Never close an issue another branch holds.

### Every issue the merge delivers

The board counts on a merge into `main` closing every issue whose work it carries. GitHub closes an issue only from a `Closes #<n>` line in a pull request merged into the default branch, or in a commit pushed to it, so name every such issue:

- **Issues the work also resolves.** Search open issues and open pull requests for the outcomes this work delivers (`claim` skill, step 1). An open issue it resolves gets its `Closes` line. When another open pull request holds that issue, this one supersedes it: if that pull request is yours, close it with a comment naming this one, then claim the issue; if it is someone else's, ask them first.
- **Stacked pull requests.** A pull request based on another one's branch closes nothing when it merges into that branch. After the parent merges, retarget the child to `main` (`gh pr edit <child> --base main`) and merge it there. When the child's work lands through the parent instead, the parent carries the child's `Closes` lines, and the child is closed with a comment naming the parent.
- **Work already in `main`.** A pull request whose head is already in `main` (`git merge-base --is-ancestor <head> origin/main`) is closed with a comment naming the pull request or commit that delivered it, and any issue it still holds is closed the same way.

Then classify each of those issues for the board, choosing from the options `classify-work --options` lists by the rules in [work-classification.md](../claim/work-classification.md): set **Impact** and one sentence on **why it matters** to the people it serves, and re-check that the Theme, Kind, Area and Goal chosen at the claim still fit what the work became; pass any that changed:

```bash
./in-toolchain cargo xtask classify-work <issue> --impact "<impact>" --why "<one sentence>" \
  [--theme "<theme>"] [--kind "<kind>"] [--area "<area>"] [--goal "<goal>"]
```

## 2. Check the work

The lane's gate has passed (`work` skill). Before the push, the change's own targeted tests pass, and `cargo clippy` and `cargo fmt --check` are clean on what it touched (AGENTS.md, "Handing work to an agent"); CI runs none of its long jobs on a draft. Before the pull request is marked ready, the work is finished and reviewed, `origin/main` is merged in, and `./check-as-ci` ends with `PASSED` on the head commit. Requirements touched are married (`/lazyspec-validate`), and anything learned about a reference scanner is written into `study/`. A change that adds or removes something Debar reports beyond the reference scanner (a detection it misses, or not wholly scanned where it reports nothing found) updates `docs/beyond-the-reference.md` in the same pull request. A red CI check on your own branch is work to do, not a footnote: the agent that pushed fixes it.

## 3. Write the title and body

**Title**: the outcome it delivers, in domain words (`Scan nested archives to the depth the settings allow`), not the implementation.

**Body**: written for the reviewer arriving cold, sized to the change: a one-line fix gets a few lines. In this order, leaving out any part with nothing to say:

1. `Closes #<n>` for every issue from step 1, one per line; `Stacked on #<n>` when the base is another pull request's branch.
2. **What changes**: the behaviour before and after, from the user's or operator's side. A table for facts that compare, such as a measurement before and after.
3. **Entry points**: the entry points of the security model (`PRODUCT.md`, "Security model") the change touches, and the requirements it upholds at each, by their names there.
4. **What needs a decision**: anything a person must approve or answer: a design not yet agreed, a difference a signature can observe kept on purpose (Constitution §2), a budget loosened, a dependency added, a requirement changed. Each self-contained, with the recommendation.
5. **Verified**: the checks run locally and their result (the targeted tests, clippy and format on what changed; the harness count; the measurement with its command), the result line of `./check-as-ci` once the pull request is ready, and what else was not verified, said plainly.

Never in the body: the history of how the work went, a file-by-file list the diff already shows, a "Generated with" line or any other attribution to a tool or AI, credentials, or anything about a reference scanner's inner workings (Constitution §4: that belongs in `study/`).

## 4. Evidence

Debar has no screens. Evidence is text: the command and its output, a measurement table, a harness count. Paste text as text, never as an image.

## 5. Open it

```bash
git push -u origin HEAD
gh pr create --base main --title "<outcome>" --body-file <body.md> [--draft] [--reviewer <handle>]
```

- `--draft` while work continues, so that no push starts CI's long jobs; the issues stay **In Progress**. A stacked pull request stays a draft until its parent has merged and its base is `main`.
- A change a signature can observe gets the label `harness: needed`, so the goals dashboard shows its harness gate pending; the supervisor sets `review: needed` and `review: passed` (after an independent review) and `harness: passed` (after the comparison harness judges it).
- Then record the pull request's size on its board item (lines changed, additions plus deletions, and files changed, lockfiles left out):

  ```bash
  ./in-toolchain cargo xtask record-pull-request-size
  ```

When it is ready to merge but for CI and CodeRabbit (step 2), from the branch:

```bash
./in-toolchain cargo xtask ready-for-review
```

It marks the branch's pull request ready, records its size on the board, and re-claims every issue the branch holds, which moves them to **In Review**; exit 3 means another branch took one of them (`claim` skill, step 4). An issue the branch claims later, while the pull request is ready, goes straight to In Review. `gh pr ready <n> --undo` and a re-claim move them back to In Progress. Merging closes the issues and the board moves them to **Done**.

When CI or a review then asks for more work, turn the pull request back into a draft (`gh pr ready <n> --undo`) until that work is finished too, so that the pushes in between start no long jobs.

**Merging**, when whoever directs the work asks for it: once every required check has passed and no blocking review finding is open, but for a loosening the owner accepted (below), the command step 7 gives, which merges only the head that was checked. A failed automated review check is cleared only by a run that passes, or by the owner's acceptance of a loosening (below): fix the code, or, for a false positive, ask the owner, who corrects the check's definition in a pull request of its own. A loosening the owner decides fails "Protections not weakened" by design and never gains a clause that lets it pass: it merges only on the owner's approval recorded on the pull request naming that failed run and accepting it, and, while the ruleset requires that check, only after the owner has removed it from the ruleset for this merge; the owner restores it straight after, and you confirm it is back; no other pull request merges to `main` until then. The acceptance covers that run and the review findings that report the same loosening, and nothing else. No check gains such a clause: a check that passed because a pull request's text says the owner approved is what a hostile pull request would write, and the check cannot tell who wrote it. Every branch merges only once a fresh, independent review of its head commit (by whoever directs the work, or an agent they brief, never the author) has come back with no blocking finding; it blocks on correctness, false positives, silently skipped content and unbounded work or memory, and sends wording to issues. Every blocking check in "The checks a merge needs" must have run and passed on its head commit, under exactly the name listed there, and one that failed or never ran blocks the merge; the only exception is a loosening the owner accepted (below); a branch that lacks `.coderabbit/pre-merge-checks/`, or `check-as-ci` (whose `codeql (actions)` passes whatever it finds), is updated from `main` first, so that they run. Every CodeRabbit finding, the two advisory checks' included, is answered before the merge, by the severity CodeRabbit gives it. A Critical or Major finding is fixed in the pull request before the merge, unless evidence on its thread shows it wrong, as is every failed blocking check, but for what an accepted loosening covers; a Minor or Trivial one about a protective file, copied code or a reference scanner's internals (Constitution §3, §4), a false positive or content silently skipped counts as Major. Every other Minor or Trivial finding is answered on its thread and listed, with its link, in one follow-up issue for the pull request (labelled `security` when any of them is), linked from each thread, and fixed by priority, not before the merge. A finding shown wrong is answered on its thread with the evidence. A resolved thread is not an answered finding: the author can resolve their own, so only the fix, the linked follow-up issue, evidence on its thread that it is wrong, or the owner's acceptance of a loosening (below) answers it. A workflow run from an outside contributor's fork waits for the owner's approval; a change to `.github/` or `.clusterfuzzlite/` is read before its run is approved. Before merging, read every change the pull request makes to the protective files, which are exactly the `paths` of `.coderabbit/pre-merge-checks/protections-not-weakened.md`: a branch can loosen its own checks. Until CodeRabbit reads its configuration from the default branch (#113), a change to `.coderabbit.yaml`, `.coderabbit/` or a workflow the checks and the scanning run in (`checks.yml`, `continuous-fuzzing.yml`, `code-scanning.yml`) merges only with the owner's explicit approval recorded on the pull request, even when merging is delegated to you; after it, those workflows keep that rule. An unattended run never merges. One exception, the owner's alone: if CodeRabbit stops reporting for good, the pull request that removes its checks merges without them, on the owner's explicit approval recorded on it, once the owner has removed CodeRabbit's names from the ruleset, its fresh review is clean and every other listed check has passed on its head; that pull request puts the replacement's checks in "The checks a merge needs" in place of CodeRabbit's. Never edit a check or the ruleset in the pull request it blocks, except in a loosening the owner accepts as above. The merge closes the issues and the board moves them to Done.

**Renaming a required job or check.** The ruleset names each required check, and a name nothing reports blocks every pull request. In this order: the pull request that renames it also replaces the old name with the new one in "The checks a merge needs", so its own merge is judged by the list as it leaves it; it runs and the new name passes; the owner then replaces the old name with the new one in that repository's ruleset, in one edit, checking the name against the check run the pull request actually reported; the pull request merges; open branches update from `main`. Never remove the old name before the new one has passed. A CodeRabbit check is the exception once CodeRabbit reads its configuration from the default branch (#113): its renaming pull request still reports the old name, so it changes the list to the new name like any other, and is itself judged by every check in the list as `main` has it, the renamed one under its old name; after it merges, the owner replaces the old name with the new one in the ruleset, checked against the first pull request that reports it, and no second pull request is needed.

## 6. Update it

Rewrite the body to describe the pull request as it now stands, not an appended changelog:

```bash
gh pr view <n> --json body --jq .body > body.md
test -s body.md   # an empty fetch must never be written back
gh pr edit <n> --body-file body.md
```

When the branch claims another issue, add its `Closes` line and classify it (step 1). After pushing more commits, record the size again, and re-check each closed issue's Impact, why it matters, Theme, Kind and Area against what the pull request now does.

## 7. Merge it

Only when the person asked for the merge; an unattended run never merges. Before merging:

- the pull request is ready, not a draft, and its base is the default branch (a stacked one is retargeted first, step 1);
- the body as it now stands meets step 3; fix any gap through step 6;
- step 2 holds for the head commit, and CI passed on it;
- the size is recorded.

Then merge only the head you checked:

```bash
gh pr merge <n> --merge --match-head-commit <head SHA>
```

Once it has merged, free the machine of everything the work used, on the host, from the branch's worktree or naming the branch:

```bash
./finish-work <branch>
```

It removes the worktree and its build output, the branch here and on GitHub, and the Docker resources labelled for it, and refuses (exit 3, with the reason) anything not yet in `main` or left uncommitted (`worktree` skill). A pull request closed without merging is finished the same way once nothing on the branch is still wanted.
