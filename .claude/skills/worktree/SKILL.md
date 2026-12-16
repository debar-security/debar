---
name: worktree
description: "Debar: create a new git worktree for claimed work, on its own branch from the latest main, with one command. TRIGGER when work needs its own checkout or branch, when the user asks for a worktree, or when you are about to run `git worktree add`."
argument-hint: '<name> [--branch <branch>]'
---

# Worktree

From any checkout of Debar:

```bash
main_checkout="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")"
git -C "$main_checkout" fetch --quiet origin
git -C "$main_checkout" worktree add -b <branch> "$main_checkout-worktrees/<name>" origin/main
```

The branch defaults to `chore/<name>`; name it `<type>/<issue>-<what>` for claimed work (`fix/41-archive-depth`). Worktrees sit beside the main checkout, in `<main checkout>-worktrees/`, never inside another checkout.

What the worktree shares with every other one on the machine, so nothing is fetched or built twice:

- **The pinned databases.** The acceptance tests read the one copy in the repository's git directory (`"$(git rev-parse --path-format=absolute --git-common-dir)/pinned-databases"`), which `./in-toolchain` mounts. Fill it once per machine with `crates/clamav-signatures/fetch-pinned-databases` (it returns at once when the copy is already whole). Only a task that must change or replace the databases takes its own copy: `export DEBAR_PINNED_DATABASES=target/pinned-databases` (relative to the worktree, or absolute), then run the same script, which fills that folder instead.
- **The fuzz corpus.** `cargo xtask fuzz` runs every target on the one corpus in the repository's git directory (`"$(git rev-parse --path-format=absolute --git-common-dir)/fuzz-corpus/<target>"`), which `./in-toolchain` mounts, so inputs found in one worktree seed fuzzing in all of them and outlive the worktree. `export DEBAR_FUZZ_CORPUS=/absolute/folder` names another one. A corpus left in a worktree's `fuzz/corpus/` (a hand-run `cargo fuzz`) is added to the shared one by `./finish-work`; crash inputs in `fuzz/artifacts/` are not, and keep the worktree for a person.
- **Compiled dependencies.** `./in-toolchain` keeps Cargo's registry and an sccache cache of compiled crates in shared Docker volumes; the worktree's own `target/` holds only this work's build output and goes with the worktree.
- **The study folder** exists only in the main checkout; reach it at `"$main_checkout/study"` (AGENTS.md, "The study folder").

**Docker resources made for this work carry its labels**, so the cleanup finds them and nothing else: create them through `./finish-work --docker`, as in `./finish-work --docker volume create <name>` (likewise `run`, `create` and `network create`), which runs that `docker` command with the labels added. `./in-toolchain` labels its own containers. Name a resource for its purpose; the labels, not the name, say whose it is. A resource without them is never removed by the cleanup and stays on the machine until someone removes it by hand.

Then claim the issue from the new worktree (`/claim`); its branch holds it.

**Resuming a branch** that `./finish-work --pushed` removed from this machine, or that was pushed from another one, for review fixes on its open pull request: start the worktree from the branch on origin, under the same name, so it holds every commit already pushed and the pull request follows its pushes:

```bash
main_checkout="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")"
git -C "$main_checkout" fetch --quiet origin <branch>
git -C "$main_checkout" worktree add --track -b <branch> "$main_checkout-worktrees/<name>" origin/<branch>
```

Its issues stay claimed by the branch, which never left GitHub. Once the pull request merges, `./finish-work` finishes it like any other: a resumed branch with no new commits of its own counts as finished when its tip is the head of its own merged or closed pull request.

**When its work has landed** (merged, closed, or already in `main`), remove everything it used with one command, on the host, from the worktree or naming the branch:

```bash
./finish-work [--dry-run] [<branch>]
```

It removes the worktree and its `target/`, the branch here and on GitHub (which releases any issue it still held), and the Docker resources labelled for it. It refuses, with exit 3 and the reason, work that has not landed, a worktree or branch with no commits of its own since it was created, and a worktree holding anything git has not committed, ignored files included, other than build output; it never touches the main checkout, `main` or another branch's resources. `./finish-work --pushed` frees the machine of work whose every commit is on origin, merged or not (the branch and its pull request stay on GitHub), and is also how an abandoned worktree with no commits of its own is removed; `./finish-work --sweep` finishes every finished worktree and branch on the machine and removes folders left by worktrees git has already forgotten. Never delete a worktree by hand.
