# Debar — instructions for every coding agent

The shared contract, whichever agent runs. What Debar is and aims for: [PRODUCT.md](./PRODUCT.md).

**All code follows [CODING-GUIDELINES.md](./CODING-GUIDELINES.md) and the hard requirements in [CONSTITUTION.md](./CONSTITUTION.md).** Claude Code loads both with this file through `CLAUDE.md`; any other agent reads both in full before its first change.

## Where things are

Each kind of thing has one home. Look there, and put new material there.

**What is documented, and where.** Three documents state what Debar is, each stating only what is true now:

1. **`CONSTITUTION.md`, the law.** Hard requirements that bind everything else.
2. **`PRODUCT.md`, the rules of the product.** The principles that shape it, such as native mode and compatibility mode.
3. **`specs/`, what is being built or is built.** Requirements, each married to its test.

There is no decision log: never create one, write to one, or treat one as settled. A decision changes the document it belongs in, and its reasons go in the commit message and the pull request. Nothing is kept because it was come across: every document and every line in it has a purpose, and what has none is deleted.

| What | Where |
| --- | --- |
| What Debar is and promises | `PRODUCT.md` |
| Who may reach Debar, through which entry points, and what must hold at each | `PRODUCT.md`, "Security model" |
| Hard requirements | `CONSTITUTION.md` |
| How to write the code | `CODING-GUIDELINES.md` |
| Layers, what each may use, and the designs that span them | `architecture-overview/ARCHITECTURE.md` |
| The pieces, their order and what exists so far | `architecture-overview/ROADMAP.md` |
| Where requirements live | `lazyspec.md` |
| Work set aside for later | `DEFERRED.md` |
| What Debar does not scan, and why | `docs/not-scanned.md` |
| Work to do, who holds it, and its state | GitHub issues on the "Debar" board, https://github.com/orgs/debar-security/projects/1 |
| What an automated review checks, in priority order | `REVIEWING.md`; CodeRabbit's checks are `.coderabbit/pre-merge-checks/` |
| Which checks block a merge, by the names GitHub reports, and which only advise | `.claude/skills/pr/SKILL.md`, "The checks a merge needs" |
| How to report a vulnerability | `SECURITY.md` |
| How a task runs, step by step | `.claude/skills/<name>/SKILL.md`; the catalogue is `.claude/README.md` |
| Everything about a reference scanner | `study/<format>/`, never committed |

## The study folder

`study/` holds what Debar has learned from each signature format's reference scanner: its source and databases at the pinned version, notes on how it behaves, measurements and comparisons. It is git-ignored here and private (Constitution §4). It is a repository of its own, `debar-security/debar-study`.

- It exists only in the main checkout. From a linked worktree, reach it at `"$(git rev-parse --path-format=absolute --git-common-dir)/../study"`.
- Start at `study/README.md`. It lists the formats and the rules for an entry.
- If the folder is missing, clone it into the main checkout with `git clone https://github.com/debar-security/debar-study.git study`, then run the fetch script its README names. If you cannot, stop and ask. Do not rebuild its notes from memory.

## Read before you touch

| Before you… | Read |
| --- | --- |
| say or assume anything about how a reference scanner behaves | That format's notes in `study/`. If the answer is not there, ask the `signature-expert` agent, which reads the reference and writes the answer down. Never answer from memory (Constitution §5) |
| write code that parses, unpacks or normalises scanned content | Constitution §2, §8 and §9, and that format's notes in `study/` on what a signature observes there |
| add a crate or raise a dependency's version | "Depend with care" in `CODING-GUIDELINES.md` |
| open a file, map memory, open a socket or read the clock | Constitution §9. Ask the platform layer for it |
| write a committed file that mentions a reference scanner | Constitution §4. A committed file may name its signature format as supported and the surface Debar is compatible with (commands, parameters, protocol messages, configuration options, output). How it works inside goes in `study/` |
| start a piece of work | `architecture-overview/ROADMAP.md` for where it sits, and `PRODUCT.md` and `specs/` for what is already settled |
| design a piece, or change what an entry point accepts or who may use it | `PRODUCT.md`, "Security model". The design names the entry points it touches, adds any it opens, and says which requirements it upholds at each, before any code |

## Terminology

Use these words in code, specifications and documents, and no second word for the same thing.

- **Signature format**: one family of signature databases and the rules for reading them.
- **Reference scanner**: the program a signature format was written for, at its pinned version.
- **Database**: a signature file as its publisher ships it.
- **Image**: Debar's compiled form of all loaded databases, mapped into memory instead of parsed at start.
- **Object**: a file being scanned, or anything extracted from one.
- **Fact**: something computed about an object that a signature can test, such as its type, a hash, its size or its normalised text.
- **Observable**: able to change whether some signature matches. Constitution §2 turns on this word.
- **Detection**: one signature matching one object, reported by the signature's name.
- **Verdict**: what a scan reports for the file as a whole.
- **Layer**: a level of the architecture. Never used for nesting inside a scanned file; that is an object's depth.
- **Part**: a signature format or a compatibility interface, plugged into the engine (Constitution §11).
- **Compatibility mode**, **native mode**: the two interfaces described in `PRODUCT.md`.
- **Compile**: turning the databases into the image, on install or update.
- **Load**: mapping the image when the scanner starts or reloads.
- **Scan time**: the moment a scan runs.
- **Validity moment**: the moment a signature's certificates are judged at, by default the scan time.

## How work proceeds

Every task runs through the repository's skills; each `SKILL.md` carries its own steps and stop conditions, and any agent reads it by path (Claude also runs it as `/<name>`). `.claude/skills/work/SKILL.md` routes a task to its lane: `explore` (read-only), `fix` (a defect), `build` (net-new behaviour inside an agreed design), or a person's decision. `autofix` runs a lane unattended on the next Open issue.

- **Work starts by claiming its issue.** No change starts until its GitHub issue is claimed: find it (the work in hand, open issues, open pull requests) or create one, then `./in-toolchain cargo xtask claim <issue>...` (with `GH_TOKEN` exported). One branch holds an issue at a time; exit 3 means someone else holds it: stop, report the holder, never take over their branch. Steps: `.claude/skills/claim/SKILL.md` (Claude: `/claim`).
- **Handing work in follows `.claude/skills/pr/SKILL.md`** (Claude: `/pr`), always as a pull request: `main` takes no direct pushes, and a pull request merges only when its required checks pass. It closes the issues the branch holds.
- A change that drops, defers or adds support for a format updates `docs/not-scanned.md` in the same pull request, as `docs/beyond-the-reference.md` already requires for its cases.
- One piece of work at a time within each of the three tracks in `architecture-overview/ROADMAP.md`, in the order it gives; the tracks run together.
- A piece starts with its design agreed with a person: its principles in `PRODUCT.md`, how it spans the layers in `architecture-overview/ARCHITECTURE.md`, what it builds as requirements in `specs/`.
- Requirements are written through `/lazyspec`, each married to its test. Before finishing any task, run `/lazyspec-validate`.
- Tests come before the code they prove.
- Anything learned about a reference scanner on the way is written into `study/` before the task ends.

## Handing work to an agent

When work is split between agents, each task is sized so its agent can judge its own result, and briefed as a colleague would be, not handed a sliver.

- **A task is one outcome a reviewer can check end to end**: a requirement passes, a measurement moves, a harness count changes, a note answers a question. Never a function or a file.
- **An issue states the problem or outcome, its evidence and how we will know it is met, never the solution**; the solution is decided while building and recorded in the pull request.
- **Each task is an issue on the board**, claimed by the branch of the worktree that does it before it starts, so parallel agents never take the same work.
- **No epics, sub-issue hierarchies or pre-planned backlog.** An issue is created when work is claimed or when a problem is found, never to plan future work.
- **Too small** when the brief dictates how (signatures, file layout, steps), when the agent cannot tell whether its result is right without someone else's piece, or when nothing checkable stands alone. Merge it into a larger task.
- **Too big** when it holds two outcomes that could be checked separately, when it would outgrow one agent's context, or when it reaches into the internals of more than about two crates. Split it into tasks that each meet the first rule.
- **Every brief carries** why (the decision, requirement or aim it serves), where it sits (the roadmap piece, neighbouring work in flight, the interfaces they expose or expect), what is settled and what is the agent's to decide and record, how it will be checked, and where to start reading. Pointing at sections is a starting place, not a fence: the agent may read anything it needs.
- **The agent owns the how.** It pushes back when the brief looks wrong, reports the decisions it took and anything it saw outside its task that looked wrong, and asks the `signature-expert` or whoever directs the work rather than guessing.
- **Parallel tasks** share their interfaces and know what each other is building, each in its own worktree; whoever directs the work reviews every merge against the whole design.
- **An agent pushes and stops.** Whoever directs the work watches CI and hands failures back to the agent that still holds the context. While working, an agent runs the tests of what it changes; before it pushes it runs `cargo clippy` and `cargo fmt --check` on what it touched, and no more. It does not run the full check locally: about ten agents share one Docker lock, and full checks of 20 to 40 minutes each queue for hours. CI runs the full check on every pull request, and a red CI is work for the agent that pushed. A merge still needs CI's required checks green.

## Commits and pull requests

- The message says what changed and why. That is where the journey lives (Constitution §17).
- A commit, pull request, issue or comment never says a tool or an AI wrote, generated or committed it: no `Co-Authored-By` naming one, no "Generated with" line, and no tool as author or committer. The person who directs the work is its author.
- Every commit is signed off (`git commit -s`) under the Developer Certificate of Origin (Constitution §14).
- Study material is never committed to this repository (Constitution §4). Changes to the notes are committed in the study repository.

## Commands

Everything builds and runs inside the toolchain image, on CI and on a developer machine alike; nothing needs Rust installed on the host. `./in-toolchain` runs any command in that image with the repository at `/work` and Cargo's caches in named Docker volumes. It needs Docker (on macOS, a Linux virtual machine such as OrbStack or Docker Desktop).

| To… | Run |
| --- | --- |
| run CI's `check` job locally, for anyone who wants it (agents push without it; Miri and fuzzing are separate jobs, below) | `./in-toolchain cargo xtask check` |
| run one of them | `./in-toolchain cargo xtask <check>`, where `<check>` is `format`, `lints`, `tests`, `dependencies`, `lint-tables`, `layers`, `bounds`, `reference-mentions`, `requirements`, `unsafe-code`, `workflows`, `fuzz-targets` or `semantic-version` |
| fetch the pinned databases the acceptance tests need, once per machine, on the host | `crates/clamav-signatures/fetch-pinned-databases` (needs `curl` 7.79 or later; it downloads them from the release the script names, checks them against `pinned-databases.sha256`, and fills `pinned-databases` in the repository's git directory, the one copy every worktree and the toolchain image read). A task that needs its own copy sets `DEBAR_PINNED_DATABASES` to a folder, absolute or relative to its checkout, for the script and the tests alike |
| create a Docker container, volume or network for a piece of work | give it the labels `./finish-work --labels` prints (`docker volume create $(./finish-work --labels) <name>`); `./in-toolchain` labels its own containers. They name the repository, branch and worktree, and `./finish-work` removes only what carries the finished work's labels |
| remove everything a piece of work used once it has landed: its worktree and build output, its branch here and on GitHub, its labelled Docker resources | `./finish-work [--dry-run] [BRANCH]`, on the host, from the work's worktree or naming its branch. It refuses (exit 3) unless the work is in `main`, or every commit is in a merged or closed pull request, and the worktree has no change left uncommitted; it never touches the main checkout, `main`, or another branch's resources. `./finish-work [--dry-run] --sweep` does the same for every finished worktree and branch on the machine, and removes folders left by worktrees git has already forgotten when they hold only build output and files the repository already has |
| run the platform crate's tests, and the held image's in the interfaces layer, under Miri | `./in-toolchain cargo xtask miri` |
| run every fuzz target | `./in-toolchain cargo xtask fuzz [SECONDS]` (60 seconds each by default) |
| run one share of the checks, as CI does | `./in-toolchain cargo xtask check --without-tests`, `./in-toolchain cargo xtask tests --shard NUMBER/COUNT` (a round-robin share of the tests), `./in-toolchain cargo xtask fuzz 30 --shard NUMBER/COUNT` (a share of the fuzz targets) |
| compile a folder of databases into an image | `./in-toolchain cargo run --release --locked --bin debar-compiler -- --databases DIRECTORY --image FILE --account FILE` |
| scan files and directories in native mode, one result per file as it finishes | `./in-toolchain target/release/debar scan --image FILE [--SCOPE.SETTING=VALUE]... PATH...` |
| write the comparison harness's report for one file (the harness, a sibling repository, runs the reference scanner and compares; nothing here does) | `./in-toolchain target/release/debar comparison-report --image FILE [--objects DIRECTORY] INPUT REPORT` (`--objects` also writes every reported object's content into DIRECTORY, named by its SHA-256) |
| measure hash lookups per second | `./in-toolchain cargo run --release --locked -p debar-matching --example hash_lookup_rate -- IMAGE` |
| measure scanning throughput over files, COUNT files at once | `./in-toolchain target/release/debar measure-scan --image FILE [--threads COUNT] PATH...` |
| see where a scan's instructions go, stage by stage, on every corpus kind | `./in-toolchain cargo run --release --locked -p acceptance --bin scan-profile [IMAGE [DEBAR]]` (the official image and the current binary by default) |
| record a faster scan in the throughput ratchet | lower the kind's figure in `acceptance/best-scan-speed.json` to the one the failing ratchet test prints; never raise one without the owner's approval recorded on the pull request. x86_64 records come from CI's figures, never from emulation |
| bound the per-scan logical state of an image | `./in-toolchain cargo run --release --locked -p debar-matching --example logical_state_bound -- IMAGE` |
| check that a release may be cut (no borrowed piece, and the version right against the previous release) | `./in-toolchain cargo xtask release-check` |
| claim an issue, classify it, take the next Open one, hand one back, record a pull request's size | `export GH_TOKEN="$(gh auth token)"`, then `./in-toolchain cargo xtask claim`, `classify-work`, `claim-next`, `check-claim`, `issue-brief`, `hand-back`, `record-pull-request-size` or `ready-for-review` (`.claude/README.md`; the token needs the `project` scope) |
| format the code | `./in-toolchain cargo fmt --all` |
| open a shell in the image | `./in-toolchain` |

What each check enforces:

- **format**, **lints**, **tests**: `cargo fmt --check`, `cargo clippy` with warnings denied, `cargo nextest run`. The lints include the gates (Constitution §9): `clippy.toml` disallows files, sockets, processes, the environment, the clock, memory maps and randomness, and only the platform crate allows them. The tests include the `acceptance` crate's, which build Debar's release binaries, compile the pinned databases (the shared copy, or the folder `DEBAR_PINNED_DATABASES` names) and fail until those are fetched; `.config/nextest.toml` runs them one at a time.
- **dependencies**: `cargo deny check` against `deny.toml` (run on the root workspace and, with the same file, on the fuzz workspace in `fuzz/`; licences from "Depend with care", crates.io as the only source, advisories, and bans that let only the platform crate depend on crates that reach outside the process, only `libfuzzer-sys` and `ring` depend on the build tool `cc`, and only `cc` on `jobserver`), and every dependency naming one exact `=` version, in the fuzz workspace too. Cargo refuses any version published less than 14 days ago (`.cargo/config.toml`).
- **lint-tables**: every crate inherits `[workspace.lints]`, which forbids `unsafe_code` and the gate lints; only the exemptions in `xtask/src/lint_tables.rs` (the platform crate, and `xtask` and `acceptance` for the gates) keep their own table, equal to the workspace's but for those lints; the fuzz crate (`fuzz/`), its own workspace, copies `[workspace.lints]` exactly but for `disallowed_types` at `deny` instead of `forbid` (the one exemption in that file, for the `mod entry` below). It then reads the fuzz crate as an allowlist: it accepts only what is listed, where it is listed, and refuses everything else.
  - Where it looks (the tracked files and what is on disk, so an untracked file Cargo would pick up counts, bar `fuzz/target`; each file is read once and compared again when the check ends, so one that changes meanwhile is refused by name): `fuzz/src/lib.rs` and every target `fuzz/Cargo.toml` declares (`[lib]` and `[[bin]]`; `examples`, `tests` and `benches` are refused below, declared or not), each of which must be `fuzz/src/lib.rs` or a `.rs` file directly in `fuzz/fuzz_targets/` or `crates/*/fuzz_targets/`; every tracked `.rs` file there too; and the files a crate root includes at its top level, by a plain relative `#[path = "…"]` that climbs only before it descends and stays inside the repository, or by `mod name;` when exactly one of `name.rs` and `name/mod.rs` exists (an included file may not include another or be a crate root). Refused (a file counts only if it is a `.rs` file that is not a dot-file, as Cargo's own discovery has it, so `.DS_Store`, swap and backup files are no concern): an auto-discovered target (`fuzz/src/main.rs`, `src/bin/`, `examples/`, `tests/`, `benches/`), a build script, a Cargo configuration or a `rust-toolchain` file under `fuzz/`, any tracked file in a `fuzz_targets` directory that `fuzz/Cargo.toml` does not declare, a file it cannot parse or read, and a symlink under `fuzz/`, in a `fuzz_targets` directory, on the path of a target the manifest names or on the path of an include (the first three are checked before any fuzz file but the manifest is read).
  - `fuzz/Cargo.toml` against an exact schema, known keys only: `[package]`, which must be present (`name`, `version`, `edition`, `license`, `publish`, and `metadata`, which must be present and equal to `cargo-fuzz = true`), `[dependencies]`, `[workspace]` equal to `members = ["."]`, `[lints]` (the exact copy above), `[lib]` (its path `src/lib.rs`) and `[[bin]]` (`name`, a non-empty string, `path`, `test`, `doc`, `bench`; the path is a file directly in a `fuzz_targets` directory, never `src/lib.rs`; each `[[bin]]` sets `test`, `doc` and `bench` to `false` explicitly). Each dependency is a crates.io `=MAJOR.MINOR.PATCH` version (alone, or with `default-features` and `features`) or a bare `path` (no `features` or `default-features`) to the directory of the root workspace member of that name; a rename, git, registry or optional dependency is refused, as are `cargo-features`, `[profile]`, `[patch]`, `[replace]`, `[target.*]`, `build` and `required-features`.
  - Attributes, each by exact name and position, every other one refused in any position, inner or outer: `#![forbid(unsafe_code)]` and `#![no_main]` at the head of a file; `#[expect(clippy::unwrap_used | clippy::expect_used | clippy::panic)]` on a top-level `fn` that `fuzzed` calls or names, as `helper` or `crate::helper` or `self::helper`, directly or through another such helper (never on `fuzzed`); a target file binds no name a top-level `fn` has (a `let`, parameter, pattern, closure parameter, nested `fn`, `const`, `static`, `struct` or `use`), so a use of the name can only mean that function; `#[allow(clippy::disallowed_types)]` on the entry module; `#[cfg(test)]` on an inline `mod`; `#[path = "…"]` on an out-of-line `mod` of a crate root; `#[test]` on a `fn` inside that test module; `#[derive]` of the standard derives on a struct or enum; `#[must_use]` on a `fn`; `#[global_allocator]` on a `static`.
  - Macros, by bare name and only as an expression or statement, their arguments read as expressions and checked in turn: `assert*`, `debug_assert*`, `panic`, `unreachable`, `format`, `vec`, `write`, `writeln`, `print`, `println`, `eprint`, `eprintln`, `matches`. Refused: every other macro, `macro_rules!`, and any macro in an item, impl, trait, extern, pattern or type position.
  - Items: `const`, `enum`, `fn`, `impl`, `mod`, `static`, `struct`, `trait`, `type`, `use`. Refused: `extern crate`, extern blocks, unions, trait aliases, syntax it cannot read, raw identifiers, and a `use` that renames, globs or binds a macro's name, `libfuzzer_sys`, `fuzz_target`, `fuzzed` or `entry`.
  - Outside the entry module, any path that starts with `libfuzzer_sys` (in an expression, type, pattern or `use`) is refused, since its hidden public functions read the environment and install hooks.
  - A directory the check cannot list or inspect is a finding (one that does not exist is not), and a path it cannot inspect counts as a symlink.
  - Every target file (a `.rs` file that is not a dot-file in a `fuzz_targets` directory) must contain the entry module, or it is not a fuzz target. The entry module is exactly `#[allow(clippy::disallowed_types)] mod entry { libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data)); }`: the macro by that full path, one closure parameter of type exactly `&[u8]`, and nothing else in it or on it.
  - One `clippy.toml`, at the root; a tracked one anywhere else is refused. Test files may allow the panicking lints their helpers need.
- **layers**: the fuzz crate (`debar-fuzz`) has its own entry in the layer table, which lists exactly the crates `fuzz/Cargo.toml` may depend on (the product crates its targets exercise, and `cap`, `flate2`, `image`, `libfuzzer-sys`, `lzma-rust2` and `md-5` from crates.io); `acceptance`, `xtask` and anything else are refused, and each form is fixed (a product crate is a path dependency on the root workspace member of that name, a crates.io crate an exact version, never the other, and each dependency passes the manifest schema's whole form: the member's directory, no `features`, `default-features`, rename, git, registry or optional key, so `layers` stands alone without `lint-tables`), so fuzz code reaches the gated calls only through the listed crates. Every other crate is placed in the layer table in `xtask/src/layers.rs` (a layer, a tool beside the layers, a signature-format part, or outside the product), depends only on what that table allows (Constitution §10), and `deny.toml` bans each crate other crates may use with exactly the dependents the table allows.
- **bounds**: every constant or static in code of `crates/formats/src` and `crates/scan/src` built outside tests (a `cfg` that requires `test`, on a file, an item, an associated item, a statement or an out-of-line module, leaves it out) whose name starts `MOST_`, `LARGEST_`, `LONGEST_`, `DEEPEST_`, `FARTHEST_`, `MAX_` or `MAXIMUM_`, or ends `_WITHIN`, is a bound Debar sets on its own work and is a setting (Constitution §20). A setting's default is named `DEFAULT_` and is exempt only when it is the very constant a setting in `crates/interfaces/src/settings_table.rs` names in its `default`: the check resolves each `DEFAULT_` path there through the table's `use` imports and the checked crates' `pub use` re-exports to the path where the constant is defined, and exempts only that one. A same-named constant elsewhere, a name in a default that is not `DEFAULT_`, and a setting built only for tests earn nothing; the vocabulary is matched on the name after `DEFAULT_`, so renaming a fixed bound to look like a default does not escape the check. Any other such bound has an entry in the ledger `xtask/src/bound_ledger.rs` naming why it is fixed: `Format` (the file format's own specification fixes the value, with that fact), `Observed` (it reproduces what a signature observes, Constitution §2, citing the study note that shows it by its path in the format's study folder, never restating it, Constitution §4) or `Security` (making it a setting would itself add a risk, with its requirement in `specs/`). The bounds that predate the check and have none of these are listed by name in `UNSETTLED` in the same file, held by an open issue; that list only shrinks: a bound recorded with a basis must leave it, and a test pins it to the fourteen that predate the check, so a new bound is never added as unsettled. The ledger holds no entry for a bound that is gone. A result of the context's `admit` that is dropped (`let _ =`, `let _name =` never read again, `_ =`, `drop(..)` or `std::mem::drop(..)`, or `.ok()` or `.err()` thrown away) fails too (Constitution §15).
- **reference-mentions**: no tracked file names a reference scanner outside the paths listed in `xtask/src/reference_mentions.rs` (Constitution §4). Naming a signature-format part's crate or path, listed there, states support and is not a mention.
- **requirements**: every requirement in `specs/*.lazyspec.md` appears word for word in its one married test file, `<crate>/tests/<stem>_lazyspec.rs`, with the specification's stem joined by underscores. Put the requirement's text in the test, for example as the string a test asserts it proves.
- **workflows**: `zizmor` over `.github/workflows`.
- **fuzz-targets**: `cargo fmt --check` and `cargo clippy --all-targets` with warnings denied, each run under the toolchain `rust-toolchain.toml` pins, which must be exactly `major.minor.patch` (`cargo +<version>`, so no nearer toolchain file can win), after the whole of `lint-tables` (the fuzz-tree reading, the lint tables, the allowlist), so a standalone `fuzz-targets` run cannot pass on an unregistered target file or a relaxed lint, over the fuzz workspace (`fuzz/`: its library and every fuzz target file, those under `crates/*/fuzz_targets/` included), its own workspace that the other checks do not build; clippy builds every library and binary target, so a change that stops a fuzz target compiling, or leaves one unformatted or failing a lint, fails here and not only in CI's fuzz job; and the tests of that workspace's library (`fuzz/src/`), which the fuzz targets share. **Every new fuzz target follows this form** and is declared as a `[[bin]]` in `fuzz/Cargo.toml` (`name`, `path`, `test = false`, `doc = false`, `bench = false`), or `lint-tables` refuses it: a target keeps its body in a plain `fn fuzzed`, linted like any other code, and wraps the `fuzz_target!` call, by its full path `libfuzzer_sys::fuzz_target!`, in a file-scope `mod entry` (no `use` of `libfuzzer_sys`), calling `super::fuzzed(data)`; the panicking lints are `#[expect]`ed only on the named setup and assertion helpers `fuzzed` calls (`lint-tables` enforces what may be relaxed). `cargo xtask fuzz` builds every target before running any, so a target that does not compile ends its log with the compiler's error.
- **semantic-version**: first, from its rustdoc JSON, that `debar`'s public interface names no other crate's item but the standard library's (`cargo semver-checks` sees only `debar`'s own), but for hidden items listed in `xtask/src/library_interface.rs`, release or not. Then `cargo semver-checks` over the `debar` library's public interface (its items not marked `#[doc(hidden)]`), against the last release: the newest `v*` tag HEAD descends from, leaving out a tag on HEAD itself, so a release is checked against the one before it. With no release before HEAD the check passes and says there is nothing to compare with, so until the first release a pull request leaves `debar`'s version alone. After it, unless `debar`'s version in `crates/interfaces/Cargo.toml` is above the last release's, the changes since that release must be ones a patch release may make; a version lower than the release's is refused. `cargo xtask release-check` runs the same comparison, so a release's version is right for what changed since the previous release, and the first release's version is whatever the crate says. CI fetches the whole history and its tags (`fetch-depth: 0`). The `debar` program is its own crate (`crates/command-line`), which the layer table lets depend on the library alone.

CI (`.github/workflows/checks.yml`) splits the work across jobs so the required checks report sooner: on amd64 and arm64 each, two jobs each run half of the tests, round robin (the acceptance tests still one at a time within a share), and the first also runs every other check; two jobs each run half of the fuzz targets. The required jobs `cargo xtask check (ubuntu-24.04)`, `cargo xtask check (ubuntu-24.04-arm)` and `cargo xtask fuzz` only wait for their jobs and fail unless every one passed. CI also checks that both architectures compiled the same image, and runs `cargo xtask miri`, for every pull request and every push to `main`. It is the one place the full check must pass; a change need not pass it locally first. No workflow here runs the reference scanner: the sibling comparison harness pulls `main`, compares it on its own schedule, and opens an issue in its own repository for a regression, which `.github/workflows/comparison-issues.yml` mirrors here.

**Review and scanning.** `main` takes changes only through a pull request whose required checks pass, with no bypass. Every pull request is also reviewed by CodeRabbit (`.coderabbit.yaml`, `.coderabbit/`), free for open source, against `REVIEWING.md`; what blocks a merge and what only advises is the `pr` skill's "The checks a merge needs", with the exact check names; in short, the deterministic checks and CodeRabbit's integrity checks block, its findings on product code advise, and every finding is answered before the merge as the `pr` skill grades it. CodeRabbit reviews every push on its own, except a push that merges `main` in: after one, comment `@coderabbitai full review` on the pull request. `.github/workflows/code-scanning.yml` runs CodeQL on every pull request and daily, and checks the dependencies against the day's advisories; `.github/workflows/scorecard.yml` publishes the OpenSSF Scorecard. `.github/workflows/continuous-fuzzing.yml` runs ClusterFuzzLite (`.clusterfuzzlite/`): every pull request fuzzes every target for 15 minutes between them, and every night for four and a half hours, keeping the corpus that grows between runs; a crash or hang fails the run and its input is kept as a workflow artifact. Every target `fuzz/Cargo.toml` lists joins without further setup. A vulnerability any of them finds is handled privately, as `SECURITY.md` says, never in a public issue.

**The image.** `toolchain.Dockerfile` defines it; `toolchain-image` holds the published image's digest, which `./in-toolchain` runs. To change the image, edit the Dockerfile (or `rust-toolchain-nightly`, the one nightly used for Miri, fuzzing and sanitizers), try it locally with `docker build -f toolchain.Dockerfile -t debar-toolchain:local .` and `DEBAR_TOOLCHAIN_IMAGE=debar-toolchain:local ./in-toolchain cargo xtask check`, then push: the `toolchain-image` workflow builds both architectures, publishes them to `ghcr.io/debar-security/debar-toolchain`, and prints the line to commit to `toolchain-image`. Keep the Rust version in the Dockerfile's base image and in `rust-toolchain.toml` the same.
