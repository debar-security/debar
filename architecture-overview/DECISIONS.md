# Decisions

What was decided, when, and why. Newest last. A decision that is later changed gets a new entry that names the one it replaces; the old entry stays.

Reasoning that depends on a reference scanner's internals is kept in that format's study folder, not here (Constitution §4).

### 2026-11-26 — Debar is a new product in its own repository

**Decision.** Debar is its own scanner with its own design and its own repository. It is not a fork of any existing scanner.

**Why.** The aims (drop-in, much smaller footprint, near-instant start) need a different data model from the ground up, and a new product is free to support more than one signature format.

### 2026-11-26 — Written in Rust, from scratch, every part

**Decision.** Every part is written in Rust, including the unpackers, parsers and the runtime for signatures that are programs.

**Why.** Memory safety on hostile input, and one codebase an agent can hold and change. Reusing another scanner's parsers permanently was considered and rejected: it would keep that scanner's resource behaviour and its class of memory defects.

### 2026-11-26 — Only what a signature can observe must match

**Decision.** Debar matches the reference scanner wherever a signature can observe the difference, and is free everywhere else (Constitution §2).

**Why.** Signatures are tested against their reference scanner's output, so that output is the specification. Faults a signature cannot see are not worth reproducing.

### 2026-11-26 — Architecture is free to differ

**Decision.** Debar does not follow any reference scanner's internal structure. The layers are in [ARCHITECTURE.md](./ARCHITECTURE.md).

**Why.** The footprint and start-time aims come from the design, mainly from compiling signatures into an image that is mapped instead of loaded.

### 2026-11-26 — One engine with a native mode and a compatibility mode

**Decision.** The native interface is the core. Compatibility with another scanner's commands, protocol, parameters and configuration is a part translated onto it (Constitution §11). Scanning a file streamed over HTTP belongs to native mode.

**Why.** One engine to prove and maintain, and a compatibility part can be added for another scanner without touching the engine.

### 2026-11-26 — First release is Linux on amd64 and arm64

**Decision.** The first release covers the daemon, its client, the one-shot scanner, the updater and the signature tool, on Linux. The rest is in `DEFERRED.md`.

**Why.** It matches how the scanner is deployed today. Linux-only techniques stay in the platform layer so other systems remain possible.

### 2026-11-26 — Build it whole; borrowed code only in builds that are not releases

**Decision.** Debar is built piece by piece and proved by comparison until it covers everything. An intermediate build may link reference scanner code to measure resource gains early; a release contains none (Constitution §13).

**Why.** Early measurements are worth having, and a release that still depends on borrowed code would not be the product.

### 2026-11-26 — GPL version 2 only

**Decision.** Debar is licensed under the GNU General Public License version 2 only.

**Why.** It is the licence the people switching already accept, and a hosted service is unaffected by it. A more permissive licence is deferred until there is legal advice.

### 2026-11-26 — Debar's code is its own, and study material is private

**Decision.** No code is copied or translated from a reference scanner (Constitution §3). Its source, databases and every note about how it works inside live in the git-ignored `study/` folder (Constitution §4). Committed files name a reference scanner only to say Debar supports its signature format and to state the surface Debar is compatible with.

**Why.** Debar is not a copy of another scanner and must not read as one if it is opened up. Keeping the engine free of any one format also lets more formats be added.

Compatibility is not copying: it is stated as the surface a user sees (commands, parameters, protocol messages, configuration options, output) and never as the code behind it.

**Replaces** the earlier working assumption, never recorded here, that code could be ported directly from the reference scanner.

### 2026-11-26 — Requirements are kept with lazyspec

**Decision.** Requirements live in `specs/*.lazyspec.md`, each married to a test that repeats its words (Constitution §7).

**Why.** A requirement that nothing proves drifts from the code. One area for the whole repository until the layers exist as crates.

### 2026-11-27 — Mozilla Public License 2.0, the same terms for everyone

**Decision.** Debar is licensed under the Mozilla Public License 2.0. No one, its authors included, holds rights others lack, and no part of Debar is closed. Contributions are signed off under the Developer Certificate of Origin instead of a contributor licence agreement (Constitution §14).

**Why.** The owner will release Debar as real open source and compete on the hosted service, support and a compiled image feed: may the best service survive. Anyone, a company included, may use, host, sell and ship Debar and link it as a library from their own program without asking. Changes to Debar's own files come back when a changed Debar is shipped. Corporate licence policies generally accept the MPL, where the AGPL is often refused on its name alone. Contributors give their work on the same terms as everyone else, which is the promise that Debar can never be closed. Debar is written from scratch, so no other code fixes its licence, and loading signature databases as data does not bind it.

**Considered.**

- GPL version 2 only: anyone may host a changed Debar without sharing, and linking it binds the linking program.
- AGPL version 3, alone or with a linking exception and commercial licences: makes hosted competitors share changes, but its name deters companies, and the exception would need custom legal text.
- EUPL 1.2: covers network use and allows linking, but is little known to corporate policies.
- PolyForm Shield or the Elastic License 2.0: forbid competing or hosted resale without permission, and are not open source.
- Open core, with closed paid add-ons: not open source as a whole, and deters contributors.

**Replaces** "GPL version 2 only" of 2026-11-26.

### 2026-11-27 — Databases come from our own mirror

**Decision.** Debar's updater fetches databases from a mirror Debar's operators run, never from the format publisher's own servers. The mirror is filled with the publisher's supported mirroring tool.

**Why.** A publisher may rate-limit or block clients it does not recognise. A mirror filled the supported way keeps Debar's supply within the publisher's rules, and lets a hosted service compile once and hand images to every scanner. The reasoning that names the publisher is in the format's study folder.

### 2026-11-27 — The toolkit

**Decision.**

- **Build.** One Cargo workspace, one crate per layer, each crate created when its piece starts. Rust 1.100.0 is pinned in `rust-toolchain.toml`; one dated nightly is pinned beside it for fuzzing, Miri and sanitizers only.
- **Environment.** One container image, pinned by digest, built in CI and published to GitHub's container registry. CI and developer machines run the same image; on macOS it runs in a Linux virtual machine. Linux-only code, checks and measurements run in it.
- **Checks.** Every check is an `xtask` command, so the same command runs locally and in CI, and the CI workflows stay thin.
- **Lints.** clippy pedantic, and denied in the workspace lint table: `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `as_conversions`, `string_slice`, `todo`, `unreachable` and `undocumented_unsafe_blocks`. `unsafe_code` is forbidden in every crate but the platform crate.
- **Gates and layers.** clippy's `disallowed_methods` and `disallowed_types` keep files, sockets, memory maps, the clock and randomness inside the platform crate (Constitution §9). cargo-deny `bans` with `wrappers` allow only the platform crate to depend on crates that reach those resources, and allow each layer's crate only as a dependency of the layers above it (Constitution §10). An `xtask` check over `cargo metadata` stands in wherever `wrappers` cannot express a rule.
- **Supply chain.** Exact versions and `--locked`; cargo-deny for licences, sources, advisories and bans; Cargo's minimum publish age of 14 days; cargo-vet for audits.
- **Tests.** cargo-nextest; proptest; cargo-fuzz with `arbitrary` for every format module; Miri on the platform crate; cargo-mutants and longer fuzzing weekly; cargo-llvm-cov for coverage.
- **Measurement.** Budgets (Constitution §12) are gated on instruction counts from gungraun, allocation counts, and proportional set size read from `/proc`, which counts a shared image fairly. Start time is measured with hyperfine. Wall-clock figures are recorded and never gate a change.
- **CI.** GitHub Actions on standard amd64 and arm64 runners. Actions are pinned to commit SHAs, each job gets only the token permissions it needs, `pull_request_target` is never used, and workflows are linted with zizmor. ClusterFuzzLite fuzzes each change; Debar applies to OSS-Fuzz once it has format modules.

**Why.** The aims are footprint and start time, so the budgets must be measured the same way on every run. Shared runners make time noisy, hence instruction and allocation counts. Hostile input is met by the compiler and lints, not by review. Every choice is one an agent arriving cold already knows, or reads as ordinary Rust. Standard runners are free for a public repository.

**Considered.** Buck2 and Bazel (a second build graph for little gain); Nix (most hermetic, hard for agents to read); `just` and `cargo-make` (a second language for every command); dylint and cargo-pup (nightly-bound or young); criterion (wall time, noisy in CI).

**Not yet verified,** checked when each is set up: whether clippy reads a separate `clippy.toml` per crate, whether rust-lld is the default linker on arm64 Linux, and whether `wrappers` expresses every layer rule.

### 2026-11-27 — The comparison harness is public, in its own repository

**Decision.** The harness that runs a reference scanner beside Debar lives in its own public repository, one per signature format. Debar's CI calls it as a reusable workflow pinned to a commit, against the change under test. It runs the reference scanner from its pinned image as a black box, through its public interfaces, and compares what a user or signature could observe. The databases come from that pinned image, never from the publisher's servers. How a reference scanner works inside stays in the private study folder.

**Why.** Comparison on every change, on free public runners, without the reference scanner's name or image entering this repository (Constitution §4) or any format entering the engine's repository (Constitution §11). The harness's own design is settled with piece 2.

### 2026-11-27 — The toolkit, as set up

**Decision.** The toolkit of the entry above is in place, with these settled while setting it up:

- **The image** is published by the `toolchain-image` workflow to `ghcr.io/mkhanal/debar-toolchain`, built natively on each architecture, and run by the digest committed in `toolchain-image`. `./in-toolchain` runs any command in it, locally and in CI.
- **The gates' exemption** for the platform crate is in its own lint table, not a `clippy.toml` beside it. The workspace forbids `unsafe_code`, `disallowed_methods` and `disallowed_types`, so no crate can allow them with an attribute; only the platform crate and `xtask` keep their own lint table, and `cargo xtask lint-tables` checks that each equals the workspace's but for its exemptions.
- **`missing_errors_doc` and `missing_panics_doc` are allowed.** Both are in clippy pedantic and demand doc comments, which the no-comments rule forbids.
- **The layer table** is `xtask/src/layers.rs`. It names each layer's crate (`debar-interfaces`, `debar-scan`, `debar-formats`, `debar-matching`, `debar-image`, `debar-platform`) and the tools beside the layers (`debar-compiler`, `debar-updater`), so every crate is placed before it is used.
- **A married test** for `specs/<stem>.lazyspec.md` is `<crate>/tests/<stem>_lazyspec.rs`, holding each requirement's text word for word.

**Why.** Each of these is the smallest arrangement that makes the rule a machine check rather than a review comment.

**What setting up found,** answering the three items the entry above left unverified:

- **Clippy reads a separate `clippy.toml` per crate.** It takes the nearest one to the crate and does not merge it with the root's, so a crate with its own file silently drops every gate. `cargo xtask lint-tables` therefore rejects any `clippy.toml` but the root's.
- **rust-lld is the default linker on amd64 Linux but not on arm64 Linux.** With Rust 1.100.0, `cargo rustc -- --print link-args` shows `-fuse-ld=lld` on `x86_64-unknown-linux-gnu` and the system linker through `cc` on `aarch64-unknown-linux-gnu`.
- **cargo-deny's `wrappers` expresses every rule between crates that exist and are named in `deny.toml`,** for normal, build and dev dependencies between workspace crates alike. It cannot reject a crate missing from the table, which `cargo xtask layers` does, and it does not know the table, so `cargo xtask layers` also checks that `deny.toml`'s wrappers match it.

### 2026-11-27 — Speed and footprint are hard, tested budgets

**Decision.** Start time, scan speed and memory are requirements with budgets, tested on every change (Constitution §12). The budgets, on the pinned databases and default settings, against the reference scanner measured on the same machine:

- **Ready to scan within 50 ms** with every official database loaded, from a compiled image. The reference takes about 5.8 s.
- **At most 64 MiB of private memory** once ready, the image itself being a shared, file-backed mapping. The reference peaks at about 972 MiB.
- **At least twice the reference scanner's throughput** on the standard benchmark corpus.
- **No growth past the memory budget while switching to a new image.** The reference builds a second engine beside the first.

Each becomes a requirement in `specs/` with its married test in the piece that first makes it measurable: start time and memory with the signature compiler (piece 3), throughput with the matching engine (piece 4), the switch with the updater (piece 8). CI gates on instruction counts, allocation counts and proportional and private memory, calibrated against these figures; wall-clock figures are checked as medians on the same runner class.

**Why.** The owner set speed and load speed as hard requirements. A budget nothing enforces erodes one reasonable change at a time. The numbers turn "near-instant" and "much smaller" into something a test can fail.

**Not yet settled.** The reference's throughput on the standard corpus is being measured; the corpus is defined in the study folder. A budget that proves unreachable is changed only by a person's decision, recorded here with the measurement.

### 2026-11-27 — Native mode screens, as well as scans

**Decision.** Native mode reports findings beside the malware verdict (macros, scripts and programs, encrypted content, PDF scripts and launch actions, links to outside content, content that disagrees with the file's name); refuses archive bombs, nesting too deep, expansion past a limit and scans over their time budget with a finding naming the limit; scans parts other scanners can miss, such as ZIP64 entries and files attached inside a PDF; and runs confined, with no network and no programs started, keeping nothing after answering, with back-pressure for a saturated scanner and refusal of a stalled sender. Compatibility mode does none of this beyond what the scanner it replaces does.

**Why.** A caller deciding whether to accept a file needs to know what it holds, not only whether it is known malware. Debar's format modules produce these facts while parsing, and facts are computed only when asked for, so the findings cost nothing when unused. One process then replaces a scanner plus a separate screening service in front of it. Extra detections in compatibility mode would be differences a signature can observe (Constitution §2), so they stay in native mode. Which file types to accept remains the caller's rule.

**Consequence.** Format modules (piece 6) record these facts; native mode (piece 9) reports them.

### 2026-11-27 — The comparison harness, designed

**Decision.** Piece 2 is built in its own public repository for the first signature format, under MPL 2.0, from these parts:

- **An observer for the reference scanner.** A small program linked to the pinned reference scanner's library through its public interface. It scans one input with every detection reported, and writes one record per object the scanner reaches: its depth, its parent, its type, its size, a hash of its bytes, and the detections raised on it. It runs in an image built from the pinned reference, published by the harness's own CI.
- **A report schema** both sides write: JSON lines, one object per line, versioned in the harness repository. Debar writes the same schema from a command of its own when it can scan (piece 4 onwards); until then the harness proves its Debar side against a stand-in.
- **A comparer** that lines up the two reports object by object and names each difference: an object one side reached and the other did not, a type, size or content hash that differs, a detection one side raised and the other did not.
- **An input builder** that turns each pattern signature into bytes it must match, and checks each built input against the reference scanner itself, so the builder is proved before it judges Debar. Hash signatures are checked by lookup instead.
- **A ratchet.** The harness keeps the list of differences already known. A run fails on any difference not on the list, and the list only shrinks as pieces land. Debar's CI calls the harness as a reusable workflow pinned to a commit.

**Why.** Object-by-object records show where two scanners part, not only that their verdicts differ, which is what every later piece needs to be checked against. Proving the input builder against the reference first means a failure always points at Debar. The ratchet lets the harness run on every change from the start, while most detections are still to be built, without hiding a regression among known gaps.

**Not yet settled.** Inputs that need a built executable around them (entry-point and section offsets) and logical signatures with conditions the builder cannot yet satisfy are reported as not built, counted, and taken up as the format modules arrive.

### 2026-11-27 — The image and the matching engine, designed

**Decision.** Pieces 3 and 4 are designed together, because the image's layout exists to serve the matcher.

- **Who holds what.** `debar-image` holds the engine's own, format-neutral signature model, every section's layout with its builder and its lookups, and the validated view over a mapped image. `debar-matching` holds per-scan state: streaming, candidate verification, logical evaluation and outcomes (a detection, a type found, a rescan request, a program trigger, do-not-cache). Each signature format is a part beside the compiler that may use only `debar-image`; it turns its databases into the model and an account of every line. The compiler holds no format knowledge. The platform crate maps the file; nothing else touches `mmap`.
- **The image.** One immutable file per database set, little-endian records with no alignment needs, sections on 4 KiB boundaries ordered from what start needs to what only a detection reads, a checksum on the header and on each section. Start reads only the header and its small tables; the updater verifies every section before publishing. Every access is bounds-checked, so a damaged image can give wrong answers but never undefined behaviour. The same databases compile to a byte-identical image on every platform.
- **Hashes.** One sorted table per purpose and algorithm, a directory of sizes that also decides which digests an object needs, and a binary fuse filter of our own that is probed in place.
- **Patterns.** Signatures are grouped by the kind of object they apply to; a table in the image maps Debar's object kinds to groups, so the engine never learns a format's type numbers. Each pattern is indexed by its rarest fixed bytes in a hashed four-byte filter per group, sized for the cache; patterns tied to a known offset skip the filter. Matching is one continuous stream with a look-back, verified by one of three program shapes. Logical signatures are parsed into trees when the image is built and evaluated after the walk; the lever for executable throughput is gating each logical signature on one rare part and counting the rest in a bounded second pass.
- **Regular expressions.** A linear-time engine whose compiled forms live in the image.
- **Order of work.** Hashes end to end first, which makes the start and memory budgets measurable on most of the data; then fixed patterns, all object kinds, logical signatures (where the throughput budget is written), regular expressions and the remaining subsignatures, the carried tables, and tuning.

**Why.** Everything the scanner needs at start is a page or two of a shared, file-backed mapping, so start is bounded by opening one file and private memory holds only per-scan state. Grouping by object kind keeps a document scan from touching the executable signatures that are most of the data. A filter with one independent memory read per byte is cheaper than walking a large automaton held in memory.

**Considered.** Matching owning the lookup code while the compiler owns construction (two crates agreeing byte for byte); the format part inside the compiler (a format inside a layer-side tool); a double-array automaton or an off-the-shelf multi-pattern crate as the main filter (kept as measured baselines: neither can be read in place); hashes without a filter (every miss touches the large table).

**Budget definition.** Private memory is counted as anonymous plus privately dirtied memory, excluding the image mapping, because the kernel reports a file page mapped by one process as private even though it is shared and reclaimable.

**Not yet settled,** measured as the slices land: start cost and image size; the reference scanner's windowing and detection order; per-scan state under hostile input times threads; whether a regex engine that never gives up may stand where the reference's gives up after a step limit (a difference for a person to decide, recorded in the study folder). The full design, with figures and the reference-specific reasoning, is kept in the study folder.

### 2026-11-27 — Hash signatures end to end, as built

**Decision.** Slice 1 of the image and the matching engine is in place, with these settled where the design left them open:

- **The first signature-format part** is `debar-clamav-signatures`, in `crates/clamav-signatures/`. The layer table gains a placement for signature-format parts: a part may use only `debar-image`, and only `debar-compiler` may use a part. The reference-mentions check treats a part's crate and path names as a statement that Debar supports its format, so `Cargo.toml`, `deny.toml` and the layer table may name it.
- **Requirements are proved from outside.** The `acceptance` crate sits outside the product, like `xtask`, and is exempt from the gates. Its tests build the release binaries and run `debar-compiler` and `debar` as a user would. They run one at a time.
- **The pinned databases for tests and CI** come from the comparison harness's published image, never from the publisher. The image's digest and each file's SHA-256 are committed beside the part, with the script that copies them out. CI runs that script on the runner before `cargo xtask check`.
- **cargo-deny bans only crates that something may use.** A crate nothing may depend on, such as `debar-interfaces`, cannot be banned with an empty wrapper list, because cargo-deny then bans the workspace member itself. `cargo xtask layers` still rejects any dependency on it. `cpufeatures`, which asks the kernel only which processor features exist, may depend on `libc`.
- **Miri** runs the platform crate's tests with isolation off, so the filesystem gate is checked. Miri cannot map a file, so the mapping tests are ignored there. The one `unsafe` call, the mapping itself, is covered by the native tests.
- **The start budget's gate** is the instruction count, under callgrind, of starting, becoming ready and scanning one small file. It must be at most 50,000,000, which is the 50 ms budget at one instruction per nanosecond. That rate is well below what the runners sustain, which leaves room for system calls and page faults the count does not see. The gate also requires at most 512 KiB of the image resident once ready.
- **The memory budget's gate** reads `/proc/<pid>/smaps` while Debar waits to read its input from a named pipe, that is, once ready. For each mapping other than the image, it counts the larger of `Anonymous` and `Private_Dirty`, since the two overlap.
- **A duplicated hash key reports the entry loaded last.** The reference's choice depends on its own sort; the difference is recorded in the study folder for a person to decide.
- **A malformed hash line fails the compile**, as it fails the reference's load. Every line ends with one outcome: compiled, outside the functionality level, ignored, a comment, not a signature, or not yet compiled.
- **The image** keeps its accounting totals in the compiler's account report, not in its header. Its size directory samples every 64th size instead of indexing the top 16 bits, because most sizes are small. The fuse filter's parameters are computed in integers.
- **`debar comparison-report`** writes the harness's report for one top-level object. It is named for comparison runs and is not native mode's interface.
- **The toolchain image** carries `g++`, which libFuzzer needs.

**Why.** Each is the smallest arrangement that lets the slice's requirements run on every change, deterministically, without naming the reference scanner outside the paths allowed to.

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM, 12 cores):

| Figure | Value |
| --- | --- |
| Hash signatures compiled | 3,213,878, with 7 removed by an ignore list |
| Compile time | 5.4 s median of 5 (`hyperfine`), 700 MiB peak resident |
| Image | 90 MB: names 20.1 MB, section hash entries 53.4 MB, whole-file hash entries 10.8 MB, filters 3.6 MB, size directories 2.0 MB |
| Start, readiness and one small scan | 420,212 instructions; 2.1 ms wall-clock median of 300 (`hyperfine -N`), recorded and not gated |
| Once ready | 64 KiB of the image resident, 140 KiB private |
| Hash lookups, need and lookup without the digest | about 2.0 million whole-file and 2.9 million section lookups per second |

**Not yet settled.** Calling the comparison harness's reusable workflow from CI: that workflow file would name the reference scanner, so it needs a place in the reference-mentions allow-list first.

### 2026-11-27 — Generic extended signatures end to end, as built

**Decision.** Slice 2 of the image and the matching engine is in place, with these settled where the design left them open:

- **The pattern model** is format-neutral: masked bytes, one byte from a set, gaps, choices of strings, a string of a width equal to none of a set, tests of the bytes before and after a match, and a placement (anywhere, from the start, before the end, each with a shift). The part reads the format's text into it and decides which file types, offsets and quirks apply; the engine knows none of them.
- **A pattern is split only at unbounded gaps.** Each piece is one verification program, checked over sets of positions, so bounded gaps up to 1 MiB stay inside it. Pieces chain: each must start at or after the earliest end of a valid chain through the one before. Nested alternatives are expanded into strings when the image is built, at most 4,096.
- **One pattern section per signature group**, holding its parts in one section: a four-byte anchor filter of 32 bits per distinct anchor (128 KiB for the generic group), its bucketed anchor table, a two-byte filter and table for pieces with no four-byte run, a list of pieces with no anchor, the placed signatures, the signatures and the programs. Anchors are chosen by rarity from a table of byte costs measured on the benchmark corpus.
- **The scan is one stream.** The object's length is given up front, so end-relative placements resolve before the first byte. Candidates are verified first in, first out by anchor position, so chains and the order of detections do not depend on how the object is cut into chunks.
- **Each signature is reported at most once per object**, in the reference's order: by report window, then a rank the part writes (bodies of plain bytes first), then position. The windows' length and overlap are image data written by the part. Without every-match, the scan stops once the window of the first strong detection is complete.
- **A malformed extended line fails the compile**, as it fails the reference's load. The account gains outcomes for a target the format does not load, an offset that never reports, and an offset that needs executable facts.
- **Property tests use a small deterministic generator of their own.** proptest would bring `rand` into the workspace, which the bans keep inside the platform crate.
- **The comparison workflow** is `.github/workflows/comparison.yml`, the one workflow allowed to name the reference scanner, because it names the harness it calls. The harness gained a ratchet per scanner under test, rules covering a kind of difference on every input, a difference for a detection reported a different number of times, and a mode that scans an input built from every buildable signature of a target type.

**Why.** Each keeps the format in the part and the engine format-neutral (Constitution §11), keeps the scan's memory bounded by the image rather than the input (§8), and makes the result independent of chunking and scheduling (§16).

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM):

| Figure | Value |
| --- | --- |
| Pattern signatures compiled | 34,049: 34,007 generic `.ndb` lines and 42 `.ndu` lines |
| Image | 98 MB, of which the pattern section is 7.9 MB; compile 5.6 s |
| Start, readiness and one small scan | 887,355 instructions; 2.4 ms wall-clock median, recorded and not gated |
| Once ready | 64 KiB of the image resident, 124 KiB private |
| Generic pattern scan, the two benchmark tars as raw objects | 138 MiB/s, against about 68 MiB/s for the reference's raw scan with the same 34,019 lines loaded (study folder) |
| Comparison, 40,001 built inputs | Every input detected under the signature it was built for, by both scanners; the remaining differences are in the harness's ratchet for Debar |

**Not yet settled.** How many times a signature is reported, and through which passes and normalised views, which come with the scan core and format modules; the window overlap, which the reference takes from a signature not compiled yet; and the reference's windowing quirks, each recorded in the study folder for a person to decide. The throughput budget is written with logical signatures (slice 4).

### 2026-11-27 — Every extended-signature target and file typing, as built

**Decision.** Slice 3 of the image and the matching engine is in place, with these settled where the design left them open:

- **Object kinds are Debar's own.** `ObjectKind` in `debar-image` lists every kind of object the signature format can name. The part maps the format's type names onto it and writes an object-kinds section: for each kind, its name in the format, its signature groups in the order they run (its target's group, then the generic group), its rank when a type is recognised, how a full scan matches its own bytes (not at all, as itself, or as another kind) and which kinds it re-types when a full scan finds it, and whether it is an executable. The engine runs what the table lists and knows no target number (Constitution §11).
- **One pattern section per group.** Each target compiles into its own group; type recognition is a group of its own whose outcome is a type found at an offset, never a detection.
- **Executable placements** (entry point, section start, last section, whole section, version information, and end-relative placements in an executable) are resolved per object, in 32-bit arithmetic modulo 2^32 as the reference resolves them, against an `ExecutableLayout` the caller supplies. It is asked for only when the object's kind is an executable; without one, those placements and every end-relative placement in that scan match nothing, as when the reference cannot parse the header. They are tested with synthetic layouts until the executable format modules (piece 6) parse real ones.
- **Typing** is the scan core's first job, in a new `debar-scan` crate: magic from the first bytes, then text, wide text or binary data from bytes the part lists as never in text, then type recognition over the first bytes with the ranks the part writes, then the wide-text retry. After a full scan, a recognised kind re-types the object where the part says it does. `debar comparison-report` uses it to type the top-level object, skip the raw scan and hash lookup for kinds whose own bytes are never matched, and report the kind's name. The scan core's recursion is not built.
- **Parts are split where the reference splits them**, at every `*` and every gap the format does not rewrite into wildcards, and each part remembers its first end and its latest eight, overwritten in turn: the reference's memory, which can lose a match when a part recurs. A program no longer holds a bounded gap between parts.
- **The window overlap is the reference's longest pattern part per group**, counted from every body it loads, logical subsignatures included though they are not compiled yet. That reproduces the reference's 8,000 bytes for the generic group and every target group's value.
- **A hash key listed more than once** is stored once, under the name the reference reports, which the part computes from the reference's documented ordering of a size bucket and its lookup; the other lines are accounted as shadowed. The rule was checked against the study folder's model of it on 400 keys.
- **Not reproduced, reproduced if observed:** a right-edge class passing at every window end, a variable body accepted past a window end, a lone bracket byte lost at a window start, bodies equal but for bracket distances checked once, a part occurrence in a window overlap recorded twice, and the exchange of a part's first and found ends. None can change a detection on the pinned databases as far as the study folder shows; each is recorded there. A crash of the reference (a leading negated class, `SL+n` with no sections) is never reproduced.
- **Not yet built, recorded as gaps:** the second wide-text retry (its conversion is not studied), the tar and archive refinements of typing, and the reference's built-in type table, used only when no file-type database is loaded.

**Why.** Each keeps the format in the part, makes the result independent of how the object is cut into chunks (Constitution §16), and reproduces what a signature can observe (Constitution §2) wherever the pinned databases can observe it.

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM):

| Figure | Value |
| --- | --- |
| Compiled | 3,212,354 hash signatures (1,524 shadowed), 105,901 pattern signatures in 12 target groups, 256 file-type lines (189 magic, 67 recognition) |
| Image | 123 MB, of which the PE group is 20.9 MB and the generic group 8.4 MB; compile 7.8 s |
| Start, readiness and one small scan | 1,278,024 instructions; 1.9 ms wall-clock median, recorded and not gated |
| Once ready | 64 KiB of the image resident, 128 KiB private |
| Generic pattern scan, the two benchmark tars as raw objects | 98 MiB/s, against 133 MiB/s before parts were split where the reference splits them and about 68 MiB/s for the reference |
| Comparison | Inputs built for targets 0 (40,001, with the boundary inputs) and 4 (1,064): every one detected by both scanners under its signature. Targets 3 (3,958) and 7 (1,565): detected by the reference only, through normalisation not built yet, judged by their own ratchets. The top-level type agrees on every input and fixture, which closes the rule for untyped objects; no other known difference changed |

**Not yet settled.** Recovering the throughput the reference's part split costs (anchoring a bounded part from its predecessor instead of the filter is the first candidate), with the throughput budget in slice 4.

### 2026-11-27 — Logical signatures and the throughput budget, as built

**Decision.** Slice 4 of the image and the matching engine is in place, with these settled where the design left them open:

- **Every logical line is read as the reference loads it,** check by check in the reference's order: what fails the whole compile, what is skipped and why, the expression without operator precedence (lenient leaves, rejected modifiers on a single group), the target description block, and content subsignatures with their offsets and the `i`, `w`, `f` and `a` modifiers. A line holding a regular-expression, byte-comparison, image fuzzy hash or macro subsignature is accounted as not yet compiled (slice 5); an unknown attribute or type name is accounted as not loaded. The prefilter load rule the study found also applies to extended bodies. Expressions nest at most 256 deep, where the reference has no limit; nothing official nests deeper than 3.
- **The image holds a logical section per group:** postfix expressions, a count ceiling per subsignature (counts saturate there, deciding as exact counts do), the conditions, and the signatures that would hold with no match (none officially). Subsignatures compile into the group's pattern section. A section names the category of every potentially unwanted signature, filtered at scan time by a "category contains" or "does not contain" setting that the compatibility part will fill from the scanner's options. The section directory may now span more than one page.
- **Gated matching.** Each signature is gated on the cheapest set of its subsignatures whose absence makes the expression false; only those enter the main filter. After the main pass, if a gate fired for a signature with subsignatures left out, the object is matched a second time with an automaton built for the armed signatures alone (`aho-corasick`, MIT, the design's named baseline; a DFA up to 1,024 programs, a contiguous NFA up to 8,192, the full stored tables above that). Results equal a single full pass; a property test against a naive evaluator proves it.
- **Counting** follows the study: a single-part subsignature counts each distinct start; a subsignature in parts counts each completion. Counts are kept as a set of starts bounded by the ceiling, so the order a second pass finds them in does not matter.
- **Throughput levers** besides gating: a filter precomputed in the image for each set of groups an object kind selects, probed once per position before any group's own filter; later parts with only a two-byte anchor searched only once their predecessor matched; case-insensitive anchors in their own filter; a subsignature skipped once its count is saturated.
- **Per-scan state (A8)** is bounded by the image: at most 4.8 MiB per scan for the largest kind (Windows executables), of which 1.4 MiB is the second pass's automaton (`cargo run --release -p debar-matching --example logical_state_bound -- IMAGE`).
- **The throughput budget** is a requirement (`specs/scan-speed.lazyspec.md`). Its gate counts instructions per MiB on fixed generated slices of each corpus kind and on system files from the toolchain image, against a budget per kind: the instructions Debar would execute at twice the reference's single-threaded wall-clock rate, at the instructions per nanosecond Debar measured on that kind of the standard corpus (13.4 to 15.5 on the measuring machine). Those rates were measured on aarch64; on x86_64 the same scans execute 1.26 to 1.29 times the instructions (text, binary, PDF, OLE2 and tar slices, measured on the CI runners), so the budget there is scaled by 1.27. The reference was measured with every parser, normaliser and signature program Debar lacks switched off (study folder, `measure-raw-scan.sh`).
- **Image residency once ready is measured from a cold page cache.** The image is mapped with random access advised over the whole of it before its header is read, so starting reads only the header and directory pages. A warm cache, as left by compiling the image just before, lets the kernel map whole large folios on the first touch (2 MiB on the arm64 runner), which depends on the kernel, not on what Debar reads; the gate therefore drops the image from the page cache before starting.
- **`debar measure-scan`** reports scanning throughput over files, for measurement; **`debar comparison-report`** takes `--potentially-unwanted` with an optional category filter.
- **Not built, recorded as gaps in the harness's ratchets:** `HandlerType` re-scans (reported to the caller as a rescan request; the scan core is piece 5), icon groups (piece 6), the reference's second matching pass over binary data and normalised text (pieces 5 and 6).

**Why.** Each keeps the format in the part (Constitution §11), reproduces what a signature can observe (§2), and bounds memory by the image rather than the input (§8).

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM):

| Figure | Value |
| --- | --- |
| Logical lines | 321,093 compiled, 1,303 not yet compiled (slice 5), 7 ignored, of 322,403; 1,511,984 content subsignatures |
| Image | 465 MB (the PE pattern section 278 MB); compile 14.5 s |
| Start, readiness and one small scan | 3,335,557 instructions; 2.0 ms wall-clock median; 8 KiB of the image resident from a cold cache, 148 KiB private once ready |
| Throughput, Debar against the reference (MiB/s, one thread) | system files 53.6 / 16.1; text 89.9 / 30.5; binary 93.5 / 26.8; PDF 65.8 / 25.3; OLE2 62.9 / 15.9; tar 73.9 / 28.5; gzip 89 / 32.4; tar.gz 90 / 30.9; ZIP 74 / 2.0; OOXML 75 / 2.0; HTML not matched raw / 14.2 |
| Comparison | Inputs built from logical signatures: target 0, 749 of 750 detected (the other needs a regular expression); target 4, 5 of 5; targets 3 and 7 only through normalisation, judged by their own ratchets. Extended inputs of target 0 now all 40,001 detected |

### 2026-11-27 — Regular expressions, byte comparisons, image hashes and container signatures, as built

**Decision.** Slice 5 of the image and the matching engine is in place, with these settled where the design left them open:

- **Regular expressions run in `regex-automata`** (`=0.4.18`, MIT or Apache-2.0, with `regex-syntax` `=0.8.11`), on bytes with Unicode off and leftmost-first matching, in linear time. The supervisor chose it to make progress; **the owner has not decided the engine**, and the choice is recorded as open in the study folder together with the alternatives.
- **The part translates each pattern itself** into the engine's syntax tree, with the signature format's semantics written into the tree: ASCII-only classes and case folding, `.` short of a newline, the end of the subject also before a final newline, and the `U` flag swapping greed. A pattern needing a backreference, lookaround, an atomic group, a possessive quantifier, recursion, a conditional or a control verb is accounted as needing a backtracking engine and not loaded; on the pinned databases that is 56 lines (62 subsignatures). A pattern the format would refuse fails the compile.
- **The image holds a section per group** of regular expressions (trigger, placement, flags, the stored pattern, and forward and reverse dense automata read in place when they fit in 256 KiB together), byte comparisons and a sorted table of image fuzzy hashes, and one section of container signatures with an automaton for each entry name, in the order they are tested. Automata start on 8-byte boundaries; where a mapping is not aligned, they are copied before use.
- **Matching after the walk.** A scan whose groups hold any of these asks for the whole object once the passes are done (`ScanEnd::WholeObjectNeeded`), then, per group, applies byte comparisons, then image hashes, then regular expressions in load order, each counted as the format counts it, before evaluating. A signature holding one of these keeps every content subsignature in the main pass, so the second pass never depends on them.
- **The regular-expression size limit** is a setting (`largest_object_for_regular_expressions`); `debar comparison-report` defaults it to the format's 104,857,600 bytes and takes `--largest-regular-expression-object`.
- **The image fuzzy hash is a fact the caller supplies** (`PatternRequest::image_fuzzy_hash`); computing it is piece 6. **Container signatures are matched against entry facts the caller supplies** (`container_entry_detections`); parsing archives is piece 6. Both are tested with synthetic facts.
- **Not kept across scans:** compiled patterns that are not in the image are compiled again in each scan that needs them (45 on the pinned databases). A bounded cache comes with the daemon if measurement asks for it.

**Why.** A linear engine bounds the time any input can take (Constitution §8) and its automata can be shared from the image rather than built per process; translating the patterns in the part keeps the format out of the engine (§11).

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM):

| Figure | Value |
| --- | --- |
| Logical lines | 322,340 compiled, 56 needing a backtracking engine, 7 ignored, none not yet compiled; 1,161 regular expressions (1,114 with automata in the image, 21 MB), 1 byte comparison, 109 image fuzzy hashes |
| Container signatures | 133 compiled, 2 ignored; section 1.2 MB |
| Image | 488 MB; compile 15.6 s (`hyperfine`, 3 runs) |
| Start, readiness and one small scan | 4,053,061 instructions; 8 KiB of the image resident from a cold cache, 184 KiB private once ready |
| Throughput, share of the budget (twice the reference) | text 77 %, binary 67 %, PDF 86 %, OLE2 55 %, tar 70 %, system files 54 % |
| Comparison | The 27 acceptance cases for regular expressions and byte comparisons gave the same detections in both scanners |

### 2026-11-27 — Every pinned database file compiled, verified containers and a backtracking matcher, as built

**Decision.** Slice 6 of the image and the matching engine is in place, with these settled where the design left them open:

- **A backtracking matcher of Debar's own** runs the regular expressions the linear engine cannot express (backreferences, named or numbered; lookahead and lookbehind; atomic groups; possessive quantifiers; a `$` followed by what can match the final newline). The supervisor chose it; the owner has not reviewed it. The part's translator now builds one format-neutral tree (`ExpressionTree`, in `debar-image`); a tree with a linear form still goes to `regex-automata` exactly as before, and any other is compiled into a program section of fixed-width instructions read in place. A lookbehind must have a longest match (each length in its range is tried, ending at the current position); a repeated group that matched nothing stops repeating after that pass; a backreference to a group that took no part fails.
- **Its bounds** (Constitution §8): 100,000 steps from one start position (each choice pushed, and each retry of a repeated byte), 2,000 open choices, 65,536 backtracking entries and an instruction allowance per step; exhausting any is "no match" for that search, as the reference treats its own limits. The counting is Debar's own: where exactly PCRE2 gives up is not reproduced, and the difference stays recorded in the study folder. Nesting of lookaround and atomic groups is capped at 32 and programs at 65,536 instructions when the image is built. The bounds are a parameter (`BacktrackingBounds`), smaller in the fuzz target.
- **A construct Debar does not support** (recursion, conditionals, `\K`, `\G`, `\R`, verbs, callouts, Unicode properties, quantified assertions) leaves its line "not yet compiled"; none occurs in the pinned databases. The account no longer has a "needs a backtracking engine" outcome.
- **Containers are verified in the part**, in the reference's order: for a `.cvd`, its detached `<name>-<version>.cvd.sign` if it is among the files, then the header's MD5 and signature; for `.cvd` and `.cld`, the signed `.info` index; for every container, each member's size and SHA-256. `.cud`, the unsigned container, now compiles, its members unofficial and unsigned. Every database records how it was verified (`Provenance`). Synthetic containers in the part's tests are unsigned, since no signing key is held; the signed path is proved on the pinned databases.
- **The detached signature is trusted by its root**: the chain inside the signature must reach a certificate whose SHA-256 is that of the root the reference ships as its trust anchor, each certificate's signature checked by its issuer's key. **Certificate validity dates are not checked against the clock**, so whether a database loads never depends on the time (Constitution §16); the reference refuses outside the certificates' validity and so differs there, which a signature cannot observe. A first line `#clamsign` with no version, which makes the reference abort, is treated as "cannot verify". A trust-anchor directory option comes with the compatibility interface.
- **Cryptography**: `cms` `=0.2.3`, `x509-cert` `=0.2.5`, `der` `=0.7.10`, `const-oid` `=0.9.6`, `base64ct` `=1.8.3` parse the signatures, all Apache-2.0 or MIT. The RSA arithmetic is `num-bigint` `=0.4.8` (MIT or Apache-2.0) with Debar's own PKCS#1 v1.5 padding check, **because the `rsa` crate depends on `rand_core`, which the dependency bans keep to the platform layer** (Constitution §9).
- **Engine switches** are evaluated when the image is compiled, in load order, from each module's default; the image records a set of Debar's own engine features (91, in Debar's words), never the format's module words. A switch read before a file decides whether that file loads: certificate rules need the certificate switch, URL rules the phishing engine, programs any program engine.
- **Carried sections** (cold, decoded on demand by the piece that uses them): certificate rules in the reference's lookup order, newest first, with the serial comparison the reference stores (a blank serial stops it for every later line of the file) and duplicates shadowed; icon signatures with their two group name tables; URL rules with their kind, list, verdict and, for expressions, the stored text and a search automaton. Whether an expression rule loads, or loads but can never match, follows the study's description of the reference's fixed-tail rule, modelled in the part (a trailing unquantified group is expanded branch by branch).
- **Signature programs** are parsed and checked with the reference's load-time and preparation checks into a format-neutral program section; inputs the reference leaves undefined are refused. A program's trigger compiles as an ordinary logical signature whose outcome is `RunProgram` or `HookTriggered`; matching reports these as program triggers, never as detections, until piece 7 runs them. Programs outside a signed container are kept with that provenance: the image is a superset and the unsigned-program setting applies where programs run.
- **Image layout version 6.** Logical signature records carry their outcome.
- The acceptance helper compiles the official image once per test process, since parallel compiles exceeded the memory of the build machine.

**Why.** Every line of the pinned databases now has a compiled outcome (piece 3), each format detail stays in the part (Constitution §11), verification keeps a changed database out (§1), and the matcher's bounds keep hostile input finite (§8).

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM):

| Figure | Value |
| --- | --- |
| Account | 3,647,104 compiled, 3,251 outside the functionality level, 1,528 shadowed, 1,168 not signatures, 22 ignored, 6 comments, none not yet compiled |
| Regular expressions | 1,223, of which 62 as backtracking programs; all 56 lines that held them compile |
| Carried files | 30 certificate rules, 222 icon signatures, 448 URL rules, 21 switch lines (none applies; 86 of 91 features on), 82 programs (80 with a trigger), 3 outside the level |
| Containers | main, daily and bytecode each verified by its detached signature |
| Image | 496 MB; compile 20.3 s (`hyperfine`, 3 runs), 2.1 GiB peak |
| Start, readiness and one small scan | 4,108,274 instructions; 2.8 ms wall-clock median; 8 KiB of the image resident from a cold cache, 168 KiB private once ready |
| Throughput, share of the budget (twice the reference) | text 77 %, binary 67 %, PDF 86 %, OLE2 55 %, tar 70 %, system files 55 % |

### 2026-11-27 — Aim for fifty times the reference's speed, and never lose speed once gained

**Decision.** Twice the reference scanner's throughput stays the hard floor in `specs/`. Above it, the target is fifty times the reference on every kind of file in the standard corpus, single-threaded and at equal concurrency for the daemon. Each corpus kind's instruction budget is a ratchet: it is set to the best measured figure plus a small tolerance, so a change that slows Debar fails even while it is still above twice the reference. A budget only tightens; loosening one is a person's decision, recorded with the measurement that forced it.

**Why.** The owner set fifty times as the aim: the reference is not a fast baseline. A floor alone would let speed already won drain away one reasonable change at a time.

**Consequence.** Performance is a standing track, not a final slice: each stage is profiled, work no signature can observe is skipped, and the larger levers (a SIMD prefilter behind a safe platform primitive, cheaper verification, cheaper digests, parallel scanning of independent objects) are measured against every corpus kind. Progress against fifty times is reported with every change that moves it.

### 2026-11-27 — The scan core, designed

**Decision.** Piece 5 builds the scan core in `debar-scan` to this shape:

- **Layers.** One scan owns a stack of layers, at most the recursion limit deep. Each layer keeps ordered evidence (strong, potentially unwanted, weak), its kind and how it changed, its facts, lazily computed digests, and whether it is trusted or must not be cached. A popped layer's evidence merges into its parent; a trusted layer contributes nothing. Whether an alert is strong or potentially unwanted is decided when the image is built, so the engine never reads a signature's name.
- **Steps per object,** in a fixed order with fixed hook points: too small, count against the limits, type, cache, format modules that run before the object's own bytes, the object's own matching, logical outcomes in evaluation order (detections, rescans as another kind, program triggers), embedded objects, extra passes for the kind, modules that run after, finish. A strong alert ends the scan unless every match is asked for; false-positive trust is checked on every alert, for the layer and every layer above it.
- **Format modules are pulled, one part at a time.** The scan core asks a module for its next part and scans it completely before asking again, so limits, cut points and first-match stops fall where the reference's order puts them. Modules never call each other and never decide what is scanned next.
- **Input.** Scanned content is read only by positional reads through the input gate, which bounds and counts every read and treats a file that changes during the scan as a failure, never a silent truncation. A bounded page pool sits in front of it. Scanned files are never memory-mapped, because a file truncated while mapped would kill the process. Extracted content is a window onto its parent, bytes a module produced, or a producer that can decode again.
- **Limits** go through one ledger per scan, counting as the reference counts. The scan time limit is a deterministic work budget, converted from the configured time by a fixed constant, so a verdict never depends on the machine's speed (Constitution §16). A daemon may add an optional wall-clock watchdog, off by default, whose firing is reported as an error, never as a verdict.
- **The clean cache** lives in the daemon only, is bounded, and is keyed on the content's full hash, its length, the image, the settings that change detections and the object's ancestry. A hit charges the object's recorded use to the limits, so a cache can never change a verdict. It is on by default in the daemon, and can be switched off.
- **Reports.** A scan always returns a report: the verdict, the reported detections in the reference's order, whether the scan completed and why not, every limit that was reached, and the facts gathered when findings are asked for. Compatibility mode renders it as the reference does; native mode reports every limit and failure as a finding.
- **Concurrency.** Independent files are scanned in parallel; each scan is single-threaded and owns its state, and only the image and the verdict-neutral cache are shared. A scan's memory is bounded at 32 MiB; the daemon reserves that bound for each scan it admits, which gives native mode its back-pressure.
- **Streamed input** larger than the in-memory threshold is spilled to an unlinked temporary file through the filesystem gate, the only temporary file Debar makes, gone when it is closed.

**Why.** Every rule above is one a signature can observe, kept, or one it cannot, made deterministic. Pulling parts one at a time is the only order that reproduces where the reference cuts a scan short.

**Consequence.** The scan logic that grew inside the interfaces layer for the harness moves into `debar-scan`, and the input gate is rebuilt to bound its reads, before anything else. Text moves to piece 6, because it is matched through the script normaliser, the first format module. Matching reads such objects through the input gate as "Whole-object matching reads through pages" below records. The full design, with the reference-specific reasoning, is in the study folder.

### 2026-11-27 — The throughput ratchet, the scan profile and a cheaper prefilter, as built

**Decision.** The first piece of the performance track is in place, with these settled:

- **The ratchet.** `acceptance/best-scan-speed.json` records, per architecture and corpus kind, the best instructions per MiB measured as the twice-the-reference requirement counts them. A second requirement in `specs/scan-speed.lazyspec.md` fails a change that scans more than 2 % above a record, and fails one that scans more than 2 % below it until the record is lowered to the new figure, printed in the failure; so a record only tightens, and raising one is a visible edit for a person to decide. The two requirements share one measurement, cached under a key of the binary, the image and the slice generator, since the counts are deterministic.
- **The tolerance is 2 %.** Instruction counts repeat exactly for one binary and input; 2 % absorbs differences between machines of one architecture (a runner against a local virtual machine) and small unrelated changes, and is still well inside any gain worth recording. The x86_64 records were measured under amd64 emulation (OrbStack on Apple Silicon, valgrind in the toolchain image); CI's figures replace them if they differ by more than the tolerance.
- **The profile.** `cargo run --release -p acceptance --bin scan-profile [IMAGE [DEBAR]]` generates the same slices as the requirement, runs cachegrind without cache simulation on each kind and on an empty run, groups each function's own instructions into stages by a table of name rules in the tool, subtracts the empty run per stage and prints instructions per byte per stage and kind beside the twice and fifty times targets (also written as `target/scan-profile/profile.json`). Stage entry functions are marked never to be inlined so their bodies keep their names. Callgrind's toggles and entry dumps were tried first and rejected: its call tracking on the aarch64 binary missed returns and most entries (4 of about 64 entries dumped). Limits: code inlined into a function counts where it is inlined; the type-recognition scan inside typing counts as prefilter and verification.
- **The lever: the prefilter**, the largest stage on every kind (86 to 93 instructions per byte). The per-position tests now run in a loop with no calls, which looks for the next position the precomputed selection filter (four-byte and two-byte) or the armed-part filter admits, and only there does the per-group work; the armed-part filter holds every case variant of each anchor, so no position is lowered to test it; the two-byte filters are fixed-size arrays with no bounds check. The hits, and their order, are those of the previous loops. 31 instructions per position, from 81.
- **No SIMD yet.** The test is a hashed bitset load per position, which vector units without gathers do not speed up; whether baseline intrinsics are safe to call on Rust 1.100 (A13) is still open.

**Why.** The owner's aim of fifty times the reference needs every stage measured and speed once gained kept (the decision before this one); the prefilter was the largest stage everywhere.

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM), on the requirement's slices. No detection changed: Debar's report was byte-identical before and after on the harness's 48,354 built inputs and fixtures, the slices and the system files, and every acceptance test passes.

| Instructions per byte, before → after | text | binary | PDF | OLE2 | tar | system |
| --- | --- | --- | --- | --- | --- | --- |
| Prefilter | 87.9 → 32.8 | 86.4 → 31.2 | 88.7 → 33.7 | 92.6 → 34.3 | 86.4 → 31.3 | 92.8 → 38.0 |
| Digests (MD5 and SHA-256, in software) | 40.0 | 40.0 | 40.0 | 40.0 | 40.0 | 40.0 |
| Second pass search | 0 | 0 | 39.8 | 44.4 | 1.4 | 39.7 |
| Verifying candidates | 31.4 | 29.4 | 29.0 | 26.5 | 22.7 | 39.1 |
| Allocating and copying | 9.3 | 7.8 | 11.4 | 9.6 | 8.7 | 12.6 |
| Selecting signatures | 5.6 | 5.6 | 5.5 | 6.2 | 5.5 | 1.7 |
| Scan total | 176.2 → 122.5 | 171.1 → 117.1 | 218.8 → 165.2 | 221.6 → 164.5 | 166.7 → 112.7 | 228.4 → 175.6 |
| Share of the budget (twice the reference) | 77 % → 53 % | 67 % → 46 % | 86 % → 65 % | 55 % → 41 % | 70 % → 47 % | 55 % → 42 % |
| Times the reference, single-threaded | 2.6 → 3.7 | 3.0 → 4.4 | 2.3 → 3.1 | 3.6 → 4.9 | 2.9 → 4.2 | 3.6 → 4.8 |
| Fifty times the reference would be | 9.1 | 10.2 | 10.1 | 16.1 | 9.5 | 16.7 |
| Wall-clock on the standard corpus, MiB/s, median of 3, before → after (recorded, not gated; a shared machine) | 61 → 76 | 65 → 104 | 21.0 → 21.1 | 23 → 29 | 34 → 46 | 45 → 58 |

On x86_64 (emulated) the same slices run 1.33 times the aarch64 instructions on text and binary and 1.27 to 1.35 on PDF, OLE2 and tar; system files differ by architecture. The real PDF corpus did not speed up: its time goes to stages the slices barely exercise, which the profile should be pointed at next.

**Next levers, by the profile:** the digests (40 per byte on every kind: SHA-256 in hardware behind a safe primitive, A13), the second pass search (about 40 per byte where it runs: the armed anchors through the same call-free filter instead of an automaton built per scan), verification (23 to 39), and the copy of every chunk into the retained buffer.

### 2026-11-27 — The scan core's first slice: the top-level object

**Decision.** Build steps 0 and 1 of the scan core are built to the agreed design, with these choices at this scale:

- **The input gate** is `debar_platform::input::ScannedFile`: the length is fixed when the file is opened, every read is positional, bounded by that length and counted against an allowance, and a read that ends early is `ChangedWhileScanned`. The allowance is eight times the scan-size limit, so a scan may read each byte it counts a fixed number of times; with the limit off there is none. A file that is not a regular file (a pipe) is read once and held in memory up to 16 MiB, until streamed input is designed with piece 9. No page pool yet: the top-level object is read sequentially, pass by pass, in 128 KiB chunks, and the whole-object digests are taken on the first pass when it reads to the end.
- **An object that needs its regular expressions, byte comparisons or image fuzzy hash matched** is handed to matching as `ObjectBytes`, which reads it as the entry "Whole-object matching reads through pages" below says.
- **The layer stack** always holds the top level, so there is always a current layer; nested layers are pushed by the next slice. Weak indicators are dropped until the clean cache needs them.
- **False-positive trust** needs its own digest need (`whole_object_trust_digest_need` in matching), since a database may list false positives without any hash signature.
- **A first-match scan stops at the first strong alert that survives trust**; matching stops the pass at the same window boundary, and the scan core skips the hashes, the logical outcomes and the re-typing after it, as the reference does.
- **Reports within one window are ordered by where the match starts**, not by Debar's anchor, which can lie anywhere in the body. This is what first-match makes observable: a body that is a later part of a longer one is reported after it.
- **The top-level `MaxFileSize` case** reports nothing found and records the limit; the alert for an exceeded limit arrives with the limit alerts in the next slice.
- **`comparison-report` stops at the first strong detection by default**, as the reference does; `--every-match` and `--heuristic-precedence` select the other settings. An incomplete scan fails the command, since the harness's report cannot say so. `measure-scan` scans with the default settings.

**Why.** Each is the smallest form of the agreed design that the top-level object needs, and leaves the stack, the ledger and the report shaped for children, modules, the work budget and the cache.

**Consequence.** The comparison runs without every match as well as with it. Without it the reference and Debar disagree on which name to report on 74 of the 40,001 target-0 built inputs, where two plain bodies start at the same byte, recorded in the harness's first-match ratchet until the reference's order for them is known.

### 2026-11-27 — The scan core's passes per kind

**Decision.** Build step 2 of the scan core is built, with these choices:

- **The image says which kinds are matched again, and as what.** Each kind in the object-kinds section may name a kind its own bytes are matched again as, after its own pass; the part names other data for binary data, compiled Python and AI models. The engine knows no kind by name for this (Constitution §11).
- **The extra pass is chosen by the kind typed from the first bytes**, not by a kind the object's own pass re-types it to, as in the reference.
- **Every pass is a full pass:** patterns of the named kind's groups, then whole-object hashes, then logical outcomes, each alert checked for trust and able to end a first-match scan. The extra pass recognises no types. Digests are taken once per object and reused by each pass that needs them.
- **Each signature is reported at most once per pass**, so a generic signature or a listed hash on binary data is reported twice under every match, as the reference reports it.
- **Kinds whose own bytes are never matched** (HTML typed from its first bytes, ignored kinds) are neither matched nor hash-checked; both rules are now requirements.
- **Not built:** the reference's mail-target pass over text that its own pass re-types to mail, which comes with the mail parser and the script normaliser in piece 6, and runs after the normaliser there.

**Why.** Each reproduces how many times, and as which kind, the reference matches an object's own bytes, which a signature observes through its report count and through signatures for other data (Constitution §2).

**Consequence: two throughput records are raised**, because the reference does the same work. The slices for binary data and tar hold files typed as binary data (every 1 KiB tar slice file is cut short of a full archive), which now get their second full pass; on small files that is the whole matching cost again. Instructions per MiB, aarch64: binary 96,193,508 → 98,252,603, tar 97,169,301 → 104,644,572; x86_64, scaled from CI's calibrated records by the aarch64 ratio since emulation counts fewer instructions than CI: binary 140,131,592 → 143,131,215, tar 141,218,852 → 152,082,872 (CI's figure replaces these if it differs by more than the tolerance). Every kind stays within twice the reference. Taking the second pass's generic-group results from the first instead of matching them again is a matching change for the performance track.

**Measured** in the toolchain image on an Apple Silicon Mac, with the harness's 40,001 built target-0 inputs and its fixtures, with and without every match: no new difference; 75 lines of `debar-known-differences.jsonl` (a generic signature reported twice by the reference and once by Debar on binary data) no longer occur.

### 2026-11-27 — Work is tracked as claimed GitHub issues, as in the owner's other product

**Decision.** At the owner's request, Debar tracks work the way the owner's other product does, with the same semantics, so several agents can work in parallel without taking the same work:

- **Issues and the board.** Work is GitHub issues of type Task, Bug or Feature, in this repository and the comparison harness's, on one project, "Debar" (https://github.com/users/mkhanal/projects/2), linked to both. Its Status is Open, In Progress, In Review or Done; the board sets Open when an item is added and Done when it closes or its pull request merges. Its fields are Branch, Lines changed, Files changed, Why it matters, and the single-select Theme, Kind, Area and Impact, whose options and definitions are Debar's own, held on the board and chosen by `.claude/skills/claim/work-classification.md`. An issue states the problem or outcome, its evidence and how we will know it is met, never the solution.
- **Claims.** An issue is held by the branch in its Branch field while that branch exists on GitHub, or by an open pull request that closes it; one branch may hold many issues, and an issue one branch at a time. Claiming publishes the branch, records it with the status from the branch's pull request, makes the claimant the only assignee, then reads the board again and reports `lost` if a simultaneous claim overwrote it. An unattended run claims by creating `autofix/<n>` on GitHub, which only one run can create. A hand-back labels the issue `agent-blocked`, keeps pushed work on `autofix/<n>-draft` and returns it to Open. The `assign-issue-creator` workflow assigns every new issue to whoever opened it.
- **Skills** `work`, `explore`, `fix`, `build`, `claim`, `pr`, `autofix`, `autofix-schedule`, `worktree` and `work-status`, catalogued in `.claude/README.md`. Debar's lanes replace the other product's: design agreed and recorded here, requirements through `/lazyspec`, tests first, the `signature-expert` for anything about a reference scanner, `cargo xtask check` and the comparison.
- **The scripts are `xtask` tasks in Rust**: `claim`, `check-claim`, `classify-work`, `record-pull-request-size`, `ready-for-review`, `claim-next`, `hand-back` and `issue-brief`, with the claim, queue, board-item, size, classification and brief rules as pure functions tested in `xtask/tests/`, and every GitHub call made through `gh` with the caller's `GH_TOKEN`. They run in the toolchain image like everything else, so the image now carries `gh` (Debian's 2.46.0). Steps that are a few `gh` or `git` commands (`worktree`, `work-status`, scheduling with launchd, cron or T3 Code) are instructions in their skill. The host-side runner a schedule starts, which creates worktrees and starts agent processes outside the image, is a short POSIX shell script, `.claude/skills/autofix/run-unattended`, like `in-toolchain`.

**Where Debar differs, on purpose.**

- **A push to `main` may land claimed work** without a pull request, when whoever directs the work asks for it (AGENTS.md, "Handing work to an agent"): the commit carries the `Closes` lines and the branch is deleted after the push.
- **`needs-decision`** labels an issue that waits on a person's decision; unattended runs pass it over like `agent-blocked`. The other product has no such label; its product labels are not copied.
- **The board does not add issues by itself.** A user-owned project's auto-add workflow cannot be configured through the API, so issues are created with `--project Debar`, and a claim or classification adds any issue that is missing. The other built-in workflows were copied with the board.
- **No local cache** of the board's fields and item ids: each task reads them from GitHub, a few calls more for the same answers.
- **No diagram evidence gate** in `ready-for-review` and no screenshot rules in `pr`: Debar has no diagrams directory or screens; its evidence is text.
- **The T3 Code schedule loops in its own conversation** rather than through a runner script, since `t3` runs on the host; launchd and cron run `run-unattended`.
- **Lockfiles** left out of a pull request's size are `Cargo.lock` files.

**Why.** Parallel agents in separate worktrees need one place that says who holds what, checked and changed atomically enough that two never start the same work; the owner chose the workflow already proven on the other product.

**Consequence.** AGENTS.md: work starts by claiming its issue, and hands in through the `pr` skill. Harness issues are claimed on the board by hand until the harness repository has the tasks.

### 2026-11-27 — A filtered second pass and cheaper verification, as built

**Decision.** The second step of the performance track, with these settled:

- **The second pass searches through a filter, not an automaton.** The armed signatures' anchors (at most 8,192 programs, as before; above that the image's stored second-pass tables) are put, per scan, into a 65,536-bit filter of their first two bytes (every case variant for case-insensitive anchors) and a table hashed on those two bytes, case-folded. The search tests eight positions per branch against the filter, and only where one may hold looks the position up in the table and compares the whole anchor as one word. The hits, and their order at each position (exact anchors before case-insensitive ones, two-byte before four-byte, then the order the signatures were armed in), are those the automaton gave. `aho-corasick` is no longer a dependency of Debar's own code. The search state is at most 296 KiB per scan, from 1.4 MiB, so the largest per-scan logical state is 3.7 MiB (Windows executables), from 4.8 MiB.
- **A candidate is ruled out by its anchor first.** A candidate with one possible start whose anchor sits at a fixed distance in its program is dropped when the object's bytes there are not the anchor, before its signature record or program is read. This is what most placed candidates are: the signatures tied to an offset are verified on every object, and on a small text file they are about 3,600.
- **A run is matched only where its first exact byte occurs.** For a run of bytes tried at a range of starts, the starts are found by searching for the first byte the run fixes exactly, eight bytes to a word in safe code, or by testing the first byte where none is fixed (`memchr` measured within 0.6 instructions per byte of this, and is not used: its unsafe code has no recorded review, Constitution §18); a candidate stops at its earliest match, which is all it needs.
- **The x86_64 records come from CI's runners, not from emulation.** Instruction counts under amd64 emulation on Apple Silicon ran 2 to 4 % below those of CI's ubuntu-24.04 x86_64 runners on the same binary, more than the tolerance, so the records measured under emulation failed CI. This is a calibration, not a loosening: each x86_64 record is CI's figure for the code before this step, scaled by this step's speed-up as measured under emulation, and is replaced by CI's own figure if that differs by more than the tolerance. The aarch64 records stay measured locally, which CI's arm64 runners confirm.
- **The set of starts holds its first range inline**, so a candidate with one range of starts, nearly all of them, allocates nothing.

**Why.** The profile of the first step put the second pass search (about 40 per byte where logical signatures arm it) and verification (23 to 39) next after the prefilter; the digests are being reorganised with the scan core and were left alone.

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM), on the requirement's slices. No detection changed: Debar's report was byte-identical before and after on the harness's 46,844 built inputs and fixtures, with and without potentially unwanted signatures, on the slices, the toolchain's system files and the standard corpus (6,387 files), and every acceptance test passes.

| Instructions per byte, before → after | text | binary | PDF | OLE2 | tar | system |
| --- | --- | --- | --- | --- | --- | --- |
| Second pass search | 0 | 0 | 39.8 → 7.0 | 44.4 → 7.1 | 1.4 → 0 | 39.7 → 12.3 |
| Verifying candidates | 31.4 → 11.0 | 29.4 → 8.6 | 29.0 → 12.6 | 26.5 → 8.5 | 22.7 → 9.9 | 39.1 → 25.9 |
| Allocating and copying | 9.3 → 3.2 | 7.8 → 2.6 | 11.4 → 4.2 | 9.6 → 3.1 | 8.7 → 3.0 | 12.6 → 5.4 |
| Prefilter (unchanged) | 32.8 | 31.2 | 33.7 | 34.3 | 31.3 | 38.0 |
| Digests (unchanged) | 40.0 | 40.0 | 40.0 | 40.0 | 40.0 | 40.0 |
| Selecting signatures (unchanged) | 5.6 | 5.6 | 5.5 | 6.2 | 5.5 | 1.7 |
| Scan total | 122.5 → 95.4 | 117.1 → 90.7 | 165.2 → 108.2 | 164.5 → 102.1 | 112.7 → 92.4 | 175.6 → 127.2 |
| Share of the budget (twice the reference) | 53 % → 42 % | 46 % → 36 % | 65 % → 43 % | 41 % → 26 % | 47 % → 39 % | 42 % → 30 % |
| Times the reference, single-threaded | 3.7 → 4.7 | 4.4 → 5.5 | 3.1 → 4.7 | 4.9 → 7.8 | 4.2 → 5.1 | 4.8 → 6.6 |
| Fifty times the reference would be | 9.1 | 10.2 | 10.1 | 16.1 | 9.5 | 16.7 |
| Wall-clock on the standard corpus, MiB/s, median of 3, before → after (recorded, not gated; a shared machine) | 70 → 106 | 107 → 125 | 53 → 62 | 68 → 97 | 88 → 92 | 25 → 41 |

The stage rows were profiled before this change met the scan core's first slice and with `memchr` in place of the safe byte search; the shares, the multiples and the records are measured on the code as committed, which runs within 1 % of those totals (HTML 2.3 per byte).

A 1 KiB text object costs 2.4 M instructions beyond the scan's start, from 5.0 M. The HTML slice, not matched raw, falls from 4.3 to 2.0 per byte.

**Why the real PDF corpus did not speed up.** Profiled with cachegrind over its 396 PDFs (104 MiB): 209 instructions per byte before this step, 167 after, against 108 on the PDF slice. The difference is whole-object matching, 54.6 per byte on real PDFs and 3.0 on the slice, nearly all of it Debar's backtracking matcher (51 per byte: the machine 22.3, the search loop 16.8, reading each instruction from the image 12.1). One logical signature does it, `Pdf.Exploit.CVE_2019_5067-7054139-0`: its regular expression holds a back-reference, so no linear engine can run it, and its trigger is `/Parent` and `/Kids`, which every real PDF holds and the generated slice does not. So the expression is searched over the whole of every PDF.

**Next levers, by the profile:** the digests (40 per byte on every kind); the prefilter (31 to 38); on real PDFs, a necessary condition checked in linear time before the backtracker (the expression with each back-reference widened to the language of its group, compiled when the image is built: if it finds nothing, the backtracker cannot match either, and a search it gives up counts as no match too), and reading each backtracking program once instead of per instruction; on system files, the cost per anchored candidate (25.9 per byte, mostly the lookups `verify` does before it reaches the bytes); and placing the signatures tied to offsets on every object (about 0.9 M of a small object's 2.4 M instructions), which could be sorted when the image is built.

### 2026-11-27 — Memory safety, as enforced

**Decision.** Constitution §18 is held by these checks, each of which fails a change that breaks it:

- **The promise in every root.** Every crate root outside the platform library, its integration tests, examples, binaries, build scripts and every fuzz target included, begins with `#![forbid(unsafe_code)]`, as well as inheriting `unsafe_code = "forbid"` from the workspace lint table. `cargo xtask unsafe-code` reads every target from `cargo metadata`, for the workspace and for `fuzz/`, and fails on a root without it, so a new crate or test cannot omit it.
- **The inventory.** `UNSAFE_BLOCKS` in `xtask/src/unsafe_code.rs` lists each file allowed unsafe code and how many blocks it holds: `crates/platform/src/mapped_file.rs` (the mapping) and `crates/platform/src/effective_user.rs` (`geteuid`), one each. `cargo xtask unsafe-code` counts `unsafe` blocks in every tracked Rust file, ignoring comments and strings, and fails on a block in an unlisted file, a count that differs, or any unsafe function, implementation, trait, extern block or attribute anywhere, so the platform layer's interface stays safe and every unsafe operation is a block.
- **One operation per block, each stated.** The workspace and the three crates with their own lint tables deny `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`, `unnecessary_safety_comment` and `unsafe_op_in_unsafe_fn`. Miri runs the platform crate's tests on every change; it cannot run file-backed mappings, and runs `geteuid`. No outside data reaches either block: the mapping's bytes reach the image reader, which is fuzzed (`image_open`, `image_sections`).
- **Shared memory only in a form others cannot change.** `MappedFile::open` maps only an `UnchangeableFile`: a regular file with no write permission for anyone, owned by the user Debar runs as or by the administrator. Anything else is refused with an error naming the file, before a byte is mapped. The compiler publishes its image through `publish_read_only_file`, which creates the partial file with mode `0444` and moves it into place. Cost: one `fstat` and one `geteuid` at start, no memory. Requirements in `specs/signature-databases.lazyspec.md`.
- **Dependencies' unsafe code.** `cargo xtask dependencies` scans the source of every registry package in the resolved graph of the workspace and of `fuzz/`, for both release targets, and fails while one with unsafe code has no review in `unsafe-reviews.toml` at its exact version, or a review names a package that no longer needs one. Each review says what the unsafe code does, whether the product or only the tools reach it, and what was read.

**Why.** Each clause becomes a check a change cannot pass by accident. The unsafe-code counter is a few dozen lines of xtask reusing one lexer for Debar's files and its dependencies', where cargo-geiger would add a tool for one number. The review list is ours rather than cargo-vet's: cargo-vet records audits against broad criteria and would begin by exempting every crate, which records nothing about unsafe code; the list records exactly the review §18 asks for, and a version bump voids it. cargo-vet stays in the toolchain for wider audits.

**Considered, for the mapped image.** A private copy of the image (sound everywhere, but about 90 MB of private memory and of reading at every start, against budgets of 64 MiB and 50 ms); reading through a gate that copies out of the mapping (every lookup and filter probe would copy, and truncation still raises `SIGBUS`); a sealed memfd (immutable, but each process would copy the file into it, unless a long-lived process hands it out); file leases (they notify, they do not prevent); fs-verity (the kernel refuses every write and truncation, even the administrator's, at no private-memory cost, but needs a filesystem and kernel with it enabled, which neither the CI runners' nor the development machines' filesystems have been shown to be). Permissions and ownership were chosen because they hold on every filesystem today at no cost.

**Not yet closed.** The administrator, the owning user after making the file writable, and writers outside the local kernel's permission checks (network and userspace filesystems) can still change or shorten a mapped image. The `// SAFETY:` line on the mapping says so. Issue #26 holds the problem for the owner.

### 2026-11-27 — Parity is the verdict and the set of detections, not their order

**Decision.** For the same file, databases and settings, Debar gives the reference scanner's verdict; asked for every detection, the same set of names; asked for one, a name the reference reports for that file when asked for every detection, of the same class (Constitution §1). The order detections are found in, and how often one repeats, are not part of the result. Native mode offers every detection on request.

**Why.** The owner set parity as: the input is what is scanned, the output is what is wrong with it. Order never changes a verdict: whichever strong detection comes first, the file is infected and potentially unwanted findings are held back the same way. It only changes which genuine name is shown when a file matches several signatures. Reproducing the reference's order needed its load-order hashing and, for some ties, its memory addresses, which cannot be computed at all.

**Replaces** the requirement of the same name in single-detection mode implied by the earlier wording of Constitution §1, and the plan to replay the reference's anchor order in the compiler.

### 2026-11-27 — People choose their signature sources

**Decision.** A signature source is one publisher's signatures in a supported format, carrying where it is fetched from, how it is verified, the terms it may be used under and how often it changes. Each deployment chooses its sources by configuration. The updater fetches and verifies each source by its own rules; the compiler builds every chosen source into one image; every detection names the source it came from. Sources come in three steps after the first release (ROADMAP pieces 10 to 12): third-party sets in the first format, a second format with its own reference scanner, and hash and indicator feeds.

**Why.** The owner wants other publicly available signatures usable on top of the first format's official databases, and each deployment to decide what it trusts. The engine already knows no format (Constitution §11), so a source is configuration plus, for a new format, a new part.

**Consequence.** Parity (Constitution §1) holds per format against that format's reference scanner loading the same chosen sources. A source's terms are checked before it is used: some public sets allow free use but forbid redistribution, which bears on a hosted service distributing compiled images. Replaces the deferred item "More signature formats".

### 2026-11-27 — Whole-object matching reads through pages

**Decision.** Matching after the walk takes the object as `ObjectBytes` (the trait now lives in the platform layer's input gate, beside `ScannedFile`) instead of one in-memory slice, so a file up to the file-size limit is scanned to its end:

- **An object of at most 4 MiB is read whole** into memory and matched as before, by `regex-automata`'s own search.
- **A larger one is read through a pool of 32 pages of 128 KiB** (4 MiB), most recently used kept, owned by that one call and freed after it. Regular expressions in the image run their forward automaton over the pages and their reverse automaton back from the match end, with the same start, look-behind and end-of-input rules as `regex-automata`'s search, skipping bytes an accelerated state stays on. One compiled from its text at scan time runs as `regex-automata`'s lazy automaton the same way, with its cache never given up. The backtracking matcher reads its subject through the same pages, and a byte comparison reads its bytes from the input gate.
- **A read that fails part-way ends the scan `Incomplete`** with the input error (`PatternScanError::Input`, reported by the scan core as `ScanFailure::Input`); none is taken as the end of the object.
- **Every page read is counted against the scan's read allowance**, so each regular expression searching a large object to its end reads it once more. At eight times the scan-size limit, a 100 MiB file allows about thirty such searches before the scan ends `Incomplete`; none of the pinned databases' expressions came near it on the files measured.

**Measured.** A 100 MiB file whose six expressions (four in the image, one compiled from its text, one backtracking) are matched to its last byte: peak heap 4.13 MiB above a run that scans nothing (`valgrind --tool=massif`), 0.47 s to scan on an arm64 Mac in the toolchain image (`debar measure-scan`, 214 MiB/s), and the reference's set of detections. The streamed searches cost about 7 instructions a byte for an automaton in the image and 20 for one compiled at scan time. The scan-speed slices are at most 2 MiB, so they take the held path and their figures do not move.

**Why.** Memory mapping a scanned file was rejected (truncation raises SIGBUS), and holding the object whole costs its size in private memory. Pages keep a scan within its 32 MiB bound at any object size, and the held path keeps the measured speed of every object the benchmark corpus holds.

**Consequence.** The 16 MiB cap and `ScanFailure::TooLargeToHoldWhole` are gone, which answers open item A6 of the matcher design. Two requirements now hold this: "A File Up To The File-Size Limit Is Scanned To Its End" and "Scanning One File Holds At Most 32 MiB Of Memory".

### 2026-11-27 — SHA-256 in hardware, through the maintained digest crates

**Decision.** The digest crates move to `md-5` 0.11.0, `sha1` 0.11.0 and `sha2` 0.11.1, whose SHA-256 and SHA-1 run on the CPU's SHA instructions on arm64 as well as on x86_64, chosen at run time. No code of Debar's own changes; the unsafe code of each new or changed crate (`block-buffer` 0.12.1, `cpufeatures` 0.3.1, `hybrid-array` 0.4.15 and the three hashes) is reviewed in `unsafe-reviews.toml`.

- **The maintained crate, not our own.** On arm64, `sha2` 0.10 kept its hardware backend behind its `asm` feature, which also replaces the x86_64 SHA-NI path with `sha2-asm`'s software assembly and adds a C build; a platform-layer primitive of our own would be new unsafe code for what a reviewed crate already does. 0.11.1 is preferred to 0.11.2 (two days old), which changes only RISC-V and SHA-512 backends Debar does not use.
- **Every digest computed today is needed.** The whole-object need rule (an entry at the object's exact size, or of any size) asks for MD5 and SHA-256 on every object, because the pinned databases hold entries of any size for both: 11 MD5 and 2 SHA-256, all whole-file detection (`awk -F: '$2=="*"{print FILENAME, length($1)}'` over the unpacked `.hdb`, `.hsb`, `.hdu`, `.hsu`, `.fp` and `.sfp` files). No trust entry needs a digest at the sizes measured, and SHA-1 is not computed. So no digest can be skipped without changing what a signature observes.
- **MD5 is now the digest cost.** In software it is 9.6 instructions per byte (`md-5` 0.10.6 and 0.11.0 alike, 16 MiB under cachegrind), as much as the whole fifty-times budget on text (9.1), binary (10.2), PDF (10.1) and tar (9.5). No CPU Debar targets has MD5 instructions, and a stream's steps depend on each other, so vectors do not help.
- **x86_64 is unchanged where it is measured.** Valgrind does not run SHA-NI, so the scan profile and the ratchet on x86_64 still count software SHA-256: about 1 % fewer instructions under amd64 emulation, inside the tolerance, so the x86_64 records stay. On x86_64 hardware SHA-NI was already used before this change.

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM). No detection changed: Debar's report (detections, verdict, type and the object's SHA-256) was byte-identical before and after on every eighth of the harness's 40,063 built inputs, sorted by path, and its fixtures (5,009 inputs), with and without every match, and every acceptance test passes.

| Instructions per byte, before → after | text | binary | PDF | OLE2 | tar | system |
| --- | --- | --- | --- | --- | --- | --- |
| Digests (MD5 and SHA-256) | 40.0 → 11.2 | 40.0 → 11.2 | 40.0 → 11.2 | 40.0 → 11.2 | 40.0 → 11.2 | 40.0 → 11.2 |
| Scan total | 96.0 → 67.5 | 93.2 → 64.8 | 108.4 → 80.0 | 102.4 → 73.9 | 99.2 → 70.9 | 126.3 → 98.0 |
| Share of the budget (twice the reference) | 42 % → 30 % | 37 % → 26 % | 43 % → 32 % | 25 % → 18 % | 42 % → 30 % | 30 % → 24 % |
| Times the reference, single-threaded | 4.8 → 6.8 | 5.4 → 7.8 | 4.7 → 6.3 | 7.9 → 10.9 | 4.8 → 6.7 | 6.6 → 8.5 |
| Fifty times the reference would be | 9.1 | 10.2 | 10.1 | 16.1 | 9.5 | 16.7 |
| Wall-clock on the standard corpus, MiB/s, median of 3, before → after (recorded, not gated; a shared machine) | 76 → 125 | 85 → 117 | 43 → 51 | 79 → 103 | 71 → 110 | 56 → 67 |

Other stages are unchanged within 0.5 per byte. Under amd64 emulation the digest stage goes from 63.5 to 62.1 per byte.

**Next levers, by the profile:** the prefilter (32 to 38 per byte), verification (9 to 25), and MD5 (9.6 on every object), which puts fifty times out of reach on text, binary, PDF and tar while the need rule asks for it on every object.

### 2026-11-27 — Embedded objects, re-typed objects and their limits, as built

**Decision.** Build step 3 of the scan core is built, with these choices:

- **Logical outcomes are one ordered sequence.** Matching returns detections, rescans as another kind and program triggers as `LogicalEvent`s in evaluation order; the scan core handles each in turn, so a rescan's child is scanned at its signature's place and a first-match abort inside it ends the evaluation.
- **Type matches are reported at every offset in an object's own pass.** There a type-recognition pattern is not marked done after its first match, so every offset it matches is a `TypeFound`. Typing from the first bytes weighs every offset too, as decided below ("Typing from the first bytes weighs every mark it finds").
- **The image says what a kind found at an offset does.** Each kind in the object-kinds section may be recorded at an offset and then either do nothing yet, re-type the object in place, or be scanned as an embedded object of a named kind, starting a fixed number of bytes before the match, each with a host condition (any, only in, not in). The typing rules carry how many offsets are recorded per object. The part writes these from its tables, dropping the action of a kind whose engine feature is switched off; the engine knows no kind by name for this (Constitution §11).
- **The walk** takes the recorded offsets in Debar's order (by offset), skips offset 0 and any offset not beyond the last one taken, and marks each taken offset as soon as it is taken. An embedded object is a window from there to the end of its parent, scanned with the given kind, no typing and no type recognition of its own. A re-typed object (a handler-type rescan) is a window over the same bytes, scanned with recognition on, and not rescanned again. A rescan refused at its push ends that pass's logical outcomes and loses the walk and the found-type re-type, as in the reference.
- **Layers** are pushed for every child, after the child is admitted against the limits and the recursion limit, and counted again when scanned; ids are given at the push, so a child refused before it has none. A popped layer's evidence merges into its parent unless trusted. `ObjectContext` holds the ancestors' current kinds and whether the layer is re-typed.
- **Limits.** The recursion limit is `Limits::deepest_level`; every refusal records a `LimitEvent`, marks the layers from the current one up not to be cached (`FinishedObject::cacheable`), and, when `alert_on_limits` is set, raises the first limit of the scan as a potentially unwanted alert whose name the image gives (a new engine-alerts section, written by the part).
- **`comparison-report`** takes the reference's limit options (`--max-files`, `--max-scan-size`, `--max-file-size`, `--max-recursion`, `--alert-exceeds-max`), writes one record for each object that was typed, and attributes a detection on an untyped layer to its nearest typed ancestor.
- **Not built, recorded:** children that need a format module's header check (ZIP, CAB and ARJ self-extracting archives, executables found in executables, ZIP or OLE2 files) and the MBR check before re-typing are only recorded and taken, so they move nothing; the reference's walk order is its recording order (unsorted, multi-part bodies recorded at their last part with earlier starts, window-overlap duplicates), Debar's is by offset; an executable marker in an executable, ZIP or OLE2 host is not counted towards the offset cap; under every match the reference drops a 128 KiB window's found type when an Aho-Corasick body matched in it, which Debar does not reproduce.

**Why.** Each rule is the reference's, read and measured in the study folder ("The embedded-object walk exactly"), and each changes which objects a signature sees.

### 2026-11-27 — The pass as other data reuses the groups the object's own pass matched, as built

**Decision.** Binary data, compiled Python and AI models no longer match the generic group a second time when their own bytes are matched again as other data:

- **Matching returns what each group it matched found** (`PatternOutcomes::matched_groups`): per group, its pattern detections with the end of each match, and its logical outcomes evaluated on their own. `PatternScan::reusing` takes them: a group of the new selection that the earlier pass matched is not matched again, its detections are re-ordered by the new selection's report windows and group order, and its logical outcomes take its place in the evaluation order, so the outcomes are those of matching every group again. Only the groups not matched before read the object; with none, the object is not read again.
- **A group is reused only when matching it again must give the same outcomes:** the earlier pass ran to its end (no strong match stopped it without every match), found no type in that group, was for an object of the same length, the same every-match setting and image fuzzy hash, and neither pass resolves executable offsets. Otherwise the group is matched again, as before.
- **The image has a selection filter for the groups a kind is matched again with beyond its own** (target 14 for binary data), so the remaining groups are prefiltered when a database has signatures for them. The pinned databases have none, so for them the pass as other data matches nothing again and keeps only its hash lookups and its alerts.

**Why.** The reference's pass as other data matches the generic group over the same bytes, settings and conditions as the object's own pass, so the generic group's outcomes are the same in both; matching it twice cost the binary and tar slices the whole matching cost again on small files (issue #30).

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM). No detection changed: Debar's reports were byte-identical before and after, with and without every match, on 6,000 of the harness's built inputs drawn with seed 30 and its fixtures, and on 4,000 of those inputs prefixed with 20 bytes that type them as binary data (3,952 with detections); every acceptance test passes.

| Instructions per MiB, aarch64, before → after | binary | tar |
| --- | --- | --- |
| Scan total | 67,846,531 → 65,848,605 | 74,235,278 → 66,965,267 |
| Selecting signatures, per byte | 6.1 → 5.6 | 8.2 → 5.5 |
| Verifying candidates, per byte | 9.7 → 9.2 | 12.1 → 9.9 |
| Prefilter, per byte | 31.9 → 31.2 | 31.9 → 31.3 |

Both are back to where they were before the pass as other data was added, less the hardware SHA-256 gain since (binary 65.8 M, tar 66.8 M). The other kinds move by under 1 %. The x86_64 records are lowered by the same share of what the pass as other data had added there, 97 % (binary 143,131,215 → 140,220,715, tar 152,082,872 → 141,517,172), not measured natively; CI's figures replace them if they differ by more than the tolerance.

### 2026-11-27 — The format-module interface, as built

**Decision.** Build step 4 of the scan core is built, with these choices:

- **The interface is its own layer's crate, `debar-formats`,** below the scan core (Constitution §10), so a module depends on it and never on the scan core. It holds `FormatModule` (the kinds it claims, its stage, `open`, and an optional `header_check`), `PartSource` (pulled with `next`), `ModuleOutput` (a part, a container entry or a fact), `Part` with its bytes (a window of the object, bytes produced in memory, or a regenerable producer behind `ObjectBytes`) and its role (a child, typed from its bytes unless a kind is given, or a normalised view matched as a kind), `ModuleContext`, `ModuleError` (input or damage), `Fact`, `Limit` and `Object`. `BUILT_IN_MODULES` lists the modules `scan` uses; adding a format adds a module there and changes nothing in the scan core. `scan_with_modules` takes another list, for tests.
- **`Object` is a shared, cheaply cloned window** (`Rc`) onto the top-level bytes, produced bytes or a producer, so a layer, a module and its producers can all hold the bytes they read without borrowing from the scan core's stack. Layers hold `Object`s in place of the borrowed window.
- **The steps.** For each object: its kind's modules of the before-own-bytes stage, its own bytes, the extra pass, then the after-own-bytes stage. A re-type in the walk or after it runs the new kind's before-own-bytes modules at that point. The scan core asks for one output at a time and scans a part completely before asking again; a strong first-match alert anywhere ends the module and the scan.
- **Limits stay the scan core's.** A part is admitted at its push and counted when scanned, like any child. `ModuleContext::admit` lets a module check before it extracts; a refusal there is recorded by the scan core as the module returns. The context tells the module how its last part ended (scanned, trusted or refused for which limit), because what follows differs by format: ZIP goes on after a member refused for size and stops at its own file count, TAR stops at any refusal, HTML stops its views at the first that does not succeed.
- **Views** are pushed (a level, the limits checked) and never counted; only an empty view is skipped. They get a full pass of their kind with no type recognition: patterns, whole-object hashes, false-positive trust and logical outcomes, so a handler type can re-scan from one. They are invisible to container conditions and to the object observer.
- **A container entry** is tested against the container signatures on the container's layer as the module yields it, before its part.
- **Header checks.** When a found-at-an-offset kind is scanned as a kind whose module has a header check, the check decides: a failure makes no object, a length makes the object that long (zero meaning the rest, a length past the end cut to it) and moves the walk's last-taken offset to its last byte, so archives inside it are not taken.
- **Damage** ends that module's parts and becomes the fact `BrokenStructure` on the object; what its earlier parts found is kept and the steps go on. A read error from the input gate ends the scan `Incomplete`.
- **Facts** are format-neutral (macros, scripts, executable content, encryption, document actions, external links, a kind that disagrees with the name, expansion, overlapping parts, broken structure, unsupported variants), recorded per object, each at most once, and reported only when `ScanSettings::facts` asks.
- **Memory.** Produced bytes held across the stack are bounded at 16 MiB per scan (`MOST_PRODUCED_BYTES_HELD`); the context gives a module the room left, and a module over it must give a regenerable producer instead; producing more is a scan failure, a defect of the module. Views, entries and facts, which no limit counts, are bounded at 100,000 per scan, beyond which the scan fails; each limit is recorded once per object. These bounds are Debar's, invisible to a signature.
- **Proof** is a test-only container, `crates/scan/tests/modules/test_container.rs`, used by the requirements in `specs/container-parts.lazyspec.md` and by the fuzz target `scan_core`, which drives it from arbitrary input under limits drawn from the input and asserts no object deeper than the limit, no more objects than the file-count limit, and no allocation past 32 MiB above the heap held before the scan (the `cap` allocator, tests and fuzzing only).

**Measured.** A container nested three deep, each level decoding to a 24 MiB part, scanned with every part read to its end: 727,808 bytes of peak heap above what was held before the scan (`cargo test -p debar-scan --test container_parts_lazyspec`, debug build, toolchain image on an Apple Silicon Mac). The fuzz target ran 237,782 inputs in 300 s without a finding.

**Why.** Pulling one output at a time is what lets limits, cut points and first-match stops fall where the reference's order puts them; everything a module would need the scan core for is either an output it yields or a question the context answers, so a module needs nothing above its layer.

**Not built, recorded:** no real format module exists yet; the offset a re-type at an offset hands its parser (ISO 9660 and UDF) and the MBR check before re-typing; the ZIP header check's own container-signature test (no pinned container signature names a kind a self-extracting host can have); `Decrypted` inherited by children; native mode's wider reach (ZIP64, PDF attachments), which comes with the module that needs it.

### 2026-11-27 — The scan time limit as a work budget, as built

**Decision.** The scan time limit (`Limits::longest_scan`, `comparison-report --max-scan-time MILLISECONDS`, default 120,000, 0 switches it off) is built as the agreed design says, with these choices:

- **The unit of work is one byte-equivalent,** charged where the scan does work in proportion to its input: each 128 KiB chunk fed to a pattern pass (every pass: own bytes, the second pass, the pass as other data, views), charged before the chunk is matched, so the cut falls at a chunk boundary as the reference's falls at a window; each byte a regular expression's automaton searches in whole-object matching; and each instruction a backtracking expression executes, checked inside the search, so no expression runs past the budget. Admissions and counts check the budget (first, as the reference checks its clock first) but charge nothing; logical evaluation and byte comparisons charge nothing, since the image bounds them per object and the limits bound the objects. Format modules charge through the bytes of the parts they hand over; a module's own decoding is charged when the first real module needs it (piece 6).
- **Matching meters, the scan core owns the budget.** `debar_matching::WorkMeter` is charged by the scan core for the chunks it feeds and lent to `PatternScan::match_whole_object_within`, which returns `WholeObjectEnd::OutOfWork` when it runs out; `PatternScan::cut_short` gives the detections found before a cut. `match_whole_object` and every other entry keep their meaning, unmetered.
- **When the budget is spent** the whole scan stops: the body detections already found in the pass are kept, the object's hash and logical signatures are not evaluated, the limit is recorded, the layers above are marked not to be cached, and the alert `ScanTimeLimitExceeded` (named `Heuristics.Limits.Exceeded.MaxScanTime` by the signature-format part) is raised only under `alert_on_limits` and only if no limit alerted before. The scan completes with its verdict. This is what the study measured the reference doing on a timeout.
- **The conversion constant is 31,590 units per millisecond,** written into the code. Calibrated once: Debar's work on the standard corpus's system files (`debar measure-scan`, which now prints `work_units`: 666,858,070 for the 2,424 files) over the reference's median single-threaded scan time of the same files (21.11 s, study knowledge "Baseline: scan speed"). The system files are the part where both scanners scan nearly the same content; on kinds the reference scans more slowly (PDF, archives), Debar's budget is relatively larger, so Debar never stops a scan the reference, on the measured machine, would finish. At the default the budget is 3.79 × 10⁹ units, above the 1.12 × 10⁹ a scan of 400 MiB of such content takes, so it does not bind within the other limits' defaults.
- **The harness is unchanged.** Its inputs are far below the default budget.

**Measured.** Instructions per MiB on the ratchet's slices, aarch64, before → after: text 70,714,192 → 70,821,706 (+0.15 %), HTML 2,304,975 → 2,321,845 (+0.73 %), binary +0.06 %, PDF +0.15 %, OLE2 +0.11 %, tar −0.02 %, system −0.04 %; all within the 2 % tolerance, records unchanged.

**Not built, recorded:** the daemon's optional wall-clock watchdog (piece 9); bytecode timeouts (piece 7). How the reference's clean cache treats an object its time limit cut short is a difference for a person to weigh with the other time-limit differences (study notes); Debar never caches a layer above a limit.

### 2026-11-27 — Typing from the first bytes weighs every mark it finds

**Decision.** Typing a text or binary object from its first 1,024 bytes weighs every place a type pattern completes, in scan order, as the reference does; correctness comes first, since the type decides which signatures run (Constitution §1). Decided by the supervisor; built with these choices:

- **Two scans only when order can matter.** The first-bytes recognition scan still takes each pattern's first match (`GroupSelection::TypeRecognitionOnly`). Only when one of the kinds found always replaces (`RecognitionRank::always_replaces`) does typing scan the same bytes again with every offset weighed (`GroupSelection::TypeRecognitionAtEveryOffset`). Without such a kind the winner's priority only rises, so a repeated mark can never win and the first matches give the reference's answer.
- **A pattern in parts that gives the type starts again.** In the every-offset scan, matching keeps the running winner by the image's ranks (`RecognitionRank::replaces`, which the scan core's winner rule uses too) and forgets a multi-part pattern's remembered parts when its completion replaces the type, so it counts again only from a new first part; a completion that does not replace keeps them. This is the reference's rule (study notes, file-typing "Step 7 exactly", cases d25 to d38).
- **Test.** `Every Mark In A File's First Bytes Is Weighed In The Order It Is Found` (specs/file-typing.lazyspec.md) runs the cases the reference was run on through the official image. The case where an excluded self-extracting kind masks an XDP mark (d29) is left out: Debar's walk then re-types the object as XDP in place, and which type the comparison records for that object is a question about the walk, not about typing.

**Measured.** Instructions per MiB on the ratchet's slices, aarch64, before → after: HTML 2,321,846 → 2,330,339 (+0.37 %), text, binary, PDF, OLE2, tar and system within ±0.02 %; all within the 2 % tolerance, records unchanged. x86_64 not measured natively; the same code path runs, so a similar change is expected and CI's ratchet checks it.

### 2026-11-27 — Small objects pay for what they hold, not for every signature tied to an offset, as built

**Decision.** The cost of starting to scan an object is measured on small objects and kept as a ratchet, and the setup that cost every object the same whatever it held is gone:

- **Signatures tied to an offset are found by their anchor.** A signature placed a fixed distance from the start, whose first part has an anchor at a fixed displacement, is no longer listed for placement on every object: the image holds it in a table sorted by where its anchor must lie and by the anchor's bytes and case. Placement waits for the object's first bytes, looks up each anchor position the object reaches, and places only the signatures whose anchor is there (and every one whose anchor lies beyond the bytes fed so far, as before). The others are placed as before. A dropped candidate is one the verifier would have ruled out by its anchor with no other effect; the queue stays ordered by anchor, so whether a first-match scan stops is decided as before. The layout version is 7.
- **A program with no context before it** takes its starts as they are, instead of adding them one at a time.
- **An expression record is read only when it may run**: its trigger flags and signature are tested on the stored entry first.
- **A regular expression's reverse automaton is read only when the forward one finds a match end**, and **each automaton in the image is validated once per opened image** (`Image::validated_automaton`), not on every object: validating the 44 KiB automaton of one PDF signature's expression cost 156,000 instructions on every PDF.
- **A candidate's full program is read only after its header has passed** the anchor, already-detected, chain, category and armed checks.
- **The measure.** `scan-profile` prints a second table, instructions per small object by stage, over 64 generated objects of 1 KiB of each kind and the toolchain image's system files of at most 16 KiB (`acceptance/src/small_object_cost.rs`), against twice and fifty times the reference's measured time per object. The requirement "Debar Never Spends More On A Small Object Than Its Best Measured Cost" ratchets it as the per-kind records do, in `acceptance/best-small-object-cost.json`.
- **The reference's time per small object** is measured in the study folder ("Raw scan per small object" in the scan-speed baseline): about 1.6 to 4.5 ms per object, nearly all of it the same for every object. The calibration keeps the least of three passes, the strictest target.

**Why.** Real corpora are mostly small files (the system part of the standard corpus is 2,424 files in 237 MiB), and per-byte gains did not reach them (issue #6): a 1 KiB text object cost 2.4 M instructions, 0.9 M of them placing about 3,300 signatures tied to offsets that nearly never matched.

**Measured** on the pinned databases, in the toolchain image on an Apple Silicon Mac (aarch64 Linux VM). No detection changed: Debar's reports were byte-identical before and after, with and without every match, on 6,000 of the harness's built inputs drawn with seed 6 and its fixtures, and on the scan-speed slices, the small objects and every file of the toolchain's `/usr/bin` (897 files); every acceptance test passes.

| Instructions per small object, aarch64, before → after | system | text | html | binary | PDF | OLE2 | tar |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Selecting signatures | 656,531 → 17,768 | 703,468 → 17,307 | 7,959 → 3,115 | 703,878 → 17,712 | 690,766 → 19,377 | 783,391 → 17,202 | 706,092 → 20,658 |
| Verifying candidates | 1,450,706 → 663,217 | 1,045,798 → 189,453 | 200,130 → 69,943 | 991,897 → 135,631 | 830,000 → 175,166 | 872,284 → 151,799 | 1,121,832 → 264,996 |
| Whole-object matching | 137,655 → 16,645 | 123,636 → 10,379 | 0 | 123,815 → 10,563 | 296,898 → 18,612 | 136,181 → 16,141 | 127,040 → 13,783 |
| Scan total | 3,240,538 → 1,376,584 | 2,465,726 → 415,760 | 282,978 → 146,116 | 2,393,291 → 348,144 | 2,426,728 → 454,220 | 2,434,745 → 402,209 | 2,550,239 → 511,190 |
| Fifty times the reference would be | 707,886 | 463,262 | 659,910 | 595,259 | 509,701 | 1,203,982 | 860,062 |
| Times the reference, single-threaded | 10.9 → 25.7 | 9.4 → 55.7 | 117 → 226 | 12.4 → 85.5 | 10.5 → 56.1 | 24.7 → 150 | 16.9 → 84.1 |

| Instructions per MiB, aarch64, before → after | text | html | binary | PDF | OLE2 | tar | system |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Scan total | 70,821,706 → 53,698,648 | 2,321,845 → 1,193,916 | 65,848,605 → 48,836,262 | 83,798,351 → 67,215,375 | 77,436,709 → 60,578,340 | 66,965,267 → 51,310,692 | 102,720,088 → 96,818,316 |

The ratchet's figures are callgrind's (the requirement's count) and the table's cachegrind's (the profile's); they agree within 1 %. The x86_64 records are not measured natively: each per-MiB record is the previous one scaled by this change's speed-up under amd64 emulation (text 140.3 M → 118.1 M per MiB emulated), and each small-object record is the emulated figure scaled by its kind's ratio of the previous record to the emulated figure before this change (1.026 to 1.046; HTML 0.989), since emulation counts about 4 % fewer instructions than CI's runners. CI's figures replace them if they differ by more than the tolerance.

**Not yet at fifty times: small system files** (shell scripts in the toolchain image, 4.7 KiB on average), at 26 times. Their cost is matching what they hold, not setup: real script text arms about 750 candidates an object, so verification (663,000) and the prefilter (368,000) dominate. That is the per-candidate verification lever already named for system files. On text the five mail-typing patterns, searched from every newline of the first 1,024 bytes in each of three passes, are the largest single item left (about 100,000 an object).

### 2026-11-27 — Independent files scanned in parallel, as built

**Decision.** Independent files are scanned on several threads at once, as the scan core's design says (each scan single-threaded and owning its state, only the image shared), with these choices:

- **Threads are an outside resource behind a platform gate.** `debar_platform::threads::each_in_parallel(items, ThreadCount, work)` runs `work` on each item on a fixed number of scoped threads (each with an 8 MiB stack, as the main thread has), every thread taking the next item from one atomic counter, and returns the results in the items' order, whatever order they finish in. One thread, or one item, runs on the calling thread with no thread started, so single-threaded figures and instruction counts are unchanged. Starting a thread or reading the machine's core count anywhere else is refused by `clippy.toml` (§9). It is plain `std` (`thread::scope`, `AtomicUsize`): no crate and no `unsafe`.
- **Nothing a scan shares can change its verdict.** The image is read-only; settings are shared by reference; each worker opens its own file through the input gate and runs its own scan. There is no clean cache yet; when it comes it must stay verdict-neutral (study design, §5). The requirement "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once" (`specs/scan-verdicts.lazyspec.md`) proves it through `debar measure-scan` at 1, 2, 4, 8 and 16 threads against `comparison-report` of each file.
- **`debar measure-scan --threads COUNT`** (default 1) scans COUNT files at once, prints `threads`, and lists the verdict and detections of every file with any, in file order. A scan that cannot finish is reported for the first such file in file order, after every scan has ended. `comparison-report` scans one file and is unchanged: parallelism inside one file is out of scope.
- **Left to piece 9:** the daemon's and one-shot scanner's pools, which will use the same gate but must admit work as it arrives rather than over a known list, reserving the 32 MiB bound per admitted scan for back-pressure, and choosing the thread count (the machine's cores, read through the gate, are the obvious default; for a person to set).

**Measured** in the toolchain image on the Apple M2 Max of the reference's baseline (12 CPUs visible), the official image, `debar measure-scan` with the page cache warm, best of three to eight passes; peak memory sampled every 10 ms from `/proc/<pid>/status` (`VmRSS`; anonymous `RssAnon`). **The machine was busy**: other agents' builds held the host's load average between 18 and 58 throughout, and a second round taken at the higher load gave a third to two thirds of these rates; treat them as lower bounds.

| Threads | System files (237.1 MiB, 2,424 files) | Documents, seven kinds (683.2 MiB, 2,773 files) | Peak `VmRSS` / anonymous, system files |
| --- | --- | --- | --- |
| 1 | 73.1 MiB/s | 65.7 MiB/s | 26.8 / 6.3 MiB |
| 2 | 149.6 (2.0×) | 164.4 (2.5×) | 32.7 / 12.1 MiB |
| 4 | 211.7 (2.9×) | 300.7 (4.6×) | 43.1 / 22.7 MiB |
| 10 | 264.5 (3.6×) | 454.1 (6.9×) | 64.5 / 47.1 MiB |
| 12 | 282.5 (3.9×) | 259.9 | 69.2 / 53.7 MiB |

- **Memory** grows by about 4.5 MiB of anonymous memory per thread (documents: 7.0 MiB at one thread, 65.4 MiB at twelve), far inside the 32 MiB bound per scan; the image is shared. The reference's daemon held 1,104 to 1,225 MiB scanning the same parts.
- **The system files stop scaling at the largest file**: one 53.4 MiB file takes 0.73 s at the one-thread rate, which caps the part at about 325 MiB/s however many threads run. Scanning the largest files first, or parallelism inside one file, is what would lift it.
- **Documents** are the binary, gzip, OLE2, PDF, tar, tar.gz and text folders. ZIP and OOXML are left out because a 16 MiB file of either cannot finish (#38), and HTML because Debar does not match it raw yet. The twelve-thread figure fell below ten threads on every pass, as the other containers took the cores.
- **Against the reference's daemon at equal concurrency** (ten scanning threads, study knowledge "Baseline: scan speed"): system files 264.5 against 56.1 to 58.3 MiB/s, 4.5 to 4.7 times; single-threaded the same part is 73.1 against 10.2 to 11.7, 6.2 to 7.2 times. Debar's lead shrinks at ten threads because of the largest-file cap above, which the reference's slower rate never reaches. The reference's documents figure (12.7 to 13.2 MiB/s) covers all ten kinds and the unpacking Debar does not do yet, so it is not compared.

**Why.** The aim of fifty times the reference is judged single-threaded and at equal concurrency (the decision "Aim for fifty times…"); a single core could not meet the second half at all.

### 2026-11-27 — A regular expression is searched only for a signature that can report in the object

**Decision.** After the walk, a logical signature's regular expression is searched only when the signature could report in this object: it passes the potentially-unwanted settings, and its `Container`, `Intermediates`, `FileSize`, `EntryPoint` and `NumberOfSections` conditions hold for the object. These are fixed for the object before any expression runs, and an expression's matches count only toward its own signature, so skipping it changes no detection, no rescan and no program trigger.

- **Do-not-cache is not inferred for a skipped search.** A failed container or intermediates condition marks the object do-not-cache only when the expression held; a skipped search leaves that unknown, and it is left unmarked. The clean cache is keyed on the object's ancestry (the decision on the scan core), so a container-dependent signature can never be hidden by a cache hit.

**Measured** on the official image in the toolchain image, `debar measure-scan`, one thread: the generated ZIP part went from failing on its first 16 MiB file (`scanning read more than the 3355443200 bytes this scan is allowed to read`; 397 expressions searched over each ZIP, from signatures for objects inside mail, triggered by `PK` at offset 0) to 296,896,917 work units for 98,965,639 bytes, 3.0 a byte; two 4 MiB ZIPs from 3,482,389,008 units to 26,183,376 (399 a byte to 3.0). OOXML is 3.0 a byte. The whole documents part, all ten kinds, now finishes: 180.9 MiB/s on one thread and 1,216.5 MiB/s on ten, against the reference daemon's 12.7 to 13.2 MiB/s on ten (study knowledge "Baseline: scan speed"), which unpacks the archives and documents Debar does not unpack yet and so is not a like-for-like comparison.

**Why.** Each search reads a large object again through the input gate, so a few hundred searches that could never report used up the read allowance and the work budget of a scan whose verdict they could not change.

**Consequence.** "A File Is Scanned To Its End However Many Signatures It Triggers That Cannot Report In It" holds this. Searches that can report still each read a large object once more; a file over 4 MiB that triggers about 200 such expressions would still reach the read allowance.

### 2026-11-27 — Whole-object searches read again outside the read allowance, and are charged as the reference spends on them

**Decision.** A large object's regular-expression searches no longer end its scan `Incomplete`, whatever number can report in it:

- **Reads by whole-object matching are reads again.** The input gate's `ObjectBytes::read_again_at` reads within the length fixed when the file was opened, like `read_at`, and is counted apart (`ScannedFile::bytes_read_again`), not against the read allowance. The page pool and byte comparisons on an object over 4 MiB read through it; an object of at most 4 MiB is still read once, counted, and held. `debar measure-scan` prints `bytes_read` and `bytes_read_again`.
- **The read allowance keeps its meaning:** each byte the scan-size limit counts is read a fixed number of times by the passes. Whole-object searches read an object once each, which no fixed multiple can bound; what bounds them is the work they are charged, the image's number of expressions and the file-size limit.
- **A byte an automaton searches costs 1/256 of a work unit** (at least one unit a search), not one unit. The reference spends about 12 ms on one expression over 100 MiB (study knowledge "Many regular expressions over one large object"), 0.0036 units a byte at 31,590 units a millisecond; at one unit a byte, Debar's budget stopped after about 36 such searches a scan the reference finishes in 7 s with 400. A backtracking expression is still charged one unit an instruction.

**Not chosen: one shared read for every search.** Stepping every search over each page in turn would read the object once, but a lazy automaton's cache and a backtracking search cannot be held for hundreds of expressions within 32 MiB, and an expression's trigger may read the count of one searched before it, so the order would have to be kept by a second walk. Reads again cost the system time measured below, which is where this case's speed is first to be won.

**Measured** in the toolchain image on an arm64 Mac, one thread, a 100 MiB file matching 200 reportable expressions at its last bytes, the default limits: before, `scanning read more than the 3355443200 bytes this scan is allowed to read` after 2.5 s; after, all 200 reported, 17.5 s (11.5 s user, 6.0 s system), 104,858,624 bytes read and 20,971,520,000 read again, 186,776,705 work units (4.9 % of the default budget), peak heap 4.9 MiB above a run that scans nothing (`valgrind --tool=massif`). The reference takes 2.7 to 4.7 s for the same case.

**Consequence.** "A File Is Scanned To Its End However Many Regular Expressions It Triggers" holds this. The time limit now binds on whole-object searches only after about 9,000 searches of 100 MiB, more than the image's expressions.

### 2026-11-27 — Instruction counts on x86_64 run with glibc's string routines fixed

**Decision.** Every instruction count the ratchets and the scan profile take on x86_64 runs valgrind with `GLIBC_TUNABLES` set (`STRING_ROUTINES_FIXED_ON_X86_64` in `acceptance/src/lib.rs`): AVX, AVX2, AVX-512, ERMS and FSRM masked, the `rep movsb`, `rep stosb` and non-temporal thresholds at their maxima, and the cache sizes fixed. glibc then picks its SSE2 `memcpy` and `memset` everywhere. The ratchets' failure messages name the processor they ran on. The x86_64 records are CI's figures under this setting, from a run on an AMD EPYC 7763; a run of the same commit on an AMD EPYC 9V74, which also reports AVX-512, gave the same figure per object for every kind and per MiB within 21 instructions.

**Why.** valgrind counts each iteration of a `rep`-prefixed instruction as one instruction, and glibc chooses `rep stosb` and `rep movsb` for large blocks only on processors that report ERMS or FSRM. Each small object zeroes a few hundred KiB of per-scan state (the second-pass search alone holds up to 296 KiB), so CI's runners counted 0.1 to 0.25 M more per object than amd64 emulation, which reports neither feature: text 658,957 against 546,194, PDF 830,358 against 594,915. Which string routines glibc picks depends on the processor model, so counts were not fixed for a runner class. With the routines fixed, CI and emulation agree within 3.1 % per object (text 539,210 and 546,194; PDF 580,567 and 594,915) and within 2 % per MiB; the rest is the emulator, so records still come from CI. aarch64 is unchanged: its records were measured locally, and CI's arm64 runners match them.

**Consequence.** The x86_64 small-object records the previous entry estimated from emulation were 8 to 35 % below CI and are replaced. Under the fixed routines the x86_64 per-MiB records move by −0.2 to −4.6 % (text 119,838,147 → 117,556,152; system 210,878,552 → 201,707,147). Real scans are untouched: the setting applies only to the measurement.

### 2026-11-27 — A large object's regular expressions find their first match ends in one shared read

**Decision.** Before a group's regular expressions are searched over an object larger than 4 MiB, every one of them that would be searched now (armed or unconditional, able to report in the object, its trigger holding), whose forward automaton is read in place from the image, has its first search's match end found in one read of the object shared by all of them: each page is read once and each expression's forward automaton is stepped over the part of it in its subject, until every automaton has stopped or passed its subject's end. The searches then run in load order exactly as before; an expression's first search takes its end from the shared read and runs only its reverse automaton for the start, and every later search under `g` reads for itself. An automaton that stays on a state with at most three leaving bytes skips to the next of them with `memchr` (`=2.8.3`, already in the graph through `regex-automata` and reviewed in `unsafe-reviews.toml`), not a byte at a time.

- **Nothing a signature observes changes.** A first match end depends only on the automaton, the subject and its anchoring, all fixed for the object before any expression runs, so the one taken from the shared read is the one the expression's own search would find (`searches_sharing_one_read_find_what_each_finds_reading_alone`). Counts, trigger order and the work charged are those of the searches in order: an expression whose trigger an earlier one turns off is not searched, and one it turns on reads for itself.
- **Bounded as before.** One state per shared expression, the automata read in place (one that would need an aligned copy reads for itself), the same page pool. An expression joins the shared read only while the work its search would be charged fits what is left of the budget, so the read never does more than the searches it stands in for could. A read that fails ends the scan `Incomplete` with the input error, as a search's would.
- **Lazy automata (expressions compiled at scan time) and backtracking programs** still read for themselves: their caches and stacks are what cannot be held for hundreds of expressions within 32 MiB.

**Measured** in the toolchain image on an arm64 Mac, one thread, `debar measure-scan` with the default limits, the 100 MiB file matching 200 reportable expressions at its last bytes of "A File Is Scanned To Its End However Many Regular Expressions It Triggers": before, 10.7 s (9.4 s user, 1.2 s system) with the file in the container's own filesystem, 20,971,520,000 bytes read again; skipping with `memchr` alone, 1.29 s; with the shared read, 0.33 s (0.31 s user), 104,857,600 bytes read again, the same 186,776,706 work units and all 200 detections, peak heap 4.8 MiB (`valgrind --tool=massif`). The reference takes 2.7 to 4.7 s for the same case (study knowledge "Many regular expressions over one large object"). The requirement's test takes 4.5 s, from about 160 s. Objects of at most 4 MiB, and so every scan-speed slice, take the held path; the small-object counts move by under 0.7 % (text 420,729 to 423,130 instructions an object on arm64), within the ratchet's tolerance.

**Replaces** "Not chosen: one shared read for every search" in the entry "Whole-object searches read again outside the read allowance".

### 2026-11-27 — Raw-only scans, and the comparison that shows the scan core's done-when

**Decision.** The scan core's raw-only mode is built, and the comparison on every push checks piece 5's done-when:

- **Raw-only** is a scan setting (`ScanSettings::object_steps`, `ObjectSteps::RawOnly`; `comparison-report --raw-only`). Each object is still counted against the limits and typed from its first bytes, then matched once with the groups for any kind, whole-object hashes and logical outcomes included, and nothing else: no format module, no type recognition inside it, so no embedded object and no re-type, and no pass as other data. A handler-type rescan still makes its child, which is scanned raw-only too. It is the reference's raw-only mode, reached with no parse, heuristic, mail or developer option and no general option but all-match, so it raises no limit alert; that is what "any kind whose reference modules are switched off by settings" in the done-when means, since with only the parse options off the reference still matches target groups and executable facts Debar has no module for.
- **The comparison.** The harness's observer takes the same scan options as `comparison-report` (lowered limits, `--alert-exceeds-max`, `--raw-only`), and the harness hands them to both scanners. Debar's comparison workflow adds the harness's scan-core fixtures (binary data, compiled Python, an AI model, ignored kinds, archives found inside binary data, a handler-type rescan) under default and lowered limits, and raw-only runs of every fixture set, the target-0 logical inputs and the target-0 extended inputs, every match on and off, judged by `debar-known-differences-scan-core.jsonl`.

**Why.** Piece 5 is done when these agree object by object; until the harness could run the reference with its modules switched off and its limits lowered, nothing showed it (issue #41).

**Measured** 2026-11-27 on the pinned databases, locally (aarch64): every scan-core fixture agrees under the default limits and under lowered ones (three files, 1,500,000 scan bytes, 2,000,000 file bytes, two levels, limit alerts on; and 200,000 scan bytes, 2,000,000 file bytes, two files), every match on and off; raw-only, every fixture of the three sets, 750 target-0 logical inputs and the target-0 extended inputs agree, under the default limits and lowered ones. The one difference is the EICAR test file's `Eicar-Signature`, reported by a signature program (piece 7). `comparison-report` hashes each object it reports with reads counted apart from the scan's read allowance, so it reports a file larger than eight times the scan-size limit (issue #43).

### 2026-11-27 — The ZIP module, designed, and its first slice as built

**Decision.** The first real format module reads ZIP files and Office Open XML documents (which are ZIP files) in `debar-formats` (`crates/formats/src/zip.rs` and `zip/`), to this shape. Every rule is the reference's as the study records it (knowledge "Format module: ZIP exactly"), because each changes which objects a signature sees or which container facts it is tested against.

- **One module, two phases, pulled one output at a time.** `open` builds nothing; the first pulls index the archive (the end record searched backwards over the whole file, the central directory walked, the gaps before, between and after the catalogued records searched byte by byte for local headers not listed, the records ordered by local-header offset and checked for overlaps), yielding each container entry as it is read: once with the central record's facts and once with its local header's, as the reference tests both. Only then are members yielded, one part per pull, in local-header offset order. A first-match stop in an entry ends the module, as before.
- **What a member's bytes are.** Stored: a window of the archive, cut to the file-size limit. Deflated: decoded with `flate2` (its pure-Rust `miniz_oxide` backend, already reviewed and in the product), not bounded by the declared size, nothing at all on a data error, and cut in 8,192-byte steps under the file-size limit, as the reference's buffers cut it. A member is held in memory when it fits the room the context gives, else a regenerable producer decodes it again on demand. A stored member whose compressed size is below its real size is tried as deflate first, as the reference does. Encrypted members are handed on as stored bytes, since no password list is loaded. Methods the module does not decode yield nothing and are recorded as an unsupported-compression fact.
- **Limits.** Parts are admitted and counted by the scan core as before. The module keeps the reference's own file-count tallies (central records, headers found, members extracted) through a new `ModuleContext::most_files`, and its file-size cut through `ModuleContext::largest_file`. A member refused for size or scan size is skipped and the next follows.
- **Damage and overlaps.** A duplicate record or one to five overlapping records leave no member extracted; more than five discard the central directory, raise the new engine alert `OverlappingArchiveMembers` (named by the signature-format part) and the fact `OverlappingParts`, and read the archive from local headers alone. Members whose data does not fit the file are never extracted.
- **Self-extracting archives.** The part rule records a ZIP local header found at an offset as an embedded ZIP object (outside ZIP and OOXML hosts), at most as many as the file-count limit allows rather than the image's offset cap (a new `EmbeddedObject::recorded_up_to_the_file_count`); the module's header check measures that one record, and a ZIP found inside another object (`ModuleContext::found_inside_another`) extracts that one entry only, at position 0.
- **Office Open XML typing.** A new optional `FormatModule::refined_kind` lets the module that claims a kind refine an object typed as it from its first bytes; the ZIP module refines ZIP to the Office Open XML kinds by the reference's search of the first bytes and its central-directory check. A typed Office document is extracted as a ZIP, and its entries are tested against container signatures with its own kind as the container.
- **Proof.** Requirements in `specs/zip-archives.lazyspec.md`, proved in the acceptance crate through `debar comparison-report` on ZIP files written by the tests; the comparison harness on ZIP inputs, with and without every match; a fuzz target `zip_members` from the first commit.

**Also built with it:** `ModuleContext` carries the file-count limit, the file-size limit, whether the object was found inside another, and `reached(limit)` for a limit a module meets itself (the reference's own tallies raise the file-count alert); the context is made from `ContextOfTheObject`. A fact can raise an engine alert: `OverlappingParts` raises `EngineAlert::OverlappingParts`. The ZIP local header found at an offset was only recorded before; it is now scanned, so the walk's cap is `continue`d per kind rather than ending the walk.

**Measured** 2026-11-27, locally (aarch64, toolchain image, pinned databases), with the comparison harness at `0cf7156`:

- **ZIP inputs**, 39 written for this work (stored, deflated, nested three deep, directories and empty members, a ZIP after binary data and fifteen such local headers, 2 MiB members, 31 members, damaged central directories, no central directory, a member cut short, data descriptors, the encryption flag, bzip2 and LZMA members, Word, Excel and PowerPoint documents, duplicate and overlapping records, a damaged deflate stream, a comment, trailing bytes, high name bytes, an empty archive, official container signatures' names and sizes): every match on, one difference left per input, the EICAR test file's `Eicar-Signature` (a signature program, piece 7), and the bzip2 member (above); without every match, only the bzip2 member. Under lowered limits (`--max-files 2`, `3` with alerts, `--max-file-size 10000` and `1048576` with alerts, `--max-scan-size 1048576` with and without alerts, `--max-recursion 2` with alerts and `1`), the same, except limit alerts the reference raises for a text member's normalised child (a nested object the script normaliser makes, not built yet).
- **The harness's own sets**, as Debar's comparison workflow runs them: the fixtures every match on and off (the fixture ZIP's member now agrees; its `Eicar-Signature` moves from the file to the member in the ratchet), the scan-core fixtures under the default and the workflow's lowered limits, raw-only over every fixture set under the default and lowered limits, and the inputs built from every target-0 extended signature (40,001), every target-0 logical signature (750) and every target-4 extended signature (1,064): no new difference.
- **Fuzzing** `zip_members` (built-in modules, limits drawn from the input, the archive's members bounded in depth, count and 32 MiB of heap): 726,141 runs in 15 minutes from a corpus of the 39 inputs, no finding.
- **Throughput and memory** (`debar measure-scan`, one thread, peak resident and anonymous memory sampled from `/proc`): 2,000 deflated 16 KiB text members (18.4 MiB) in 1.22 s, 14.9 MiB resident; one deflated 40 MiB member (19.1 MiB), decoded twice through the regenerable producer since it is over the 16 MiB held, 0.63 s, 20.1 MiB resident, 14.4 MiB anonymous; one stored 40 MiB member, 0.53 s, 10.4 MiB resident. Every acceptance budget passes unchanged.

**Not in this slice, recorded:** deflate64, bzip2 and implode members (the reference decodes them; a maintained, permissive and safe decoder for each is to be chosen and reviewed); the container-signature test the reference makes inside the self-extracting header check (with the host as container) and inside Office Open XML typing (container any), which no pinned container signature can match; the order of records with equal offsets in archives of seven or more records, where the reference's sort is not stable; ZIP64 entries in native mode; decoding charged to the scan time limit; the reference's `.cdb` test of each rejected candidate the gap search tries (Debar tests accepted headers only, since a candidate is any `PK\3\4` in the bytes); the file-count limit while typing an Office document. The study's differences file has each of these.

### 2026-11-27 — ZIP members in deflate64, bzip2 and implode, and every container-signature test of a ZIP entry

**Decision.** The ZIP module decodes the three remaining methods the reference decodes, and tests ZIP entries against container signatures in the three places it did not (issue #45). Each rule is the reference's as the study records it (knowledge "Format module: ZIP exactly", F1-F3, C4, J1, K1), measured case by case before it was built.

- **Our own decoders, not crates.** `deflate64.rs`, `bzip2.rs` and `imploded.rs` in `crates/formats/src/zip/`, over bit readers that read the compressed window in 16 KiB chunks (`compressed_bits.rs`), behind the one producer the deflate path already had (`decoded.rs`: held when it fits the room, regenerable otherwise, the 8,192-byte buffer cut under the file-size limit). Candidates rejected: `deflate64` (a port of .NET's inflater, whose checks are not the reference's on damaged streams), `bzip2` (wraps libbz2 or libbz2-rs-sys, under the bzip2 licence, not on the list, and largely unsafe), `bzip2-rs` (unmaintained since 2021), `explode` (PKWARE DCL, a different algorithm from ZIP method 6). No crate exists for method 6. No new dependency, so nothing to add to `unsafe-reviews.toml`.
- **What each yields.** Deflate64: what was decoded when the input runs out; nothing on any data error (block type 3, a distance past the output and length code 286 are measured; length code 287 and a code set that is over-subscribed or incomplete are refused the same way). Distance codes 30 and 31 are valid in fixed and dynamic blocks. Bzip2: the blocks finished when the input runs out; nothing on any data error or a wrong block or stream check value; only the first stream. Implode: decoded until every input bit is used, the declared size ignored, distances before the start giving zeros, nothing on a bad tree description or a code no symbol has; Shannon-Fano codes are assigned as the format defines them (stable sort by length, counted up from the longest), looked up one bit at a time to 16 bits, the lowest symbol winning a shared code. None reads the declared real size.
- **Container-signature tests.** A local header the gap search refuses after reading its name is now tested, with its own facts at the next position. The header check of a ZIP found inside another file, and an Office Open XML typing's central-directory walk, test what they read through a sink `FormatModule::header_check` and `refined_kind` now take (`AfterTheEntry`): the scan core tests the first with the host as the container, the second with no container kind (`ObjectKind::Untyped`, which only a container `*` matches), so it also happens in raw-only scans. A first-match hit in the header check ends the scan before the child; one while typing ends typing, leaving the kind as ZIP, and the scan stops at its next strong detection, as the reference's does.
- **The bound on uncounted module outputs** (views, entries and facts) is now 100,000 plus one per byte of every object a module opened, since a ZIP of hostile bytes can hold a refused candidate every few bytes and the reference tests each one.

**Measured** 2026-11-27, locally (aarch64, toolchain image), harness at `784f1c3`, official pinned databases: the study's ZIP cases (`Z01`-`Z19`, 124 distinct inputs, including every damaged-stream case of the three methods) and five more written for this work, every match on and off, raw-only, `--max-file-size 10000 --alert-exceeds-max` and `--max-files 2`. The differences left are of two kinds. Some are objects the reference does not report because an identical object was already scanned earlier in the same observer process; each agrees when its input is run alone. The others are the recorded file-count limit while typing an Office document, which shows under `--max-files 2` only. Fuzzing `zip_members`, which now also wraps its input as one member of each new method: 389,642 runs seeded from 165 inputs (every case input, and every coded stream of the cases wrapped through the new flag), coverage still rising when stopped to free the shared machine, no finding. Decoding throughput (`debar measure-scan`, one thread, the official image): a 12 MiB bzip2 member in 0.95 s, a 16 MiB deflate64 member in 0.15 s, a 16 MiB implode member in 0.38 s.

**Left, recorded in the study's differences file:** bzip2 randomised blocks (refused here; the reference's handling is not measured, and producing them needs the format's table of run lengths); the file-count limit while typing an Office document; equal-offset records in archives of seven or more.

### 2026-11-27 — The OLE2 module, designed, and its first slice as built

**Decision.** The second format module reads OLE2 compound files (legacy Word, Excel and PowerPoint documents, and the `vbaProject.bin` of an Office Open XML document) in `debar-formats` (`crates/formats/src/ole2.rs` and `ole2/`), to this shape. Every rule is the reference's as the study records it (knowledge "Format module: OLE2 exactly"), because each changes which objects a signature sees.

- **Our own reader, not a crate.** The maintained compound-file crates validate the header, the FAT and the directory tree and refuse what they find damaged; the reference reads 512-byte FAT and directory sectors whatever the sector size, walks the tree entry, child, right, left without reading its colours, ends a stream at a revisited sector or a sector past the end, zero-fills a last sector cut short, and ends the whole walk at a revisited entry. No crate produces those objects from a damaged file, so the reader is Debar's own, over the input gate.
- **Two passes over one walk, pulled one output at a time.** `open` builds nothing. The first pull reads the header (a sector shift outside 6 to 28, a mini-sector shift of 0 or above the sector shift, or a file over 2 GiB: damage, nothing extracted), then walks the directory once only looking: which names it holds (`WordDocument`, `PowerPoint Document`, `_VBA_PROJECT`, an OLE1 native stream), whether a `Workbook` or `Book` stream's records hold a macro sheet or a drawing group, and whether a `FileHeader` stream starts an HWP 5 document. The second walk then either yields each stream as it is reached, or, when any of those signs was seen, builds the reference's temporary-folder tree in memory (a storage is a folder of the streams and storages it holds) and yields each stream once per folder scan that reaches it: every folder's scan takes everything below it, and every subfolder is scanned again, so a stream inside `k` storages is an object `k + 1` times. A workbook with a drawing group and no macro sign scans no stream.
- **What a stream's bytes are.** A regenerable producer (`ChainedStream`) follows the stream's chain on demand, through big or mini sectors as its declared size and the header's cutoff decide, with the FAT, DIFAT and mini FAT sectors cached as read; its length is measured by one walk of the chain first. Nothing is copied into memory. A stream whose bytes 4 and 5 are `78 9c` is not an object itself: its zlib data is inflated (`ole2/zlib_stream.rs`, with the ZIP decoders' 8,192-byte cut and held-or-regenerable choice, keeping what came out before a data error) and the inflated bytes are the object, nothing at all when nothing came out. The little-endian field readers move from the ZIP module to the crate, for both modules. An HWP 5 document's streams are scanned as stored.
- **Limits.** The reference's own tests run per stream before it is handled, in both passes: the file-count test against the streams handled in this pass and the files the scan has counted, which ends the pass and reports the limit; the size test (the declared size within the file-size limit or within a scan budget that each handled stream reduces, wrapping in unsigned arithmetic as the reference's does); storages deeper than the recursion limit end the pass and report the limit. `ModuleContext` now carries the recursion limit, the scan bytes left and the files left for this.
- **Native-mode facts.** `Macros(VisualBasic)` for a `_VBA_PROJECT` stream, `Macros(SpreadsheetFormulas)` for a macro sheet, `Encrypted { Document }` when an `EncryptionInfo` or `EncryptedPackage` entry, a Word or PowerPoint header with its encrypted flag or a workbook password record is seen, and `BrokenStructure` for a rejected header or a directory loop. These are Debar's own readings; no signature observes them.
- **Container signatures.** None: the reference tests no OLE2 entry against them. Every stream object's container is the OLE2 document, as the reference's is.
- **Proof.** Requirements in `specs/ole2-documents.lazyspec.md`, proved in the acceptance crate through `debar comparison-report` on compound files written by `acceptance/src/ole2_document.rs`; the comparison harness on the study's 67 distinct hand-built cases, every match on and off and under lowered limits; a fuzz target `ole2_streams` from the first commit.

**Measured** 2026-11-27, locally (aarch64, toolchain image, pinned databases), with the comparison harness at `784f1c3`, on the study's OLE2 cases (`reference/ole2-cases.py`, 67 distinct files: walk order, a stream with a child, the folder path with nested storages, MSO streams intact, damaged, cut and over the file-size limit, tiny streams, chains longer and shorter than declared, a bad FAT sector, FAT and directory loops, deep storages, every rejected header field, cutoff 0, v4 sectors, a scattered mini stream, entry 0 a stream, a second root, dropped entries, name cases, encryption, HWP 5, containers, a truncated stream, an OLE2 at an offset, identical streams, a DIFAT, image-only and XLM workbooks, a nested OLE2): with every match and without, and with `--max-recursion 5`, the differences left are the default-password decryption (`O21`), a compressed HWP 5 stream (`O22b`) and a workbook whose XLM pass the reference fails (`O29`), each recorded in the study's differences file; under `--max-files 3` and under `--max-file-size 10000 --max-scan-size 14000` with alerts, also the limit alerts the reference raises for a text stream's normalised child (as for ZIP members, the script normaliser is not built yet).
- **Fuzzing** `ole2_streams` (built-in modules, limits drawn from the input, 32 MiB of heap above what the scan started with): 1,550,238 runs in 10 minutes from a corpus of the 67 cases, no finding.
- **Budgets:** every acceptance budget passes unchanged (readiness, private memory, throughput against the reference and against the records, small-object cost); the benchmark corpus's OLE2 slices have a header the reader rejects, so their cost is one header read.

**Not in this slice, recorded:** the macro readers (the `dir` stream's synthesised project text, the `_VBA_PROJECT` modules, Word 6 macros, PowerPoint VBA storages, OLE1 native payloads), the XLM listing and its images; decryption with the default password; HWP 5 inflation; an HWP 5 document behind its four-byte prefix; the MSO inflation cut per output chunk. The study's differences file has each.

### 2026-11-27 — VBA projects in OLE2 documents matched as the reference's project text, as built

**Decision.** The OLE2 module's second slice runs the reference's `dir` reader (knowledge "Format module: OLE2 macros exactly" E), the route by which generic signatures see a document's VBA macros.

- **Where it runs.** On the temporary-folder path, in documents with a `WordDocument`, `PowerPoint Document`, `_VBA_PROJECT` or OLE1 native stream, each folder of the in-memory tree, before its own scan, takes every `dir` stream below it, the latest-numbered first, as the reference's search does; a project inside `k` storages is therefore matched `k + 1` times. Each folder records its streams with their decoded names and their number among the document's streams of that name.
- **The text.** The `dir` stream is decompressed with the reference's own reading of MS-OVBA (the signature byte and chunk headers unread, a chunk boundary found only by a literal at a multiple of 4,096 bytes, copy tokens split by the position in the ring), read as records into the banner, one `REM` line per project record and a `REM` block per module, each module's source found by its stream name among the `dir` stream's folder's streams, decompressed from its offset, converted from the project codepage to UTF-8 and normalised by the reference's state machine. Any failure discards the whole text. Codepages 20127, 65001, 28591, 1252 and 1200 are converted; any other fails, a recorded difference.
- **How it is matched.** The text is a part with the role `View { matched_as: Script }`: matched with the script kind's groups and whole-object hashes, never typed, counted against no limit, invisible to the observer.
- **Detections in a view are attributed to the nearest object.** `Reported` (and the scan core's alerts) now carry `object`, the nearest layer above the alerting one that is an object, beside `layer`; `debar comparison-report` attributes a detection by it, as the reference's observer attributes a detection in an unrecorded layer to its nearest recorded ancestor. A detection in a view is still reported on the view.
- **Bounds.** A `dir` or module stream is read, and decompressed, only within the room the scan has to hold produced bytes (16 MiB); the decompressor stops at that many bytes produced, whatever it would write.
- **Proof.** The requirement "An OLE2 Document's VBA Project Is Matched As Its Project Text" in `specs/ole2-documents.lazyspec.md`, proved with a document whose project is written by `acceptance/src/vba_project.rs` (an MS-OVBA compressor and a `dir` stream writer from the published specification) and a hash of the exact text expected; the study's VBA cases compared with the reference.

**Measured** 2026-11-27, locally (aarch64): the study's 60 macro cases (`reference/vba-cases.py`), each with its own databases compiled by `debar-compiler` and the names and counts of the detections compared with the reference's: every `dir`-reader case agrees, the hash of each synthesised text included (plain and every-record projects, normalisation, cp1252 with defined and undefined bytes, an unknown codepage, UTF-8 cut short, the ISO-8859-1 default, sources of 4,095 to 20,000 bytes and the reference's misreadings at 4,096, 8,192, 12,288 and a chunk ending on a flag group, an uncompressed chunk, literals only, a copy first, a cut token, a wrong signature, padding bits, every damaged-record case, projects at depths 0, 1 and 3, two projects); the cases of the readers not built (`_VBA_PROJECT`, Word 6, OLE1, PowerPoint, XLM, images, macro alerts) differ only by what those readers hand to matching.
- **Fuzzing** `ole2_streams` with the 60 macro cases added to its corpus: 1,611,824 runs in 10 minutes, no finding.
- **Budgets:** every acceptance budget passes unchanged.

**Not in this slice, recorded:** the `_VBA_PROJECT` reader's raw modules against OLE2-target signatures, Word 6 macros, PowerPoint VBA storages, OLE1 native payloads, the XLM listing and its images, `Heuristics.OLE2.ContainsMacros.*`, codepages beyond the five, decryption with the default password, HWP 5 inflation.

### 2026-11-27 — Plain text matched through its normalised text, as built

**Decision.** A format module in `debar-formats` (`crates/formats/src/plain_text.rs` and `plain_text/`) gives each text object a normalised view of its text, matched as text, as the reference matches it (study, knowledge "Plain-text normaliser: what a signature sees").

- **Which objects.** ASCII, UTF-8 and UTF-16 text, after its own bytes are matched, chosen by the kind it was typed as, unless the object was retyped as HTML while its own bytes were matched; a re-type to any other kind still gives the view. An object handed over as a script (a logical signature's handler type) gets the view before its own bytes. UTF-16 is not converted: the same byte rules apply to its bytes.
- **The normalised text.** Letters lowercased, each run of whitespace (`\t` to `\r` and space) one space, other control bytes and bytes at or above `0x80` dropped, `0x7f` kept; a dropped byte neither starts nor ends a run. The run in progress ends every 131,072 bytes of input plus the longest part of any text-target signature, a number the signature-format part computes with the part lengths it already counts for report windows and writes into the image's kinds section (`TextNormalisation`); the module reads it from its context, with the object's current kind, both new in `ContextOfTheObject`.
- **How it is matched.** A view of kind text: text-target and generic patterns, whole-object hashes, false-positive trust and logical signatures, offsets and sizes counted from the normalised bytes, no type recognition, checked against the limits at its push and never counted, invisible to container conditions. Text of more than 20 MiB (`LARGEST_TEXT_NORMALISED`) is not normalised; an empty view is not matched.
- **Held or regenerated.** The view is held when it fits the produced-bytes room, else a producer normalises again on demand from the object's bytes, read again outside the read allowance.
- **Reports.** `ObjectObserver::view_pushed` tells an observer which object a view belongs to, so the comparison report attributes a view's detection to the object holding it, as the reference's observer does.

**Why.** Every detection of a text-target signature, and of a generic one written in lowercased text, comes from this view (Constitution §2).

**Measured** 2026-11-27, locally (aarch64, toolchain image, pinned databases), with the comparison harness at `784f1c3` and the ratchet changes below:

- Inputs built from every target-7 extended signature (1,565): every one detected by its signature, no difference with or without every match. From every target-7 logical signature (664): 663 detected; the one left is a page typed HTML whose signature matches only the page's normalised JavaScript (HTML normalisation, not built).
- Inputs built from every target-0 extended signature with the boundary inputs (40,001): no new difference with or without every match, and 125 known differences no longer occur (generic signatures that match only lowercased text); the target-0 logical inputs (750): 4 more no longer occur. The harness's fixtures, scan-core and container fixtures under the default and the workflow's lowered limits, raw-only, and the target-4 inputs: no new difference.
- Fuzzing `plain_text` (built-in modules, four piece lengths, limits drawn from the input, 32 MiB of heap): 5,203,715 runs in 600 s, no finding.
- **Throughput and small objects.** Instructions per MiB, aarch64: text 53,698,648 → 146,981,883, binary 48,836,262 → 92,929,089; per small object: system 1,380,467 → 3,090,555, text 419,732 → 745,046, binary 352,146 → 567,287. On x86_64, as CI printed them (Intel Xeon 6975P-C): per MiB text 117,556,152 → 279,205,084, binary 111,726,891 → 182,738,316, system 201,707,147 → 222,953,129 (system files hold text there); per small object system 2,085,126 → 4,042,376, text 539,210 → 977,763, binary 459,749 → 731,892. Each stays within twice the reference. The cost is a second full pass over the normalised text, which the reference also makes.

**Records raised by the supervisor**, under the owner's standing instruction and for the owner's review: those records (`acceptance/best-scan-speed.json`, `acceptance/best-small-object-cost.json`) are raised to the figures above, x86_64's system throughput among them, because the added work is the reference's own second full pass over normalised text, which parity requires (Constitution §1), and every kind stays within twice the reference; the speed is to be won back as performance work.

**Not built, recorded:** the reference's chunked branch, which it takes only for a database set with no relative-offset text-target pattern and no linked signature program (no hash lookups and offsets counted against the raw object there); the text-target maximum part length of signature programs and YARA strings, which no pinned database has; the mail-target pass over text found to be mail; the engine switch that turns script normalisation off; `--max-scriptnormalize`, fixed at its default.

**Ratchets.** In the harness, `debar-known-differences-text.jsonl` keeps only the page above, input by input, and `debar-known-differences.jsonl` loses the 129 lines that no longer occur.

### 2026-11-27 — Web pages matched through the page without comments and the page without tags, as built

**Decision.** A format module in `debar-formats` (`crates/formats/src/html.rs` and `html/`) gives each object typed HTML, from its first bytes or retyped while its own bytes are matched, the reference's two normalised views of the page, each matched as HTML (study, knowledge "The HTML normaliser exactly", sections A and B).

- **The views.** One state machine over the page, read in the reference's chunks (8,191 bytes after NUL bytes are removed, cut back to the last whitespace, leading whitespace of each chunk skipped, the next chunk's start counted as the reference counts it), writes both: the page without comments (tags kept and lowercased, comments to the first `>` left out, character references decoded, script and style text without whitespace) and the page without tags (text outside tags, scripts and styles, links of `<a href>` and `<img src>`, one space per run of tags, whitespace and references). Every quirk a signature can observe is reproduced, the candidate defect "notags multibyte corruption" among them: a group of high bytes reaches the page without tags as its first byte and its second twice (Constitution §2).
- **Named character references** are the 743 names the reference decodes: the HTML 4.01 sets `HTMLlat1`, `HTMLspecial` and `HTMLsymbol` and fifteen W3C ISO 8879 sets (amsb, amsc, amso, amsr, box, cyr1, cyr2, dia, grk1, grk2, grk3, lat1, num, pub, tech), each name with one code point at most `0xffff`, and `tdot` and `DotDot` as their combining mark. The table is generated from those public sets, not taken from the reference; that the two agree name for name and value for value was measured in the study.
- **How each view is matched.** A view of kind HTML: web-page and generic patterns, whole-object hashes, false-positive trust and logical signatures, offsets counted in the view, checked against the limits at its push and never counted, invisible to container conditions, as the plain-text view is. The page itself is not matched. A page of more than 40 MiB (`LARGEST_PAGE_NORMALISED`) gets no view; one of more than 8 MiB (`LARGEST_PAGE_WITHOUT_TAGS`) no page without tags. The page without tags is matched only when the page without comments was scanned to its end.
- **Held or regenerated.** Both views are held when together they fit the produced-bytes room, the page without comments alone when only it fits; a view not held is normalised again on demand from the page's bytes.

**Why.** Every detection of a web-page signature comes from these views; the reference never matches a page's own bytes (Constitution §1, §2).

**Measured** 2026-11-27, locally (aarch64, toolchain image, pinned databases), harness at `0ab41ea` with no known differences:

- The study's 27 normaliser vectors and 5 chunk vectors: both views byte for byte, except the Script Encoder vector.
- A sample of 305 of the 3,958 inputs built from target-3 extended signatures (every 13th): no difference with every match (305 of 305 detected by their signature) or first match. A sample of 308 target-0 inputs, the 664 target-7 logical inputs (the one page left still needs normalised scripts), and the basic and scan-core fixtures: no new difference.
- Fuzzing `html_pages` (built-in modules, limits drawn from the input, 32 MiB of heap): 2,272,722 runs in 301 s, no finding.
- **Throughput.** HTML slice, instructions per MiB: 1,193,916 → 833,974,129, against twice the reference's 546,478,873 (153 %); per small object 146,135 → 1,323,886 (twice the reference 16,497,760). By stage per byte: verifying candidates 422, prefilter 135, allocating and copying 84 (memory copies inside verification), the normaliser about 120. Most of the cost is matching the 4,700 web-page signatures over two views of the page, whose anchors on lowercased tags and scripts produce many candidates; the normaliser alone fits the budget.

**Open, for a person's decision:** the twice-the-reference requirement fails for HTML by 53 %, and the HTML records rise as above. Either web-page matching is made cheaper first (candidate verification on the web-page group), or the requirement is accepted as failing for HTML until it is.

**Not built, recorded:** the `javascript` view (the reference's script normaliser) and its two passes; `data:` URIs written as `rfc2397` files (their effect on the page without comments is built); CSS images; Script Encoder decoding (the rewritten `<script>` tag is built); `<%@ … %>` Script Encoder blocks; UTF-16 pages (`CL_TYPE_HTML_UTF16`); `--max-htmlnormalize` and `--max-htmlnotags`, fixed at their defaults; URL collection, which only a metadata option turns on.

**Ratchets.** In the harness, `debar-known-differences-web-pages.jsonl` can lose its two lines once the full target-3 job agrees; `debar-known-differences-text.jsonl` keeps its one page (normalised scripts).

### 2026-11-27 — Anchors and logical gates chosen with the signatures' shared windows and a text byte table

**Decision.** How the image chooses where a pattern is probed and which subsignatures gate a logical signature changes in three ways (`crates/image`, `crates/matching`):

- **Groups matched only against normalised text** (web pages and text, named by the signature-format part through `ImageBuilder::match_group_against_normalised_text`) score windows with a byte-cost table measured on lowercased text: the `.rs` and `.md` files of the pinned nightly's `library` source (57,065,624 bytes; costs `-16·log2(0.99·p + 0.01/256)`, measured with a Perl counter over `find …/lib/rustlib/src/rust/library -type f \( -name '*.rs' -o -name '*.md' \) | sort | xargs cat`). Other groups keep the existing table.
- **Every group**, once all its signatures are known, chooses each long anchor again with a penalty of two bits per doubling of the number of the group's segments that contain the window, and chooses each logical signature's gate again from expected hits counted the same way. A four-byte window that many signatures share (`<scr`, `ript`, `++){`) is one the content they were written for holds often; the per-byte table alone rated such markup among the rarest windows.
- **A long anchor carries up to four exact bytes on each side of it** in its program header; a probed hit whose neighbouring bytes differ is dropped before it becomes a candidate.

**Why.** On web pages most of the scan went to candidates the engine created and then rejected, or to genuine but frequent partial matches, on windows the byte-cost model rated rare: `++){` and `<scr` alone gave about 400,000 candidates per MiB of page, each costing about a thousand instructions.

**Measured** 2026-11-27, aarch64, `scan-profile` (instructions per byte, before → after): HTML 846.7 → 545.2 (of which the normaliser about 75), text 140.2 → 134.0, binary 88.6 → 88.4, PDF 64.2 → 60.6, OLE2 57.8 → 55.1, tar 49.0 → 46.2, system 92.4 → 82.7. The throughput records for text, PDF, OLE2, tar and system and the small-object records for system, PDF and OLE2 are lowered to the figures the ratchet printed. A sample of 305 target-3 inputs (every and first match), 308 target-0, 750 target-0 logical and 664 target-7 logical inputs: no difference from before.

**Open.** HTML is still 571,215,362 instructions per MiB against the twice-the-reference floor of 546,478,873 (105 %); what remains is mostly genuine matches of the many subsignatures and signature parts that are a script tag, each verified and recorded on its own. Sharing one verification between identical parts, or probing a signature by its rarest part, is the next step.

### 2026-11-28 — A part's end is worked out only when the next part can use it

**Decision.** How the matching layer treats the parts of a signature in parts changes in three ways (`crates/matching/src/pattern_scan.rs`), each exact, with three facts about a part's neighbours carried in its program header by the image (`crates/image`: the predecessor is found on its own, the successor is found on its own, the successor's gap has no most):

- **A later part whose predecessor never had a candidate is dropped at the probe.** A part found through the anchor tables, whose predecessor is found through them too or placed by its offset, can only match after an end of that predecessor; hits arrive in position order and the predecessor's anchor lies before the part's, so while no candidate of the predecessor has been made in the object, the hit is dropped before it is queued. Each group keeps a sparse bit per program that had a candidate.
- **An end that cannot widen an unbounded successor is not worked out.** When the next part's gap has no most, the next part may start anywhere after the earliest remembered end. Once the first end is remembered and is the earliest, a candidate whose earliest possible end (its first start plus its shortest length) is no earlier adds nothing, and is not verified.
- **A first part whose successor is found on its own, with a bounded gap, is verified when the successor needs it.** Once its first end is remembered, its later candidates wait, in order, until a candidate of the second part is verified, and are verified then, before it; one that no successor can still reach (its last start plus its longest length, the successor's most gap and its anchor's farthest displacement, at most 64 KiB) is dropped, and its bytes are held until then. The ends remembered (the first and the latest few, the part memory the signature-format part sets) are those eager verification leaves for every part the successor can reach: the first is always verified at once, and a dropped end lies beyond every successor still to come. A chain forgotten on a detection forgets its waiting parts.

Also built with it: the scan no longer copies a pattern group's view for each candidate; the buffer an object is read through is sized to the object, not to a 128 KiB chunk; the web-page normaliser copies a run of words separated by single spaces in one step.

**Why.** On web pages most of the scan went to genuine matches of a few hundred parts that every page holds: about a hundred parts and subsignatures that are a script tag (`<scr`, `</sc`), each verified and remembered every time a tag appears, and later parts of the same signatures whose earlier parts had never matched. Sharing one verification between identical parts was considered; it would have kept the per-signature work of remembering each end, which was most of the cost, and the parts are rarely byte-for-byte identical once their neighbouring bytes are counted. Probing a signature by its rarest part was considered; working backwards from it cannot reproduce which ends the reference remembers (the first and the latest few) without the bytes before it. Waiting until the successor needs an end keeps the order of verification, and so the remembered ends, exactly as before.

**Measured** 2026-11-28, aarch64, the ratchet's figures (instructions per MiB, before → after): HTML 571,215,362 → 354,664,715 (65 % of the twice-the-reference budget of 546,478,873), text 140,523,449 → 135,734,200, binary 92,929,105 → 91,444,408, PDF 63,524,701 → 61,122,796, OLE2 57,761,663 → 57,519,321, tar 48,454,422 → 46,892,958, system 86,749,103 → 77,206,577; per small object: system 2,466,856 → 2,197,228, text 745,046 → 743,153, HTML 1,044,495 → 874,618, binary 567,288 → 560,405, PDF 427,838 → 414,712, OLE2 395,969 → 386,685, tar 515,191 → 510,863. On the 1 MiB benchmark page, candidates queued fell from 405,192 to 197,272 once later parts with no earlier candidate are dropped, and the instructions spent finding earliest ends from 29.7 M to 1.7 M once ends that add nothing are skipped and first parts wait for their successor. `scan-profile`, HTML instructions per byte: 545.2 → 338.8 (verifying candidates 246.2 → 97.3, allocating and copying 61.8 → 10.7, everything else 104.6 → 93.2). Every aarch64 record of a kind now faster is lowered; the x86_64 records are set from CI's figures.

**The HTML records** (`acceptance/best-scan-speed.json`, `acceptance/best-small-object-cost.json`, aarch64) were set when a page's bytes were never matched (1,193,916 per MiB, 146,135 per small object); they are set to the figures above, the first measurement of the work the reference also does on every page (Constitution §1), within the twice-the-reference budget.

**Detections unchanged**, every match and first match, the previous build against this one, report for report: a sample of 990 target-3 inputs, 308 target-0 inputs, the 750 target-0 logical and 664 target-7 logical inputs, the 576 benchmark slices and small objects, and 8,940 inputs made from the target-3, target-7 logical and target-0 logical inputs by repeating, interleaving, cutting and padding them so that parts recur many times before the next.

### 2026-11-28 — Mail messages opened into their parts, as built

**Decision.** A format module in `debar-formats` (`crates/formats/src/mail.rs` and `mail/`) opens objects typed as mail or MHTML into the objects the reference's mail parser writes out (issue #49). Every rule is the reference's as the study records it (knowledge "Format modules: text and mail", and the mail parser's rules written there with this work), because each changes which bytes a signature sees.

- **Our own reader, over byte ranges.** The reference reads a whole message into lists of lines; Debar reads lines from the input gate as the reference reads them (999 bytes at most, `\n`, `\r\n`, `\n\r` and `\r` ending one line, a NUL dropped; the first line, and every line of a mailbox, up to a line feed only, cut at a NUL), and holds no body. A body or part is a span of the message's bytes with the storing rules in force at its start (blank runs made one line unless the message is text, a whitespace-only line one space, a second line of only blanks and semicolons dropped, leading `Message-Id:`/`Date:` lines dropped, uuencoded blocks taken out), so any part can be read again from its first byte. Header text is parsed by Debar's own versions of the reference's rules: comments, encoded words, RFC 2231 values (high bits stripped otherwise), parameters kept only by the reference's eight prefixes, the similarity score that guesses an unknown media type or transfer encoding, both base64 and quoted-printable for an encoding scoring under 50.
- **Planned first, produced one part at a time.** The first pull walks the message and plans every output in the reference's order: parts matched as the parser runs first, then those it leaves in its folder, which are dropped when the parse ends in a failure or a limit, as the reference skips its folder. Each output is decoded when it is pulled, held when it fits the produced-bytes room, else a regenerable producer decodes it again.
- **What is built:** multipart sections of every subtype as the reference treats them (mixed-like parts saved as read; related, signed, parallel and encrypted parts kept and handled after; plain or HTML multiparts dropped; the trailing empty part kept once the main message is gone), boundaries as the reference matches them, part headers with their folding, `message/rfc822` parts saved whole when their body names an encoding, top-level `message/rfc822` parsed in place, the bounce written for a body holding an encoding line, `textpart` for related roots, base64 (carried across lines, never stopped by padding), quoted-printable, yEnc, BinHex text exports, uuencoded blocks in a body, the second output of a part with a filename and no real encoding, the export side effects of the reference's phishing pass (always on, as in the reference's default load), mailboxes split on `From ` lines after an empty line, the file-count test at each body and the MIME nesting test against the recursion limit (Debar caps the nesting at 64 when the limit is off or higher, so its own stack is bounded).
- **Text found to be mail** while its own bytes are matched is now matched again as mail, after its normalised text, as the reference's mail-target pass does (the plain-text module, which saw only text before).
- **Container signatures** are not tested on mail outputs: no pinned container signature names mail or MHTML as its container.
- **The bounce header** a bounce output starts with is the reference's own line, which names its daemon; those bytes are what a signature sees, so `crates/formats/src/mail/output.rs`, which holds them, is on the reference-mentions check's list of files that may name the reference scanner.

**Measured** 2026-11-28, locally (aarch64, toolchain image, official pinned databases), comparison harness at `0cf7156` with its observer: 36 hand-written cases (multipart kinds, encodings, nesting, CR, LF and CRLF lines, 999-byte lines, uuencode, mailboxes), 16 more for the rules the reading turned up, 3 for text found to be mail, the acceptance inputs and 800 messages from a random generator mixing every construct above: with every match and without, and under `--max-files 2`, `--max-recursion 1` and `--max-file-size 20` with alerts and `--raw-only`, the differences left are the ones listed below and a limit alert raised on an HTML part's normalised child (HTML normalisation, #47). A sample of 305 inputs built from target-4 signatures: no difference. Fuzzing `mail_messages` (limits from the input, 32 MiB of heap): 457,916 runs in 600 s from 292 seeds, no finding. Throughput on 200 generated messages (28 MiB: text, HTML and a base64 attachment each), one thread: Debar 1.48 s (`debar measure-scan`), the reference 6.1 s (its command-line scanner, less its database load).

**Not in this slice, recorded:** bounces found by typing a body line with the file-type rules (`From `/`>From ` lines and lines the rules type as mail, in a text body or a part), which needs typing inside a module; the phishing check's detections; `message/partial` reassembly (off in the reference's default options); the email heuristics' alerts under `--alert-exceeds-max` (the parse stops at the same points, without the alert); the reference's uninitialised bytes after a uuencoded line shorter than its count (Debar writes zeros); MHTML's libxml2 metadata, which hands nothing to matching.

### 2026-11-28 — The reference's speed re-measured with the parsers Debar has

**Decision.** The reference rates behind the twice-the-reference requirement (`CALIBRATIONS` in `acceptance/src/scan_speed.rs`) and the reference's time per small object (`SMALL_OBJECT_KINDS` in `acceptance/src/small_object_cost.rs`) are re-measured with every parser and normaliser Debar now has switched on at the reference's defaults (ZIP, OLE2, plain-text and HTML normalisation, mail, PDF), and every one it does not have still off (study, knowledge "Baseline: scan speed", "Scan with the parsers Debar has", which gives the options, the switch file and the three passes). This follows the baseline's existing design, which has always been like-for-like: every parser, normaliser and signature program that Debar does not yet have switched off. It raises no budget. The floor is re-measured the same way whenever Debar gains a parser or normaliser, in the change that adds it.

**Why.** The earlier figures were measured with every parser off, when Debar had none. Since then Debar has gained six, and each kind's floor compared Debar's full scan with the reference's raw one.

**Measured** 2026-11-28, the study's scripts, three passes on a quiet host (median MiB/s; least microseconds per small object). Instructions per MiB allowed on aarch64 at twice the reference, against Debar's current records:

| Kind | Reference MiB/s, before → now | Limit per MiB, before → now | Change | Debar's record, share of the new limit |
| --- | --- | --- | --- | --- |
| system | 16.1 → 13.2 | 437,267,081 → 533,333,333 | +22 % | 77,206,577, 14.5 % |
| text | 30.5 → 14.3 | 239,180,328 → 510,139,860 | +113 % | 135,734,200, 26.6 % |
| html | 14.2 → 9.8 | 546,478,873 → 791,836,735 | +45 % | 354,664,715, 44.8 % |
| binary | 26.8 → 19.1 | 266,231,343 → 373,560,209 | +40 % | 91,444,408, 24.5 % |
| pdf | 25.3 → 0.73 | 265,810,277 → 9,212,328,767 | ×34.7 | 61,122,796, 0.7 % |
| ole2 | 15.9 → 5.54 | 422,641,509 → 1,212,996,390 | +187 % | 57,519,321, 4.7 % |
| tar | 28.5 → 30.5 | 248,596,491 → 232,295,082 | −7 % | 46,892,958, 20.2 % |

Tar has no parser on either side; its move is within the passes' spread, as are gzip's and tar-gzip's (not calibrated), which shows the machine ran at the same speed both days. The x86_64 limits move by the same factors.

Reference microseconds per small object, before → now: system 2,513.8 → 5,270.9, text 1,587.6 → 4,677.1, html 2,126.0 → 3,543.7, binary 2,085.7 → 4,208.3, pdf 1,894.8 → 6,035.2, ole2 4,479.1 → 3,701.0, tar 3,034.8 → 2,400.8. The earlier small-object passes ran on a busy machine; ole2 and tar, whose 1 KiB objects reach no parser, are now lower. These set the fifty-times aim the scan profile reports, not a gate.

**Consequence.** The ratchet records are untouched: they gate every change at 2 % whatever the floor. What the reference does that no switch reaches (the HTML normaliser's CSS image extraction, the OLE2 readers Debar lacks, which find nothing in the corpus) stays in its figures; the study records each.

### 2026-11-28 — PDF documents, their streams, scripts and page text scanned as the reference extracts them, as built

**Decision.** A format module in `debar-formats` (`crates/formats/src/pdf.rs` and `pdf/`) runs after a PDF's own bytes are matched, chosen by the kind typed from the first bytes, and hands the scan core what the reference's PDF parser extracts. Every rule is the reference's, read from the pinned source in the study folder and checked against it in the comparison harness, because each decides which objects a signature sees.

- **Objects.** The header is `%PDF-` within the first 1,032 bytes; offsets count from it. Objects are found as the reference finds them: `obj` preceded by white space, the generation and object numbers read backwards (a number after `%%EOF` taken as another revision), `endobj` or the end of the file, at most 65,536 objects. Each is then read for a stream (the first `stream` keyword in it, its line ends skipped as the reference skips them), its dictionary (the first `<<` reached by the reference's token walk, closed by its own bracket count) and its names (`#` escapes decoded), which set marks through the reference's name table and its states: filters in order, `JavaScript`, `OpenAction`, `Contents` and `URI` moved to an object referenced as `N G R`, images, embedded files.
- **What is extracted.** An object is extracted when the reference dumps it: a stream with no filter, or an object marked with a Flate, ASCIIHex, ASCII85 or DCT filter, contents, an embedded file, JavaScript, an open action or a launch action; never a URI target, nor an image that is not DCT. A stream is decoded by its filters in turn (ASCIIHex, ASCII85, Flate, LZW with early change, RunLength); the result is the last filter that succeeded, the stored bytes when none did, nothing when one empties it. DCT, JPX and CCITT stop the chain with what came before; Crypt fails it. An object that is not a stream gives its `/JS` strings after each `/JavaScript` (with the bytes the reference writes after each), or its own bytes. The stream's length is the reference's `/Length` reading, including its fall-backs.
- **Our own decoders, streaming.** Each filter is a decoder pulled one chunk at a time (`pdf/filters/`), so no stage holds a whole stream: Flate through `flate2` (already in the product), and ASCIIHex, ASCII85, RunLength and LZW written for the reference's rules on damaged input (ASCIIHex skips only spaces, forgives a bad pair in the last four bytes; ASCII85 drops a quintet cut by the end; Flate and LZW retry once from the next line when nothing came out). A first pass measures every stage's outcome; the result is held when it fits the room to produce, else decoded again on demand (`pulled::Regenerated`). The reference's growth check against the file-size and scan-size limits (256 KiB steps) is applied while decoding and reported as a limit.
- **Object streams** (`/Type/ObjStm`, decoded, at most 8 MiB held per document) yield their objects, read like any other and extracted after the document's own.
- **Page text.** An object marked with contents gives a second object: the text inside the parentheses of text arrays, normalised by the reference's text normaliser in its 8 KiB blocks.
- **Limits.** Decoded output is checked before it is handed on and skipped when refused, as the reference checks it; an object refused at its push ends the document's extraction, since the reference's loop stops on that error.
- **Facts.** A common name written with escapes raises `Heuristics.PDF.ObfuscatedNameObject` (a new fact `ObfuscatedNames` and engine alert, named by the signature-format part) unless the extraction stopped on a refusal. In native mode: JavaScript, an open action, a launch action and an embedded file.

**Also fixed with it.** A normalised view's container and intermediates are now those of the object the view belongs to (`Layers::ancestor_kinds` skips that object), as the reference's normalised layer is skipped (study, knowledge "Plain-text normaliser"). Before, a view's own object was taken as its container, so `Container:` conditions failed on every view; PDF-container signatures on extracted text showed it, and one known target-0 difference (an HTML page's view) no longer occurs.

**Measured** 2026-11-28, locally (aarch64, toolchain image, pinned databases, harness checkout as found): 34 hand-built PDFs (every filter, chains, a damaged and a junk-prefixed Flate stream, `\r` stream starts, indirect lengths, truncation, revisions, object streams, scripts as literal and hex strings, open actions, URI targets, images before and after their filter, an escaped name, a nested PDF, a 384 KiB stream, 39 objects); 401 of the target-0 extended inputs (every 100th) and all 750 target-0 logical inputs, each wrapped in a PDF eight ways (Flate, unfiltered, ASCII85 then Flate, ASCIIHex, LZW, RunLength, a hex `/JS` string, an object stream); and all 151 inputs built from the 156 official logical signatures with `Container:CL_TYPE_PDF` (built without the condition, then wrapped): every match on, no difference (the nested PDF differs only by the reference's clean cache across inputs, and agrees alone), 220 of the wrapped extended inputs and 82 of the container inputs detected inside a child on both sides; all 1,185 with first match, the same. The existing sets (fixtures, scan-core fixtures every and first match and under lowered limits, raw-only, 401 target-0 extended and 750 target-0 logical inputs every and first match, 2,229 target-7 and 648 target-3 inputs): no new difference. Fuzzing `pdf_documents` (built-in modules, limits drawn from the input, 32 MiB of heap), seeded with the 34 cases and the wrapped extended inputs: 331,266 runs in 601 s, no finding.

**Cost.** The module's own work is about 1.3 % of a scan of the ratchet's PDF slice; nearly all the rest is scanning what it extracts. That slice is 4 KiB random streams labelled Flate, so each becomes a 4 KiB child typed UTF-16 text and matched with its normalised view, as the reference types it. Instructions per MiB, aarch64: 61,122,796 → 272,740,339, 3.0 % of the 9,212,328,767 that twice the reference allows now that the reference is measured with its PDF parser on (0.73 MiB/s; "The reference's speed re-measured with the parsers Debar has" above); per small object 414,712 → 1,000,100. The aarch64 records in `acceptance/best-scan-speed.json` and `acceptance/best-small-object-cost.json` are set to these figures, the ones the ratchet prints, as they were when web pages and text gained their views: the old records predate PDF parsing, and a record measures the scan that exists. The x86_64 records are set from CI's printed figures.

**Not built, recorded:** decryption (an encrypted PDF the reference can open with the empty password is decoded differently); the PDF bytecode hooks (piece 7); `DecodeParms` (LZW `EarlyChange` is always on); object streams beyond 8 MiB held per document; a script string or object-stream object larger than the room to produce; Flate and LZW output that the reference cuts at a 256 KiB boundary when the input ends exactly there; a Flate retry whose input before its first output exceeds 1 MiB; the PDF statistics (JSON metadata); decoding charged to the scan time limit.

### 2026-11-28 — Gzip, bzip2 and TAR files opened into their members, as built

**Decision.** Three format modules in `debar-formats` open gzip files (`gzip.rs`), bzip2 files (`bzip2.rs`) and TAR archives (`tar.rs`), the archive and compression formats malware most often arrives in after ZIP (issue #51). Every rule is the reference's as read in its source and measured through the comparison harness (the study text for this work), because each changes which bytes a signature sees.

- **Which formats, and which not.** Gzip, bzip2 and TAR: common carriers (`.tar.gz` downloads, gzipped attachments, tarballs), each finishable and checkable end to end here. Left out: xz, whose reference decides what is scanned from a damaged stream by its unpacker's status at each call boundary (256 KiB of input, 1 MiB of output) and needs an LZMA2 decoder with its filters and checks; 7z and RAR, each a format and a decoder family of its own; CPIO, CAB, ARJ and the rest, which no pinned signature names as a container. Each is its own slice.
- **Gzip: one object of every member's content.** Each member's header is read as the reference's zlib reads it (method 8, no reserved flag, the optional extra field, name, comment and header check, which must hold), its deflate data inflated through `flate2` (already in the product), its CRC-32 and length checked, and the next member read from the byte after. The content is every byte decoded, in order, until the input ends or anything is damaged; what came out before the damage is kept, and nothing later is read.
- **Bzip2: the whole 8,192-byte pieces the reference writes out.** The reference keeps only output buffers that filled or ended the stream, so a damaged or cut stream keeps the full pieces before the damage, depending on how much input each call was given. `bzip2/written_out.rs` replays the reference's calls (8,192 bytes of input at a time, an 8,192-byte output buffer) over Debar's own decoder, which now reports where each block, end or failure falls in the input and checks magic bytes one at a time; only the first stream is read. The decoder, its bit readers and prefix codes move out of the ZIP module to the crate (`bzip2_stream.rs`, `compressed_bits.rs`, `prefix_codes.rs`, `decoding.rs`), so the two modules share them without calling each other; ZIP's members decode as before.
- **Limits for both.** The reference checks its limits after each buffer it writes, and a refusal there refuses the child too, so content past the file-size limit or the scan bytes left is never scanned: Debar decodes only up to the first 8,192-byte step past that room, refuses the content through `ModuleContext::admit` (which reports the limit), and decodes nothing more. Content is held when it fits the produced-bytes room, else a regenerable producer decodes it again (`regenerated.rs`, generic over the stream). A damaged stream also becomes the fact `BrokenStructure`.
- **TAR: the reference's walk, block by block.** Every 512-byte block from the start is a header unless a file's data follows: a first zero byte ends the archive; the file-count limit is checked before each header and stops the archive; a short last block ends it; a header whose checksum (read as the reference's `%o`, signed or unsigned sum) does not hold is passed over; a POSIX TAR header without `ustar` ends the archive as damage; directories, links, devices and volume headers are passed over without skipping their data; long names, extended and other metadata headers are skipped with their data (by the size the reference carries from earlier headers when theirs is unreadable). Each regular file, and each entry of an unknown type, is tested against container signatures (its first 100 name bytes, its declared size as both sizes, position from 1, not encrypted) and is then an object: a window of the archive; a file cut short by the end of the archive gets up to 512 zeros after it (`tar/cut_short.rs`); a file over the file-size limit or the scan bytes left is cut to the whole 512-byte blocks within it and the limit is reported. A refused file stops the archive.
- **Old TAR typing.** Binary data whose first 512 bytes are a TAR header whose checksum holds is typed as an old TAR, or as a POSIX TAR with the GNU magic, before type recognition in the first bytes, as the reference's typing does. The check is the TAR module's: `FormatModule::kind_in_binary_data`, which the scan core asks when the first bytes have no magic and are not text (`typing.rs`, `kind_from_first_bytes_and_structure`).
- **Proof.** Requirements in `specs/compressed-files.lazyspec.md` and `specs/tar-archives.lazyspec.md`, proved in the acceptance crate on files written by the tests (`acceptance/src/tar_archive.rs`); the comparison harness on 61 written inputs; fuzz targets `gzip_files`, `bzip2_files` and `tar_archives` from the first commit.

**Measured** 2026-11-28, locally (aarch64, toolchain image, official pinned databases), comparison harness local checkout with its pinned observer: 61 hand-built inputs (22 gzip: members, concatenation, every header field, a wrong header check, reserved flags, another method, damaged deflate data, wrong check values and lengths, truncation in data and trailer, trailing bytes and zeros, nesting; 14 bzip2: several blocks, truncation, a damaged block, a wrong combined check, two streams, trailing bytes; 25 TAR: USTAR, GNU and pax, directories, links, long names, wrong checksums, a missing magic, a bad size, an empty file, an unknown type, a directory with a size, a signed checksum, a spaced size, truncation, an old TAR, nesting, compressed members). Every match and first match, and `--max-file-size 10000`, `--max-scan-size 50000`, `--max-files 2` and `--max-recursion 2` with `--alert-exceeds-max`: no difference these modules make. Left are differences already recorded: objects the reference's clean cache answers when an identical object was scanned earlier in the same observer process (they agree run alone, as in "ZIP members in deflate64, bzip2 and implode"), the bytecode `Eicar-Signature` (piece 7, the harness's known differences), and, under the two lowered limits with alerts, the limit alert raised on the EICAR text member's normalised child, which the observer attributes to the top level ("Observer limit" in the harness's README; a ZIP holding the same file shows the same). Fuzzing, seeded with those inputs, 240 s each, no finding: `gzip_files` 339,999 runs, `bzip2_files` 946,959, `tar_archives` 1,769,117.

**Cost.** The ratchet's tar slice holds valid TAR files of 8 KiB members, half text and half random bytes, which are now objects of their own (a text member also matched through its normalised text, a random one again as other data), as the reference scans them. Instructions per MiB, aarch64: 46,892,958 → 224,267,542, 19.5 % of the 1,148,298,217 that twice the reference allows now that the reference is measured with its TAR, gzip and bzip2 parsers on (below). The aarch64 tar record in `acceptance/best-scan-speed.json` is set to that figure, the one the ratchet prints, as for web pages, text and PDF: the old record predates TAR parsing. The tar small objects are 1 KiB of zeros that no parser reaches, so their record is unchanged (512,833 measured against 510,863, within the tolerance). The x86_64 records are set from CI's printed figures.

**Not built, recorded:** xz, 7z, RAR, CPIO, CAB and the other archives; bzip2 randomised blocks (refused, as in ZIP members); the gzip alert's name when content passes both size limits within one of the reference's input chunks, whose size is the machine's page size (Debar checks in 8,192-byte steps); decoding charged to the scan time limit.

### 2026-11-28 — The reference's speed re-measured with its TAR, gzip and bzip2 parsers on

**Decision.** The reference's switch file for the like-for-like baseline (study, knowledge "Baseline: scan speed", "Scan with the parsers Debar has") turns on TAR (0x100), gzip (0x4) and bzip2 (0x8) beside ZIP, OLE2 and encrypted ZIP members (`ARCHIVE:0x40018E`), since Debar now has them. The tar rate in `CALIBRATIONS` (`acceptance/src/scan_speed.rs`) and the reference's time per small tar object (`SMALL_OBJECT_KINDS`) are re-measured. It raises no budget.

**Measured** 2026-11-28 (20:01 to 20:30 UTC), the study's `measure-raw-scan.sh 3` and `measure-small-objects.sh` on the tar small objects, three passes, aarch64 container on the Apple M2 Max, no other agent's container running; host `uptime` 1.97 at the start and 3.07 at the end of the raw scan, container `/proc/loadavg` 0.03 at its start and 1.11 at its end. Median MiB/s, before → now: tar 30.47 → 6.17, gzip 32.91 → 5.09, tar-gzip 34.69 → 2.77 (gzip and tar-gzip are not calibrated kinds). The other slices moved within their spread (system 13.21 → 12.81, binary 19.07 → 16.62, html 9.79 → 8.91, ole2 5.54 → 5.50, pdf 0.73 → 0.67; text's three passes spread from 5.84 to 13.66 MiB/s as the host's load rose), so only tar is re-calibrated. Instructions per MiB allowed on aarch64 at twice the reference, tar: 232,295,082 → 1,148,298,217. Reference microseconds per small tar object: 2,400.8 → 2,314.7 (least of 2,409.3, 2,314.7, 2,324.5; the objects are zeros no parser reaches).

### 2026-11-30 — The reference scanner runs only in a sibling repository

**Decision.** Nothing in this repository or its CI runs the reference scanner or pulls an image that contains it. This replaces the part of "The comparison harness is public, in its own repository" (2026-11-27) that had Debar's CI call the harness's reusable workflow on every push and pull request, and the comparison workflow of "Generic extended signatures end to end, as built".

- **The comparison runs from the harness's repository**, which pulls Debar and judges it on its own triggers: every new commit of `main` (a frequent schedule that skips a Debar commit the same harness commit has already judged), every push to the harness, and on demand for any Debar ref. Its ratchets of known differences are unchanged.
- **A regression reaches Debar's maintainers without Debar running anything, and without a secret.** Each repository writes only its own issues with its own `GITHUB_TOKEN` and reads the other's, both public. The states follow rules, not the last writer, so the two syncs cannot undo each other:
  1. The harness opens one issue in its own repository, labelled `debar`, on a failing judgement of `main`, comments on it at each later failing commit, and closes it only on evidence: a later judgement passes, because Debar fixed the difference or because a person added it to the harness's known differences. A close in Debar never closes it.
  2. `.github/workflows/comparison-issues.yml` here, every 30 minutes and on demand, reads the harness's `debar` issues and mirrors each open one into an issue of this repository, marked in its body `<!-- comparison-issue: URL -->` so the sync is idempotent; it closes the mirror when the harness's issue closes, and reopens a mirror closed while the harness's issue is still open, with a comment linking it. It runs nothing else: no image, no checkout of the harness.
  3. The harness, every 30 minutes and on demand, reads the close events of each open issue's mirror, each event once: a close by a commit is commented there and has `main` judged again; a close as not planned, or with no commit, is commented and labelled `needs-decision`, for a person to decide whether the difference becomes a known one.
  
  So only the harness's issue carries the state, and the mirror's state is derived from it; a close here is a signal the harness answers with a judgement or a person's decision.
- **The harness's repository is named in the repository variable `COMPARISON_HARNESS_REPOSITORY`**, not in the workflow, so no workflow here names the reference scanner and the reference-mentions allow list gains no entry; the mirror workflow fails loudly when the variable is unset. An allow-list entry for the mirror workflow was the alternative, rejected because the name would then sit in a committed file for a purpose Constitution §4 does not list.
- **The pinned databases come as files, not from the reference's image.** The harness publishes the databases its pinned image loads, unchanged, as a release; `fetch-pinned-databases` downloads them from the release named in `pinned-databases-release` and checks them against `pinned-databases.sha256`, as before. Needing the databases is fine: they are the signature format Debar supports, loaded at run time.
- **Comparing a branch before it lands** is done by dispatching the harness's comparison with that branch as the Debar ref; it is no longer a check on Debar's pull requests.
- **The reference-mentions allow list** loses the comparison workflow; no workflow here may name the reference scanner.

**Why.** The owner's decision: Debar will be commercialised later, and a reference-scanner setup inside Debar's project invites conflicting setups in the community. Comparing the two is welcome from a sibling repository, in both directions.

**Considered.** Transferring the harness's issue into Debar, or a commit status set from the harness: both need a personal access token stored as a secret in the harness, which the owner preferred to avoid.

**Cost.** A difference is found after a change lands on `main`, not before; a change a person accepts as a new known difference turns `main`'s judgement red until its line is added in the harness.

### 2026-11-30 — The comparison runs once per piece of work handed in

**Decision.** This replaces the triggers in "The reference scanner runs only in a sibling repository" (2026-11-30); everything else there stands. The harness no longer judges every new commit of `main` on a timer. It judges:

- **Each piece of work handed in**: about hourly it finds, through the public API, the issues here closed as completed since its last poll, and judges the commit that closed each one (the closing commit, else the merged pull request's merge commit, else `main`'s head when the issue closed), once per issue. The judgement is reported as before, through the harness's one `debar` issue, whose comments name the issue here that was judged.
- **`main` once after a harness change that changes what judging means**: its reusable workflow, the known differences, the fixtures, the input builder or the observer pin.
- **Any ref on demand**, for experiments and branches.

A mirror closed by a commit is a closed issue here, so the poll judges that commit like any other; the harness no longer starts a judgement from the mirror itself. Debar's own `checks.yml` still runs on every push: it is Debar's gate.

**Why.** The owner's decision: a comparison per piece of work is what tells whether the work kept the detections; one per commit or on a timer spends runners on intermediate states nobody hands in.

### 2026-11-30 — The scan-speed budget is calibrated by the speed race, on the ratchet's own slices, per architecture

**Decision.** Each kind's reference rate and Debar's instructions per nanosecond in `CALIBRATIONS` (`acceptance/src/scan_speed.rs`) are taken from the comparison harness's speed race (`.github/workflows/speed-race.yml` there), which scans `acceptance::scan_speed::benchmark_slices` with both scanners, one thread each, the reference with the like-for-like switch file, on GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` runners. Each architecture carries its own pair, from its own runner, and the single x86_64-per-aarch64 instruction factor no longer enters the budget. The reference rate is the median over the race's rounds of the slice's MiB over the reference's time per copy; Debar's instructions per nanosecond is its instructions per MiB on that architecture (the ratchet's figure for the raced commit) times its median MiB/s in the race. The budget's implied "N× faster than the reference" is then the race's own figure. The figures are re-taken from a new race whenever the reference is re-measured (a parser gained, a pin moved). Issue #55.

**Root cause.** The estimate compared Debar on the slices with the reference on different files. Both rates were measured on the standard benchmark corpus (study, "Baseline: scan speed"), Debar's on an Apple M2 Max. The reference spends milliseconds on every object it scans (study, "Raw scan per small object"), so its rate per MiB depends on how many objects a file yields, and the slices yield very different numbers from the corpus: a tar slice is 8 KiB members, a PDF slice 4 KiB Flate streams (each a child object), and an OLE2 slice is a header of magic and random bytes the reference gives up on, where the corpus's OLE2 files hold two streams it extracts and scans. On the aarch64 runner against the M2 Max corpus, Debar's instructions per nanosecond is 0.45 to 0.61 of the old figure on every kind and the reference's rate 0.43 to 0.49 of it on text, web pages and binary data, the machines' difference, which cancels; the reference's rate on the other kinds is 1.04 (system), 0.68 (PDF), 1.83 (OLE2) and 0.15 (tar) of it, the files' difference, which does not. On x86_64 the factor 1.27 was a second error: the x86_64 records are 1.35 (web pages) to 2.41 (system) times the aarch64 ones on these slices since the string routines were fixed for counting, so the x86_64 estimates were off again, by kind. The factor still converts the reference's time per small object for the scan profile, where the records' ratio is 1.19 to 1.37; those times and their instructions per nanosecond stay the M2 Max's, moved to `SMALL_OBJECT_KINDS`, and gate nothing.

**Measured.** The comparison harness's speed-race run 46324795570 (2026-11-29, Debar `af847c7`, five interleaved rounds, runner load average about 1). Debar's instructions per MiB are the records in `acceptance/best-scan-speed.json`, which Debar measured within 0.1 % of on aarch64 locally on this commit. Debar N× faster than the reference: the race's median (slowest to fastest round), and what the budget implied before and implies now:

| Kind | x86_64 race | before | now | aarch64 race | before | now |
| --- | --- | --- | --- | --- | --- | --- |
| system | 10.2 (9.8–10.8) | 7.3 | 10.2 | 7.9 (7.9–8.8) | 13.8 | 7.9 |
| text | 7.4 (7.3–7.6) | 4.9 | 7.4 | 9.3 (9.0–9.5) | 7.5 | 9.4 |
| html | 4.7 (4.6–4.8) | 4.2 | 4.7 | 5.5 (5.4–6.0) | 4.5 | 5.5 |
| binary | 6.9 (6.5–7.0) | 5.2 | 6.9 | 8.5 (7.3–9.9) | 8.2 | 8.7 |
| pdf | 45 (44–49) | 53 | 45 | 50 (46–52) | 68 | 48 |
| ole2 | 13.0 (12.3–13.3) | 25 | 12.9 | 12.9 (12.5–16.6) | 42 | 12.5 |
| tar | 32 (31–34) | 7.3 | 32 | 36 (35–38) | 10.2 | 37 |

Instructions per MiB allowed at twice the reference, before → now (Debar's record's share of the new limit):

| Kind | x86_64 | change | share | aarch64 | change | share |
| --- | --- | --- | --- | --- | --- | --- |
| system | 677,333,333 → 951,957,295 | +41 % | 19.6 % | 533,333,333 → 304,347,826 | −43 % | 25.4 % |
| text | 647,877,622 → 981,161,695 | +51 % | 27.1 % | 510,139,860 → 638,438,881 | +25 % | 21.3 % |
| html | 1,005,632,653 → 1,127,167,630 | +12 % | 42.5 % | 791,836,735 → 975,206,612 | +23 % | 36.4 % |
| binary | 474,421,466 → 622,972,973 | +31 % | 29.1 % | 373,560,209 → 396,805,897 | +6 % | 23.0 % |
| pdf | 11,699,657,534 → 9,917,355,372 | −15 % | 4.4 % | 9,212,328,767 → 6,556,224,900 | −29 % | 4.2 % |
| ole2 | 1,540,505,415 → 793,184,489 | −49 % | 15.5 % | 1,212,996,390 → 359,405,941 | −70 % | 16.0 % |
| tar | 1,458,338,736 → 6,455,399,061 | +343 % | 6.2 % | 1,148,298,217 → 4,092,427,617 | +256 % | 5.5 % |

**For the owner's review: limits that loosen.** The twice-the-reference limit loosens on x86_64 for system files, text, web pages, binary data and tar, and on aarch64 for text, web pages, binary data and tar; it tightens elsewhere. No limit is raised by choice: each old figure misjudged the reference on these files, and the race is what the requirement promises. Tar moves most (3.4× and 2.6×) because the reference scans the slices' small members at about a seventh of its corpus rate. The ratchet records are unchanged and still hold every kind to Debar's best within 2 %.

**Why the race, not a local measurement.** The race scans the very files the gate counts, on runners anyone can start (`workflow_dispatch`), with a load average about 1; a local pass shares the owner's machine (load about 16 when this was done). Debar's instructions per nanosecond is re-taken from the same race rather than from the M2 Max, so the two rates in each pair come from one machine and its speed cancels.

### 2026-11-30 — Debar lives in the debar-security organisation

**Decision.** The owner's, 2026-11-30: Debar's repositories (Debar, the comparison harness, the benchmarks, the speed corpus and the private study repository) move from the owner's personal account to the `debar-security` organisation, because CodSpeed's dedicated machines need an organisation and an organisation fits open-source and commercial plans.

- **The board moves with them**, to the organisation's project "Debar" (https://github.com/orgs/debar-security/projects/1), copied with the same fields, options, views and workflows, every item with its field values, and linked to both repositories. The claim tooling finds the board under the repository's owner, so a board left with the personal account would not be found; the personal one is closed, pointing at the new one.
- **The images are published under `ghcr.io/debar-security/`** by each repository's own image workflow, and the pins name them there.
- **Committed names and links say `debar-security`.** GitHub redirects the old names, but a redirect is not something to depend on.

### 2026-11-30 — Patchwork is ruled out (Constitution §19)

**Decision (owner).** Patching is never done in this repository unless there is no other way out. A change solves its problem where the problem starts, as one piece of the design. A patch is allowed only when no whole solution exists, and is then recorded here with why, and with what would remove it.

**Why.** A patch leaves a reader, usually an agent arriving cold, two stories about one piece of code, and every later change has to work around both. Until now only the `fix` skill said this, and only for defects.

### 2026-11-30 — Limits are settings (Constitution §20)

**Decision (owner).** Debar never hard-codes a bound on its own work unless making it configurable would risk security; every such bound is a configuration option with a default, however many settings that makes.

**Why.** A fixed bound takes the choice away from the people running Debar, and where it differs from the reference it makes a difference nobody can turn off. The bounds already fixed in code are taken up by issue #60.

### 2026-11-30 — A web page's scripts matched through the reference's `javascript` view

**Decision.** The HTML module gives each page a third view, its scripts as the reference's JavaScript normaliser writes them, matched after the page without tags, first as a web page (web-page and generic signatures) and then as text (text and generic signatures), each pass like the other views: offsets in the view, never counted, invisible to container conditions. A page with no script has no such view; a page over 8 MiB still has it; without every match, a detection in an earlier view ends the page's matching (study, knowledge "The HTML normaliser exactly", A and C1-C12). This builds what the entry of 2026-11-27 left out.

- **One walk, three views.** The same chunk walk that writes the page without comments and the page without tags cuts each script's text out of the chunks it reads (from the first byte after the `<script>` tag and its whitespace, to the end of the chunk or the byte that ends `</script`), so every quirk the reference shows at a chunk's edge is reproduced. The three views are held while they fit the produced-bytes room (the script view counted twice, since it is matched twice) and otherwise normalised again from the page on demand, as the other two are.
- **The script normaliser** (`html/script_*.rs`): a tokeniser keeping its state across pieces, the reference's scope rules recorded as tokens arrive, string folding, `unescape` folding, the decoders (`eval`, `dF` and the packer) walked over the token list with the reference's own order and skips, and a writer with the reference's spacing, lowercasing and closing-tag rule.
- **Costs kept linear where the reference's are not.** Decoding replaces tokens at a cursor that moves with the walk, so each replacement costs its own size; `unescape` folding is one pass; names are resolved after decoding in one walk over the scope tree. Measured locally on aarch64, release build: 400,000 `eval` calls in 3.6 MB, 75 ms; 400,000 `unescape` calls, 68 ms (was 121 s with in-place replacement); a script 100,000 functions deep, 50 ms (was 206 s with per-name scope walks); 14 MB of ordinary code, 0.5 s. A named packer still searches the rest of its script for its calls, as the reference does.
- **A setting bounds what decoding adds.** A script's own text is bounded by the page's, which is bounded by the largest page normalised. What `eval`, `dF` and unpacking decode is taken into the script only up to `--max-decoded-script-size` (`Limits::most_decoded_script_bytes`, 16 MiB by default, 0 for no bound), and is never given back, so every decoding loop ends. Past it, decoded text is left out, as the reference drops it past its 1 GiB allocation cap (Constitution §20; study differences file).

**Why.** Detections that only the normalised scripts can give were missed, on top-level pages and on pages inside containers (issue #52; the one page left in the harness's target-7 logical set).

**Measured** 2026-11-30, locally (aarch64): the study's 125 JavaScript normaliser vectors (study `2db38a6`, every rule in C5-C10 and the chunk edges), `javascript` view byte for byte, 125 of 125. Fuzzing `html_pages` seeded with them: 198,896 runs in 301 s, no finding.

**Throughput.** HTML slice on aarch64: 354,664,715 → 826,036,414 instructions per MiB (85 % of twice the reference); per small object 874,618 → 1,758,711. By the profile's stages, the two passes over the scripts view cost about 315 per byte of page (the web-page signatures anchor densely on script text), and the script normaliser about 140. The twice-the-reference requirement holds; the reference's baseline already runs this view, since its HTML normaliser cannot run without it. **Records raised (owner, 2026-11-30: detection first, no compromise on it)**: the HTML records in `acceptance/best-scan-speed.json` and `acceptance/best-small-object-cost.json`, aarch64 from this measurement, x86_64 from CI's (Intel Xeon 6975P-C: 479,165,910 → 1,038,234,767 per MiB, 1,044,216 → 2,051,188 per small object). Making web-page matching over script text cheaper is work of its own.

**Not built, recorded:** Script Encoder decoding, so an encoded script reaches the view still encoded (study differences file); the rest of the 2026-11-27 list stands.

### 2026-11-30 — The reference's detections are a floor, not a ceiling (Constitution §1, §2)

**Decision (owner).** Debar must detect everything the reference detects, but must not keep the reference's failures to detect. Where a resource constraint shaped the reference's behaviour and Debar's architecture carries no risk from lifting it, Debar removes or widens that limitation. Constitution §1 and §2 and PRODUCT.md now say so, in both modes.

- **What stays.** Everything the reference hands to matching, quirks included, so every reference detection is made; additions come beside it, never in its place. A single detection, when the reference reports one, is still one of the reference's.
- **What goes.** The reference's misses from its own defects and from limits that bound its own design's resources, such as the 40 MiB page normalisation limit (no detection and no alert past it) and the 8 MiB limit on the page without tags.
- **What follows.** The comparison harness treats a detection only Debar makes as an addition to record with its cause, not as a regression; each kind is recorded in the study folder.

**Why.** Copying a miss keeps a blind spot an attacker can use, such as padding a page past 40 MiB, and serves nobody switching from the reference.

### 2026-11-30 — Compatible interfaces are packages of their own, over native mode

**Decision (owner).** Each compatible interface is a package outside the engine's repository and release, installed only by those switching: one for the first format's scanner, then YARA's. It links the native library and translates in the same process; it never shells out to another program or proxies a daemon, which would copy every streamed file once more. It may provide the scanner's own program names, so the engine never installs them.

- **Exactness follows who depends on it.** Exact where programs read the result: a daemon's protocol, replies and result lines, a command's exit codes and `FOUND` lines. Compatible where configuration changes behaviour. The commonly used options where people type. An unsupported option fails with a clear message.
- **Native mode carries everything a translation needs**: every setting a scanner's options map to (limits, every match, categories of potentially unwanted signatures, alerts on limits, heuristic precedence) and every result detail (detection names in the reporting order, verdict classes, limit alerts, errors). The settings shaped by the first scanner's options, which the audit on #62 found in the scan core become a neutral model there, mapped by the package. What is detected stays the engine's (Constitution §1).
- **A signature format stays a part of the engine**, because the engine compiles and matches its signatures; only a scanner's interface is a package.
- **The harness tests each package** against its scanner, as it tests detections. `debar comparison-report` and `debar measure-scan` stay in the engine as tools for the harness and the benchmarks.

**Why.** The engine and native mode stay Debar's own design, free to be clearer and faster; another scanner's surface, and keeping it current, is a separate product's maintenance; and a translation that cannot be written shows exactly what native mode still lacks.

### 2026-12-01 — A detection beyond the reference is admitted only with proof (Constitution §1)

**Decision (owner, #67).** "Finding extra is okay, but must never be false positive: that loses trust in the product." This adds to "The reference's detections are a floor, not a ceiling" (2026-11-30) and to "The comparison runs once per piece of work handed in" (2026-11-30); both stand except as said here.

- **The aim is absolute; the rule is on each kind of addition.** Nothing can check a single detection in the field, so the rule is the gate: a kind of detection Debar makes beyond the reference's is admitted only once the comparison harness has proved it. A listed cause alone is not enough. The floor decision's "What follows" reads with this: the harness treats a detection only Debar makes as an addition, not a regression, and passes it only when its kind is admitted.
- **The proof keeps the whole file's trust and context.** It is the reference making the same detection, under the same signature name and class, with no object containing it marked as trusted by the databases, and with every condition the signature places on its container or host holding. Scanning the extracted object alone is not proof in either direction: it can confirm a false positive, since a container the databases trust gives no detection while the object alone would, and it can reject a true one, since container signatures and host conditions need the layers above the object.
- **A view is not a file.** A detection on a view, such as a page without its tags or a page's scripts, is proved through the reference handling the whole file with its limits raised through its own options, or through the object that produces the view.
- **A reference defect no option lifts** gives no proof by the reference. Such a kind is admitted only by a person's decision recorded with its evidence in the format's study folder, kind by kind. Admitting the kind admits the cause, never the bytes: each detection of it is still proved on its own, its content shown to be in the file by an extraction independent of Debar and the reference making the detection on that content with the same trust and context, so a Debar defect in reaching the content can never pass as the admitted kind. A detection no independent extraction can check passes only by a person's decision on that one detection.
- **Scope.** The proof binds signature formats that have a reference scanner. Hash and indicator feeds (ROADMAP piece 12) have none; their proof rule is written when that piece starts.
- **`main` is also judged daily on a corpus of clean files.** This is a trigger beside the once-per-piece judgement, not in its place. Nothing in that corpus is expected to be detected, so any detection there beyond the reference's fails, whether or not its kind is admitted; it does not contradict admitted additions elsewhere, and a clean-corpus failure of an admitted kind withdraws the kind's admission until its proof is mended. The harness's proof and the daily judgement are the comparison harness's pull request 2.

**Why.** A false positive loses the trust the product depends on; an addition without proof is a guess that the reference's miss was a miss. Proof under the whole file's trust and context is the only reproduction that means the same detection.

### 2026-12-01 — The comparison report hands over every object it reached

**Decision.** `debar comparison-report --objects DIRECTORY` also writes the content of every object in its report into DIRECTORY, one file per distinct content, named by the lowercase SHA-256 the report gives it, so the comparison harness can have the reference scan alone any object below the top level that only Debar detected on (Constitution §1: a detection beyond the reference is never a false positive, and the harness proves each). Issue #68; the harness's side is its pull request 2, which hands the command an empty directory in `HARNESS_OBJECTS` and checks each file's SHA-256.

- **An option, not the environment.** The harness's Debar command passes `--objects "$HARNESS_OBJECTS"` after `--image IMAGE`; reading `HARNESS_OBJECTS` in Debar would put the harness's name for it into the product and need the environment gate. The directory must exist; Debar does not create it.
- **Every object the report lists, the top level included.** The harness reads the top level from its input, so that copy is spare; writing exactly what the report lists keeps the promise one sentence long. An object the report leaves out (an untyped layer, attributed to its nearest typed ancestor) is not written.
- **One read per object.** Each object is hashed and written in the same pass, into a temporary file in the directory whose name is unique to the process and to the value (`.partial-PID-COUNT`, created with `create_new`, so a collision fails instead of clobbering), then flushed to disk and renamed to its SHA-256, which a `PlainFileName` can only hold as one plain path component; the same content found twice is written twice under one name. A temporary file that is never named is removed when it is dropped. The filesystem gate gains `FileNamedWhenWritten` for this. The flush is there to report a failed write, not for durability.
- **A write that fails fails the command** (Constitution §15), with the path, and no report is written.
- **No requirement.** `comparison-report` is a tool for comparison runs, not native mode's interface or a compatibility surface (2026-11-27, "`debar comparison-report`"), so what it does is not a promise `lazyspec.md` puts in `specs/`. Its tests are `acceptance/tests/comparison_report_objects.rs`, which marries nothing.

### 2026-12-01 — Native mode: streamed scans, scoped settings, threads, the daemon, and a documentation site

**Decision (owner, with the design reviewed on #64).** Native mode, roadmap piece 9's first half, is built to this design. The owner directed the following:
- early verdict as a setting;
- the largest file and the largest uncompressed size as settings;
- memory-only mode;
- a documentation site that people enjoy using;
- threads that are automatic and configurable;
- scoped setting names;
- no authentication or encryption inside the daemon;
- the engine is self-sufficient and gives mechanisms, while the habits the ecosystem taught people stay outside it as removable packages, companions or deployment setup: acting on detections, authentication, TLS, operating-system sandboxing, ICAP, milter and quarantine ([ARCHITECTURE.md](./ARCHITECTURE.md), "Outside the engine"). Items 13 and 17 apply it.

The rest follows from these.

1. **Every setting has a scoped name, the same everywhere.** A name is `<scope>.<setting>` in lower case with hyphens. Related settings share a scope, so `threads.*` or `limits.*` reads as one group. The name is identical in the settings file (TOML, one table per scope), on the command line (`--limits.file-size=100MiB`), in the library, in `debar settings` (which prints every effective value and where it came from) and in the documentation. Sizes take units (`KiB`, `MiB`, `GiB`). An unbounded value is written `unbounded`, never 0. Each setting also has an environment variable, produced from its name by a fixed rule (`limits.file-size` is `DEBAR_LIMITS__FILE_SIZE`), because those names cannot hold a dot. Starting scopes:
   - `limits`: file-size, uncompressed-size, object-size, files, depth, scan-time, decoded-script-size;
   - `stream`: memory, spill, spill-directory, early-verdict;
   - `threads`: scans, per-scan;
   - `memory`: budget;
   - `matching`: every-match, potentially-unwanted, the unwanted categories, chunk-size. The categories are named in Debar's own words, the same for every signature format; a signature-format part maps its format's categories onto them (Constitution §11);
   - `findings`: each finding on or off;
   - `daemon`: listen, listen-beyond-loopback, hosts, connections, queue, socket-mode, socket-group, scan-wall-time, and the times and size of item 11 (header-time, stall-time, min-rate, write-time, idle-time, drain-time, drain-size);
   - `log`: format, level, file-names;
   - `output`: format of the results `debar scan` writes (item 17);
   - `walk`: depth, symlinks, crossing filesystems, excludes, for scanning paths. `debar scan` and the library carry it, and a compatibility package uses it.
2. **One settings table drives everything.** Settings are data: one table gives each setting's name, type, default, unit, what it does (and, for a setting that bounds a resource, what it bounds and how it sizes the machine), whether a request may set it (*per-request*) and whether a reload applies it (*live*) or needs a restart. The command-line parser, the settings-file reader, the environment variables, `debar settings` and the documentation pages are all produced from it. A check fails when a setting lacks any of these. A compatibility package maps its scanner's options onto these names. The harness's `comparison-report` keeps its present flags until it is moved onto the table.
3. **The largest file and the largest uncompressed size are settings.**
   - `limits.file-size` bounds the scanned file itself. When the length is announced (a file's size, an HTTP `Content-Length`), a file over it is refused before any byte is read (item 4 says how each surface answers).
   - `limits.uncompressed-size` bounds everything extracted from one file, in total.
   - `limits.object-size` bounds any one extracted object.

   Past a limit, native mode reports a finding naming the setting and the value reached. It also reports the verdict *incomplete* (below), never a silent clean.
4. **Verdicts are clean, detected or incomplete; an error is not a verdict.**
   - ***Incomplete*** means some part of the file was not scanned, and each part comes with its finding: a limit reached, or memory-only mode. Which incomplete files to accept stays the caller's rule. In compatibility mode a package maps this onto its scanner's own result.
   - **`limits.scan-time` is the deterministic work budget** of "The scan time limit as a work budget, as built": work units converted from the time by a fixed constant, never processor or wall-clock time, so it gives the same *incomplete* on every machine. The daemon's optional wall-clock watchdog, `daemon.scan-wall-time` (off by default), ends a scan with an error, never *incomplete*, since it depends on the machine.
   - **Detected wins over incomplete.** A file with a detection is *detected*, and its result still lists each part not scanned with its finding.
   - **A file over `limits.file-size` by its announced length** gets HTTP 413 from the daemon, and *incomplete*, with the finding naming the setting, from `debar scan` and the library.
   - **A file that cannot be read or whose scan fails** (an input-gate failure, a file that changes while scanned, a failed spill write, the watchdog) gets an error record in the result stream naming the file and the error, never a verdict (Constitution §15).
   - **`debar scan`'s exit code:** 3 or above when any file has an error (3 a file that could not be scanned, 4 a usage error or settings refused); otherwise 1 when any file is detected; otherwise 2 when any is incomplete; otherwise 0. The harness's tool commands keep their present codes.
   - **The reference's detections stay a floor at the defaults.** With default settings Debar scans completely wherever the reference detects (Constitution §1, "The reference's detections are a floor, not a ceiling"). Memory-only mode is an opt-out of native mode only, which waives that floor, and its finding says so.
5. **Streamed scanning.** A stream is scanned as its bytes arrive, without waiting for its end.
   - **Forward work runs at arrival:** whole-file digests, matching over the raw bytes, and every format module that reads forward.
   - **Each format module declares how it reads:** forward only, forward with a bounded tail, or anywhere. Signatures anchored at the end of the file are matched against a tail kept as the stream runs, as long as the longest such anchor.
   - **Bytes are kept only as long as something may still need them.** `stream.memory` bounds what one stream holds in memory.
   - **Past that bound, `stream.spill` decides.** `temp-file` spills to a private file through the filesystem gate, opened unlinked, so it holds every byte and the scan stays complete. `memory-only` never touches disk: what cannot be reached within `stream.memory` is not scanned, and the result says so as a finding, with the verdict *incomplete*. Memory-only is native mode's alone; a compatibility package cannot set it.
   - **Memory-only depends only on the file's bytes and the settings.** What is scanned is fixed by `stream.memory` and how each module reads, never by how fast bytes arrive or are scanned. A scanner that falls behind applies back-pressure by not reading the socket or pipe; it never drops bytes.
   - A 1 GiB stream is thus scanned within `stream.memory` plus the scan's fixed state, whichever spill is chosen.
   - **Not every detection can come before the end.** Signatures over the raw bytes and over objects read forward can match as the bytes arrive. Whole-file hashes, whole-file trust entries, signatures anchored at the end, and formats whose index sits at the end (ZIP's central directory, PDF's cross-reference table) are decided only after the last byte. The documentation says which is which.
   - `limits.file-size` gets a new default. The present 100 MiB assumed a file held whole, so the new default is chosen when the streamed memory is measured.
6. **Early verdict is a setting.** With `stream.early-verdict` on and the first match asked for, the daemon may answer before the stream ends and tell the sender to stop, but only when the answer cannot differ from the one at the end.
   - **Only a strong alert answers early.** A potentially-unwanted alert is held to the end, since a strong one may still come and be reported in its place.
   - **Only when no whole-file trust entry could still apply.** Trust (false-positive) hashes over the whole file are known only after the last byte. With an announced length, the daemon answers early only when the image holds no whole-file trust entry of that size. With no announced length, the reply waits for the end.
   - **With early verdict off and the first match asked for,** matching still stops at the first strong alert, as the scan core does; whole-file digests run on to the end so trust is checked, and only the reply waits for the end of the stream.
   - **With every match asked for,** early verdict does not apply and the scan runs to the end. Setting both is not an error. `matching.every-match` may be set per request.
   - **The early reply must reach the sender.** Many HTTP/1.1 clients read no reply until they have sent everything, and a connection closed under them shows a reset instead of the verdict. The daemon therefore replies with `Connection: close`, reads and discards the rest of the body, then closes. `daemon.drain-size` bounds what it discards (by default the remaining `limits.file-size`) and `daemon.drain-time` bounds how long. A sender that never reads sees a reset past either bound. Draining costs bandwidth, not scanning. A draining connection counts against `daemon.connections`.
   - **A file over `limits.file-size` by its announced length** is answered 413 the same way, and a sender that sends `Expect: 100-continue` gets the 413 before it sends any body.
   - The documentation lists which common clients see an early reply, and CI tests the list. Cleartext HTTP/2 (item 10) delivers the early reply without draining.
7. **Threads wherever they are safe, automatic and configurable.**
   - Each count defaults to `auto`: the cores this process may use, counting a container's CPU quota, read through the platform layer's threads gate. Any count can be set explicitly. Thread counts never change a result, so detecting them is safe.
   - **`threads.scans`:** how many files are scanned at once (the daemon, a scan of many paths). It is the number of permits for CPU work.
   - **`threads.per-scan`:** the workers within one file, which take the objects extracted from a container and the stages of one object, such as hashing beside matching. It is in the settings from the start, but values above 1 come with a design of their own, agreed and recorded here before they are built, last in piece 9's order; until then it accepts only 1. Scans at once times workers per scan is the peak count of busy threads.
   - **The rule that design must meet (Constitution §16):** work may run ahead, but limits, the ledger and first-match stops commit in the sequential order "The scan core, designed" defines (parts pulled one at a time, objects in order). Results therefore equal the one-thread result: with first match asked for, the detection reported is the earliest in that order, and later work is cancelled once it can no longer come earlier.
   - **Slicing one large object** is built only where every signature's reach is bounded, since a signature with an unbounded wildcard has no reach to overlap by. It comes on the performance track, with a measurement.
   - **Safety is by construction:** workers share only the read-only image, each owns its scan state, and the code is memory-safe Rust with no unsafe code outside the platform layer (Constitution §18).
   - **Other tuning is a setting too:** the matching chunk size, and the daemon's connections, queue and times (item 11).
8. **Memory is sized by the settings, and the documentation says how.** Peak memory is the image's working set, plus the process's fixed part, plus for each open connection its buffers, `stream.memory`, and `threads.per-scan` times the largest view a format module may hold and the per-worker scan state.
   - **The sizing guide's figures are counts that do not depend on the machine** (bytes held, instructions per MiB), calibrated against wall-clock and memory figures as Constitution §12 says, and each is measured by a requirement test on every change.
   - **The multiplier is open connections, not running scans.** A stream waiting on a slow sender is not running, yet holds its `stream.memory`. The daemon's peak is therefore counted over `daemon.connections`; `debar scan` counts files scanned at once (`threads.scans`).
   - **The image costs almost no private memory.** It is mapped read-only and its pages are shared by every process that maps it, so what counts is the working set of pages touched.
   - **Admission keeps the peak a bound.** The daemon admits a request only if its worst case fits what remains of `memory.budget` and of the spill space; with an announced length, it reserves only what that length can need. A request that does not fit waits in the queue or is answered 503 with `Retry-After`.
   - **Load never changes a verdict (Constitution §16).** *Incomplete* from memory-only mode is a property of the file and the settings, never of what else is running. When memory or spill space runs short because of other traffic, or a spill write fails, the answer is 503, never *incomplete* and never a silent clean.
   - **Memory is computed, not guessed.** Every bound is a setting, so `debar settings` prints the peak the settings allow. When `memory.budget` is set, a scanner whose settings could exceed it refuses to start, naming the settings that exceed it.
   - **The ceiling is what the process may use:** a container's memory limit when there is one, else the machine's memory, read through the platform layer.
   - **Limits never follow the machine.** Only thread counts are automatic. A limit derived from the machine would make the same file complete on one machine and incomplete on another. Limits keep fixed defaults, and Debar warns when they do not fit.
   - **Speed is measured on the machine, not predicted from it.** The documentation gives what does not depend on the machine (the measured instructions per MiB of each kind of file), with throughput on a few reference machines for scale. `debar measure-scan` measures the operator's own machine on their own files. Debar has no GPU path, and sizing does not assume one.
9. **The surfaces:**
   - `debar scan PATH...` and `debar scan -` (a stream on standard input), writing one result per file as it finishes (item 17);
   - `debar daemon` (items 10 to 14);
   - `debar settings`;
   - **the library:** one scanner handle over the current image, a scan of a file, a scan of an open file descriptor (wrapped by the input gate, which gives random access with no spill, and which a compatibility package uses to scan a descriptor its caller passes), a scan of paths under the `walk.*` settings, and a scan pushed in pieces (`feed`, `finish`) for servers that receive a stream, all carrying the same settings and results;
   - **a walk is race-free over trees others can write.** It opens each entry relative to its parent directory's open handle and never follows a symbolic link it meets mid-walk, so a user who can write the tree cannot redirect a walk run with more privilege; `walk.symlinks` applies only to the paths named;
   - **the library and the HTTP reply are versioned.** A version number, with a written compatibility promise, means a caller or package never breaks silently.
   - For local files `debar scan` serves as well as the daemon: it maps the same image, which the page cache shares between processes. The daemon exists for what a process alone cannot give: an endpoint any language can call, hostile files parsed in a process apart from the caller, which the deployment setups of item 13 confine, one admission point for a machine's cores and memory, and streams scanned as they arrive. The documentation says so.
10. **The daemon speaks HTTP.**
    - **The protocol:** HTTP/1.1 over a Unix socket by default, and over TCP only when `daemon.listen` names a port. No gRPC and no custom protocol. Cleartext HTTP/2 comes later, to answer early without draining and to multiplex, once a measurement shows callers want it.
    - **No encryption and no authentication.** Exposing the daemon beyond the machine, with TLS and access control, is the job of a proxy or wrapper in front of it, and the documentation shows how. The scanner carries no cryptography or credentials of its own. Like confinement (item 13) and acting on detections (item 17), this is a habit the ecosystem taught and stays outside the engine, where it can be pulled out.
    - **Safe defaults over TCP,** which are not authentication:
      - it listens on loopback only; an address beyond loopback refuses start unless `daemon.listen-beyond-loopback` is set explicitly;
      - a request whose `Host` is not one of `daemon.hosts` (by default `localhost` and the listening address) is refused (421), so a page that rebinds a name to loopback cannot reach it;
      - a browser-shaped request is refused: any `Origin` header (403), and a form content type (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`) (415), whose problem names the content type to send instead. The documentation's examples send `application/octet-stream`, since some clients default to a form type.
    - **The endpoints:** `POST /v1/scan`, and `GET /v1/health`, `/v1/ready`, `/v1/version` and `/v1/metrics`. No endpoint changes state: none shuts the daemon down, reloads it or changes a setting. Those are signals, which only the daemon's owner or root can send.
    - **The body is the file's raw bytes, one file per request.**
      - The daemon never opens a path a caller names. One that runs unprivileged cannot read the caller's files, and one that runs as root could be made to open any file.
      - A `Content-Encoding` other than identity is refused (415) and multipart is not unpacked (415). The documentation says so, because a forwarded browser upload would otherwise be scanned in its envelope, which shifts offsets and changes whole-file hashes.
      - `Content-Length` or chunked framing is accepted, never both, and obsolete header folding is refused. The request head is at most 16 KiB and 64 headers, each a named constant. There are no trailers and no pipelining. Chunked bodies are counted as they arrive, and an announced length over `limits.file-size` is refused before reading (413).
      - Many files are many requests over keep-alive connections, in parallel from the client.
    - **Per-request settings are query parameters named as the settings are:** `POST /v1/scan?matching.every-match=true&limits.file-size=10MiB`. Only settings the table marks per-request qualify, limits can only be tightened, and findings can only be switched off. An unknown or disallowed parameter, or one that loosens, is a 400 naming it, never ignored. A compatibility package gets its every-match scan from this, and a web application per-endpoint limits, with no second naming scheme.
    - **The version is in the path (`/v1/`).** It names the protocol's present version, part of its surface, not a history marker (Constitution §17). Within a version, fields are only added, clients ignore fields they do not know, and no field changes meaning or goes. The verdict is a closed set, so a new value means `/v2/`. Finding kinds are an open set.
    - **Every reply names what produced it:** the Debar version, the image (its digest and its databases' versions and dates), a digest of the effective settings that can change a result, a request ID and the trace (item 14). A verdict is reproducible only with the image and settings that gave it (Constitution §16).
    - **Errors are problem JSON** (`application/problem+json`, RFC 9457), each with a stable `type` that links to its page on the documentation site. A JSON Schema of the replies is published, and CI checks it against real replies.
11. **The daemon's process model.**
    - **One blocking thread serves each connection**, capped by `daemon.connections`, and `threads.scans` caps the CPU work. There is no async runtime: connections are few, and each holds `stream.memory`, so memory limits them long before threads do. The thread stack size is set explicitly and measured. `daemon.connections` defaults to a multiple of `threads.scans`, within `memory.budget`.
    - **Saturation answers at once.** An acceptor takes each connection into a queue of `daemon.queue`. When the queue is full, it writes a 503 with `Retry-After` itself, under a tight write time, and closes. A queued connection that waits too long gets the same. Nothing hangs a caller until its own timeout, and accepting never blocks.
    - **Timeouts, all on monotonic time through the clock gate,** so a slow sender cannot hold a connection:
      - `daemon.header-time`: the whole request head must arrive within it;
      - `daemon.stall-time`: no body byte for this long ends the request;
      - `daemon.min-rate`: after a grace period, the body's average rate must stay above it;
      - `daemon.write-time`: a client that does not read its reply is dropped;
      - `daemon.idle-time`: an idle keep-alive connection closes;
      - `daemon.scan-wall-time`: the optional watchdog of item 4, an error when it fires. `limits.scan-time` is the work budget, not a timeout.
    - **Start refuses a machine that cannot hold the settings:** when the open-file limit is below connections, queue, spill files and a margin, it names the setting.
    - **Probes and metrics are never queued behind scans.**
12. **The daemon's lifecycle.**
    - **Start.** It accepts a socket from systemd (socket activation) or binds its own. It sends the ready notice (`READY=1`) only once the image is mapped and verified and the listener exists. The unit is `Type=notify-reload`, and the notice is a datagram the network gate sends without libsystemd. Without systemd, `/v1/ready` is the readiness.
    - **Probes.** `/v1/health` answers 200 while the process can answer. `/v1/ready` answers 200 when an image is mapped and the daemon is not draining; it does not follow saturation, since an orchestrator would shed whole instances under load. Saturation is a 503 per request. `debar daemon probe` is the same check for an exec probe.
    - **SIGTERM drains.** `/v1/ready` turns 503, accepting stops and queued connections get 503. Scans in flight finish within `daemon.drain-time`, and any still running then get a 503 problem if their reply has not begun. A second signal exits at once.
    - **SIGHUP re-reads.** It re-reads the settings file and looks for a new image. A *live* setting applies to requests that start afterwards. A *restart* setting that changed is warned about by name and keeps its old value. An invalid file is refused whole. SIGPIPE is ignored.
    - **The image switch** maps the new image beside the old one. A scan takes the current image when it starts and keeps it to its end (one scan, one image: Constitution §16), new scans take the new image, and the old image is unmapped when its last scan ends. The daemon watches the published image path, which the updater replaces atomically, and SIGHUP also looks. A new image that fails verification is refused and logged, and the old one stays. Private memory does not double, because mapped pages are shared and not copied; a requirement measures it.
13. **The engine has no way to start a program or open a network socket while scanning; the operating-system sandbox is deployment setup.**
    - **The socket.** It lives in a directory of mode 0750, with mode `daemon.socket-mode` (default 0660) and group `daemon.socket-group`, created without a window where it is open. Membership of the group is the authorisation. The caller's user ID, from the socket, is recorded for logs and metrics only.
    - **The engine's own code is confined by construction (Constitution §9).** The platform layer has no gate that starts a program, and the lints deny `std::process::Command` everywhere else.
    - **The network gate is a crate of its own,** `debar-network`, in the platform layer beside `debar-platform`, and the only other crate where the socket lints are allowed. The layer table in `xtask/src/layers.rs` lets only the daemon runtime depend on it, and `deny.toml` bans it with that one wrapper, so the layers and dependencies checks fail any other crate that reaches for it. A gate inside `debar-platform` could not be held to this, since every layer may use the platform crate. The daemon runtime uses it to listen, accept and send the ready notice. A scan therefore has no code path that starts a program or opens a network socket.
    - **Outside resources the sizing reads go through the platform layer too:** the CPU quota, the container's memory limit and the open-file limit.
    - **The operating-system sandbox is defence in depth against a bug in a parser, and belongs to how Debar is run.** The engine installs no Landlock rules and no seccomp filter, and takes no dependency for them. This keeps it free of kernel-version ties (Landlock needs kernel 5.13, and its network rules 6.7) and of hosting quirks, and a sandbox is pulled out by not using it.
    - **Debar ships hardened deployment setups, documented on the site.** Each lets the daemon scan and denies it the network (but for its own Unix socket) and program start:
      - **A systemd unit.** An unprivileged user, `NoNewPrivileges`, `PrivateNetwork` or `RestrictAddressFamilies` limited to `AF_UNIX`, a `SystemCallFilter` that allows what scanning needs and leaves out program start, `NoExecPaths` over everything but Debar's own files, `ProtectSystem=strict` with the spill directory the only writable path, an empty capability set, no core dump (so a crash never writes an upload to disk), and the rest of the usual set. It is a `Type=notify-reload` unit (item 12) with socket activation.
      - **A container image and run profile.** The image holds only Debar and what it links, runs as non-root, with a read-only root filesystem, no network, a seccomp profile, all capabilities dropped, no new privileges, and one writable volume for the spill directory. The image is a release artefact: its base is pinned by digest, and everything in it meets the licence policy in "Depend with care" (Constitution §14).
      - **Serverless platforms** already run each invocation in a managed micro-VM, so the documentation adds nothing there.
      - The first program start of a unit or container is the service's own, so program start is denied as well by what exists to run (`NoExecPaths`, an image with no other program) as by the system-call filter.
    - **Both setups are tested.** CI runs a probe under the unit's restrictions and under the container profile and asserts that starting a program and opening a socket beyond the daemon's own fail, and that the daemon still scans a file under them. `systemd-analyze security` scores the unit. These probes run on the CI host, outside the toolchain image, since they need systemd and a container runtime; they are the stated exception to building and running everything inside it.
    - **Elsewhere, the guarantee is the engine's own,** and the documentation says what a deployment should add.
    - **Nothing kept after answering.** No verdict is cached by content. No file name or content is logged unless `log.file-names` is on. Spill files are created unnamed, in `stream.spill-directory` (mode 0700, owned by the daemon's user), so no name or leftover ever exists. A spill directory on tmpfs is RAM and defeats `stream.memory`, so the daemon warns, naming the setting.
    - **The request parser is hostile-input code,** fuzzed from the day it is written (Constitution §8), with every length checked.
14. **The daemon is observable, and sends nothing over the network.**
    - **A structured log line per request** on standard error (`log.format` is `json` or `text`, at `log.level`): request ID, trace ID, the caller's user ID, bytes, the durations (queued, receiving, scanning, after the last byte), verdict, detection names, finding kinds, image and settings digest. The line carries the request's result record (item 17), so a consumer that follows the log receives the daemon's results as they complete.
    - **Prometheus text at `/v1/metrics`,** written by hand: requests by verdict and by refusal reason, bytes scanned, scan and after-last-byte durations, scans in flight, queue, connections, spill bytes, and the image's age and identity.
    - **The caller's trace continues.** A `traceparent` header is accepted, a child span ID created, and both recorded in the log line and the reply. Spans are not exported, since the daemon sends nothing over the network; a collector reads them from the logs.
15. **Compatibility and other protocols plug into a daemon runtime.**
    - **The runtime is separate from the HTTP protocol.** The runtime is listening, admission, timeouts, draining, the image switch and metrics; HTTP is one protocol on it. A compatibility package serves its scanner's own socket protocol on the same runtime, and an ICAP package its own, each with the admission above and run under the deployment setups of item 13.
    - **ICAP and milter are later packages over the native library,** beside the engine and removable, not part of native mode. ICAP comes first: proxies and storage systems use it, and its preview maps onto streamed scanning with early verdict. Milter follows when there is demand.
16. **A documentation site people enjoy using.** Debar's documentation is a product of its own, held to the same bar as the scanner: quick to find an answer in, pleasant to read, and never out of date. It is published on GitHub Pages from `docs/` in this repository, built with Starlight (a static-site build tool, not linked into Debar) by CI on every push to `main`.
    - **An answer in a minute.** A quick start reaches a first scan with one command. Recipes cover the common jobs: validating uploads in a web application (with a client for each common language, and the multipart pitfall), running on a small machine, a sidecar in Kubernetes, and replacing another scanner.
    - **Search everywhere,** full text and instant, with clear navigation and a dark mode.
    - **Four kinds of page, kept apart:** guides, recipes, reference and explanations, so a reader knows where an answer lives.
    - **A settings reference produced from the settings table,** filterable by scope. Each setting has its own link, which `debar settings` and every message naming a setting point to. Each entry gives what the setting does, its default, its unit and an example; a setting that bounds a resource also gives what it bounds and its measured effect on memory, disk and processor (Constitution §20).
    - **A sizing calculator.** It takes the memory and cores available, the expected file sizes and the expected number of slow uploads open at once, and gives `daemon.connections`, `stream.memory`, `threads.*` and a predicted peak memory. It is generated from, or tested against, the same rule `debar settings` uses, so the two never disagree.
    - **A protocol reference** with copy-paste requests, the reply's schema, and which clients see an early reply.
    - **Every example on the site is run by CI,** so no command or output shown can go stale.
17. **Results are an event stream, and actions live outside the engine.**
    - **One result per file, as it finishes.** `debar scan` over many paths writes each file's result when that file is done, never held back until the last. `output.format` is `json-lines` (one JSON object per line), `text` (for a terminal) or `auto` (the default: text on a terminal, JSON Lines otherwise).
    - **One result record, everywhere.** The record holds the file (its path, or its position in the input), the verdict, the detections with their signature names and sources, the findings (among them each part not scanned), the image, the settings digest, and the request ID and trace where there are any. A file that could not be scanned gets an error record in its place (item 4). It is the HTTP reply's body (item 10), it is carried in the daemon's log line (item 14), and the library hands it out as each file completes. Fields are only added within a version, as item 10 says of the reply.
    - **Order carries no meaning.** Results come in the order files finish, which follows `threads.scans`; each says which file it is, and its content never depends on the order (Constitution §16). With one scan at a time the order is the input's.
    - **Acting on a detection is done by whatever consumes the stream:** alerting, quarantining, moving, notifying. That is the caller's own tooling (a pipe, a script) or an optional companion, a separate program in its own process with its own privileges, installed apart from the engine and removable without touching it.
    - **The scanner never starts programs,** and a detection runs nothing in the scanning process.
    - **The first compatibility package** supports its scanner's option that runs a command on each detection (`VirusEvent`, part of its configuration surface) only through such a companion process fed by the event stream, never by starting programs from the scanning process. Without the companion the package refuses the option with a clear message.

**The daemon is optional, and the documentation says so.** Debar maps its image instead of loading it, so it is ready to scan within milliseconds. The one-shot `debar scan` and the library are therefore first-class ways to run it, not fallbacks. The README and the documentation site say plainly when a daemon is worth running and when it is not.
- **Without a daemon:** a short-lived process per file or batch, such as a serverless function (AWS Lambda, Cloud Run and the like) or a job.
- **The serverless case pays twice.** Each scan gets a fresh, managed micro-VM that is thrown away afterwards, so whatever a hostile file might do cannot persist or reach the rest of the system. Nothing stays running between scans.
- **A daemon earns its place** where many scans arrive continuously on one machine: one endpoint for every language, one place that bounds the work, and image updates handled centrally.
- **Recipes for both** are on the documentation site.

**Replaces and amends.** These earlier entries stand as written but for the parts named here:
- **Replaces "The scan core, designed", "The clean cache":** there is no content-keyed verdict cache, in the daemon or anywhere. A cached verdict outlives an image switch and a change of settings, and keying it on both still keeps something of a file after answering (item 13).
- **Replaces "The scan core, designed", "Concurrency", and "Independent files scanned in parallel, as built", "Left to piece 9", on the 32 MiB reserved per admitted scan:** the daemon reserves for each connection the worst case of item 8, which adds the connection's buffers and `stream.memory` to the scan's own state bound, and is computed from the settings.
- **Amends "The scan core, designed", "Concurrency" ("each scan is single-threaded"), and "Independent files scanned in parallel, as built" ("parallelism inside one file is out of scope"):** each scan stays single-threaded until the design `threads.per-scan` needs is agreed (item 7); that design may then run work ahead within one scan under item 7's commit-order rule.
- **Amends "The scan time limit as a work budget, as built", "Not built":** the wall-clock watchdog is `daemon.scan-wall-time`, off by default, reported as an error (item 4).

**Why.** Debar must be usable in production first: callers that validate uploads need an answer while the upload is still arriving, within memory they choose, and an honest *incomplete* rather than a silent clean. Operators need every bound and count in their own hands (Constitution §20), named so related ones read together, and documented with what each costs the machine they have. The daemon is worth having because the image is mapped and needs no loading: it gives any language one endpoint, parses hostile files in a process the caller cannot be harmed through, and gives a machine one place that decides how much work runs at once. HTTP over a Unix socket is what every language can call with the least code. Bytes in the body, never a path, keeps the daemon from being made to open files for its callers. Admission and 503 keep a verdict a property of the file and the settings, whatever else the machine is doing (Constitution §16). An early answer is given only when the answer at the end could not differ from it, so streaming never reports what a full scan would not. The engine stays self-sufficient and small by giving mechanisms only: the guarantee that scanning cannot start a program or open a socket comes from how the code is built, so it needs no kernel feature, while the operating-system sandbox, authentication, TLS and the response to a detection are habits that differ with every deployment, and each is better kept in a package, companion or setup that can be pulled out. A stream of per-file results gives all of them one thing to read.

**Requirements to write as each part is built.**
- **Streaming and memory:** a 1 GiB stream is scanned within `stream.memory` plus a measured fixed amount. A clean stream is answered within a measured cost after its last byte. Memory-only mode reports what it did not scan, and its result depends only on the file's bytes and the settings, however fast they arrive. With N slow streams open, peak memory stays within the computed bound. An image switch keeps private memory within the budget. `memory.budget` refuses start when the settings could exceed it, naming them.
- **Early verdict:** a detection is answered before the stream ends. An early answer comes only on a strong alert and only when no whole-file trust entry of the announced size exists; with no announced length the reply waits for the end.
- **Limits and verdicts:** a file over `limits.file-size` by its announced length is refused before reading, 413 from the daemon and *incomplete* with a finding from `debar scan` and the library. Past `limits.uncompressed-size` and past `limits.object-size` the scan reports a finding naming the setting and the verdict *incomplete*. Detected wins over incomplete and the result still lists the parts not scanned. A file that cannot be read gets an error record, never a verdict. `debar scan` exits 0 clean, 1 detected, 2 incomplete, 3 or above on an error. At default settings the scan is complete wherever the reference detects.
- **Threads:** the same file gives the same result with one thread or many.
- **Settings:** every setting is in the settings table with every field, or the check fails. Every setting has the environment variable its name gives by the fixed rule. Every setting appears in the documentation, and every one that bounds a resource with its effect on the machine. The sizing calculator agrees with `debar settings`.
- **HTTP:** the request parser is fuzzed. No endpoint changes state. Every reply names the image and the settings digest that produced it. A `Content-Encoding` other than identity and a multipart body are refused 415. An unknown or disallowed parameter, or one that loosens a setting, is refused 400 naming it. A request head over 16 KiB or 64 headers is refused. Over TCP, the daemon listens on loopback only unless told otherwise, refuses a `Host` outside `daemon.hosts`, and refuses a request with an `Origin` header or a form content type. Every problem's `type` links to its page on the documentation site. The published JSON Schema accepts the daemon's real replies.
- **Daemon:** each of `daemon.header-time`, `daemon.stall-time`, `daemon.min-rate`, `daemon.write-time`, `daemon.idle-time`, `daemon.drain-time` and `daemon.scan-wall-time` ends what it bounds. A saturated daemon answers 503 and never reports *incomplete*. Probes and metrics answer while every scan permit is taken and the queue is full. SIGHUP refuses an invalid settings file whole and keeps the old settings. A scan in flight across an image switch uses one image from start to end. The socket and the spill directory have their stated modes. No file name is logged unless `log.file-names` is on. Start refuses an open-file limit below what the settings need, naming the setting.
- **Confinement and results:** the engine contains no code path that starts a program or opens a network socket while scanning, proved through the gates and the layers check. The shipped systemd unit and container profile deny the network and program start, tested by a probe under each, and the daemon still scans under them. `debar scan` writes one result per file as that file finishes, and the daemon's reply and the library's result carry the same record. The scanning process starts no program on a detection.

### 2026-12-01 — Native mode step 1: the settings table, as built

**Decision.** Item 2 of "Native mode: …" is built as follows.
- **Where it lives.** The table, its value parsing and `debar settings` are in `debar-interfaces` (`settings_table.rs`, `setting_values.rs`, `effective_settings.rs`, `settings_listing.rs`). They turn names into the scan core's `ScanSettings`, so they sit above the scan core, and no new crate or layer was needed. The settings file is read through the filesystem gate, and the environment through `debar_platform::command_line::environment_variables`.
- **The table is data the compiler checks.** Each entry is a `Setting` whose fields (scope, name, kind with its default, unit and whether it may be unbounded, what it does, what it bounds and how it sizes the machine, per-request, live or restart) are all required, so a setting cannot lack one; the requirement "Every Setting Has A Scoped Name, A Type, A Default, A Unit And A Description" checks that none is empty. A `SettingId` names each setting, and the match that hands its value to the scan has no catch-all, so a new setting must say what it sets.
- **How a setting is given.** The command line (`--limits.file-size=10MiB`) wins over the environment (`DEBAR_LIMITS__FILE_SIZE`), which wins over the settings file (`--settings-file FILE`, TOML, one table per scope), which wins over the default. There is no settings file read from a fixed path yet; the daemon step chooses one. An unknown setting, a value a setting cannot take, an unknown `DEBAR_<SCOPE>__<SETTING>` variable or a settings file that is not TOML is refused naming it, and `debar settings` then exits 4 printing nothing (item 4's code for settings refused). Sizes take `B`, `KiB`, `MiB`, `GiB`, `TiB`; durations `ms`, `s`, `min`; a number without its unit is refused, and 0 is a bound of zero, never unbounded.
- **What `debar settings` prints.** One line per setting, `<scope>.<setting> = <value> # <source>`, which is itself a settings file (TOML dotted keys), so its output read back gives the same values. `--describe` adds each setting's table fields as comments above its line. The predicted peak memory of item 8 is not printed yet: its terms (`stream.memory`, open connections, `threads.per-scan`) arrive with streaming and the daemon.
- **The settings, all live, every one a bound on a resource but the four switches.**

  | Setting | Default | Unbounded | Per request | Was |
  | --- | --- | --- | --- | --- |
  | `limits.file-size` | 100MiB | yes | yes | the file-size limit |
  | `limits.scan-size` | 400MiB | yes | yes | the scan-size limit |
  | `limits.files` | 10000 | yes | yes | the file-count limit |
  | `limits.depth` | 16, at most 99 | no | yes | the recursion limit, less one (the file is level 0) |
  | `limits.scan-time` | 2min | yes | yes | the scan time limit's work budget |
  | `limits.decoded-script-size` | 16MiB | yes | yes | the decoded-script limit |
  | `limits.regular-expression-object-size` | 100MiB | yes | yes | the largest object for regular expressions |
  | `limits.normalised-page-size` | 40MiB | yes | yes | `LARGEST_PAGE_NORMALISED` |
  | `limits.page-without-tags-size` | 8MiB | yes | yes | `LARGEST_PAGE_WITHOUT_TAGS` |
  | `limits.normalised-text-size` | 20MiB | yes | yes | `LARGEST_TEXT_NORMALISED` |
  | `limits.module-outputs` | 100000 | no | yes | `MOST_UNCOUNTED_MODULE_OUTPUTS` |
  | `limits.reads-per-scanned-byte` | 8 | no | yes | `READS_OF_EACH_COUNTED_BYTE` |
  | `memory.produced-bytes` | 16MiB | yes | no | `MOST_PRODUCED_BYTES_HELD` |
  | `matching.every-match` | false | | yes | every match |
  | `matching.potentially-unwanted` | false | | yes | potentially unwanted detections |
  | `matching.heuristic-precedence` | false | | yes | heuristic precedence |
  | `matching.raw-only` | false | | yes | raw-only scans |

- **Names that differ from the design's starting list.** `limits.file-size` bounds the file and, as today, each object extracted from it; `limits.object-size` splits off when that split is built. Today's total is `limits.scan-size`, since it counts the file itself as well as what is extracted; `limits.uncompressed-size` comes with the split. `limits.module-outputs` and `limits.reads-per-scanned-byte` refuse `unbounded`, because they are the loop bound and the read bound hostile input needs (Constitution §8); any count is accepted.
- **Not in the table yet, since nothing reads them through it:** `threads.scans` (only `measure-scan`'s `--threads` reads a count; `debar scan` brings it), the unwanted categories (they need Debar's own category words, mapped by each part), the limit alert (`--alert-exceeds-max` is compatibility behaviour; native mode reports a finding instead), and gathering facts (the harness's).
- **`debar comparison-report` keeps its flags,** and uses the defaults for the settings it has no flag for, so the harness sees no change. The HTML page limits keep their defaults.

**Each bound Debar sets on its own work, judged (#60).** Every constant that bounds time, memory, sizes, counts or depth in the scan core, matching engine, format modules and compiler was read where it is used; the study folder's notes cite the reference for each one judged to reproduce it.
- **Settings now:** the table above. The page and text limits reproduce options the reference itself exposes, so they are settings at the reference's defaults; the produced bytes, module outputs and reads per byte are Debar's own and never change what a signature observes at their defaults.
- **Behaviour, not limits (Constitution §2):** objects of five bytes or less left unscanned; the mail reader's header bytes, header count, parts kept, parameters read, folded lines and line length; the OLE2 walk's depth and stream count; PDF's 64 filters per object, object count and inflate step; ZIP's tolerated overlaps and Office Open XML's typing steps; the web-page reader's chunk and name, value and entity lengths; the 128 KiB chunk the time limit is checked at; the output check of a decoded ZIP or MSO member. Each reproduces a fixed bound in the supported format's reference.
- **Fixed, because configuring it would risk security:** the deepest level `limits.depth` may take (99) and the MIME walk's nesting (64). Both walks recurse on the scanning thread's stack, so a higher value would let a hostile file overflow it.
- **Debar's own, left for #83:** the matching engine's backtracking bounds, whole-object holding and armed programs; the compiler's expression sizes; PDF decoding's retry input and object streams, which can change what a signature observes and wait for a person's decision on that difference; and the 16 MiB a stream is held in memory, which item 5's `stream.memory` replaces.
- **Not bounds on work:** buffer and chunk sizes, caches that read again when missed, and the rates that convert work to time.

**Why.** One table, checked by the compiler, keeps every surface's names and defaults the same and makes a missing description a build error rather than a documentation gap. Precedence from the most specific to the least is what operators expect of a command line over an environment over a file. Printing the effective settings as a settings file lets an operator capture and reuse exactly what ran. The bounds left for #83 reach into the matching engine and the compiler, a second outcome that is checked apart; the PDF ones change what a signature can observe, which a person decides.
