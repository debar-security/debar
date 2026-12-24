# Dependency audits

Every crate Debar's workspace takes from crates.io is covered by an audit of the exact version it uses, or stands in a short list of exemptions that says why nobody has audited it yet. `cargo vet` keeps the record in `supply-chain/` and `cargo xtask dependencies` checks it on every change (Constitution §18).

| File | What it holds |
| --- | --- |
| `supply-chain/audits.toml` | Our audits. Each says in `notes` what was read, what was not, and why the unsafe code holds |
| `supply-chain/config.toml` | The organisations whose audits we accept, and the exemptions, each with its reason in `notes` |
| `supply-chain/imports.lock` | The organisations' audits that Debar relies on, as they were when last fetched. The check reads this copy and never the network |

`unsafe-reviews.toml` stays beside it: it inventories each dependency's unsafe code and is checked against the code itself, so a crate cannot gain unsafe code unseen. An audit covers the whole crate.

## What an audit claims

A crate linked into a released program, or that runs while one is built, is held to cargo-vet's `safe-to-deploy`: its unsafe code and its use of files, network, processes and environment have been read closely enough to say that hostile input cannot turn them against the program. A crate that only tests use is held to `safe-to-run`.

- An audit is written by whoever read the code, unsafe code first, then build scripts and procedural macros, then what hostile input can make it do: panic, overflow, recurse, loop or allocate. It is never written for a crate that was not read.
- What was checked by a program instead of by eye, such as a generated table, is said so, with how. Code for systems Debar is not built for may be left out, and the note says so.
- A new version is audited as the change from an audited one (`delta`), after making sure the older one is covered.
- A panic, or work or memory that grows with hostile input, does not by itself fail a crate. The note names the behaviour, and the code that calls the crate must bound it.
- A fault that upstream has not published is not described there. The owner decides how it is reported.

Trust in a publisher is not an audit. `cargo xtask dependencies` accepts only audits, exemptions and the imports below in the three files, each with the address it has today, and refuses every other table of cargo-vet, such as `trusted`, `wildcard-audits`, `criteria` and `policy`, in our files and among what is imported.

## Whose audits we accept

| Organisation | Why |
| --- | --- |
| Mozilla | Wrote cargo-vet, and audits what Firefox links, which reads hostile content for a living |
| Google | Audits the crates that Chromium, Android and ChromeOS build, unsafe code by its own reviewers |
| Bytecode Alliance | Audits what Wasmtime links, a sandbox for hostile code |
| ISRG | Runs Let's Encrypt; audits the crates of its privacy service, with cryptography first |

The names and addresses are also in `xtask/src/dependency_audits.rs`, so a change of `supply-chain/config.toml` alone adds nobody. An organisation is added only with the owner's approval on the pull request.

## Raising a version, or adding a crate

1. `./in-toolchain cargo vet` says which crates are not covered and names the smallest change to read.
2. `./in-toolchain cargo vet diff CRATE OLD NEW --mode local` or `cargo vet inspect CRATE VERSION --mode local` shows it. Read it.
3. Add the audit to `supply-chain/audits.toml`, then `./in-toolchain cargo vet fmt`.
4. `./in-toolchain cargo vet prune` fetches the organisations' newest audits and removes exemptions that are no longer needed.

An audit covers the features its note names, and `cargo vet` does not look at features, so turning on another one needs a new reading. `deny.toml` bans the crates exempted because no feature links them, and the feature that would compile unsafe code an audit left out.

An exemption is the last resort: it needs a reason that says what is missing, and it is removed when the audit is written.

## ring's C and assembly

`ring` does the cryptography of `debar update`'s TLS connection. It is linked into `debar`, and no byte of a scanned file reaches it. Its version 0.17.14 brings about 30,000 lines of C and headers, and assembly for Linux of about 22,500 lines on x86_64 and 13,900 on aarch64, most of it written by scripts from BoringSSL. One reading of that by eye would prove little, so it is exempted until this is done, in this order:

1. **Where the bytes come from.** Compare the published crate with the source at the commit it names, file by file. The crate says of itself that it was packed from a tree with changes, so each difference is read. Compare its C and its scripts with the BoringSSL commit they were taken from, and read each difference.
2. **The generated assembly.** Run the scripts in the package, with the Perl of a known image, and require the assembly shipped with the crate to come out byte for byte. From then on what must be reviewed is the scripts and their difference from BoringSSL, not their output.
3. **The C that is linked.** From the link map of a release build, list the functions of `ring` that Debar's programs hold. Read those: bounds, lengths, the state of carries, and branches or table reads that depend on a secret.
4. **The edge between Rust and C.** Every `extern` declaration in the crate's Rust against the C prototype or the assembly's use of its registers: argument types, lengths, alignment, aliasing, and which processor features each routine needs against the check made before it is called.
5. **Behaviour on every path.** Run the published test vectors (Wycheproof and NIST) for each algorithm Debar's TLS settings allow, once for each set of processor features that chooses another routine, on x86_64 and aarch64, and the C under the address and undefined-behaviour sanitizers.

Each step ends in a note in the audit, which replaces the exemption when all five are done.
