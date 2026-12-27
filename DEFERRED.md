# Deferred

Initiatives outside the first release. Each is taken up as its own piece of work when someone needs it. One item per `##`.

## An in-process library interface

A library other software links and calls directly, in addition to the daemon and the commands.

## Language bindings

Wrappers for other languages over the library interface.

## Mail filter

Scanning mail as it passes through a mail server.

## On-access scanning

Scanning files as they are opened or written.

## Windows and macOS

The first release is Linux only. Techniques tied to Linux stay inside the platform layer so other systems are not ruled out.

## YARA rules and further signature formats

The next initiative after the first release: YARA rules beside the first format's signatures, in the same scan, each format's reference detections a floor, then further formats. The engine changes it needs (several formats in one image and scan, scan rules per format, a result model with format, source and matches, YARA's condition language and parsed facts) are audited on issue #62, and each is agreed with a person, its principles in `PRODUCT.md` and its requirements in `specs/`, before it is built.

## The last forms of a regular expression in a logical signature

Control verbs (`(*COMMIT)`, `(*PRUNE)`, `(*SKIP)`, `(*THEN)`, `(*ACCEPT)`), Unicode text (`(*UTF)`), newlines of more than one byte, non-atomic assertions and scans of captured text. Until then a signature that uses one is refused by name when it is compiled. The reasons are in `docs/signature-databases.md`, "Not supported".

## Code owners and required approval

While one person contributes, a pull request needs passing checks but no approval, since GitHub never lets an author approve their own. When outside contributors arrive, a `CODEOWNERS` file names who must approve changes to the protective files (the `paths` of `.coderabbit/pre-merge-checks/protections-not-weakened.md`), and the rulesets on `main` require one approval from a code owner, dismissed when new commits arrive. Before anyone but the owner gets write access, CodeRabbit's configuration source is set to the default branch with configuration changes from pull requests turned off, so no pull request is reviewed with checks it changed itself.
