---
id: verdicts-never-fail-open
name: Verdicts never fail open
mode: warning
---

An attacker wins when Debar reports their file as clean: evasion, in the security model of `PRODUCT.md` ("Security model"). Decide whether this pull request can make a file that should be detected, or could not be fully scanned, come out clean.

Fail, naming the path from cause to verdict and the requirement it breaks, if the change:

- Turns a scan error, a limit reached, a timeout, a malformed or truncated object, or an object that could not be opened into a clean verdict, a skipped object or an unreported outcome instead of the failure the specifications in `specs/` require (Never clean by failure).
- Widens which objects are trusted, allowlisted, skipped or not scanned, or changes certificate or trust rules, without a requirement in `specs/` covering it (Trusted only by the databases).
- Hands matching less content, fewer views or fewer facts than before for any object, or stops reaching objects it reached before, unless a person kept that difference as Constitution §2 requires (Seen as the reference sees it).
- Adds a limit whose default or edge value (such as 0 or the maximum) silently disables scanning of some content instead of reporting it (No silent off).
- Makes a verdict depend on time, thread scheduling, randomness or hash-map order (Independent).
- Makes a check in `xtask/`, a test in `acceptance/` or any other test report success when what it checks could not be run, read or found, such as an empty corpus, a missing database or a tool that did not start (A check that cannot run fails).

Pass otherwise.
