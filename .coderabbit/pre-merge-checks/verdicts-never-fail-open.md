---
id: verdicts-never-fail-open
name: Verdicts never fail open
mode: warning
---

An attacker wins when Debar reports their file as clean. Decide whether this pull request can make a file that should be detected, or could not be fully scanned, come out clean.

Fail, naming the path from cause to verdict, if the change:

- Turns a scan error, a limit reached, a timeout, a malformed or truncated object, or an object that could not be opened into a clean verdict, a skipped object or an unreported outcome instead of the failure the specifications in `specs/` require.
- Widens which objects are trusted, allowlisted, skipped or not scanned, or changes certificate or trust rules, without a requirement or a recorded decision in `architecture-overview/DECISIONS.md` covering it.
- Hands matching less content, fewer views or fewer facts than before for any object, or stops reaching objects it reached before, without a recorded decision.
- Adds a limit whose default or edge value (such as 0 or the maximum) silently disables scanning of some content instead of reporting it.
- Makes a verdict depend on time, thread scheduling, randomness or hash-map order.
- Makes a check in `xtask/`, a test in `acceptance/` or any other test report success when what it checks could not be run, read or found, such as an empty corpus, a missing database or a tool that did not start.

Pass otherwise.
