# Security policy

Debar scans files written by attackers, so a weakness in it can let a malicious file through or harm the machine running it. Please report one privately, so it can be fixed before it is known.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**, or go to https://github.com/debar-security/debar/security/advisories/new.

Do not open a public issue, pull request or discussion for it.

Please include what an attacker can do, the input or steps that show it, and the commit you tested. A file that triggers it is welcome as an attachment to the private report.

## What counts

- Any input file that makes Debar crash, hang, exhaust memory or disk, read or write memory it does not own, or reach anything outside the scan.
- A file Debar reports as clean although it should be detected, or could not be fully scanned, because of a defect in Debar.
- A way to make Debar load a database or compiled image that was altered, or to change one it has loaded.
- A weakness in how Debar is built, checked or released: its toolchain image, workflows, pinned dependencies or pinned databases.

## Fuzzing findings

Debar's fuzz targets run in this repository's public CI. An input that crashes a target there is kept as a workflow artifact, which anyone signed in to GitHub can download. Until Debar's first release that is accepted, since no one runs Debar yet. `cargo xtask release-check` refuses a release while any crash input artifact (`crashes-*`) is still downloadable, so each is reported privately, fixed and deleted first.

## Supported versions

Debar has not made a release yet. Reports are taken against the `main` branch.

## Disclosure

The fix is prepared privately, in a security advisory, and published with credit to the reporter unless they ask otherwise.
