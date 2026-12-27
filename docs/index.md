---
title: "Debar documentation"
description: "Debar finds malware using existing signature databases. What it promises, every setting, and how each command behaves."
template: splash
hero:
  tagline: A file scanner that finds malware using existing signature databases, built to start almost instantly and run in a small footprint, and that tells you when it did not scan a whole file.
  actions:
    - text: Browse the settings
      link: ./settings/
      icon: right-arrow
    - text: See what is not scanned
      link: ./not-scanned/
      variant: minimal
---

## What Debar promises

- **The same signatures, at least the same detections.** Every database file of a supported signature format loads unchanged. Whatever that format's own scanner flags, Debar flags, under the same signature name. Where Debar does not yet open some content, [What Debar does not scan](./not-scanned/) says so.
- **A small footprint and a near-instant start.** Debar maps its compiled image instead of parsing databases at start, so it is ready to scan almost as soon as it runs.
- **A file is never silently half-scanned.** A file with nothing detected but content left unscanned is reported as not wholly scanned, with the reason, never as clean.
- **Hostile files do not hurt the scanner.** Archive bombs, deep nesting and damaged files end in a result, never a crash or an exhausted machine.

## Where to look

| You want to | Go to |
| --- | --- |
| Run Debar in a serverless function | [The serverless recipe](./serverless/) |
| Know how much memory and temporary disk a scan can need | [Sizing memory and disk](./sizing-memory-and-disk/) |
| Scan with signatures of your own | [Signature databases](./signature-databases/) |
| Check that a download is what was released | [Checking a release](./checking-a-release/) |
| Change how Debar behaves: limits, memory, output, updates, confinement | [Settings](./settings/), one page per scope |
| Know what a command takes and when it exits with which code | [Commands](./commands/debar-scan/) and [exit codes](./exit-codes/) |
| Read what `debar scan` writes for each file | [The result line](./result-line/) |
| Know what content Debar does not open, and why | [What Debar does not scan](./not-scanned/) |
| Know where Debar reports more than the scanner its signatures were written for | [Where Debar reports more](./beyond-the-reference/) |

## How settings reach Debar

A setting is named `<scope>.<setting>`. Give it on the command line as `--<scope>.<setting>=VALUE`, in the environment as `DEBAR_<SCOPE>__<SETTING>`, or in the settings file under its scope's table. The command line wins over the environment, and the environment over the settings file. `debar settings` prints every setting's effective value and where it came from.
