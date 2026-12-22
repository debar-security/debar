---
title: "Debar documentation"
description: "Debar finds malware with existing signature databases, in far less memory and far faster. What it promises, every setting, and how each command behaves."
template: splash
hero:
  tagline: A file scanner that loads existing signature databases unchanged, scans far faster than the scanner they were written for, and tells you when it did not scan a whole file.
  actions:
    - text: Browse the settings
      link: ./settings/
      icon: right-arrow
    - text: See what is not scanned
      link: ./not-scanned/
      variant: minimal
---

## What Debar promises

- **The same signatures, the same detections.** Every database file of a supported signature format loads unchanged. For the same file, databases and settings, the verdict is the same, and asked for every detection, Debar reports the same set of signature names.
- **A small footprint and a near-instant start.** Debar maps its compiled image instead of parsing databases at start, so it is ready to scan almost as soon as it runs.
- **A file is never silently half-scanned.** A file with nothing detected but content left unscanned is reported as not wholly scanned, with the reason, never as clean.
- **Hostile files do not hurt the scanner.** Archive bombs, deep nesting and damaged files end in a result, never a crash or an exhausted machine.

## Where to look

| You want to | Go to |
| --- | --- |
| Change how Debar behaves: limits, memory, output, updates, confinement | [Settings](./settings/), one page per scope |
| Know what a command takes and when it exits with which code | [Commands](./commands/debar-scan/) and [exit codes](./exit-codes/) |
| Read what `debar scan` writes for each file | [The result line](./result-line/) |
| Know what content Debar does not open, and why | [What Debar does not scan](./not-scanned/) |
| Know where Debar reports more than the scanner its signatures were written for | [Where Debar reports more](./beyond-the-reference/) |

## How settings reach Debar

A setting is named `<scope>.<setting>`. Give it on the command line as `--<scope>.<setting>=VALUE`, in the environment as `DEBAR_<SCOPE>__<SETTING>`, or in the settings file under its scope's table. The command line wins over the environment, and the environment over the settings file. `debar settings` prints every setting's effective value and where it came from.
