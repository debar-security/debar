# Content the databases switch off

- **What**: The kinds of file, views of a page or a text, packed executables, PDF streams and pictures whose switch a line of a `.cfg` database file turns off. [`signature-databases.md`](../../signature-databases.md) lists each switch.
- **What Debar does instead**: Such a file is matched as its own bytes and nothing in it is opened. It is named in a `not-scanned` finding with `cause` `database-switch` and the switch in `switch`, so with nothing detected it is reported not wholly scanned (`specs/database-switches.lazyspec.md`, "Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause"). The compile prints one line for each such switch. No line of the publisher's own file applies at Debar's functionality level.
- **Why**: Not planned: the databases ask for it, and a scan gives the detections their signatures were written to give (Constitution §1).
- **Status**: Not planned. The owner decided on 2026-12-23 that switches are followed and always named.
