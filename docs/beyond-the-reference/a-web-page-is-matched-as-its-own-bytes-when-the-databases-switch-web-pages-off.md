# A web page is matched as its own bytes when the databases switch web pages off

- **Debar reports**: with a switch line turning off `DOCUMENT` bit `0x1`, the detections in the bytes of a file typed as HTML, by signatures for web pages and for any kind of file. None of its views are made, and native mode names `web-page` as not scanned.
- **The reference scanner reports**: nothing in such a file, whose bytes it does not match either.
- **Settings that matter**: that switch alone. No published database turns it off; an operator's own `.cfg` can.
- **Proved by**: `specs/database-switches.lazyspec.md`, "With Web Pages Switched Off A Page Is Matched As Its Own Bytes".
- **Never a false positive because**: the reference scanner makes the same detections, under the same names, on the same bytes of the same file when `DOCUMENT` bit `0x10` is off, its own switch for matching a page's bytes.
