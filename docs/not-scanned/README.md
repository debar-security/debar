# What Debar does not scan

Debar matches every signature against every object it can read: the file itself, and what it unpacks or decodes from it. Where it cannot unpack or decode a kind of content, a signature written against that content cannot match it. The pages here list every such kind, what Debar does with it instead, and why.

A file left partly unscanned is never meant to read as clean: native mode reports a file with nothing detected and content left unscanned as not wholly scanned, naming why (`PRODUCT.md`, "Everything not scanned is reported with its cause"). Where a page says that does not happen yet, it is open work under the issue that page names. Compatibility mode reports nothing found for such a file, as the scanner it stands in for does.

A change that drops, defers or adds support for a format updates its page here in the same pull request, as `docs/beyond-the-reference.md` requires for its cases.

Each kind is one page with the same fields, in this order:

- **What**: the format, compression method or part of a format.
- **What Debar does instead**: how the content is matched, and what the verdict says about it.
- **Named**: the names a scan gives this content, where it names it as not built. A test holds these names and those in the code to the same set.
- **Why**: in Debar's own terms, either "not built yet", with the issue or roadmap piece that builds it, or "not planned", with the reason.
- **Status**: "Not yet", with its issue, or "Not planned", with the date it was decided.

The pages are in two folders: `not-planned`, and `not-yet` for what is not built yet. A new kind gets a page named as its title, a kind that is now scanned loses its page, and one whose status changes moves to the other folder. A format that `crates/formats/src/formats.rs` lists as not opened has its page in `not-yet`, named as its file in `crates/formats/src`. The change that opens it removes that page.
