# An Office macro that is not read is named as not wholly scanned

- **Debar reports**: `damaged-structure`, where any of these leaves a file with nothing detected `incomplete`:
  - a module that a VBA project's `_VBA_PROJECT` stream names and that does not decompress;
  - such a stream that cannot be read whole, or that names a module that is not there, unless the project's `dir` stream gave every module beside it;
  - a stream beside it that neither gave as a module, or a project no storage leads to;
  - a macro of a Word 6 or 95 document that its command table lists and that cannot be read, or a table cut short;
  - modules and macros that together read a stream more than 32 times over.

  The modules and macros beside them are matched, among them those a `_VBA_PROJECT` stream names before the place where it is cut short, and those beside a module that is not there.
- **The reference scanner reports**: `OK` where nothing else matches.
- **Settings that matter**: native mode's verdict; the comparison report names the limit and does not change otherwise.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "A Module The Performance Cache Names That Is Not Read Is Named", "A Stream Whose Modules No Text And No Cache Gives Is Named", "A Project Or Word Document No Storage Leads To Is Named", "Streams Are Read Again For Their Macros In Proportion To Their Length" and "A Macro Of A Word 6 Or 95 Document That Is Not Read Is Named".
- **Never a false positive because**: a detection comes only from a module or macro the document's own stream lists, matched as any other. A document is named only on what its own streams hold.
