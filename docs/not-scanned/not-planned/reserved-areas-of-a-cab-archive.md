# Reserved areas of a CAB archive

- **What**: The bytes a cabinet sets aside in its header, in each folder's record and before each data block for the program that made it, such as those that say where its signature lies.
- **What Debar does instead**: They are matched as part of the cabinet's own bytes. Nothing in them is opened, and nothing names them, as signed cabinets hold them (`specs/cabinet-archives.lazyspec.md`, "A CAB Holding Data No File Was Read From Is Incomplete, Naming It").
- **Why**: The format gives them no meaning and no file, and no program that opens a cabinet writes them out.
- **Status**: Not planned. Decided 2026-12-23.
