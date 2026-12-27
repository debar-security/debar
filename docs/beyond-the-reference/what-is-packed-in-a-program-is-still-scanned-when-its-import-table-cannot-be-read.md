# What is packed in a program is still scanned when its import table cannot be read

- **Debar reports**: what it reports without the `.imp` file for a packed 32-bit Windows program whose import table names a library or a function it cannot read: the program is unpacked and what it held is scanned.
- **The reference scanner reports**: nothing of what the program held. Once one signature of a `.imp` file is loaded, it ends the scan of such a program at its import table, before it unpacks it.
- **Settings that matter**: a database folder with a `.imp` file.
- **Proved by**: `specs/executables.lazyspec.md`, "A 32-Bit Windows Program Whose Import Table Is Listed By Its Hash Is Detected".
- **Never a false positive because**: the reference scanner reports the same detections for the same file and the same signatures when no `.imp` file is in the folder.
