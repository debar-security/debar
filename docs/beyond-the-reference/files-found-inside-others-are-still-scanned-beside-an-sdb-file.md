# Files found inside others are still scanned beside an .sdb file

- **Debar reports**: what it reports without the `.sdb` file for content found by a mark inside an object, such as a ZIP inside an RTF document or behind plain text, a mail behind a long text, and a page behind a picture or a long text: the content is opened or read as what it is, and scanned. With the first match only, the reported name can therefore be another than the reference scanner's, because Debar still opens what it finds inside; the file is detected all the same.
- **The reference scanner reports**: nothing of that content. Once one signature of a `.sdb` file is loaded, it no longer looks for such marks in any file, though it matches the signatures of every other database as before.
- **Settings that matter**: a database folder with a `.sdb` file that holds a signature which loads.
- **Proved by**: `specs/signature-databases.lazyspec.md`, "Beside An .sdb File What Is Found Inside Another File Is Still Scanned".
- **Never a false positive because**: the reference scanner reports the same detections for the same file and the same signatures when no `.sdb` file is in the folder.
