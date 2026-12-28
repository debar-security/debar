# Objects found in a file after ten others

- **What**: An archive, executable or disk image inside a file, found by its mark after ten marks were found before it. Every mark counts, also one with no valid object behind it: an ISO 9660 image of several sessions holds a mark for each, so an archive after ten of them is past the count. ZIP archives, and executables inside an executable, are counted up to the scan's limit of files instead of ten.
- **What Debar does instead**: The object's bytes are matched as part of the file, but it is not opened. The result names `object-found-past-the-recorded-count`, so a file with nothing detected is `incomplete`, never `clean`. In an OLE2 document it is not named for a cabinet or a Windows program that a stream holds whole, where the scan of that stream opened it. Marks of an ARJ archive, which are short enough to stand in a long recording by chance, name it only where a header of one holds.
- **Why**: The scanner the signatures were written for opens the first ten and says nothing of the rest. Opening more would find more than it does, which a comparison must prove first (Constitution §1).
- **Status**: No. It is named in the result.
