# ARJ archives no type signature recognises

- **What**: An archive whose first two bytes are damaged, and an archive behind a program whose main header lacks one of the bytes the type signature asks for: its mark, its type and its security version. Of an ARJ that is recognised but whose own main header is damaged, and behind the end mark of any that is recognised, only what has no header left whose check holds: the main header and every file header are damaged. For an archive of one file two changed bytes are enough, one in each header; one changed byte is not.
- **What Debar does instead**: The file is matched as its own bytes; the archive is neither opened nor named, as in the scanner whose signatures Debar supports. Any other archive or file behind a recognised one is opened or named, however far behind and whatever was opened between them, unless it lies within the size another embedded file, such as a cabinet, declares for itself: no scan of the outer file looks there.
- **Why**: Debar finds archives by the type signatures, and what stands in the rest of the file by a header whose check holds.
- **Status**: Not yet.
