# Excel 4 macro sheets in Excel 5 and 95 workbooks

- **What**: The listing of an Excel 4 (XLM) macro sheet in an OLE2 `Book` stream, the stream Excel 5 and 95 write. The sheets of a `Workbook` stream, which later versions write, are listed (`specs/ole2-documents.lazyspec.md`, "An Excel Workbook's Macro Sheet Is Matched As Its Record Listing").
- **What Debar does instead**: The `Book` stream is matched as an object of its own; no macro listing is made. With nothing detected, the file is reported not wholly scanned, naming `excel-4-macro-sheet`, also when a `Workbook` stream sits beside the `Book` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Named**: `excel-4-macro-sheet`
- **Why**: Not built yet. Excel 5 and 95 store formulas, names and strings in a different layout from the one the listing decodes.
- **Status**: Not yet. Roadmap piece 6.
