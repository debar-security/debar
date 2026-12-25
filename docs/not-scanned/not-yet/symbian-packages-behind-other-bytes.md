# Symbian packages behind other bytes

- **What**: A Symbian package that does not start the file or object it lies in, such as one joined behind a program, a text or a web page. One directly behind the end of an archive or document is opened (`specs/content-behind-an-end.lazyspec.md`).
- **What Debar does instead**: The object is matched as its own bytes, those of the package included. The package is not opened, and nothing names it, so an otherwise complete scan with nothing detected reports nothing found. A package that is a member of an archive is opened.
- **Why**: Not built yet. The number that marks a package lies nine bytes into its first header, and a device installs only a file that starts with that header.
- **Status**: Not yet.
