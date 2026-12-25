# Installers

- **What**: NSIS, InstallShield and Inno Setup installers and the files they carry, whether the installer is a file of its own or a program with its files after it or within its sections.
- **What Debar does instead**: The installer is matched as its own bytes; what it carries is not unpacked. With nothing detected, the file is reported not wholly scanned, naming the installer, such as `nsis-installer` or `inno-setup-installer` (`specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content").
- **Why**: Not built yet. Roadmap piece 6.
- **Status**: Not yet. Roadmap piece 6.
