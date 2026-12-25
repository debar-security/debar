# Files without a mark behind a program

- **What**: Files kept behind a program as plain records (a name, a path, a version and a length before each file), when no cabinet, package or setup stream of InstallShield is among them or behind them, and the program is a 64-bit one, or lists its sections out of the order of their addresses, or the records lie behind its certificates or its debug data. Also such records whose first file is cut short or states a wrong length, those behind other bytes, and, inside an installer that lies within another program, those behind a damaged record.
- **What Debar does instead**: Each file's bytes are matched where they lie, as part of the program, but not as a file of its own: signatures of whole files, of file types and of positions in a file do not find it. A scan names nothing for it. A cabinet, a package or a setup stream has a mark: it is found and scanned wherever it lies in the program.
- **Why**: Nothing marks such records, and bytes behind ordinary programs read like one now and then. Scanning whatever lies behind a program as a file of its own costs up to three quarters more work for the installers of other makers.
- **Status**: No. The files are matched only where they lie in the program.
- **What you can do instead**: Unpack the installer and scan its files.
