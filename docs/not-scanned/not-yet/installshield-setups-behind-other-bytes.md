# InstallShield setups behind other bytes of a program

- **What**: A cabinet or a setup stream of InstallShield, or a package whose files are stored or whose header is unusual, that lies in a Windows program behind bytes that are no setup: within a section, among the program's resources, or behind the program with other bytes, or a damaged first record, before it. Also an installer that keeps its cabinet as the first of its plain records, when that record is cut short. A package as InstallShield writes them is found wherever it lies.
- **What Debar does instead**: Such a setup is matched where it lies, as part of the program, but its files are not unpacked. Where a package or a setup stream was read before it, or where an installer lies within another program and more follows it, the scan says that the installer is not wholly scanned.
- **Named**: `installshield-installer` in the cases above. Where nothing before the setup was read, nothing is named.
- **Why**: Not built yet. Looking for the marks of a setup everywhere in a program needs a strict and cheap check behind each mark. [#1052](https://github.com/debar-security/debar/issues/1052) builds it.
- **Status**: Not yet. [#1052](https://github.com/debar-security/debar/issues/1052), after the first release; [#1053](https://github.com/debar-security/debar/issues/1053) for the record that is cut short.
