# Xz blocks with a filter Debar does not read

- **What**: An xz block whose filters are not Delta or the x86, PowerPC, IA-64, ARM, ARM-Thumb and SPARC branch filters followed by LZMA2 as the last filter. That leaves out any other filter, such as the ARM64 and RISC-V branch filters, a chain whose last filter is not LZMA2, and properties a filter does not accept.
- **What Debar does instead**: The block is damage at its header, and the stream stops there. What earlier blocks decoded is scanned only when the block before it ended in the same 262,144 bytes of the file. The scan names `damaged-structure` among the limits reached, and with nothing detected is reported not wholly scanned (`specs/compressed-files.lazyspec.md`).
- **Why**: Not built yet.
- **Status**: Not yet.
