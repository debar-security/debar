> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Executables

What a scan finds at the places an extended signature names inside a Windows executable or an ELF file: its entry point, its sections and its end.

## A Signature Placed At An Executable's Entry Point Or Sections Is Detected Where The Reference Scanner Places It

- `EP+n` and `EP-n` count from the entry point's offset in the file.
- `Sx+n` counts from the start of section `x` in the file, counting sections from 0, and `SL+n` from the start of the last section.
- `SEx` matches anywhere from section `x`'s start to its end.
- A Windows executable's section starts are rounded down to its file alignment, and its sizes rounded up, as the reference scanner rounds them.
- `EOF-n` counts back from the end of the file, as in any other file.
- A logical signature's `NumberOfSections` condition holds when the executable has that many sections.

## No Placed Signature Is Detected In An Executable Whose Header Does Not Parse

- Where the reference scanner cannot read an executable's header, no signature placed at its entry point, a section or its end is detected.
- That includes a signature for any kind of object placed before the end.
- Signatures at an absolute offset or anywhere are still detected.
