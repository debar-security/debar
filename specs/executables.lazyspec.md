> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Executables

What a scan finds at the places an extended signature names inside a Windows executable, an ELF file or a Mach-O file: its entry point, its sections, its end and a Windows executable's version information; how a Mach-O universal binary's slices are scanned; and how a Windows executable's icons are compared with icon signatures.

## A Signature Placed At An Executable's Entry Point Or Sections Is Detected Where The Reference Scanner Places It

- `EP+n` and `EP-n` count from the entry point's offset in the file.
- `Sx+n` counts from the start of section `x` in the file, counting sections from 0, and `SL+n` from the start of the last section.
- `SEx` matches anywhere from section `x`'s start to its end.
- A Windows executable's section starts are rounded down to its file alignment, and its sizes rounded up, as the reference scanner rounds them.
- `EOF-n` counts back from the end of the file, as in any other file.
- A logical signature's `NumberOfSections` condition holds when the executable has that many sections.
- In an ELF file, a regular expression placed at `VI` is searched for across the whole file, and a pattern placed at `VI` never matches.
- A Mach-O file's sections are those its segment commands list, in order; each starts at its file offset and runs for its size rounded up to its alignment, or for nothing when it is filled with zeros.
- A Mach-O file's entry point is at offset 0, except in a PowerPC file, where it is the entry address its last thread command gives, mapped through the first section holding it.
- A PowerPC Mach-O file with no sections has the entry address itself as its entry point.
- A PowerPC Mach-O file whose entry address is 0 has its entry point at offset 0, with or without sections.
- A Mach-O file's placements resolve whether a switch line turns Mach-O parsing on or off.

## No Placed Signature Is Detected In An Executable Whose Header Does Not Parse

- Where the reference scanner cannot read an executable's header, no signature placed at its entry point, a section or its end is detected.
- That includes a signature for any kind of object placed before the end.
- Signatures at an absolute offset or anywhere are still detected.
- In an ELF file whose header does not parse, a regular expression placed at `VI` is not detected.
- A Mach-O universal binary's own header never parses.
- A PowerPC Mach-O file with sections whose entry address is not 0 and is held by no section does not parse.

## Each Slice Of A Mach-O Universal Binary Is Scanned As An Object Of Its Own

- A signature placed at a slice's entry point, sections or end is detected where the reference scanner places it within that slice.
- A slice whose size is 0 runs to the end of the file, and one that runs past the end is cut there.
- A slice that starts at or past the end of the file is skipped, and the next slice is still scanned.
- A slice that starts before the end of its own entry in the slice table ends the walk: no later slice is scanned.
- A slice that starts inside a later entry of the slice table is still scanned.
- A slice a limit refuses ends the walk: no later slice is scanned.
- A slice whose own header does not parse ends nothing: the next slice is still scanned.
- With a switch line turning Mach-O parsing off, no slice is scanned, and the file names `mach-o-universal-binary` as not scanned, so with nothing detected it is not wholly scanned.

## A Signature Placed In A Windows Executable's Version Information Is Detected Where The Reference Scanner Places It

- A pattern placed at `VI` matches only where the key of a string in the executable's version information starts.
- A regular expression placed at `VI` is searched for across the whole executable when its header parses.
- The strings are read from the first `StringFileInfo` of every version resource the resource directory lists, however many entries a directory lists.
- An executable whose resource directory has size 0 has no version information.
- A version resource that cannot be read is skipped, and the others are still read.
- A damaged version resource keeps the strings read before the damage.
- A language directory that cannot be read, or that lists more entries than the file holds, gives the resources it holds, and the walk goes on to the next name.
- A resource directory that points back at itself or at the root ends without looping.
- Where the executable's header does not parse, nothing placed at `VI` is detected.

## A Windows Executable Whose Section Is Listed By Its Size And Hash Is Detected

- A section's window runs from its start rounded down to the file alignment, over its size rounded up to the file alignment, cut at the end of the file.
- A section with bytes in the file has its window hashed when a section-hash signature lists the window's size, or any size; no other window is hashed.
- A section is detected when a section-hash signature lists that size, or any size, with the section's MD5, SHA-1 or SHA-256 hash.
- A section that starts beyond the end of the file is not hashed, and the other sections still are.
- Where the reference scanner cannot read an executable's header, no section is detected.
- A section over 1 GiB is not hashed.
- Skipping a section over 1 GiB names `largest-hashed-section` among the limits reached and raises no limit alert.
- Hashing sections counts against the scan work limit; it starts only while that limit allows.
- Sections are hashed until the bytes hashed for one object would pass `limits.section-hash-bytes-per-object-byte` times the object's size, 4 by default, whatever the scan work limit.
- Reaching that bound names `section-hash-bytes-per-object-byte` among the limits reached and raises no limit alert.
- Once started, hashing runs on to that bound even past the scan work limit, and then names `scan-work` among the limits reached.
- Sections hashed before hashing stopped are still looked up.

## A 32-Bit Windows Program Whose Import Table Is Listed By Its Hash Is Detected

- What a program imports is one text: for each function, in the table's order, the library's name, a dot and the function's name, joined by commas, in lower case. A program is detected when a line of a `.imp` file lists that text's MD5, SHA-1 or SHA-256 hash with the text's length, or with any length.
- A library's name loses what follows its first dot when that starts with `dll`, `ocx` or `sys`, in any case.
- A function imported by its number is written by its name for `ws2_32.dll`, `wsock32.dll` and `oleaut32.dll`, where the name is known, and otherwise as `ord` and the number.
- The first 1,024 libraries are read, each to the first entry of zero in its list of functions. A name is read to its first zero byte, or for 256 bytes.
- A function's name follows two bytes at the address its list gives. Where fewer than 258 bytes of the file are left from that address on, the function is left out of the text.
- A function's address that lies outside the file is taken as the start of the file, so the function's name is what stands from the file's third byte on. In most programs that is a byte no function's name may hold, and the table gives no hash.
- A table that cannot be read whole gives no hash: one that lies outside the file, a library whose name or functions do, or a function with a character in its name other than a letter, a digit, `_` or `.`. The scan of the program goes on, so what is packed in it is still unpacked and scanned.
- A table that lists no library has the hash of an empty text, which only a line for any length lists.
- A 64-bit program is never detected by its import table, as the signature format defines it.
- A program is not read for its imports unless a signature of a `.imp` file is loaded, and none is with a switch line turning `executable-import-hashes` off.

## A Windows Executable Whose Icon Is Like An Icon Signature In The Named Groups Is Detected

- A logical signature naming `IconGroup1`, `IconGroup2` or both is detected only when an icon of the executable is like an icon signature whose groups it names, as the reference scanner judges likeness on amd64 or on arm64.
- An icon is judged the same way on every platform Debar runs on.
- An omitted `IconGroup1` or `IconGroup2`, or one naming `*`, names every group of its field; a group no icon signature names selects none.
- A group is named by the exact bytes of its name, whatever they are.
- Only the icons of the first name under the executable's icon groups that holds a group are compared, in every language.
- A directory of the icon resources that lists more than 65,535 named and ID entries together is walked in full to find the first name that holds a group, and only that name's icons are compared.
- An icon that is a PNG image, smaller than 16 or larger than 256 pixels a side, or far from square is never like an icon signature.
- A library (a DLL) is never detected by its icons.
- Icons are compared from at most `limits.icon-group-entries` icon group entries, 100 by default; `--max-iconspe` sets it, 0 meaning 1.
- An icon that cannot be read is skipped, and the others are still compared.
- With a switch line turning icon matching off, no executable is detected by its icons.
