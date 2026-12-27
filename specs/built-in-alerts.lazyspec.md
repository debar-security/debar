> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Built-in alerts

What a scan reports by itself, with no signature for it in the databases, because the supported signature format's reference scanner reports it by default too: Windows executables carrying the marks of a few old file infectors, animated cursors made to exploit the program that shows them, and yC-packed executables whose unpacking would read past the last position a file can have. The names are the reference scanner's.

## A 32-Bit Windows Executable Carrying The Marks Of An Old File Infector Is Reported By The Infector's Name

- The names are `Heuristics.W32.Parite.B`, `Heuristics.W32.Kriz`, `Heuristics.W32.Magistr.A`, `Heuristics.W32.Magistr.B` and `Heuristics.W32.Polipos.A`; a Magistr whose last section is declared larger than its aligned size in the file has `.dam` behind its name.
- Each is a potentially unwanted detection: where one detection is asked for, a strong one found anywhere in the file is reported in its place.
- An executable carrying the marks of several is reported by each name.
- An executable that lacks one of an infector's marks is not reported by its name.
- A library (a DLL) is reported for Kriz alone, and a 64-bit executable for none.
- An executable held in an archive, or found inside another file, is reported on that object.
- Looking for the marks counts against the scan work limit; a scan that reaches it names `scan-work`.

## An Animated Cursor Whose Header Is Not Of Its One Size Is Reported As Heuristics.Exploit.W32.MS05-002

- A RIFF file of the form `ACON`, in either byte order (`RIFF` or `RIFX`), is reported when a chunk `anih` in it, on its own or in a list, does not state a size of 36 bytes. The detection is potentially unwanted.
- The chunks are followed from one to the next by the sizes they state, an odd one with a byte behind it, into every `LIST`, `PROP`, `FORM` and `CAT ` whatever size that states.
- The chunks are followed no further than another `RIFF` or `RIFX` chunk, the end of the file, or 1,000 lists each starting inside the last with no other chunk between them.
- A RIFF file of any other form is not reported.
- The headers are checked before the file's own bytes are matched: with heuristic precedence and one detection asked for, this one is reported before a strong one in the same bytes.
- Following the chunks counts against the scan work limit; a scan that reaches it names `scan-work`.

## A yC-Packed Executable Whose First Layer Runs Past The Last Position A File Can Have Is Reported As Heuristics.BoundsCheck

- The check that recognises yC's entry computes in 32 bits where the first layer ends, so a last section with no raw bytes, placed just under 4 GiB, passes it. When the first layer starts before 4 GiB and ends at it or past it, the executable is reported. The detection is potentially unwanted.
- The executable is not unpacked: `damaged-structure` is named beside the detection.
- One whose first layer starts at 4 GiB or past it is not unpacked and names `damaged-structure`, with no detection: the reference scanner fails there.
- One whose first layer ends before 4 GiB is not yC-packed, and none is reported whose sum still lies past the end of the file.
- This alert has no switch: it is made with the lines for every other alert off, and only a line turning yC unpacking off, which leaves the executable packed, stops it.

## A Switch Line Turns Each Built-In Alert Off By Itself

- `PE` bit `0x1` is Parite's, `0x2` Kriz's, `0x4` Magistr's, `0x8` Polipos's, and `OTHER` bit `0x4` the animated cursors'. `Heuristics.BoundsCheck` has none.
- With a line turning one off, the others are still reported, and the result names nothing as not scanned.
- The compile prints a line for each it turns off and the account lists it in `switched_off`.
