> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Nested objects

Which objects a scan finds inside a file, or makes of it again as another kind, and how they are scanned.

## An Archive Found Inside Another File Is Scanned As An Object Of Its Own

- A self-extracting archive the file-type database finds after the start of a file is an object one level deeper, typed as the archive, from there to the file's end.
- A ZIP found there is instead an object of the one local header and data starting there.
- Its own detections are reported on it.
- An archive found at the very start, or in a file of its own archive kind, is not a separate object.
- An object of five bytes or less is never made.

## A Windows Executable Found Inside Another File Is Scanned As An Object Of Its Own

- In a file that starts `MZ`, or an OLE2 file, a Windows executable the file-type database's mark finds after the start is an object one level deeper, typed as a Windows executable, from there to the end of the file holding it.
- When the mark completes, every `MZ` start it holds, up to nine, is a candidate in the order held; a candidate is taken only when it lies after every candidate before it.
- A candidate whose headers do not give the offset facts of a Windows executable is not an object; the candidates after it still are.
- The mark's candidates are recorded only while the file holds fewer than `limits.objects` recorded finds of any kind in an executable, or fewer than 10 in an OLE2 file, checked once each time the mark completes.
- A ZIP, any other kind of file, and an object found this way are not searched for executables inside them.
- The object is scanned as any Windows executable is: its own detections and section hashes are reported on it.

## limits.embedded-executable-size Bounds The Executables Found Inside Another File

- A Windows executable found inside another file with more than `limits.embedded-executable-size` bytes from its start to that file's end is not an object, and `embedded-executable-size` is named among the limits reached; one with exactly that many is an object.
- The limit is not named for an executable that begins where a stream of an OLE2 document does, an installer for example, when that stream was scanned by itself as an executable and holds its sections and its certificates whole: its bytes are the stream's, not all that follow it in the file.
- A candidate whose headers do not give the offset facts of a Windows executable names no limit, whatever its size.
- The default is 40 MiB.

## An Object Found Inside Another Is Not Searched For Objects Of Its Own

- An archive found inside a file holds no object found the same way, though the file's later archives are each still an object.

## A Handler Type Scans The File Again As That Kind

- A logical signature with a handler type that holds makes the file an object again, one level deeper, of that kind, with the same bytes.
- The signature is reported on that object, not on the file.
- The handler type for any kind has the kind of that object worked out again, as for any other file, and it is opened as that kind.

## A Raw-Only Scan Finds No Object Inside Another, Yet A Handler Type Still Scans The File Again

- Asked for a raw-only scan, an archive found after the start of a file is not an object.
- A logical signature with a handler type that holds still makes the file an object again, of that kind, and that object is scanned raw-only too.

## A Container Condition Is Tested Against The Object Holding It

- A logical signature whose container is a kind is reported on an object held by an object of that kind, and not on the top-level file.

## An Intermediates Condition Is Tested Against The Kinds Holding The Object

- A logical signature whose `Intermediates` names kinds joined by `>` is reported on an object held by an object of the last kind, itself held by one of the kind before, and so on outwards.
- `CL_TYPE_ANY` among them asks only for one level more, and the kind before it is tested against the same object: `CL_TYPE_ZIP>CL_TYPE_ANY` holds for what a ZIP holds directly.
- There are at least as many levels above what is matched as the condition names. A view, such as a page without its tags or a text's normalised text, is itself a level below its file, so `CL_TYPE_ANY` holds in the views of a page scanned on its own, and never for a top-level file's own bytes.

## A False-Positive Hash Of An Object Inside Another Trusts Only That Object

- A detection on an object whose hash a false-positive list holds is not reported; the detections on the file holding it still are.
- A false-positive hash of the file suppresses every detection on the objects inside it.

## Two Letters With No Program Where They Point Are No Object Past The Recorded Count

- The mark of a Windows program is two letters and the header they point to. In an OLE2 document, letters met past the recorded count that point to no such header are no program, and `object-found-past-the-recorded-count` is not named for them; it is for a program no stream holds.
