> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Signature programs

What a scan reports for the signature programs its image holds: the code a signature runs when its trigger matches.

## A Triggered Signature Program That Does Not Run Leaves The File Incomplete, Naming The Program

- A file with no detection on which a logical signature that triggers a signature program matches, and the program does not run, is `incomplete`, never `clean`.
- Its result names the program in a `not-scanned` finding, with `what` `signature-program`, `program` the program's identifier and `cause` `not-built`, or `setting` when a setting switched the program off; a text result names it as `signature-program` followed by the identifier.
- A program whose trigger matches more than once in a file is named once.
- A hook program that does not run at its hook is named the same way when its trigger matches on an object whose scan reaches that hook.
- A trigger that matches in a view of an object, such as a text's normalised text or a web page without its tags, matches on that object, so it names a program whose hook that object's scan reaches.
- A program proven inert is not named when its trigger matches.
- A file on which no program's trigger matches, and that holds no object whose scan reaches the hook of a hook program with no trigger, leaves no such finding, and so does a matched logical signature of a hook program on an object whose scan does not reach its hook.

## A Hook Program With No Trigger Leaves Every Object Whose Scan Reaches Its Hook Incomplete, Naming The Program, Unless It Is Inert

- A file with no detection holding an object whose scan reaches a hook program's hook, where the program has no trigger and does not run, is `incomplete`, never `clean`.
- Its result names the program in a `not-scanned` finding, as a triggered program that does not run is named.
- A program is inert when no path through it, with the answers Debar gives a program that the reference gives in every mode folded in, reaches a detection name, new content, a flag change or a stop. A path that never ends reaches none of them. An inert program is never named, unless a limit stops it where a name left before it waits for a run that ends.
- An object's scan reaches the hooks of the kind it was typed as or given, even when its full scan retypes it.
- A Windows executable reaches both hooks for Windows executables, a PDF the PDF hook and an ELF file the ELF hook.
- A Mach-O file and a universal Mach-O binary each reach the Mach-O hook, a universal binary whether or not it holds a slice.
- Every object reaches the hook for every object.
- A raw-only scan reaches no hook, so it names no hook program, triggered or not.
- A file holding no object whose scan reaches the program's hook leaves no such finding.

## The Programs Of A Windows Executable's Two Hook Points Run There And See Its Headers

- A 32-bit Windows executable whose headers parse has two hook points: one before it is unpacked, and one after every unpacker has been tried, which a scan reaches only when none unpacked it or ended its reading.
- At each, the programs attached to it run in the databases' order: those with no trigger, and those whose trigger matched in the object or in a view of it.
- A run there sees the executable's headers as they are stored, its data directories, where its data after the last section starts and how long it is, its entry point and its sections, and a count and an offset of zero for each part of its trigger.
- A strong name ends a scan that stops at the first detection, so no later program runs and nothing is unpacked.
- A program at the first that asks for the reading of the executable to end, where neither it nor one before it there reports a name, is heeded once the others there have run: nothing is unpacked, and the file is `incomplete`, naming the program in a `not-scanned` finding with `cause` `program-stop`.
- A program at the second that asks for it leaves nothing out, and is not named.
- When an unpacker unpacks the executable, the programs of the second do not run on it; they run on what was unpacked.
- A 64-bit executable reaches neither, so a program attached to them neither runs nor is named for it.
- A program a setting switched off does not run at either, and is named as one that did not run.

## The Programs Of An ELF Or Mach-O Executable's Hook Point Run After Its Own Bytes And See No Header

- An ELF file, a Mach-O file and a universal Mach-O binary each have one hook point, which a scan reaches once the object's own bytes are matched, whether or not its headers parse. A raw-only scan does not reach it.
- There the programs attached to it run in the databases' order: those with no trigger, and those whose trigger matched in the object or in a view of it.
- A run there sees every fact of an executable as zero, and a count and an offset of zero for each part of its trigger.
- A strong name ends a scan that stops at the first detection, so no later program runs; a detection in the object's own bytes ends it before the hook point.
- A name that starts with `BC.Heuristics`, whether or not a dot follows, is potentially unwanted at a hook point.
- A program that asks there for the reading of the object to end leaves nothing out, and is not named.

## The Programs Of A PDF Run At Four Points Of Its Reading And See Its Flags And Objects

- A PDF has four points: before its objects are found, once they are found, after each object that was extracted and scanned, and at the end of the extraction. A raw-only scan reaches none.
- The last is reached only when a flag of the PDF is set then, and none is reached after a stop that ended the reading or a limit that ended the extraction.
- At each, the programs attached to PDFs run in the databases' order: those with no trigger, and those whose trigger matched in the PDF or in a view of it. A strong name ends a scan that stops at the first detection.
- A run reads the PDF itself, and after an extracted object that object's bytes in its place.
- It sees which point it runs at, the PDF's flags, and each object's number, marks, place and size: none before they are found, and at most 65,536 of the PDF's own.
- What a run writes at any of the points is scanned as what any other program writes, and counts against `limits.objects` and `limits.scan-size` as any object.
- What Debar alone reads in a PDF, such as an object past those, is scanned and has no point, and the last point comes before it.
- The runs count against `limits.all-programs-work` as any other: their work grows in proportion to the objects extracted and to the programs.

## What A Program Of A PDF Changes There Decides What Is Extracted And Told

- A run may change the PDF's flags and the marks of an object; the reading goes on with them, and later runs see them.
- An object marked for extraction is extracted, and one whose marks were taken away is not extracted for programs.
- What the PDF would have given had no program changed a mark or called it decryptable or not, such as a stream, a script, the text of a page or an object in an object stream, is scanned all the same once the last point is past, so changing a mark loses no detection. It has no point, counts as extra content, and what was extracted already is not scanned again. Where a limit leaves some of it out, the file is not `clean`: that limit, `damaged-structure` or both are named among the limits reached. A comparison report leaves it out, and names `damaged-structure`.
- Whether the text of a page is drawn from an object is decided by its marks after its own point.
- A PDF said to be decryptable has its strings and streams deciphered with the key its encryption gives for no password; where it gives none, they are left as they are stored.
- Obfuscated names are told where their flag is set at the end, and not where a program took it away.
- A PDF that is not encrypted is told as encrypted where a program sets that flag before the objects are found. An encrypted one is not told as encrypted where a program takes it away there, and is then `incomplete`, never `clean`. A change of that flag at a later point tells nothing else.

## A Program Of A PDF Keeps Its Globals From Point To Point Of That PDF

- What a run stores in its program's globals is there for the program's later runs at the points of the same PDF, also where the run then failed, asked for the reading to end or was stopped by a limit.
- Each program has its own, and each PDF starts them as the program states them. A PDF inside a PDF is another one, and the outer one's are there again after it. So a result never depends on a file, an object or a PDF scanned before.
- What is held from point to point, for the PDF scanned and those around it, counts against `memory.program-state` with the state of the runs: the globals from the first to the last byte a run stored, and 64 bytes a program. A run that would hold more stops before it stores, `program-state` is named among the limits reached and the program is named in a `not-scanned` finding with `cause` `limit`. The file is then never `clean`.
- An address a run stored leads a later run to what that later run has under the same number, or ends it as a fault; never to memory of another run.
- Programs that run elsewhere start with their globals as they state them at every run.

## A Program Of A PDF That Ends Its Reading Leaves The File Incomplete, Naming The Program

- A program that asks for the reading of the PDF to end, before or once its objects are found, is heeded once the others at that point have run, unless it or a program before it at that point left a name: no object is extracted after it, nor read by Debar alone, and no later point is reached.
- A file with no detection is then `incomplete`, naming the program in a `not-scanned` finding with `cause` `program-stop`.
- A program that asks for it after an object changes nothing.
- A program that asks for it at the end leaves nothing out and is not named, but obfuscated names are not told.

## A Name Left By A Program That Failed At A Hook Point Is Reported When The Next There Ends Without One

- Where a run at a hook point fails after it chose a name, and a later run at the same hook point ends without a name of its own, that name is reported once, then.
- Where the later run chose a name, only the later name is reported.
- Where no later run there ends, the name is not reported. An inert program that fails there does not end, and is not named.

## What A Program Writes As A Kind It Chooses Is Scanned As That Kind Within The Same Limits

- A run may choose the kind of what it hands back, by the signature format's number for it, before or after writing it; the choice holds for each content it hands back and for what it leaves when it ends, until it chooses another or the run ends.
- Content of a chosen kind is scanned as that kind and is not recognised: it reaches that kind's own signatures and hook points, is opened as that kind is, and as no other.
- Its own bytes are matched also where they are not of that kind, and the same bytes handed back again as another kind are scanned as that one.
- The number for no kind has the content recognised again, and a number past the format's last changes nothing and answers failure.
- Content of a kind the format scans nothing of is not scanned, and the run is told so.
- Content of a number up to the last that the format gives no name is matched by the signatures for every file, is of no kind a container condition names, and is admitted, counted and nested as any other; a comparison report lists it as an object without a type.
- What such content may start, the program that wrote it among it, ends at `limits.depth` and `limits.objects` as it does for content that is recognised.

## A Program Reads What It Wrote As It Reads Its Object, Until It Turns Back

- A run may turn from its object to what it has written and not yet handed back, and back again. While it is turned, what it reads, searches, seeks in and measures is what it had written when it turned.
- With nothing written, or all of it handed back, turning fails and the run goes on reading its object.
- Its position stays where it was; past the end of what it then reads, reading and searching fail until it seeks inside.
- What it writes while it is turned is read only after it turns back and turns again.
- What it handed back while it was turned stays readable until it turns back, whether its bytes are kept in memory or in the scan's spill. Content that was refused or passed over does not.
- Reading there is charged as reading the object is.

## What A Signature Program Writes Is Scanned As An Object Inside Its Own

- A run may write content and hand it back, more than once; each time it is scanned as an object inside the one the program runs on, and the run then goes on with an answer: scanned, or refused for a limit.
- What it has written and not handed back when it ends is scanned then, however the run ended.
- That object counts against `limits.depth`, `limits.objects`, `limits.file-size` and `limits.scan-size` as any other inside a file does; what they refuse is not scanned, and the limit is named.
- Programs run in it as in any object, the one that wrote it among them, down to `limits.depth`.
- A detection in it that ends the scan ends the run.

## A Triggered Signature Program Runs Where Its Trigger Matches And Reports The Name It Chooses

- A runnable program runs on the object its trigger matched in, at the trigger's place among that object's logical signatures.
- The name it reports is a detection, classed by the image's rule for program names: strong, potentially unwanted or weak.
- A strong name ends a scan that stops at the first detection, so a program whose trigger comes later does not run; with every detection asked for, each program's name is reported.
- A weak name is never reported.
- A run that reports no name leaves the file clean when nothing else is found.

## A Signature Program Run That Fails Leaves The File Incomplete, Naming The Program

- A run that fails, such as by dividing by zero or reaching outside its own memory, reports nothing itself, even a name it had chosen.
- A run that asks about an option by a name held in a variable of the running function, giving it a length no text can have, fails.
- A file with no detection on which a run fails is `incomplete`, never `clean`, and its result names the program in a `not-scanned` finding with `what` `signature-program`, `program` the program's identifier and `cause` `program-fault`.

## limits.program-work Bounds The Program Work Of One Run

- A run that would do more program work than `limits.program-work` stops there and reports nothing, and `program-work` is named among the limits reached; the scan carries on.
- A file with no detection on which a run stops so is `incomplete`, never `clean`.
- Its default is 1,200,000,000 units.

## limits.all-programs-work Bounds All The Signature Programs Of A Scan Together, And Never The Rest Of The File

- The runs of a scan's programs count against `limits.all-programs-work` together, and never against `limits.scan-work`.
- A run may take all that is left of it, whatever ran before, so a run that ends within it is never stopped by it.
- Once it is spent a reserve opens, one eighth of it more, so all the programs of a scan do at most nine eighths of it. There the runs of one program together take at most an eighth of what the other programs' runs leave, and one run at most half of what its program may still take, so a program that takes all it may leaves room for the runs after it, of other programs and its own.
- A run that would do more stops there and reports nothing, and a program with no work left to it does not run; `all-programs-work` is named among the limits reached.
- Each program stopped or left out so is named in a `not-scanned` finding with `what` `signature-program`, `program` the program's identifier and `cause` `limit`, at a hook point as where a trigger matches.
- The rest of the file is scanned: what any other signature detects in it is reported, and a file with no detection is `incomplete`, never `clean`.
- A run stopped by `limits.program-work` leaves what is left of `limits.all-programs-work` to the programs after it.
- Its default is 160 s, which two runs that each reach the default `limits.program-work` do not spend; with its reserve, 180 s.

## memory.program-state Bounds The Fixed State One Run Holds

- A run whose globals, facts and frames, with those of the runs waiting for it and the globals held between the points of a PDF, would hold more than `memory.program-state` stops there and reports nothing, and `program-state` is named among the limits reached; the scan carries on.
- A file with no detection on which a run stops so is `incomplete`, never `clean`.
- Its default is 1 MiB.

## A Buffer A Signature Program Allocates Holds What The Program Last Wrote, Wherever Its Pages Are Kept

- An allocation gives the program a buffer of the length it asked for, every byte zero, which it reads and writes at any offset, again and again.
- Each offset of a buffer reads back what the run last wrote there, a page written again after it was sealed into the scan's spill included.
- A run's result is the same whatever `memory.produced-bytes` holds.
- A buffer lives until the run that made it ends.

## limits.program-buffers Bounds The Buffers Signature Programs Hold In One Scan

- Each buffer counts against `limits.program-buffers` in whole 4 KiB pages, so many small buffers count as many pages.
- An allocation that would take the scan's buffers past `limits.program-buffers` ends the run, which reports nothing, and `program-buffers` is named among the limits reached; the scan carries on.
- A buffer longer than `limits.file-size` ends the run the same way, naming `file-size`.
- A file with no detection on which a run ends so is `incomplete`, never `clean`.
- Its default is 128 MiB, and it takes no `unbounded`.

## A Signature Program Reads An Executable's Entry Point, Section Count, Header Size And Sections

- On a Windows executable whose headers Debar reads, a run sees the entry point as a file offset, the number of sections, and the size of the headers rounded up to the section alignment.
- A run asks for a section by its number and gets its address, virtual size, place and length in the file, each aligned as the format aligns it, its characteristics, and the same four as the section table declares them; a number past the last section answers failure and writes nothing.
- On an ELF or Mach-O object whose headers Debar reads, a run sees the entry point as a file offset and the number of sections, and a header size of zero.
- An ELF section gives its address, place and length; a Mach-O section gives its address, size, place and length rounded up to its alignment, or zero for a zero-filled section; every other field of either reads zero.
- On any other object, or an executable whose headers do not parse, each of these facts reads zero and every section answers failure.

## A Signature Program Is Told The Settings Of The Scan It Runs In

- A run may ask which options its scan was started with and which its databases were loaded with; both are answered from the scan's own settings, as the words the signature format has for them.
- `matching.every-match`, `matching.heuristic-precedence`, `matching.raw-only`, `matching.potentially-unwanted` and `matching.unsigned-programs` each change an answer; an option no setting of Debar stands for has the value the format's scanner gives it by default.
- Two scans with different settings that share an image each answer by their own.

## A Signature Program Is Told Whether Its Object Was Given, Found Inside Another Or Unpacked

- An object is one that was given, one found as an executable at some offset inside another object, or one an unpacker rebuilt from a packed executable.
- An executable only Debar looks for, such as one behind the end of a PDF, ZIP, RAR, 7z or CAB file, is not found so: it answers as the object it lies in does.
- Whatever is found or written in an object, by a format, by a program or only by Debar, answers as that object does, unless it is itself found so or unpacked: the nearest answers.
- The answer does not depend on `memory.produced-bytes`, nor on whether the object waited for the rest of the scan.

## A Signature Program Decodes The x86 Instruction At Its Position In The Object

- A run gets the operation, the prefixes and up to three operands of the instruction at its position, each operand with its kind, its size or register, and its value or address, and where the next instruction starts; its position does not move.
- An instruction is read as 32-bit code, whatever the object is.
- At the object's end, for bytes that are no x86 instruction the signature format knows, and for an instruction the object's end cuts, the answer is failure.

## Signature Program Runs Count Two Units Of limits.all-programs-work For Every Unit Of Program Work

- Each run counts its program work against `limits.all-programs-work`, two units for every unit of program work, each a unit as `limits.scan-work` counts them.
- A run's program work includes setting up its state, before any of it is made: one unit for every 293 bytes of globals and facts zeroed, and one for every 235 bytes of starting globals copied in. At a point of a PDF, globals held from an earlier run are copied in at the same rate, and out again after a run that stored some.
- A unit of the costliest kind of program work takes at most 140 processor instructions, twice the 35 that each of the two units it counts stands for, on each architecture measured.

## A Signature Program Reads Each Part Of Its Object From The File Once

- However often the programs that run on an object read or search the same part of it, that part counts once against `limits.reads-per-scanned-byte`.
- So programs that search an object over and over do not end the scan by that bound, and content after the object is still scanned.

## matching.programs Off Runs No Signature Program And Names Each One It Skips

- With `matching.programs` off, no program runs.
- A program it skips is named wherever, with it on, the program would run or be named with `cause` `not-built`: in a `not-scanned` finding with `what` `signature-program`, `program` the program's identifier, `cause` `setting` and `setting` `matching.programs`; a text result names it as `signature-program`, the identifier, `by` and the setting.
- A file with no detection on which a program is so named is `incomplete`, never `clean`.
- A program proven inert is not named.
- A file the databases trust by a false-positive hash is `clean`.
- It is on by default.

## A Signature Program From An Unsigned Database File Runs Only With matching.unsigned-programs

- A program from a database file outside its publisher's signed containers does not run unless `matching.unsigned-programs` is on.
- With it off, such a program is named as `matching.programs` off names a program it skips, with `setting` `matching.unsigned-programs`; with `matching.programs` off as well, the setting named is `matching.programs`.
- It is off by default.

## A Signature Program Reads Only The Object It Runs On And Reaches Nothing Else

- A run reads the bytes of the object it runs on, or what it wrote itself, and a read past the end of either fails.
- What a run can do outside its own memory, the buffers it allocates included, is to read that object, what it wrote itself and the layout facts Debar found in it, to ask how the object came to be scanned and which settings the scan has, to report a name, and to write content for the scan; the host it can ask about is one fixed description, the same on every machine; it reaches no file, socket, clock, environment, process or other object.
