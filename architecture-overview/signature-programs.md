# Signature programs

How Debar runs signatures that are programs (piece 7). What it promises is written as requirements in `specs/` by the slices that build it; this file holds the design they rest on.

A signature program is a trigger, which is an ordinary logical signature, and code. The code runs when its trigger matches, or when a format module reaches a hook point, and may report a detection or hand back new content to scan. It is written in its signature format's own bytecode, against that format's own set of calls. The pinned databases hold 82 that load: 72 run when their trigger matches, 8 at the two hook points of a Windows executable, and 2 at the hook points of a PDF.

## What a program observes and produces

What follows is Debar's behaviour. The evidence that each rule is what the signatures observe, and every figure behind a default, is in the study folder's note on signature programs.

- **It reads** the object it runs on, through calls that read, seek and search its bytes; its trigger's count and first offset for each subsignature; the object's size; and, for an executable, its layout facts. Hook programs also see the facts of their hook point, and zero counts and offsets.
- **It produces** at most one detection name, chosen while it runs; or new content, scanned as a child of its object, after which the run carries on unless the child's detection ended the scan; or nothing. A run that fails reports nothing, and the scan goes on.
- **It can observe** its own memory: values, layout, which accesses fail and the pointer values themselves. Debar defines each of them, by the rules below, so that what a program observes is what its signature was written against (Constitution §2; the study folder holds the evidence), except where Debar chooses one answer ("Where Debar gives one answer", below).
- **The calls the pinned programs use** are 28 of the format's 107. The study folder's survey groups each pinned program by the first set of calls and facts it needs, and the build is sliced along those groups (below).

## The options

| | Safety (§8, §18) | Same verdict everywhere (§16) | Speed (§12) | Code |
| --- | --- | --- | --- | --- |
| **An interpreter over a form lowered when the image is built** | Safe Rust; every access checked; no executable memory | Counted work, never a clock; one defined answer for every operation | Rarely run: a program costs nothing until its trigger matches; a dispatch per instruction | One module of a few thousand lines, no dependency |
| An interpreter over the format's own bytecode, read at scan time | Same | Same | The format's encoding decoded on every run; type tables walked while it runs | Similar, but the format's encoding reaches the scan path, against §11 and "the image is read in place" |
| Translate to WebAssembly when the image is built, run in an embedded engine | Depends on a large dependency with its own `unsafe`, reviewed and recorded (§18) | The engine's fuel metering is deterministic | Fast | A compiler of our own anyway, plus the engine. Its memory checks cover the whole linear memory, not each region, so a read past a region that must fail would succeed: checks would still have to be emitted, so the engine adds little |
| Native code, generated when the image is built or as a scanner starts | Executable memory and `unsafe`; a code-generation dependency the size of the rest of Debar | Possible with counted instructions | Fastest, but programs run too rarely for it to show | Breaks "the same image on amd64 and arm64" if built into the image; a JIT costs start time against the 50 ms readiness budget |
| Each pinned program rewritten by hand in Rust | Safe | Safe | Fast | Does not load the databases unchanged: every new program in an update would need a release |

**Chosen: the first.** It is the only option that is safe Rust with no new dependency, keeps the format's encoding out of the image and the scan path, and gives one defined answer on every platform. Speed is not where programs cost: they run only after a rare trigger, and the scan-speed ratchet catches any cost they add.

## The design

### Lowered when the image is built

The signature-format part already parses each program and checks it at load. It also lowers it into Debar's own program form, and only that form goes into the image. Every rule a program can observe is lowered into neutral data here, so the runtime holds no rule of the format (Constitution §11):

- **Values in numbered slots, and operations by explicit variant.** Each arithmetic, comparison, cast and shift is lowered to a variant that says exactly what it does: its width class, whether its result is masked to a declared width, how a 1-bit operand is read in a signed comparison, and the declared width a shift amount is checked against. Which rule applies is the part's choice of variant, never the runtime's knowledge.
- **Memory as regions with computed layouts.** The part computes every type's size, alignment and member offsets, and lays out each function's frame (arguments, then locals, then constants) and the program's globals in declaration order, each aligned. An element address is a region, an offset and a scaled index; no type table is read while a program runs.
- **Globals' starting bytes, written by the part.** Pointer and integer-array initialisers take effect; integer and struct initialisers read 0; a zero pointer initialiser points to the start of the globals, not null. A direct read of the global at offset 0 is lowered to the constant zero.
- **A pointer-numbering policy.** How the program sees a pointer's value is a small table the part writes: the number of each fact region, of the globals, the first number given to a buffer a call returns, and the rule for numbering frames as calls are entered and return. The runtime numbers regions by that table.
- **A layout table for every fact region.** The trigger's counts and offsets, the object's size, an executable's facts, the host's description and a disassembled instruction are each a region whose fields, offsets and widths the part writes. The runtime fills a region by Debar's fact names, through the table.
- **Control flow as instruction indices.** Every branch target, slot, constant and callee is checked to exist, and every call's arguments to match its callee. The runtime never meets an instruction that names something absent.
- **Calls to the outside as host calls in Debar's own words.** These are a closed set the runtime defines: read the object, find bytes in it, report a detection, hand back new content, the executable's layout facts, and so on. Each lowered call carries the values it returns for "not found" and for failure. The part maps each of the format's calls onto one, or onto a constant for an answer fixed in the version of the format Debar implements, such as the engine's level. Answers that depend on the scan's settings, the scan and database options, are computed from those settings through a mapping table the part writes.
- **Fixed-width instruction records read in place**, like the backtracking programs, so a scanner decodes nothing at start.
- **The rule for a reported name's class.** A program chooses its name while it runs, so the part writes the rule that gives a name its class into the image: strong, potentially unwanted or weak. The scan core applies it to names that did not exist when the image was built.
- **Not yet runnable, never half-run.** A program that uses a call with no host call yet, or does something Debar does not define, is accounted by the compiler as not yet runnable, and is never run half-way.

The image's program section holds only this form. Nothing in the image or above the part names the format's opcodes, type numbering or calls.

**What cannot be lowered.** Nothing found so far. The x86 decoder that disassembly needs is Debar's own and describes the x86 instruction set, not the format; only how its output is laid out, and the numbers a program sees for what it decodes, are tables the part writes. A rule found while building that cannot be lowered is listed here with its reason before the runtime depends on it.

### Run by an interpreter in the format-modules layer

The runtime is a module of `debar-formats`, as ARCHITECTURE gives format modules "run a signature's program"; no new crate. It is given a program from the image, the object's bytes through `ObjectBytes`, the facts its trigger or hook point supplies, and the scan's work meter. It runs the program and returns what the run produced. It never calls another format module, and decides nothing about what is scanned next.

- **Memory.** Each run has its own regions: its globals, set from the image; a frame per call; the buffers it allocates ("Buffers a program allocates", below); and writable copies of the facts it is given. A pointer is a region and an offset, numbered by the part's policy. Every load, store, copy and comparison is checked against its region before it touches a byte; a frame is one region and the globals are one region, so an access past one variable into the next within them succeeds. A failed check ends the run as a fault. Values are little-endian on every platform, and frames start zeroed.
- **Call depth and frame size.** A call fails the run when 10,001 frames are already active, and a frame of 64 KiB or more cannot be made. Both are behaviour Debar reproduces (Constitution §2 and §20: a size that reproduces what a signature observes is behaviour, not a limit), each a requirement, and a run that meets them faults like any other failure, not as a limit reached.
- **Safe Rust only.** No `unsafe`, no executable memory, no native code generated. Slots and regions are reached with fallible accessors, as the workspace denies indexing that can panic.
- **Work.** Every instruction counts against the run's allowance (`limits.program-instructions`) and against the scan time limit, at one unit of the limit's work for each 11 instructions. That rate follows from the scan time limit's calibration and the fastest rate the study folder measured for the reference on one machine, rounded down so that, at that rate, Debar's limit is not shorter than the reference's for the same run. It is a requirement beside the decoding and digesting rates. The bytes a host call reads or searches count as reading does. Exhausting the allowance faults the run, as a limit reached; exhausting the scan time limit ends the scan, as it does today.
- **Outcomes.** A run ends with a detection name, nothing, or a fault: an access outside a region, a division by zero, the call depth, an abort, or `limits.program-instructions`, `memory.program-state`, `limits.program-buffers` or, under `memory-only`, `memory.produced-bytes` reached. A run on extra content meets its own budgets instead ("Runs on extra content", below). A fault reports nothing and drops any name the run had set, and the scan goes on. A fault caused by one of Debar's own bounds is named among the limits reached, so native mode reports the file as not wholly scanned rather than clean.
- **Re-entrant, and suspended while new content is scanned.** A run's whole state (its regions, frames, position and remaining allowance) is a value of its own. When a program hands back new content, the run is suspended, and the scan core scans the content as a child of the program's object, one level deeper. Any program the child triggers runs nested, with state of its own. What happens next depends on whether the child's scan ended the scan:
  - **A detection that ends the scan** (a strong one when one detection is asked for, or a potentially unwanted one under heuristic precedence, as "Scan verdicts" in `specs/` says) ends it here too. The child's name is the one reported, the suspended run is dropped, never resumed, its buffers are freed, and nothing it wrote and did not hand back is scanned, so no later part of any container is read ("Each Part Of A Container Is Scanned Whole Before The Next Part Is Read"). The reference resumes the run with the child's name as its own, which cannot change a verdict or the one name reported, since that name is the child's and the scan has ended.
  - **Otherwise** the run resumes with what the hand-back returns: 0 when nothing was written since the last hand-back; −1 when the limits refuse the content, which then stays pending; otherwise the child scan's result as a code from a table the part writes: clean, even when something inside was detected that did not end the scan (a potentially unwanted detection, or any detection when every match is asked for); or too deep, out of time or too large.

  Content still unscanned when a run ends is scanned then, whatever the run's outcome, unless the scan has ended. Nesting is bounded by `limits.depth`.

### Driven by the scan core

Matching already reports a program's trigger as a logical event in evaluation order. It will also hand over what the program may read of the trigger: each subsignature's count and first offset. The scan core runs the program at that point in the order, the way it handles a rescan there:

- **A detection** goes into the object's evidence exactly as a logical signature's would, and ends the scan only as the scan core's rules say one does ("Scan verdicts" in `specs/`). A detection made by a run on extra content is extra content's detection: it never ends a scan and is never the one detection reported until required content has been scanned without a detection (ARCHITECTURE, "Extra content's contract").
- **New content** suspends the run while it is scanned as a child (above), under every limit a child counts against.
- **Not yet runnable.** When the trigger of a program the image marks not yet runnable matches, the scan core records a `not-scanned` record (`what: step`, `cause: not-built`) at that object, as ARCHITECTURE's "What is not scanned" does for any step not built. A file with nothing detected is then not wholly scanned, never nothing found (Constitution §15). The compiler's account names every program not yet runnable, so an update that brings one is visible as it compiles.

**Hook points are suspend points.** A format module that reaches a hook point does not run programs. It hands the scan core a hook point, the way it hands over a part, with the facts the hook may read: the hook's kind in Debar's words, its phase, and the facts' regions. The scan core runs, in order, every hook program of that kind whose trigger matched in the object's own pass, or which has no trigger. It then resumes the module with one outcome from a closed enum, matched without a catch-all arm:

- **Continue.**
- **Stop, clean:** the module stops its walk of the object, and what it has not handed over is not scanned. The scan core records that content as a `not-scanned` record at the object, with the cause `program-stop`, so a file with nothing detected is not wholly scanned in native mode, never nothing found; compatibility mode reports it as the reference does, which also stops there. The record is built with the other records in the byte store's step 6 (ROADMAP, "Where an object's bytes live"); until then slice 4, which builds the hook points, waits for it.
- **Detection that ends the scan:** a strong name when one detection is asked for, or a potentially unwanted one under heuristic precedence. The name goes into the evidence, the hook point runs no further program, and the module stops: the scan has ended.
- **Detection that does not end it:** a potentially unwanted name, or any name when every match is asked for. The name goes into the evidence, the hook point's later programs run, and the module carries on its walk as after **Continue**, or with the flags set, as the hook's other effects say.
- **Flags changed:** the module carries on with the flags the hook set, for example which of a PDF's objects are extracted.

At a hook point on extra content, a detection never ends the scan, so it is always a detection that does not end it ("Extra content's contract").

Only the scan core calls the runtime. Hooks see zero counts and offsets. That a hook's name stops the hook point and its module only when the scan stops on it is the reference's behaviour (study folder's note on signature programs, "A hook program"). Debar runs the after-unpacking hook of a Windows executable only where its unpackers did not end the walk first, so what that hook gives also depends on Debar's unpackers.

### Where Debar gives one answer

These are Debar's choices, each giving one answer on every platform and whatever was scanned before (Constitution §16). The evidence for each is in the study folder's differences:

- **The per-run bound is counted instructions, not elapsed time.** A run finishes or not by what it does, never by how busy the machine is. On the one machine measured, the default lets a run do at least what the reference did there in its default time; a faster machine could do more. The pinned programs' own run lengths are not yet known; slice 1b measures each one's worst case by fuzzing and records it.
- **A value read before it is written reads zero**, since frames start zeroed. Unlike the items below, pinned programs can observe this: by the study folder's survey, 7 read frame bytes before writing them on particular inputs, and 8 more could not be decided. Any other choice would depend on earlier runs, which is not one answer; zeroing is a decision for the owner.
- **A program's globals start fresh for every run**, so one file's verdict never depends on the files scanned before it. No pinned program stores into its globals, so none can tell (study folder's differences).
- **An operation whose result differs by platform**, such as a 32-bit signed division that overflows, gets one defined result: the wrapped value. No pinned program contains one.
- **The host's description** (architecture, system, versions) is one fixed description, of Linux on amd64. The one pinned program that reads it reads only the architecture, and only to stop on SPARC.

### Bounds, as settings

Each bound is a setting (Constitution §20), and gets a requirement in `specs/` in the slice that builds it.

| Setting | Bounds | Default |
| --- | --- | --- |
| `limits.program-instructions` | Instructions one run may execute, a host call counting as one | 3,200,000,000: the fastest rate the study folder measured for the reference on one machine, times the default per-run time of 10 s in the compatibility surface |
| `memory.program-state` | Fixed state that all the runs on required content of one scan hold together, nested runs included: globals, frames and fact regions | 1 MiB: every pinned program's fixed state (from the study folder's survey) held at every level of `limits.depth` at once, with room to spare |
| `limits.program-buffers` | The bytes all the buffers that runs on required content of one scan hold at once | set by slice 3 above the worst case fuzzing measures for every pinned program at every level of `limits.depth`, so that no pinned program reaches it; refuses `unbounded` |
| `matching.programs` | Whether programs run at all | on |
| `matching.unsigned-programs` | Whether programs from database files outside the format's signed containers run (a file of the unsigned container kind, or one loaded on its own, is unsigned) | off |

`memory.program-state` is one total for the scan, not one per run, so nesting cannot multiply it. It is part of a scan's peak memory (ARCHITECTURE, "Peak memory") and of what `memory.budget` admits, and its default is sized so that every 32 MiB memory requirement still holds; slice 2 measures it.

**Buffers a program allocates** are not fixed state. A program reads and writes a buffer at any offset, again and again, so a buffer cannot be a unit of the packed stack, which a production only appends to and a reader reads once finished. It is the store's kin of an intermediate (ARCHITECTURE, "Where an object's bytes live"): state that grows with the input, kept by the store apart from the packed stack, and bounded by a limit of its own.

- **Made whole, zeroed.** An allocation makes a buffer of its full length at once, every byte zero. Each may be as large as `limits.file-size`; a larger one, or one that would take a scan's buffers past `limits.program-buffers`, fails as an allocation the call cannot make, the program seeing what the format's call returns then, and the limit is named among the limits reached. Pinned programs allocate up to the object's length, which a scanned object never exceeds.
- **Written in place, in pages.** A buffer is held as 4 KiB pages, in memory while `memory.produced-bytes` has room, counted with what modules hold. Under `temp-file`, a page it has no room for is sealed into the scan's spill file; a later write to a spilled page reads it back, changes it, and seals it again under a fresh seal counter in a free slot, its old slot freed, so no seal counter is used twice. Reads and writes out of order are charged by the touch model, as random access is. Under `memory-only`, a buffer cannot be produced again, so a page it has no room for is `memory.produced-bytes` reached, which faults the run as a limit reached and leaves the file not wholly scanned.
- **Lives as long as its run.** A buffer is freed when the run that made it ends, however it ends: finished, faulted, or dropped because a child's detection ended the scan. A nested run ends before the run that waits for it resumes, so its buffers are always freed first.
- **Within the scan's worst case.** `limits.program-buffers` joins required content's worst case, as `limits.intermediate-size` does, so I1 still holds: while the caps hold that worst case, they never change a scan's result. A buffer's memory is within a scan's peak and what `memory.budget` admits.

Slice 3, which brings the allocation calls, builds these buffers in the store and sets the default of `limits.program-buffers`.

**Runs on extra content.** A program whose trigger matches on extra content, or a hook point an extra object reaches, runs under extra content's contract (ARCHITECTURE, "Extra content's contract"), with accounting of its own:

- its fixed state and its buffers are held in memory within `limits.extra-size`, never in `memory.program-state`, `limits.program-buffers` or the store's spill, since extra content never spills;
- its instructions count against its own run's `limits.program-instructions` and against `limits.added-scan-time`, never `limits.scan-time`;
- a run that would pass any of these is not a fault reported as a limit for the file: what it leaves out is an `extra-not-scanned` finding naming the budget, and it never changes what required content gives. No memory cap ever cuts it, so whether it runs never depends on where content lives or on any memory setting.

Content a program hands back counts against `limits.file-size`, `limits.scan-size`, `limits.files` and `limits.depth` like any other child, and is produced bytes, kept as ARCHITECTURE's "Where an object's bytes live" keeps any module's output. No new setting bounds it.

**Debar's own program bounds against the reference's** (ARCHITECTURE, "Compatibility mode"):

- **`limits.program-instructions`.** On the one machine the study folder measured, a run the reference finishes in its default time does not pass the allowance. On a faster machine the reference could run further, so this bound could bind first there. That is recorded as a difference (study folder's differences, "A signature program's run limit is wall-clock time"), and slice 1b measures how far below it the pinned programs stay.
- **`memory.program-state`** holds every pinned program's fixed state at every depth.
- **Buffers** are bounded by `limits.file-size` per allocation and by `limits.program-buffers` together, the latter set above every pinned program's fuzzed worst case at every depth, and by the byte store, which a compatibility scan never runs short of (a compatibility package cannot set `memory-only`). So no Debar bound refuses an allocation the pinned programs make. A later program that passes `limits.program-buffers` where the reference would allocate is a difference a signature could observe, reported as that limit reached and recorded in the study folder's differences when one is found.

The compatibility package maps the reference's per-run time option onto `limits.program-instructions` at the same measured rate, and its switches onto the two `matching.` settings.

### Entry points (PRODUCT.md, "Security model")

- **Signature databases.** "Signature programs confined" is upheld by construction: the host calls are the only way out of a run, and none reaches a file, the network, the clock, the environment or another object. It becomes a requirement in slice 2. A malformed program still fails the compile, naming it.
- **Scanned content.** Every run is bounded by the settings above and by the scan time limit. It is memory safe, checked by fuzzing and in safe Rust. A Debar bound that stops a run, and a program not yet runnable whose trigger matched, are reported, never clean in native mode.
- **The compiled image.** The program section is read in place and bounded like every section. A damaged one fails loud, and an instruction that names something absent faults the run; it never reads out of bounds.
- **Configuration.** The new settings follow the settings rules: lifting a bound is the operator's.

### Fuzzed (Constitution §8)

- **The part's parsing, checking and lowering** of program text: the existing `signature_programs` target, extended.
- **The program reader** over a damaged image section.
- **The runtime**, over programs generated to pass the lowering checks, with arbitrary object bytes and small bounds. It asserts that every run ends within its bounds, without a panic.

The pinned programs, each with inputs built from its trigger, seed the corpus. Fuzzing them also measures each pinned program's worst-case instructions and memory.

## The build, in slices

Ordered by the detections each makes possible, from the survey in the study folder's note on signature programs ("Groups by what a runtime must provide"). Equal gains go to the smaller effort first. Each slice is one issue, created when it is claimed, and checked end to end.

| # | Outcome | Programs | Names | Checked by |
| --- | --- | --- | --- | --- |
| 1a | The lowering and the image's program section: every program in the first group lowers, with its variants, layouts and policy as data | 65 | 73 | The compiler's account shows 65 lowered; the image is the same byte for byte across runs and architectures; the reader fuzz target runs |
| 1b | The runtime and the host calls that read the object | 65 | 73 | Each of the 65 runs on inputs built from its trigger; the runtime fuzz target runs; each program's worst-case instructions and memory are measured and recorded |
| 2 | Triggered programs run in the scan: trigger counts and offsets from matching, the scan core driving runs in evaluation order, the class rule, the settings and the instruction charge as requirements, not-runnable programs reported, "Signature programs confined" in `specs/` | the same 65 | 73 | The comparison shows no difference these programs make (today that is `Eicar-Signature`); the reference's throughput is re-measured with programs on; every budget passes, the 32 MiB memory requirements among them |
| 3 | Executable facts, and the allocation and search calls for triggered programs, with program buffers in the store written in place and `limits.program-buffers`'s default set from the pinned programs' fuzzed worst case | 3 | 3 | Account; requirement tests on built inputs, among them a buffer rewritten at an earlier offset after its page spilled, and the same result under `memory.produced-bytes` large and small |
| 4 | The two hook points of a Windows executable as suspend points, and new content handed back (`write`, extraction, the end-of-run scan, nested runs), with the stop after a detection that ends the scan; after the byte store's step 6, for the `program-stop` record | 7 | 3 of their own, plus names found in what they write | The harness on built executables; real malware coverage. Needs piece 6's executable module; the after-unpacking hook also depends on its unpackers |
| 5 | x86 disassembly as a host call, Debar's own decoder, giving what the format's call gives | 4 (2 of them hook programs, which need slice 4 too) | 5 | Account; requirement tests; a fuzz target for the decoder |
| 6 | Icon matching as a host call, once piece 6 matches icons | 1 | 1 | Account; harness |

**The PDF hook points are not built.** Both pinned PDF hook programs end without effect at the functionality level Debar implements, at every hook point measured, so running them changes no result. Leaving them out is a difference a signature could observe only through a PDF hook program that does something, which no pinned database holds. It is kept by a person's decision, recorded under Constitution §2 in the study folder's differences with that evidence.

What makes this a rule rather than a list of programs: the part marks a program **inert** when every path through it, with the format's fixed answers folded in as constants, ends without a name, new content, a flag change or a stop. An inert program needs no hook point and is never reported. A hook program that is not inert, and whose hook point Debar does not build, is not yet runnable, and is reported as above when an object reaches that point.

Slices 1a, 1b and 2 together are the outcome the roadmap waits on: 65 of 82 programs, and the only difference the comparison shows that a program makes. Slices 4 and 5 share the programs that need both a hook point and disassembly; whichever lands second makes them runnable. Piece 7 is done when the account shows every pinned program runnable but the two PDF hooks, and the comparison and the malware coverage show no difference a program makes.
