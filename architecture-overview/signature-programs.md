# Signature programs

How Debar runs signatures that are programs (piece 7). It is a proposal until the owner agrees it; once built, what it promises is written as requirements in `specs/`, and this file keeps only the design they rest on.

A signature program is a trigger, which is an ordinary logical signature, and code. The code runs when its trigger matches, or when a format module reaches a hook point, and may report a detection or hand back new content to scan. It is written in its signature format's own bytecode, against that format's own set of calls. The pinned databases hold 82 that load: 72 run when their trigger matches, 8 at the two hook points of a Windows executable, and 2 at the hook points of a PDF.

## What a program observes and produces

What follows is Debar's side. Everything about how the reference scanner does it is in the study folder's note on signature programs.

- **It reads** the object it runs on, through calls that read, seek and search its bytes; its trigger's count and first offset for each subsignature; the object's size; and, for an executable, its layout facts. Hook programs also see the facts of their hook point.
- **It produces** at most one detection name, chosen while it runs; or new content, scanned as a child of its object; or nothing. A run that fails reports nothing, and the scan goes on.
- **It can observe** its own memory: values, layout, which accesses fail and the pointer values themselves. These are what the signatures were tested against, so Debar reproduces them as the study folder records them (Constitution §2), except where the format leaves a result to the platform or to chance ("Where Debar gives one answer", below).
- **The calls the pinned programs use** are 28 of the format's 107. The study folder's survey groups each pinned program by the first set of calls and facts it needs, and the build is sliced along those groups (below).

## The options

| | Safety (§8, §18) | Same verdict everywhere (§16) | Speed (§12) | Code |
| --- | --- | --- | --- | --- |
| **An interpreter over a form lowered when the image is built** | Safe Rust; every access checked; no executable memory | Counted work, never a clock; one defined answer for every operation | Rarely run: a program costs nothing until its trigger matches; a dispatch per instruction | One module of a few thousand lines, no dependency |
| An interpreter over the format's own bytecode, read at scan time | Same | Same | The format's encoding decoded on every run; type tables walked while it runs | Similar, but the format's encoding reaches the scan path, against §11 and "the image is read in place" |
| Translate to WebAssembly when the image is built, run in an embedded engine | Depends on a large dependency with its own `unsafe`, reviewed and recorded (§18) | The engine's fuel metering is deterministic | Fast | A compiler of our own anyway, plus the engine. Its memory checks cover the whole linear memory, not each object, so a read past an object that must fail would succeed: checks would still have to be emitted, so the engine adds little |
| Native code, generated when the image is built or as a scanner starts | Executable memory and `unsafe`; a code-generation dependency the size of the rest of Debar | Possible with counted instructions | Fastest, but programs run too rarely for it to show | Breaks "the same image on amd64 and arm64" if built into the image; a JIT costs start time against the 50 ms readiness budget |
| Each pinned program rewritten by hand in Rust | Safe | Safe | Fast | Does not load the databases unchanged: every new program in an update would need a release |

**Recommended: the first.** It is the only option that is safe Rust with no new dependency, keeps the format's encoding out of the image and the scan path, and gives one defined answer on every platform. Speed is not where programs cost: they run only after a rare trigger, and the scan-speed ratchet catches any cost they add.

## The design

### Lowered when the image is built

The signature-format part already parses each program and checks it at load. It also lowers it into Debar's own program form, and only that form goes into the image:

- **Values in numbered slots of fixed width.** Memory is held as byte regions, and the part computes every type's size, alignment and member offsets. An element address is then a region, an offset and a scaled index, and no type table is read while a program runs.
- **Control flow as instruction indices.** Every branch target, slot, constant and callee is checked to exist, and every call's arguments to match its callee. The runtime never meets an instruction that names something absent.
- **Calls to the outside as host calls in Debar's own words.** These are a closed set the runtime defines: read the object, find bytes in it, report a detection, hand back new content, the executable's layout facts, and so on. The part maps each of the format's calls onto one, or onto a constant where the format's answer is fixed for the version Debar implements: the engine's level, and the environment a program can ask about.
- **Not yet runnable, never half-run.** A program that uses a call with no host call yet, or does something the format leaves undefined, is accounted by the compiler as not yet runnable. It is never run half-way.
- **Fixed-width instruction records read in place**, like the backtracking programs, so a scanner decodes nothing at start.
- **The rule for a reported name's class.** A program chooses its name while it runs, so the part writes the rule that gives a name its class into the image: strong, potentially unwanted or weak. The scan core applies it to names that did not exist when the image was built.

The image's current program section, which mirrors the format's own encoding, is replaced by this one. Nothing in the image or above the part names the format's opcodes, type numbering or calls (Constitution §11).

### Run by an interpreter in the format-modules layer

The runtime is a module of `debar-formats` (ARCHITECTURE: format modules "run a signature's program"); no new crate. It is given a program from the image, the object's bytes through `ObjectBytes`, the facts its trigger or hook point supplies, and the scan's work meter. It runs the program and returns what the run produced. It never calls another format module, and decides nothing about what is scanned next.

- **Memory.** Each run has its own regions: its globals, set from the image; a frame per call; its allocations; and read-only regions for the facts it is given. A pointer is a region and an offset, encoded as the program can observe it. Every load, store, copy and comparison is checked against its region before it touches a byte, and a failed check ends the run as a fault. Values are little-endian on every platform, and frames start zeroed.
- **Safe Rust only.** No `unsafe`, no executable memory, no native code generated. Slots and regions are reached with fallible accessors (the workspace denies indexing that can panic).
- **Work.** Every instruction counts against the run's instruction allowance and against the scan time limit, which counts work, never a clock (Constitution §16). The bytes a host call reads or searches also count against the scan time limit. Exhausting the allowance faults the run; exhausting the scan time limit ends the scan, as it does today.
- **Outcomes.** A run ends with a detection name, new content to scan, nothing, or a fault: a bound reached, an access outside a region, a division by zero, or an abort the program asked for. A fault reports nothing, and the scan goes on. A fault caused by one of Debar's own bounds is named among the limits reached, so native mode reports the file as not wholly scanned rather than clean.
- **The environment.** Every value a program can ask about its host is a constant written by the part, the same on every platform: the engine's level, the platform, the options. No program can give a different verdict on amd64 and arm64.

### Driven by the scan core

Matching already reports a program's trigger as a logical event in evaluation order. It will also hand over what the program may read of the trigger: each subsignature's count and first offset. The scan core runs the program at that point in the order, the way it handles a rescan there:

- **A detection** goes into the object's evidence exactly as a logical signature's would. In first-match mode, a strong one ends the scan.
- **New content** is scanned as a child of the object, one level deeper, under every limit a child counts against. A detection inside it is reported at the program's object where the format does that.
- **Hook programs** run where a format module publishes a hook point as a fact. The scan core runs every hook program of that kind whose trigger matched in the object's own pass, or which has no trigger. A format module never runs a program itself, so no format module calls another.

### Where Debar gives one answer

Where the format leaves a result to the machine, Debar gives one answer on every platform (Constitution §16). Each is recorded in the study folder's differences with the evidence that no pinned program reaches it:

- **The per-run bound is counted instructions, not elapsed time**, so a run finishes or not by what it does, never by how busy the machine is.
- **A value read before it is written reads zero**, since frames start zeroed.
- **An operation whose result differs by platform**, such as a 32-bit signed division that overflows, gets one defined result.
- **The host's description** (architecture, system, versions) is one fixed description.

### Bounds, as settings

Each bound is a setting (Constitution §20), and gets a requirement in `specs/` in the slice that builds it.

| Setting | Bounds | Proposed default |
| --- | --- | --- |
| `limits.program-instructions` | Instructions one run may execute, a host call counting as one | 2,500,000,000: what the reference's default per-run time allows at its measured rate, so the same runs finish |
| `limits.program-calls` | Calls active at once in one run | 10,000, the format's own depth |
| `memory.program` | Bytes one run may hold: globals, frames and allocations | 4 MiB, measured against the pinned programs in the first slice (largest frame 13,448 bytes) |
| `matching.programs` | Whether programs run at all | on |
| `matching.unsigned-programs` | Whether programs from files outside a signed container run | off |

Content a program hands back counts against `limits.file-size`, `limits.scan-size`, `limits.files` and `limits.depth` like any other child, and is produced bytes, kept as ARCHITECTURE's "Where an object's bytes live" keeps any module's output. No new setting bounds it.

A scan runs one program at a time, so `memory.program` is added once to a scan's peak memory (ARCHITECTURE, "Peak memory") and to what `memory.budget` admits. Slice 2 measures that every 32 MiB memory requirement still holds at the defaults.

The compatibility package maps the reference's per-run time option onto `limits.program-instructions` at the rate the study folder measured, and its switches onto the two `matching.` settings.

### Entry points (PRODUCT.md, "Security model")

- **Signature databases.** "Signature programs confined" is upheld by construction: the host calls are the only way out of a run, and none reaches a file, the network, the clock, the environment or another object. It becomes a requirement in the second slice. A malformed program still fails the compile, naming it.
- **Scanned content.** Every run is bounded by the settings above and by the scan time limit. It is memory safe, checked by fuzzing and in safe Rust. A Debar bound that stops a run is reported, never clean in native mode.
- **The compiled image.** The program section is read in place and bounded like every section. A damaged one fails loud, and an instruction that names something absent faults the run; it never reads out of bounds.
- **Configuration.** The new settings follow the settings rules: lifting a bound is the operator's.

### Fuzzed (Constitution §8)

- **The part's parsing, checking and lowering** of program text: the existing `signature_programs` target, extended.
- **The program reader** over a damaged image section.
- **The runtime**, over programs generated to pass the lowering checks, with arbitrary object bytes and small bounds. It asserts that every run ends within its bounds, without a panic.

The pinned programs, each with inputs built from its trigger, seed the corpus.

## The build, in slices

Ordered by the detections each makes possible, from the survey in the study folder's note on signature programs ("Groups by what a runtime must provide"). Equal gains go to the smaller effort first. Each slice is one issue, created when it is claimed, and checked end to end.

| # | Outcome | Programs | Names | Checked by |
| --- | --- | --- | --- | --- |
| 1 | The runtime, the lowering and the host calls that read the object: every program in the first group lowers and runs within its bounds | 65 | 73 | The compiler's account shows 65 runnable; each program runs on inputs built from its trigger; the three fuzz targets run |
| 2 | Triggered programs run in the scan: trigger counts and offsets from matching, the scan core driving runs in evaluation order, the class rule, the settings, "Signature programs confined" in `specs/` | the same 65 | 73 | The harness's one remaining difference (`Eicar-Signature`) is gone; the reference's throughput is re-measured with programs on, and every budget passes |
| 3 | Executable facts and the allocation and search calls for triggered programs | 3 | 3 | Account; requirement tests on built inputs |
| 4 | The two hook points of a Windows executable and new content handed back (`write`, extraction, the end-of-run scan, switching input) | 7 | 3 of their own, plus names found in what they write | The harness on built executables; real malware coverage |
| 5 | x86 disassembly as a host call, Debar's own decoder, giving what the format's call gives | 4 (2 of them hook programs, which need slice 4 too) | 5 | Account; requirement tests; fuzz target for the decoder |
| 6 | Icon matching as a host call, once piece 6 matches icons | 1 | 1 | Account; harness |
| 7 | The PDF hook points, with the PDF and object flags a hook can read and change | 2 | 0 | Account shows every pinned program runnable; the PDF ratchet holds |

Slice 1 and slice 2 together are the outcome the roadmap waits on: 65 of 82 programs, and the only difference the comparison still shows. Slices 4 and 5 share the programs that need both a hook point and disassembly; whichever lands second makes them runnable. Piece 7 is done when the account shows every pinned program runnable and the comparison and the malware coverage show no difference a program makes.
