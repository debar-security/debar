# Architecture

Debar is built in layers. A layer uses only the layers below it, through their public interface (Constitution §10). This lets one layer be changed and checked without reading the others.

## The layers

From the top down:

| Layer | Its one job | It never |
| --- | --- | --- |
| **Interfaces** | Take a request from a person or a program and return a result. Native: the commands, the daemon, scanning over HTTP and the library they are built on | Decides anything about a scan |
| **Scan core** | Scan one object under given settings: find its type, ask format modules for its parts and facts, apply the limits, descend into parts, and gather detections into a verdict | Reads a format or matches a byte itself |
| **Format modules** | Turn one object of one kind into its parts and its facts: unpack an archive, parse a document, normalise text, run a signature's program | Calls another format module, or decides what is scanned next |
| **Matching engine** | Given an object's bytes and facts, report which signatures in the image match | Knows where the bytes came from |
| **Image** | The compiled form of all loaded databases, read in place from a memory map | Parses a database at scan time |
| **Platform** | The gates to everything outside the process: scanned content, the filesystem, memory maps, the network, the clock and randomness (Constitution §9) | Holds any scanning logic |

## Beside the layers

Two tools produce the image. They use the image layer and the platform layer, and nothing above.

- **Signature compiler.** Reads database files and writes an image. Each signature format is a part of it (Constitution §11): the part reads its own files and emits the engine's own compiled form.
- **Updater.** Fetches and verifies a format's published databases, runs the compiler, and publishes the new image for running scanners to switch to.

## Outside the engine

**Mechanism in the engine; policy and ecosystem habits outside.** The engine is self-sufficient and gives mechanisms: scanning, limits, and each file's result as it completes. What the ecosystem taught people to expect around a scanner stays outside it, as a package, a companion process or deployment setup that can be pulled out without touching the engine: acting on a detection (alerting, quarantining, moving, notifying), authentication and TLS, operating-system sandboxing, and protocols such as ICAP and milter. The engine has no code that starts a program or opens a network socket while scanning (Constitution §9), so nothing it would need to be confined from is in it.

**Compatibility packages.** Each scanner whose interface Debar accepts has a package of its own, in its own repository and release: one for the first format's scanner, then YARA's. A package links the native library and translates that scanner's commands, daemon protocol and configuration onto native mode in the same process, and holds no scanning logic (Constitution §11). Whatever it cannot translate is a gap in native mode, closed there. A signature format is not a package: it is a part of the compiler, since the engine compiles and matches its signatures itself.

## The two paths

- **Update path.** Updater → signature compiler → a new image on disk. This is the only place a database is parsed.
- **Scan path.** Interface (native, or a compatibility package over it) → scan core → format modules and matching engine → image. A scanner starts by mapping the current image, and switches to a newer one between scans without stopping.

## Where an object's bytes live

One design decides where every object's bytes are kept during a scan, what the scan time limit charges for them, how content not handed to matching is reported, and how bytes written to disk are protected. It spans the platform layer (the spill), the scan core (the byte store) and the format-module interface. The principles are in [PRODUCT.md](../PRODUCT.md), "Where a scan's bytes live"; the build order is in [ROADMAP.md](./ROADMAP.md). Each setting's default is given once, in "Settings and memory" below, and joins the settings table (`crates/interfaces/src/settings_table.rs`) in the build step that adds it.

Two words are used throughout:

- **Required content** is what the loaded signatures expect to see: members, decoded streams, page text, macro text, and every other object and view Debar must hand to matching so that no detection is lost (Constitution §1, §2).
- **Extra content** is what Debar hands matching beyond that (Constitution §2, "Debar may hand matching more"). Everything inside extra content is extra content too. It counts only against its own budgets, `limits.extra-size`, `limits.extra-files` and `limits.added-scan-time`: its reads, outputs and work never count against `limits.scan-time`, `limits.reads-per-scanned-byte`, `limits.module-outputs`, the limits ledger or anything else that fails or cuts required content.

**Which is which is data.** Each signature-format part compiles into the image, for each kind of object and each kind of module output, whether its format hands it to matching and how its limits ledger counts it. The scan core reads that data and knows no format (Constitution §11): an output is required content when any loaded format hands it to matching, and extra content otherwise. The limits ledger counts required content only, as that data says, so `limits.scan-size`, `limits.files` and the like count what the format counts.

A scan's outcome is told in the scan report's words: its **verdict** (trusted, detected, nothing found or not wholly scanned) and how it **ends** (complete; limit-reached, naming each limit reached; or incomplete, naming its failure). "What is not scanned" below gives the rules.

**Against the security model** ([PRODUCT.md](../PRODUCT.md), "Security model"), this design touches scanned content (each scan's memory and disk bounded by settings, below), configuration and settings (the settings it adds, none silently off), the daemon and its clients (503 answers with an admission ticket), compatibility packages (their caps checked, shortages answered as errors), temporary space (private, sealed, bounded) and threads and concurrent scans (the pool's waits change timing only). It opens no other entry point.

### Sources and residences

Every object has a source:

- a scanned file, read again by position;
- a stream, which arrives once;
- a window: one range of its parent, or a chain of ranges of its parent (such as an OLE2 stream following its sector chain), never kept;
- produced bytes: decoded, extracted or normalised by a format module.

The scan core alone gives each object a residence. Format modules never see the caps: a module hands the scan core a producer for each part and view, in its format's order, and the scan core decides whether and when each is produced and scanned. That order is format behaviour, stated in `specs/` (a web page's views in `specs/web-pages.lazyspec.md`). Every module walk ends with an outcome value.

| Residence | Where | When |
| --- | --- | --- |
| **in place** | the scanned file | the scanned file, and a window of it |
| **held** | memory | kept bytes, chunk by chunk, while `memory.produced-bytes` has room; extra content only in the room required content leaves free |
| **spilled** | the scan's encrypted spill file | under `spill.mode = temp-file`, required chunks `memory.produced-bytes` cannot hold, and a stream's own bytes beyond `stream.memory`; never extra content |
| **regenerated** | produced again from its start | under `spill.mode = memory-only`, produced objects `memory.produced-bytes` cannot hold; in both modes, extra content the room left free cannot hold |
| **stream window** | memory | a stream's last `stream.memory` bytes |
| **gone** | nowhere | a stream's earlier bytes under `memory-only` |

- **A module keeps nothing between pulls except through the store.** What it keeps to find or produce later parts is kept there as units: **auxiliary content**, decoded content such as a PDF's decoded object streams, and **walk state**, what it knows about the object it walks, such as a PDF's object table or an OLE2 allocation table. Both live until the module's walk of that object ends, and together, for all of a scan's walks, they are bounded by `limits.walk-size`, whose default follows `limits.scan-size` so that it never binds before the limits the format sets; a walk that would pass it names that limit, never a matter of room. A module reads them back through the store, as random access (below).
- **Every production runs to its end before what it produced is used.** Under `temp-file` a part, a view and a piece of auxiliary content are each produced to their end, unless the scan stops, and their producer is dropped before they are read; a module resolves what a production needs before the production starts; and a part found while a view is produced is a producer of its own, produced after the view. So a worker has one producer, a decoder or a view's normaliser, live at most. Every later read reads the store.
- **Regenerated content is produced again for each pass,** by one live producer kept across the pass's reads, so a chain of producers, one per level, is live at once, held within the memory that content may use: `memory.produced-bytes` for required content under `memory-only`, and the room required content leaves free for extra content. A read behind its producer's position starts the producer again from the object's start.
- **A decoder's history is the object it produces.** A short history (deflate, deflate64) sits in the decoder's fixed state; a longer one, such as an LZMA dictionary, is read back from the object in the store, as random access. A regenerated object's history is held within the memory its producer may use.
- **An intermediate** is decoder state that is not output and grows with the input, such as a PPMd model. It is kept by the store, at most one per worker, and bounded by `limits.intermediate-size`, which arrives with the first decoder that has such state. A declared state above it is that limit reached, never a matter of room.
- **Only the store reads again.** Holding, spilling, reading back, decoding again and read-ahead go through the store's own reads, which the read allowance (`limits.reads-per-scanned-byte`) does not count. Each logical read of required content counts once: a pass, or a module's read of a range.
- **Under `memory-only`, content produced from a stream is read once, front to back.** A second read finds the bytes gone: `stream.memory` reached.

### The work charge

`limits.scan-time` is charged at the rates of "Every Stage That Works On Scanned Content Counts Against The Scan Time Limit" (`specs/scan-limits.lazyspec.md`), for reading, decoding, digesting and matching required content, and `limits.added-scan-time` at the same rates for extra content. One rule decides what is charged:

- **The charge follows the scan's plan, not the store.** Each object's, view's and piece of auxiliary content's first production is charged, and each pass's reads, digests and matching, as if everything produced were kept. Work repeated only because of where bytes live is not charged: holding, spilling, reading back, verifying and sealing again, and normalising a page again to produce its next view. Each repeat is bounded: a page is normalised again at most once per view, and sealing never costs more than once per byte produced (below). Under `temp-file` the charge for required content therefore never depends on residence or on any memory setting, and is never more than the plan's own work, so a tight limit never cuts sooner than the reference scanner's calibrated time would.
- **Regeneration is charged.** Under `memory-only` it is required content's plan, and every production is charged to `limits.scan-time`; that mode's result depends on `memory.produced-bytes` by design (I2). Extra content's regeneration is charged to `limits.added-scan-time`, in both modes.
- **Random access is charged by a touch model.** A read of a kept unit out of a pass's order (a decoder's history, a chain window, an intermediate, auxiliary content, walk state) is charged per page missed in a fixed model: least recently used, of 4 KiB pages, one for each budget, required content's and extra content's, each reset when the scan starts and touched in object order, so extra content's reads never change what required content is charged. Its size is a constant of the charge, like the rates, set when the byte store is built; no setting changes it. A miss weighs no more than the reference scanner's measured cost of one random read into memory it holds, set with the rates, so random access never makes the limit cut sooner than the reference's calibrated time would. A chain of ranges of lengths Lᵢ misses at most `Σ(⌈Lᵢ / 4 KiB⌉ + 1)` pages; a single range is read straight through, charged as passes are.
- **The real work behind a charged miss is one page's read and opening at most.** The store's cache of open plain pages, `memory.read-ahead`, holds at least the model's pages (start refuses less) and is least recently used in the same order, so every page the store opens for random access is a page the model charged (the inclusion property of least-recently-used caches), whether its chunk is held or spilled. On a spilled chunk that is one 4 KiB read and one authenticated opening, some microseconds, against a miss's weight of a fraction of one: tens of times the charge. The factor is measured on both architectures and stated beside the rates; the cost check includes the adversarial cases, an OLE2 sector chain hopping across a spilled parent and, from the first decoder with a long history, an LZMA stream of far matches over a spilled dictionary, and a factor above 100 comes back to the owner. A scan runs on one worker; threads within one scan (native step 9) keep this bound in their own design.

### Kept bytes

**Units are packed.** The store keeps each scan's units in two stacks, one for required content (its parts, views, auxiliary content, walk state and intermediates) and one for extra content, each packed end to end across 128 KiB chunks in object order, so a unit costs its bytes, not a chunk. Only the unit being produced grows, at the top of its stack, and walk state that grows during its walk takes a new segment at the top. A scan frees units in the reverse of the order it made them: a part when it has been scanned, a view when its passes end, auxiliary content and walk state when their walk ends. So freed space is reclaimed from the top and a stack holds no holes. A stack's **extent**, its bytes from bottom to top, is what the bounds below count; it depends only on the bytes and the settings, never on residence, timing or other scans.

**Required content's worst case.** Parts are pulled one at a time, each scanned before the next, and a part found while a view is produced is produced after it, so at most one part or view per level is alive at once besides the object it comes from, and one intermediate per worker. For a scan's effective limits, per request, with `D = limits.depth + 1`, the required stack's extent is never more than

`W = limits.scan-size + V + limits.walk-size + limits.intermediate-size + D × T` bytes, where:

- `V = (⌊limits.depth ÷ 2⌋ + 1) × limits.file-size` bounds the live outputs the limits ledger does not count against `limits.scan-size`, views among them: each kept up to `limits.file-size` and no further, one per pass, and one below another at least two levels down;
- `T` is the largest step any module built writes past a limit before checking it, once per level.

Any unbounded limit among its terms makes `W` unbounded. In chunks it takes `W_c = ⌈W ÷ 128 KiB⌉`.

**The kept bound** is `K = W + X`, where `X` is `limits.extra-size`. It is computed for each scan from its effective limits and is no setting of its own, since each of its terms is one. Every kept byte is admitted against it before it is written; a byte past it is a defect in Debar, and the scan fails with `store-bound-exceeded` (Constitution §15).

**Extra content lives in the room required content leaves free.** Extra content is admitted in object order while its stack's extent stays within `limits.extra-size`, its objects within `limits.extra-files` and its work within `limits.added-scan-time`. Its units are held while its stack fits in `memory.produced-bytes` less the required stack's extent, and are regenerated when read again otherwise; when required content grows into that room, the extra chunks there are dropped, the latest first. It never spills, never waits and never makes a scan fail, and since its room depends only on the required stack's extent, it gets the same room on every run. Extra content past one of its budgets, or whose regeneration does not fit its room, is not matched and gets an `extra-not-scanned` finding naming why.

**Required content is refused only by caps set below its worst case.** When `S_w + S_o` is more than `P` (below), required content that would take the required stack past `memory.produced-bytes` and `P − S_o` steps together is not kept: `spill.space` is reached there, at once, without waiting, and at the same point on every run, since the extent is counted in object order whatever is held, spilled or done by other scans.

### The spill

A scan's spill file is created at its first spilled chunk, in the private spill directory, and grows in **steps**. A chunk's slot holds its 128 KiB of ciphertext followed by its 32 page tags, 131,584 bytes; a step is 128 slots, 16,842,752 bytes, holding 16 MiB of content; and `P = ⌊spill.space ÷ 16,842,752⌋`. Slots freed inside a scan are reused within its own steps, and its steps return to the pool when it ends. A scan that never spills uses no space. Two things spill:

- **Required content** takes at most `S_w = ⌈max(0, W_c − ⌊memory.produced-bytes ÷ 128 KiB⌋) ÷ 128⌉` steps, from the pool as it needs them, under the spill wait.
- **A stream's own bytes** beyond `stream.memory` take at most `S_o = ⌈O ÷ 128⌉` steps, `O` being those bytes in chunks, from the stream's announced length or from `limits.file-size` when it is not announced, and 0 for a file; they never count against `memory.produced-bytes`. An announced stream's steps are reserved in the pool's accounting when it is admitted and claimed on disk as its bytes arrive, so its reception never waits; one whose `S_o` is more than `P` is refused at admission like a file over `limits.file-size`: the daemon answers 413 naming `spill.space`, and `debar scan` and the library report `spill.space` reached and the file not wholly scanned. An unannounced stream takes its steps from the pool as its bytes arrive, under the spill wait, and its bytes past `P` steps reach `spill.space`.

Start and `debar settings` warn when `P` is less than `S_o + S_w`, and when the directory's free space is below `spill.space`. **Space is claimed on disk when a step is first written:** by preallocation where the filesystem offers it, and where it does not, by the step's own writes. An out-of-space answer, at the claim or on a write a copy-on-write filesystem can still refuse, is a shortage of disk (the spill wait, then `spill-disk-full`); any other write error is the fault `spill-write-failed`.

Two waits bound a scan's need for room. Both serve scans in one **strict order**: by first admission time, then by a sequence number the process gives each admission, so no two scans tie. A scan's **first admission time** is when the process first received it, whether it was then started, queued or answered 503 because the queue was full.

| Wait | When | Bound | When it runs out |
| --- | --- | --- | --- |
| **The admission queue** | before a scan starts: every scan permit is taken (`threads.scans`), its peak memory does not fit what is left of `memory.budget`, or an announced stream's steps do not fit what is left of the pool | `daemon.queue` places and the queue's time | 503 with `Retry-After` and an admission ticket. `debar scan` waits with no time bound, being its only caller; every scan fits alone, since start refuses a `memory.budget` below one scan's peak and admission refuses a stream whose `S_o` is more than `P` |
| **The spill wait** | during a scan whose required content or unannounced stream needs another step while the pool or the disk is short | `spill.wait`, a total per scan across all its waits | `spill-short`, or `spill-disk-full` when the disk is what is short |

The spill wait's rule is wound-wait:

1. **One order.** Steps and stream reservations are granted in the strict order; while an earlier scan waits, no later request is granted.
2. **The earliest scan never fails for the pool.** When it has waited `spill.wait` for the pool and later scans hold steps or reservations, they fail with `spill-short`, latest first, until its step fits. A scan alone always fits, so the earliest always proceeds.
3. **A later scan's wait** ends at its own `spill.wait`, with `spill-short`.
4. **A shortage of disk is outside Debar.** It never fails another scan: the waiter waits up to `spill.wait`, then gets `spill-disk-full`.
5. **Freed space** returns to the pool and is granted again in the strict order.

Waiting scans never deadlock, and waiting changes timing only, never a result.

**A retried scan keeps its place.** `debar scan`, the library's scan of paths and `debar measure-scan` re-queue a scan ended by `spill-short` with its first admission time and sequence number, whatever it detected, so a file's result is always its whole scan's; this ends, since the earliest scan never fails for the pool and a retried scan only grows earlier. The daemon's 503 carries an **admission ticket**: the admission time and sequence number, an expiry twice the `Retry-After` it is sent with, and a message authentication code under a key the process draws from the randomness gate at start. A retry presenting a valid ticket keeps its place; a ticket is taken once, the daemon keeps at most `daemon.queue` unused tickets and drops the oldest past that, and an expired, forged, reused or dropped ticket, or one from another process, is admitted as new.

By interface:

- **Files.** `spill-short` is re-queued as above. `spill-disk-full` is answered at once by the failure rule ("What is not scanned"), since re-queueing it could loop on a disk that stays full.
- **Streams cannot start over.** Standard input, the library's streamed scan and the daemon answer a shortage by the failure rule; with nothing detected it is a retryable error with no verdict, the daemon's a 503 with `Retry-After` and its ticket.
- **An unannounced stream** claims its own bytes under the spill wait. While it waits Debar stops reading the socket, and only then does the daemon pause the sender's stall, rate and idle clocks, because the stall is Debar's.

Longer `spill.wait` means fewer `spill-short` errors under bursts and slower answers; shorter means faster failures that the caller retries.

### The invariants

| # | Invariant | Checked by |
| --- | --- | --- |
| **I1** | **Under `temp-file`, the caps never change what required content gives while they hold its worst case,** `S_w + S_o ≤ P`: for the same bytes and settings, every memory cap and disk cap gives the same required objects and views handed to matching, with the same bytes; the same records and findings for them; the same work charged to `limits.scan-time` and read allowance used; and the same cut by a tight scan time limit. `spill.space` never changes extra content, which never spills, and `memory.produced-bytes` changes it only through its room, as "Kept bytes" says. Caps below the worst case refuse required content only as "Kept bytes" says. Both are the same on every run | the oracle, runs A, B, B′ and B″ |
| **I2** | **Under `memory-only`, a result depends only on the bytes and the settings.** Its three possible losses are limits reached, each leaving a file with nothing detected not wholly scanned: the scan time limit, since producing again is charged; `memory.produced-bytes`, when a chain's producers or histories, or an intermediate, do not fit; and `stream.memory`. `memory-only` with `limits.scan-time` unbounded is refused: at start when it is set for the process, and with an error naming the settings, never a verdict, when a request sets it | runs C, C′ and E |
| **I3** | **Load never changes a verdict** (Constitution §16). Load may make a scan wait, in the admission queue or the spill wait, or end it with a **load failure**: the shortages `spill-short` and `spill-disk-full`, or the watchdog's `scan-wall-time`, which is off by default. A scan a load failure ends reports what it detected, and with nothing detected carries no verdict and is a retryable error, which the interface retries or answers as retryable; the retry gives the scan's whole result. Extra content never spills, never waits and never makes a scan fail | the spill and admission tests; "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once" under a small `spill.space` |
| **I4** | **Productions per pass.** Under `temp-file` each required object is produced once. Regenerated content, under `memory-only` or extra content beyond its room, costs one production for a pass that reads it front to back and one more for each read behind its producer's position; the oracle counts both | the oracle counts productions per pass |
| **I5** | **Everything Debar knows it did not hand to matching is a record with its cause,** of one closed type matched with no catch-all arm. Parts a module never yields are caught by the comparison harness's object comparison. A packed executable is no exception: the packers the reference scanner unpacks are recognised by the check that decides each, and each gives a `not-built` record naming its packer until its unpacker is built (#103) | the records requirement; one sample per recognised packer; the harness |
| **I6** | **A compatibility alert is decided by the trigger rules the signature-format part compiled into the image,** evaluated by the scan core over the scan's records and facts; nothing at scan time calls a part | the part's tests per trigger rule; the scan core's tests per kind of rule; the harness |
| **I7** | **A scan's required stack never passes `W`, nor both stacks `K`** | a property test over generated files nested as deep as `limits.depth` allows, with a view at every other level, auxiliary content and walk state up to `limits.walk-size` (a PDF of thousands of tiny object streams among them), every limit's overshoot taken and extra content filling `limits.extra-size`, at the default limits and lowered ones |
| **I8** | **Only a chunk's last sealed ciphertext opens** | the ciphertext-replay test: a chunk sealed again (reopened and grown past, or its slot reused) with an older ciphertext of it, or another slot's, written back fails to open, and the scan gives `spill-unreadable` |

A file that changes in place while keeping its length is not detected, and is outside I1 and I2; a change of length is the error `changed-while-scanned`.

### What is not scanned, and how it is reported

Everything Debar knows it did not hand to matching is a **record** with its cause, folded to one per parent object and cause, with a count and the first and last index; `extra-not-scanned` findings fold the same way. A scan ends limit-reached when a limit is reached, naming it, incomplete when it fails, naming the failure, and complete otherwise. Its verdict is **trusted** when the databases trust the file, with no detection reported; otherwise **detected** when anything was detected; otherwise **nothing found** only when the whole file was scanned (no limit reached, no failure and no record) or the file is too small to scan; and otherwise **not wholly scanned**, save that a load failure with nothing detected has no verdict (below).

| Cause | Meaning | How the scan ends |
| --- | --- | --- |
| **a limit** (the setting) | a limit stopped or cut content there: the scan time limit, `limits.depth`, `limits.file-size`, `limits.walk-size` and the like; under `memory-only`, `memory.produced-bytes` and `stream.memory`; `spill.space`, when the caps are below required content's worst case; and for extra content, `limits.extra-size`, `limits.extra-files`, `limits.added-scan-time`, or `memory.produced-bytes` where its regeneration does not fit its room | limit-reached |
| **a bound that fails the scan** (the setting) | required content passed `limits.reads-per-scanned-byte` or `limits.module-outputs` | incomplete, naming the setting |
| **not built** | required content Debar does not produce yet, a Constitution §1 floor gap tracked per part | as the rest of the scan |
| **unsupported** | inside a supported structure, content stored by a method no supported format defines a way to open, such as a member compressed by an unknown method | as the rest of the scan |
| **encrypted** | content that needs a key; whatever the signatures expect to see without one is still matched | as the rest of the scan |
| **damage** | a data error that ends a walk or a decode before its object's end, leaving the rest; it also gives a `broken-structure` finding | as the rest of the scan |

- **Not records.** An object of no recognised kind: its own bytes are all it holds, and they are matched whole. Content whose decoding gives only pixels or sound samples: its encoded bytes are the object. Damage a module reads past, losing nothing: only the `broken-structure` finding. A raw-only scan: a scope the user chose, in which every object is matched whole as its own bytes.
- **Extra content left out** is reported as an `extra-not-scanned` finding with its cause; being content left unscanned, it leaves a file with nothing detected not wholly scanned, and it never changes what required content gives.
- **Encrypted, per format.** A ZIP entry is matched header and ciphertext together; a password from a password database, and a PDF with an empty user password, are *not built*.
- **Not built.** A missing kind of object (RAR, 7z, CAB) is always reported, and so is a packer the reference scanner unpacks (I5, #103). A missing view, step or fact is reported only when the image holds a signature that could observe it (Constitution §2).
- **Failures, one rule in both modes.** A scan that fails ends incomplete, naming its failure, and reports every detection it made before failing; detected wins. With nothing detected, a **load failure** (I3) carries no verdict and is a retryable error, re-queued where the interface can and otherwise answered as retryable: by the daemon with 503 and `Retry-After`, and by a compatibility package with its interface's error reply, never a limit and never nothing found. Every other failure is a **fault**, reported at once and never re-queued, and with nothing detected its verdict is not wholly scanned, never nothing found: `unopenable`, `unreadable`, `changed-while-scanned`, the bounds that fail a scan, `spill-write-failed` (any spill write error but a shortage), `spill-unreadable` (any spill read error, and a page that fails to open), and `store-bound-exceeded`, a defect in Debar, which the daemon answers with 500.
- **In the result stream,** each file gives one result: its verdict, its detections and how it ended, with its failure's `type` when it ended incomplete. A result that ended incomplete is the file's **error record**, naming the file; a load failure with nothing detected is an error record with no verdict, marked retryable. A file that cannot be opened gives an error record of type `unopenable`, with no detection and the verdict not wholly scanned. A trusted file gives the verdict trusted and no detection. A `not-scanned` finding has `parent`, `what` (`parts`, `object`, `rest`, `view`, `step`, `fact`), `count`, `first`, `last` and `cause` (`setting`, `not-built`, `unsupported`, `encrypted`, `damage`); `broken-structure` and `extra-not-scanned` are findings.

### Compatibility mode, and the two work budgets

- **A compatibility package cannot set `memory-only`,** and refuses caps that do not hold required content's worst case: start refuses `P` below `S_w + S_o` for the limits it maps, and so does each request whose limits it maps, with an error, never a verdict. So I1 holds for every compatibility scan, no limit of Debar's own room is ever reported to a compatibility client for required content, and a shortage reaches it only by the failure rule.
- **Two work budgets, in both modes.** `limits.scan-time` is charged for producing and matching required content, and is calibrated to at least the reference scanner's time. `limits.added-scan-time` is charged for extra content, in object order; when it is spent only extra content ends, with `extra-not-scanned`.
- **Alerts.** The signature-format part compiles its format's trigger rules for the limits-exceeded, encrypted-content and broken-content alerts into the image, as data: which records and facts raise each alert, such as counts, declared sizes and the site and kind of each check, and at what threshold. The scan core evaluates them over the scan's records and facts, format-blind, with running totals per kind of rule in a closed match with no catch-all arm, each alert behind its option, so a threshold the format alerts on is seen even where Debar scans past it. Nothing at scan time calls a part (Constitution §10, §11). The format's rules are in its study notes.
- **From cause to compatibility result:** a limit the format defines gives the format's result with its alert; Debar's own bounds (below) never bind before required content is matched; not built is a known floor gap; unsupported or encrypted content gives the format's result, with an alert only by its rules; damage gives the format's result, or the reference scanner's own error where it returns one; and a scan not wholly scanned gives what the format's report gives it.

| Debar's own bound | Why it never binds first |
| --- | --- |
| `limits.depth` | at most 99, below the format's own recursion cap (study, "Scan limits") |
| `limits.module-outputs` | a harness case at the default |
| `limits.reads-per-scanned-byte` | only required content's logical reads count; a harness case |
| `limits.walk-size` | its default follows `limits.scan-size`, and a package applies that rule to the limits it maps; a harness case at the default and at a raised `limits.scan-size`, set from the study's notes on what the reference keeps while it walks an object |
| `limits.intermediate-size` | its default rule (below) |
| the kept bound | required content never passes `W` |
| `spill.space` and `memory.produced-bytes` | a package refuses caps below required content's worst case, so they act only by waiting, a load failure or a 503 at admission; a package sets `spill.space` from its mapped limits, or `unbounded` when a limit is |
| `memory.budget` | it acts only by a 503 at admission, and start refuses one below a scan's peak |
| `daemon.scan-wall-time` | off by default; a load failure, never a limit |

### The oracle

The produced-bytes oracle, under "What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held", compares runs of the same bytes and settings, one scan at a time. It covers records, findings, the verdict and ending, work charged, read allowance used, the cut of a tight scan time limit and productions per pass (I4).

| Run | Settings | Must give |
| --- | --- | --- |
| A | `memory.produced-bytes` unbounded | — |
| B | `memory.produced-bytes` 0, `temp-file`, `spill.space` ample | A's required content exactly; extra content as A, regenerated, or `extra-not-scanned` naming `memory.produced-bytes` where its regeneration does not fit |
| B′ | as B, with `spill.space` below required content's worst case | A, less the required content the caps cannot hold, each refused at the same point on every run with `spill.space` reached |
| B″ | as B, with `limits.added-scan-time` below what A's extra content costs | A's required content exactly; extra content cut at the same point on every run with `limits.added-scan-time` reached |
| C | `memory-only`, a cap that holds the largest producer chain | exactly A, or the scan time limit reached |
| C′ | `memory-only`, `memory.produced-bytes` 0 | as C, or `memory.produced-bytes` reached where producers, histories or an intermediate do not fit |
| D, E | as a stream, the smallest `stream.memory`, `temp-file` or `memory-only` | exactly A; or, under `memory-only`, a subset with each gap `stream.memory` reached |

Fuzz inputs are bounded in length, limits and run time.

### Settings and memory

The settings this design adds, each joining the settings table in the build step that adds it ([ROADMAP.md](./ROADMAP.md), "Where an object's bytes live: build order"), with the one statement of its default:

| Setting | What it bounds or decides | Default |
| --- | --- | --- |
| `spill.mode` | whether a scan may write required content to disk (`temp-file`) or produces it again instead (`memory-only`) | `temp-file` |
| `spill.directory` | where the private spill directory is made | `/var/tmp`, which the filesystem standard keeps on disk, since `/tmp` is often memory |
| `spill.space` | the spill all of one process's scans hold at once | one scan's worst case, `S_o + S_w` steps from the process's effective limits with `O` at `limits.file-size − stream.memory`, which scans run at once share through the spill wait; unbounded when a limit in `W` is |
| `spill.wait` | how long one scan waits for spill space in all | 30 s, kept under callers' timeouts |
| `stream.memory` | the window of a stream's own bytes held in memory | 16 MiB, the window the input gate holds today |
| `limits.walk-size` | the auxiliary content and walk state one scan's module walks keep at once | `(1 + R) × limits.scan-size`, with `R` the most walk state any module built keeps per byte it walks, so it binds only after the format's own limits; unbounded when `limits.scan-size` is |
| `limits.extra-size` | the extra content one scan keeps at once | 64 MiB |
| `limits.extra-files` | the extra objects one scan scans | the default of `limits.files` |
| `limits.added-scan-time` | the work on extra content | the default of `limits.scan-time` |
| `limits.intermediate-size` | one decoder's state that is not output | the largest such state the format allows |
| `memory.read-ahead` | the plain pages the store keeps open for a worker | the touch model's size, the least start accepts |
| `memory.page-pool`, `memory.whole-object-search` | per worker, whole-object matching's page pool and the object it holds whole | 4 MiB each, the sizes fixed today |
| `memory.budget` | the peak memory of all the scans one process runs at once | none |
| `threads.scans` | the scans one process runs at once | the cores the process may use |
| `daemon.scan-wall-time` | the watchdog on one scan's wall-clock time | off |

Extra content's three budgets are always bounded: `unbounded` is refused for each, so extra content stays bounded whatever the other limits are. `daemon.queue` and `threads.per-scan` come with the designs of native steps 4 and 9, which give their defaults.

Not settings: the kept bound, computed from the limits; the module constants `T` and `R`; the touch model's size and a miss's weight, constants of the charge like its rates; and a producer's fixed state, which the modules built decide and which bounds nothing.

**Peak memory.** A running scan holds at most its fixed state; `memory.produced-bytes`, which holds required and extra units, auxiliary content and walk state among them, and the producers and histories of regenerated content; its chunk table, 16 bytes per kept or stream chunk; a stream's `stream.memory`; and, for its one worker, `memory.page-pool + memory.whole-object-search + memory.read-ahead`, the two top chunks of the required stack (below) and the worker's fixed state, which holds the one live producer under `temp-file`. The byte store is built to keep every 32 MiB memory requirement (in `specs/start-and-memory.lazyspec.md`, `specs/container-parts.lazyspec.md` and `specs/scan-limits.lazyspec.md`) at the defaults, and measured against them.

**When the spill directory is in memory,** the spill is memory, and `spill.space` is memory the operator sizes beside the peak. Debar never derives it from the machine, which would make a result depend on the container it runs in: start and `debar settings` warn that the spill directory is memory, and start is never refused for it.

**Setting the spill up.** Nothing of the spill is made at start except by a `temp-file` daemon: a process that never spills, and every `memory-only` process, makes no directory, sweep, probe or key page, and a read-only spill directory matters only to a scan that spills. The first spill in a process makes them, outside the start-time budget, and a failure there is `spill-write-failed`, naming why; a `temp-file` daemon makes them when it starts, and refuses to start when it cannot. They are made in this order:

1. **The private directory** is made exclusively under a random name in the spill directory, mode 0700, and drawn again on a clash, so no other user can take its name first. Its lock is a file of its own inside it, made exclusively and then locked; once locked, Debar checks the lock file is still in place, and if a sweep removed the directory first, setup starts again under a new name.
2. **The sweep** removes earlier directories whose lock it can take, or that have none, touching only its own name pattern, its own user and mode 0700, by descriptor, following no symbolic link.
3. **The probe** makes a spill file the way scans do and writes and reads back a sealed chunk.
4. **The key pages**, below.

Each spill file is created unnamed or, where the filesystem has no unnamed files, exclusively under a random name and unlinked at once; one left by a process killed in between goes with the next sweep.

**Recipes.** On a serverless function: `spill.directory=/tmp`, with temporary storage raised to cover `spill.space`. On a container platform whose filesystem is memory: `temp-file`, memory sized to the peak plus `spill.space`, and request concurrency equal to `threads.scans`. Neither lowers `limits.scan-size`. The documentation's "Sizing memory and disk" page, linked from the settings reference and `debar settings`, gives each cap's bound, how to size it, what happens past it in each mode, and that a spill shortage is a retryable error; the sizing calculator uses the same formulas.

### Encryption of the spill

The spill is always encrypted; there is no setting to turn it off.

- **Each 4 KiB page of a chunk is sealed on its own** with an authenticated cipher (AES-256-GCM or ChaCha20-Poly1305, chosen by measurement on both architectures), so a read opens only the pages it needs. The nonce is 96 bits: a 64-bit seal counter, kept in memory per scan, that only increases and so never repeats within a scan's key, followed by the page's 32-bit index in its chunk. The associated data binds a page to its stack (the required stack, or a stream's own bytes), its chunk's position there, its index, its length and the counter, and to nothing else, since a chunk holds parts of many units.
- **A chunk is sealed once per filling.** The top two chunks of the required stack stay in memory, in the worker's fixed state, and a chunk is sealed, with the counter's next value, only when the stack grows past the chunk above it. A sealed chunk is opened back into memory only when the stack shrinks back into it, so a chunk is sealed again only after a whole chunk's worth of bytes has been freed and produced again above it: sealing never costs more than once per byte produced. A stream's own bytes are sealed once, as they arrive.
- **A page opens only with its chunk's last seal.** The scan's chunk table keeps, for each spilled chunk, its slot and the counter value of its last seal, and a page is opened only with that value, so an older ciphertext of the same chunk, or one from another slot, written back fails to open (I8).
- **A page that fails to open** ends the scan with the fault `spill-unreadable`; nothing is produced again in its place.
- **The keys** come from the randomness gate, one per scan, and are never written. They sit on pages of their own, each holding 128 scans' keys, locked in memory so they are never swapped, excluded from core dumps and cleared when dropped. Enough pages for `threads.scans` scans are made with the spill, and each is checked locked; one that cannot be locked fails the setup, naming the memory-lock limit.
- **Only the platform layer's spill makes spill files,** and the dependency bans keep the cipher crates there.
- **Its cost** is measured in instructions per MiB and wall-clock time, sealing and opening, against a cipher that does nothing. A cost above 1 % of a spilled byte's scan on any corpus kind is taken to the owner before the spill gate merges.

## What is not settled here

This document fixes the layers, the direction of dependency, and where an object's bytes live. The inside of each layer is designed when its piece of work starts, agreed with a person, and what it builds is specified in `specs/`. How layers map to crates is decided with the first crate. The candidates under consideration are in [ROADMAP.md](./ROADMAP.md).
