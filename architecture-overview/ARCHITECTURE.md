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
| **Platform** | The gates to everything outside the process (Constitution §9): scanned content, the filesystem, memory maps, the network, the clock and randomness, threads, and child processes with the resource limits a process sets on itself, which only the updater and the compiler use ([updater.md](./updater.md), "Child processes and resource limits") | Holds any scanning logic |

How a format module runs a signature's program, and how the scan core drives it, is in [signature-programs.md](./signature-programs.md).

## Beside the layers

Two tools produce the image. They use the image layer and the platform layer, and nothing above.

- **Signature compiler.** Reads database files and writes an image. Each signature format is a part of it (Constitution §11): the part reads its own files and emits the engine's own compiled form.
- **Updater.** Fetches and verifies a format's published databases, runs the compiler, and publishes the new image for running scanners to switch to. Its design, and its seam with the live swap in running scanners, is in [updater.md](./updater.md). It is the one tool a layer uses: the interfaces layer's `debar update` links the updater library, and hands it the check a scanner makes of a new image. The updater links the platform layer and a format part's update rules, with which it verifies each database's signature itself before anything inside it is read; it runs the compiler as a confined program only to compile verified input, so the `debar` program links neither the compiler nor the format part that compiles.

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
- **Extra content** is what Debar hands matching beyond that (Constitution §2, "Debar may hand matching more"). Everything inside extra content is extra content too. An object the image or a format module marks as found by Debar alone (`FoundBy::DebarAlone`) starts it, such as a RAR 5 archive inside another file. A RAR comment the reference scanner drops is extra content no comparison has proved: an ordinary scan records it as `damaged-structure` and never hands it to matching, and only `debar comparison-report --unproved-extra-content` scans it.

**Which is which is data.** Each signature-format part compiles into the image, for each kind of object and each kind of module output, whether its format hands it to matching and how its limits ledger counts it. The scan core reads that data and knows no format (Constitution §11): an output is required content when any loaded format hands it to matching, and extra content otherwise. The limits ledger counts required content only, as that data says, so `limits.scan-size`, `limits.files` and the like count what the format counts.

**Where extra content lives.** An extra object found while required content is scanned is not scanned there: it waits in the scan core's queue, with its place in the tree (its parent, depth and the kinds above it), until every required object of the file has been scanned. One that is a span of the scanned file waits as that span and holds nothing; any other is copied and waits within `limits.extra-size`, and one that does not fit is left out. The scan then takes each waiting object in turn, in its place, against a limits ledger of its own: its reads go through the input gate's read-again path and charge its own work meter, and what modules produce from it is kept in a byte store of its own that holds it in memory only, never spilling, within `limits.extra-size` together with the waiting objects and what modules hold, so content that does not fit is left out under `limits.extra-size`. Every object found inside it is scanned as it is found, since no required object remains. A failure that comes from how a module handled the object's own bytes (a part outside the object, output beyond its room or bound, a read past its end) ends that object only, naming `extra-content-failed`; any other failure, such as a scanned file that can no longer be read or changed while scanned, a store or spill fault, a stop or a fault in the image, ends the scan as it would in required content (Constitution §15). The same holds while an extra object is copied into the queue.

**Extra content's contract.** Whatever its residence, extra content:

- never changes required content's results, bounds, charge or residence, and uses none of the required stack, the kept bound, the touch model or the `memory.read-ahead` cache; it reads a required object's bytes through a path of its own that touches neither the model nor that cache;
- when one detection is asked for, never ends a scan and is never the one detection reported until required content has been scanned without a detection, so the one name reported is one the reference scanner reports (Constitution §1);
- counts against `limits.depth`, like every object, so no nesting of it outgrows the scan core's call stack, and against its own budgets, `limits.extra-size`, `limits.extra-files` and `limits.added-scan-time`, and against nothing else that fails or cuts required content: not `limits.scan-time`, `limits.reads-per-scanned-byte`, `limits.module-outputs` or the limits ledger;
- never spills, never waits and never makes a scan fail;
- is left out only by `limits.depth` and its own budgets, never by a memory cap, and what is left out is an `extra-not-scanned` finding naming why; the work it is charged, and so what it leaves out, never depends on where it lives or on any memory setting;
- holds memory bounded by `limits.extra-size`, which refuses `unbounded`, as do `limits.extra-files` and `limits.added-scan-time`; that memory is part of the scan's peak and of what `memory.budget` admits, and every 32 MiB memory requirement still holds at the defaults.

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
| **held** | memory | kept bytes, chunk by chunk, while `memory.produced-bytes` has room |
| **spilled** | the scan's encrypted spill file | under `spill.mode = temp-file`, required chunks `memory.produced-bytes` cannot hold, and a stream's own bytes beyond `stream.memory` |
| **regenerated** | produced again from its start | under `spill.mode = memory-only`, produced objects `memory.produced-bytes` cannot hold |
| **stream window** | memory | a stream's last `stream.memory` bytes |
| **gone** | nowhere | a stream's earlier bytes under `memory-only` |

- **A module keeps nothing between pulls except through the store.** What it keeps to find or produce later parts is kept there as units: **auxiliary content**, decoded content such as a PDF's decoded object streams, and **walk state**, what it knows about the object it walks, such as a PDF's object table or an OLE2 allocation table. Both live until the module's walk of that object ends, and together, for all of a scan's walks, they are bounded by `limits.walk-size`, whose default follows `limits.scan-size` so that it never binds before the limits the format sets; a walk that would pass it names that limit, never a matter of room. A module reads them back through the store, as random access (below).
- **Every production runs to its end before what it produced is used,** by anything but its own decoder, whose reads of its history (below) are part of producing it. Under `temp-file` a part, a view and a piece of auxiliary content are each produced to their end, unless the scan stops, and their producer is dropped before they are read; a module resolves what a production needs before the production starts; and a part found while a view is produced is a producer of its own, produced after the view. So a worker has one producer, a decoder or a view's normaliser, live at most. Every later read reads the store.
- **Under `memory-only`, an object the cap cannot hold is regenerated** for each pass, by one live producer kept across the pass's reads, so a chain of producers, one per level, is live at once, held within `memory.produced-bytes`. A read behind its producer's position starts the producer again from the object's start.
- **A decoder's history is the object it produces.** A short history (deflate, deflate64) sits in the decoder's fixed state; a longer one, such as an LZMA dictionary, is read back from the object in the store, as random access. Under `memory-only`, a regenerated object's history is held within `memory.produced-bytes`.
- **Debar decodes LZMA and LZMA2 itself** (`crates/formats/src/lzma_decoder.rs`, `lzma2_decoder.rs`), for xz, 7z and Flash, because a decoder's history is read back from the byte store, and lzma-rust2's streams own their dictionary and cannot read it from anywhere else. lzma-rust2 serves the delta and branch filters; PPMd is ppmd-rust's.
- **An intermediate** is decoder state that is not output and grows with the input, such as a PPMd model. It is kept by the store, at most one per worker, and bounded by `limits.intermediate-size`, which arrives with the first decoder that has such state. A declared state above it is that limit reached, never a matter of room.
- **Only the store reads again.** Holding, spilling, reading back, decoding again and read-ahead go through the store's own reads, which the read allowance (`limits.reads-per-scanned-byte`) does not count. Each logical read of required content counts once: a pass, or a module's read of a range.
- **Under `memory-only`, content produced from a stream is read again from what is still held.** A second read is served from the produced bytes `memory.produced-bytes` still holds, or by producing again from the stream's bytes `stream.memory` still holds; only when the bytes it needs are in neither is `stream.memory` reached.

### How a module produces into the store

A format module that produces bytes writes them through its `ModuleContext`, and the scan core's byte store decides where they live; a module never sees the room left.

- `context.produce()` starts a unit at the top of the stack and returns a `Production`. One production is live at a time; starting a second while one is open is the fault `ProducedWhileProducing`, a defect in Debar.
- `production.write(bytes)` appends to the unit; `production.length()` is what it holds so far. A module writes its whole object before handing it on, stopping, as before, a little past the size limits it is given (`LARGEST_WRITE_PAST_A_LIMIT`, a term of the kept bound).
- `production.finished()` gives the unit as bytes to read, which the module hands on as `PartBytes::Kept`. Dropping a production before it is finished, or the kept unit once its part is scanned, frees its bytes.
- A write never fails for want of memory: what `memory.produced-bytes` has no room for is spilled. It fails with `StoreError::Fault`, which fails the scan: the spill could not be set up or written, a spilled chunk could not be opened again, or the kept bound was passed. A module returns either with `?`; the scan core reports it.
- A read of kept bytes that cannot open a spilled page fails with `InputError::SpillUnreadable`, which ends the scan with `spill-unreadable`.

Inside the store, units are packed into 128 KiB chunks. The stack's top two chunks stay in memory; a chunk below them is held while `memory.produced-bytes` has room, counted with what modules hold, and sealed into the scan's spill file otherwise, from the spill of the process given in the scan settings. Every scan has one: `ScanSettings` requires a `SpillOfTheProcess`, whose default is the process's spill in `/var/tmp`, and a command gives the one in its `spill.directory`. Each scan spills into a file of its own, under a key of its own from the process's key pages, which hold keys for the scans the process runs at once (`threads.scans` for `debar scan`, the cores available for the default spill); a scan never waits for another to spill or to end, so a scan's observer may start or wait for another scan without deadlock, and a scan that spills while every key is taken fails at once with the retryable `spill-short`. Spilled pages are read back through a small cache of opened pages. Beside `memory.produced-bytes`, the store works in up to 384.5 KiB of its own, its top two chunks and one sealed chunk, and the pages `memory.read-ahead` keeps open, with up to 256 bytes of bookkeeping for each.

### The work charge

`limits.scan-time` is charged at the rates of "Every Stage That Works On Scanned Content Counts Against The Scan Time Limit" (`specs/scan-limits.lazyspec.md`), for reading, decoding, digesting and matching required content. One rule decides what is charged:

- **The charge follows the scan's plan, not the store.** Each object's, view's and piece of auxiliary content's first production is charged, and each pass's reads, digests and matching, as if everything produced were kept. Work repeated only because of where bytes live is not charged, with one exception: holding, spilling, verifying and sealing again, and normalising a page again to produce its next view are not charged, but **every page opened from the spill is, at its measured cost**, whether it is opened to read it or to write into it (below), so the limit keeps its promise in wall-clock time when a scan spills. Each repeat is bounded: a page is normalised again at most once per view, and sealing never costs more than once per byte produced (below). Under `temp-file` the charge for required content therefore never depends on residence or on any memory setting for a scan that spills nothing, and a tight limit never cuts it sooner than the reference scanner's calibrated time would; a scan that spills is charged its spilled pages on top, and reaches the limit sooner.
- **Under `memory-only`, regeneration is the plan,** and every production is charged. That mode's result depends on `memory.produced-bytes` by design (I2).
- **Random access is charged by a touch model.** A read of a kept unit out of a pass's order (a decoder's history, a chain window, an intermediate, auxiliary content, walk state) is charged per page missed in a fixed model: least recently used, of 4 KiB pages, one per scan, reset when the scan starts and touched in object order. Its size, 1,024 pages (4 MiB), is a constant of the charge that no setting changes, and `memory.read-ahead` is sized to it; the slice that builds that cache verifies that it keeps every 32 MiB memory requirement at the defaults. **Every logical read pays the plan's per-read share,** at least 4.25 units and one unit per KiB it moves, at any residence and in or out of a pass's order; that share is the plan's charge for a read. A page the model misses weighs half a unit and one unit for every 2 KiB the read takes from it: 2.5 units for a whole page, 0.75 for a 512-byte sector. The per-read share covers that weight for a read of any length L, which misses at most ⌈L ÷ 4 KiB⌉ + 1 pages: the work meter asserts it at compile time and tests it for every length to 4 MiB. So the model adds nothing to a scan's charge beyond the plan and the pages it opens from the spill. Charging out-of-order reads by their misses alone, below the per-read share, is a candidate for a later calibrated change; the produced-bytes oracle checks it, since it moves where a tight limit cuts. How these constants compare with the reference scanner's own costs is recorded in `study/`.
- **The real work behind a charged miss is one page's read and opening at most.** The store's cache of open plain pages, `memory.read-ahead`, holds at least the model's pages (start refuses less) and is least recently used in the same order, so every page the store opens for random access is a page the model charged (the inclusion property of least-recently-used caches), whether its chunk is held or spilled. On a spilled chunk that is one 4 KiB read and one authenticated opening: measured on GitHub's runners (run 48303917684, at commit 97e3572), 3.8 to 4.3 µs on x86_64 (122 to 136 units at 31.66 ns a unit) and 2.8 to 3.1 µs on arm64 (87 to 97 units); a held page's copy is 8 to 14 units on x86_64 and 7 to 13 on arm64. **So each page opened from the spill is charged 136 units**, at the one place the store opens one, for a read (unless the store already has the page open) or to write into a chunk the stack shrinks back into, on top of the read's own share: 4,305 ns at 31.66 ns a unit, at least the 4,294 ns measured on x86_64 and the 3,065 ns on arm64. A scan made wholly of reads from the spill therefore reaches its time limit within 1.0 times the limit in wall-clock time on the x86_64 runner and 0.71 times on the arm64 one, within the factor of 2 the limit promises. A scan that spills nothing is charged exactly as before, so its cut points and the throughput ratchet do not move. The cost check includes the adversarial cases. An OLE2 stream of 6 MiB in a gzip file, its 12,288 sectors scattered across the spilled parent, costs 6.5 µs a sector hop on x86_64 and 4.4 µs on arm64 more spilled than held, beyond the same stream in order (`miss-cost`, the same run). An LZMA stream of far matches over a spilled dictionary is measured in the byte store's step 2 with #158, which first reads a decoder's history back from the store, before those reads rely on the cost. A scan runs on one worker; threads within one scan (native step 9) keep this bound in their own design.

### Kept bytes

**Units are packed.** The store keeps each scan's units (its parts, views, auxiliary content, walk state and intermediates) in one stack, packed end to end across 128 KiB chunks in object order, so a unit costs its bytes, not a chunk. Only the unit being produced grows, at the top of the stack, and walk state that grows during its walk takes a new segment at the top. A scan frees units in the reverse of the order it made them: a part when it has been scanned, a view when its passes end, auxiliary content and walk state when their walk ends. So freed space is reclaimed from the top and the stack holds no holes. Its **extent**, its bytes from bottom to top, is what the bounds below count; it depends only on the bytes and the settings, never on residence, timing or other scans.

**Required content's worst case.** Parts are pulled one at a time, each scanned before the next, and a part found while a view is produced is produced after it, so at most one part or view per level is alive at once besides the object it comes from, and one intermediate per worker. For a scan's effective limits, per request, with `D = limits.depth + 1`, the stack's extent is never more than

`W = limits.scan-size + V + limits.walk-size + limits.intermediate-size + limits.program-buffers + D × T` bytes, where `limits.program-buffers` holds the buffers signature programs allocate ([signature-programs.md](./signature-programs.md), "Buffers a program allocates"), and:

- `V = (⌊limits.depth ÷ 2⌋ + 1) × limits.file-size` bounds the live outputs the limits ledger does not count against `limits.scan-size`, views among them: each kept up to `limits.file-size` and no further, one per pass, and one below another at least two levels down;
- `T` is the largest step any module built writes past a limit before checking it, once per level.

Any unbounded limit among its terms makes `W` unbounded. In chunks it takes `W_c = ⌈W ÷ 128 KiB⌉`.

**The kept bound** is `W`, computed for each scan from its effective limits; it is no setting of its own, since each of its terms is one. Every kept byte is admitted against it before it is written; a byte past it is a defect in Debar, and the scan fails with `store-bound-exceeded` (Constitution §15).

**Required content is refused only by caps set below its worst case.** When `S_w + S_o` is more than `P` (below), required content that would take the stack past `memory.produced-bytes` and `P − S_o` steps together is not kept: `spill.space` is reached there, at once, without waiting, and at the same point on every run, since the extent is counted in object order whatever is held, spilled or done by other scans.

### The spill

A scan's spill file is created at its first spilled chunk, in the private spill directory, and grows in **steps**. A chunk's slot holds its 128 KiB of ciphertext followed by its 32 page tags, 131,584 bytes; a step is 128 slots, 16,842,752 bytes, holding 16 MiB of content; and `P = ⌊spill.space ÷ 16,842,752⌋`. Slots freed inside a scan are reused within its own steps, and its steps return to the pool when it ends. A scan that never spills uses no space. Two things spill:

- **Required content** takes at most `S_w = ⌈max(0, W_c − ⌊memory.produced-bytes ÷ 128 KiB⌋) ÷ 128⌉` steps, from the pool as it needs them, under the spill wait; `S_w` is 0 when `memory.produced-bytes` is unbounded, since nothing required then spills.
- **A stream's own bytes** beyond `stream.memory`, under `temp-file` only, take at most `S_o = ⌈O ÷ 128⌉` steps, `O` being those bytes in chunks, from the stream's announced length or from `limits.file-size` when it is not announced, and 0 for a file; they never count against `memory.produced-bytes`. An announced stream's steps are reserved in the pool's accounting when it is admitted and claimed on disk as its bytes arrive, so its reception never waits; one whose `S_o` is more than `P` is refused at admission like a file over `limits.file-size`: the daemon answers 413 naming `spill.space`, and `debar scan` and the library report `spill.space` reached and the file not wholly scanned. An unannounced stream takes its steps from the pool as its bytes arrive, under the spill wait, and its bytes past `P` steps reach `spill.space`. Under `memory-only` a stream takes no steps: its earlier bytes are not kept, no step is reserved or claimed, and it is never refused for `spill.space`; its limits are `memory.produced-bytes` and `stream.memory` (I2).

Start and `debar settings` warn when `P` is less than `S_o + S_w`, and when the directory's free space is below `spill.space`. **Space is claimed on disk when a step is first written:** by preallocation where the filesystem offers it, and where it does not, by the step's own writes. An out-of-space answer, at the claim or on a write a copy-on-write filesystem can still refuse, is a shortage of disk (the spill wait, then `spill-disk-full`); any other write error is the fault `spill-write-failed`. A spill that cannot be made because the process or the system has no file descriptor left, no locked memory is left for its key or every key is taken is a load failure too, `spill-short`, since each spilling scan holds a spill file and a key page of its own; it waits for nothing and is never re-queued (below).

Two waits bound a scan's need for room. Both serve scans in one **strict order**: by first admission time, then by a sequence number the process gives each admission, so no two scans tie. A scan's **first admission time** is when the process first received it, whether it was then started, queued or answered 503 because the queue was full.

| Wait | When | Bound | When it runs out |
| --- | --- | --- | --- |
| **The admission queue** | before a scan starts: every scan permit is taken (`threads.scans`), its peak memory does not fit what is left of `memory.budget`, or an announced stream's steps do not fit what is left of the pool | `daemon.queue` places and the queue's time | 503 with `Retry-After` and an admission ticket. `debar scan` waits with no time bound, being its only caller; every scan fits alone, since start refuses a `memory.budget` below one scan's peak and admission refuses a stream whose `S_o` is more than `P` |
| **The spill wait** | during a scan whose required content or unannounced stream needs another step while the pool or the disk is short | `spill.wait`, a total per attempt across all its waits | `spill-short`, or `spill-disk-full` when the disk is what is short |

The spill wait's rule is wound-wait:

1. **One order.** Steps and stream reservations are granted in the strict order; while an earlier scan waits, no later request is granted.
2. **The earliest scan never fails for the pool.** When it has waited `spill.wait` for the pool and later scans hold steps or reservations, they fail with `spill-short`, latest first, until its step fits. A scan alone always fits, so the earliest always proceeds.
3. **A later scan's wait** ends at its own `spill.wait`, with `spill-short`.
4. **A shortage of disk is outside Debar.** It never fails another scan: the waiter waits up to `spill.wait`, then gets `spill-disk-full`.
5. **Freed space** returns to the pool and is granted again in the strict order.

Waiting scans never deadlock, and waiting changes timing only, never a result. The pool must keep the observer guarantee of "memory.produced-bytes At 0B Lets A Scan's Observer Start Or Wait For Another Scan That Spills": a scan's observer may start or wait for another scan that spills, and that scan completes, so no step an outer scan holds across its observer callbacks may be one the inner scan needs to proceed; step 4 designs how.

**A retried scan keeps its place, a bounded number of times.** `debar scan`, the library's scan of paths and `debar measure-scan` re-queue a scan ended by `spill-short` for want of pool steps, at most three times, with its first admission time and sequence number, whatever it detected, so a file's final result is always its whole scan's; a file whose re-queues run out gets the retryable result instead, never a final one. Each attempt's `spill.wait` total starts again, so a re-queued scan waits for freed steps rather than failing at once. This ends, since the earliest scan never fails for the pool and a retried scan only grows earlier, and the retry limit bounds it regardless: a shortage that persists past the third re-queue is given to the caller as the retryable result, never looped. The daemon's 503 carries an **admission ticket**: the admission time and sequence number, an expiry twice the `Retry-After` it is sent with, and a message authentication code under a key the process draws from the randomness gate at start. A retry presenting a valid ticket keeps its place; a ticket is taken once, the daemon keeps at most `daemon.queue` unused tickets and drops the oldest past that, and an expired, forged, reused or dropped ticket, or one from another process, is admitted as new.

By interface:

- **Files.** `spill-short` for want of pool steps is re-queued as above. `spill-short` for want of file descriptors, locked memory or keys, and `spill-disk-full`, are answered at once as retryable results, since re-queueing could loop on a shortage that persists outside the pool.
- **Streams cannot start over.** Standard input, the library's streamed scan and the daemon answer a shortage with a retryable error carrying the detections found so far, marked partial, and never a final verdict unless the answer was already final; the daemon's is a 503 with `Retry-After` and its ticket, and the client retries by sending the stream again.
- **An unannounced stream** claims its own bytes under the spill wait. While it waits Debar stops reading the socket, and only then does the daemon pause the sender's stall, rate and idle clocks, because the stall is Debar's.

Longer `spill.wait` means fewer `spill-short` errors under bursts and slower answers; shorter means faster failures that the caller retries.

### The invariants

| # | Invariant | Checked by |
| --- | --- | --- |
| **I1** | **Under `temp-file`, the caps never change a scan's result while they hold its worst case,** `S_w + S_o ≤ P`: for the same bytes and settings, every memory cap and disk cap gives the same objects and views handed to matching, with the same bytes; the same records, findings, verdict and ending; the same read allowance used; and the same work charged and cut by a tight scan time limit, but that a scan that spills is charged the pages it opens from the spill, which can make it, and only it, stop on the limit sooner, seen alike up to the stop. Caps below that refuse required content only as "Kept bytes" says, the same on every run, and extra content's contract keeps the caps from changing it | the oracle, runs A, B and B′ |
| **I2** | **Under `memory-only`, a result depends only on the bytes and the settings.** Its three possible losses are limits reached, each leaving a file with nothing detected not wholly scanned: the scan time limit, since producing again is charged; `memory.produced-bytes`, when a chain's producers or histories, or an intermediate, do not fit; and `stream.memory`. `memory-only` with `limits.scan-time` unbounded is refused: at start when it is set for the process, and with an error naming the settings, never a verdict, when a request sets it | runs C, C′ and E |
| **I3** | **Load never changes a verdict** (Constitution §16). Load may make a scan wait, in the admission queue or the spill wait, or end it with a **load failure**, the shortage `spill-short` or `spill-disk-full`. A load failure whose answer was already final, as early verdict defines it ([PRODUCT.md](../PRODUCT.md), "Streamed scans"), gives that answer. Any other reports the detections found so far, marked as a partial result, with no verdict, and the caller retries it; the retry gives the scan's whole result. A retryable result is not final, and "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once" holds for every final result | the spill and admission tests; that requirement under a small `spill.space` |
| **I4** | **Productions per pass.** Under `temp-file` each object is produced once. Under `memory-only` a pass that reads an object front to back costs one production, and each read behind its producer's position one more; the oracle counts both | the oracle counts productions per pass |
| **I5** | **Everything Debar knows it did not hand to matching is a record with its cause,** of one closed type matched with no catch-all arm. Parts a module never yields are caught by the comparison harness's object comparison. A packed executable is no exception: the packers the reference scanner unpacks are recognised by the check that decides each, and each gives a `not-built` record naming its packer until its unpacker is built (#103) | the records requirement; one sample per recognised packer; the harness |
| **I6** | **A compatibility alert is decided by the trigger rules the signature-format part compiled into the image,** evaluated by the scan core over the scan's records and facts; nothing at scan time calls a part | the part's tests per trigger rule; the scan core's tests per kind of rule; the harness |
| **I7** | **A scan's stack never passes `W`** | a property test over generated files nested as deep as `limits.depth` allows, with a view at every other level, auxiliary content and walk state up to `limits.walk-size` (a PDF of thousands of tiny object streams among them), every limit's overshoot taken, at the default limits and lowered ones |
| **I8** | **Only a chunk's last sealed ciphertext opens** | the ciphertext-replay test: a chunk sealed again (reopened and grown past, or its slot reused) with an older ciphertext of it, or another slot's, written back fails to open, and the scan gives `spill-unreadable` |

A file that changes in place while keeping its length is not detected, and is outside I1 and I2; a change of length is the error `changed-while-scanned`.

### What is not scanned, and how it is reported

Everything Debar knows it did not hand to matching is a **record** with its cause, folded to one per parent object, kind (`what`) and cause, with a count and the first and last index; `extra-not-scanned` findings fold the same way. A scan ends incomplete when it fails, naming the failure, even if a limit was also reached, which it still names among its limits; limit-reached when a limit is reached and nothing failed, naming it; and complete otherwise. Its verdict is **trusted** when the databases trust the file, with no detection reported; otherwise **detected** when anything was detected; otherwise **nothing found** only when the whole file was scanned (no limit reached, no failure and no record) or the file is too small to scan; and otherwise **not wholly scanned**, save that a load failure carries no verdict unless its answer was already final (below).

| Cause | Meaning | How the scan ends |
| --- | --- | --- |
| **a limit** (the setting) | a limit stopped or cut content there: the scan time limit, `limits.depth`, `limits.file-size`, `limits.walk-size` and the like; under `memory-only`, `memory.produced-bytes` and `stream.memory`; `spill.space`, when the caps are below required content's worst case; and for extra content, `limits.depth` and its own budgets | limit-reached |
| **a bound that fails the scan** (the setting) | required content passed `limits.reads-per-scanned-byte` or `limits.module-outputs` | incomplete, naming the setting |
| **not built** | required content Debar does not produce yet, a Constitution §1 floor gap tracked per part | as the rest of the scan |
| **unsupported** | inside a supported structure, content stored by a method no supported format defines a way to open, such as a member compressed by an unknown method | as the rest of the scan |
| **encrypted** | content that needs a key; whatever the signatures expect to see without one is still matched | as the rest of the scan |
| **program fault** | a signature program's run failed for its own reason (an access outside a region, a division by zero, the call depth, an abort), so the check it makes was not finished; a run a Debar bound stopped is that limit instead | as the rest of the scan |
| **program stop** | a signature program at a hook point stopped a module's walk of an object, as the format lets it, leaving what the module had not handed over | as the rest of the scan |
| **damage** | a data error that ends a walk or a decode before its object's end, leaving the rest; it also gives a `broken-structure` finding | as the rest of the scan |

- **Not records.** An object of no recognised kind: its own bytes are all it holds, and they are matched whole. Content whose decoding gives only pixels or sound samples: its encoded bytes are the object. Damage a module reads past, losing nothing: only the `broken-structure` finding. A raw-only scan: a scope the user chose, in which every object is matched whole as its own bytes.
- **Extra content left out** is reported as an `extra-not-scanned` finding with its cause; being content left unscanned, it leaves a file with nothing detected not wholly scanned, and it never changes what required content gives.
- **Encrypted, per format.** A ZIP entry is matched header and ciphertext together; a password from a password database, and a PDF with an empty user password, are *not built*.
- **Not built.** A missing kind of object (RAR, 7z, CAB) is always reported, and so is a packer the reference scanner unpacks (I5, #103). A missing view, step or fact is reported only when the image holds a signature that could observe it (Constitution §2).
- **Failures, one rule in both modes.** A scan that fails ends incomplete, naming its failure, and reports every detection it made before failing. A **load failure** (I3) of a stream whose answer early verdict already made final gives that answer; any other is a retryable result, its detections so far marked partial, with no verdict. A file is re-queued, a stream is answered with a retryable error ("The spill", by interface), and a compatibility package answers it with its interface's error reply, never a limit and never nothing found. A stream's whole-file trust check needs all its bytes, so an unannounced stream whose trust check could not run gets no final verdict. Every other failure is a **fault**, an error record reported at once and never retried, carrying every detection it made, detected winning, and with nothing detected not wholly scanned, never nothing found: `unopenable`, `unreadable`, `changed-while-scanned`, the bounds that fail a scan, `spill-write-failed` (any spill write error but a shortage), `spill-unreadable` (any spill read error, and a page that fails to open), `scan-wall-time` (the watchdog, which a file too heavy for it would fail again on every retry), and `store-bound-exceeded`, a defect in Debar, which the daemon answers with 500.
- **In the result stream,** each file gives one result: its verdict, its detections and how it ended, with its failure's `type` when it ended incomplete. A fault's result is the file's **error record**, naming the file; a load failure's, unless its answer was already final, is a **retryable result**, its detections marked partial, with no verdict. A file that cannot be opened gives an error record of type `unopenable`, with no detection and the verdict not wholly scanned. A trusted file gives the verdict trusted and no detection. A `not-scanned` finding has `parent`, `what` (`parts`, `object`, `rest`, `view`, `step`, `fact`, or `signature-program` with the `program` it names), `count`, `first`, `last` and `cause` (`setting`, `not-built`, `unsupported`, `encrypted`, `damage`, `program-stop`, `program-fault`); `broken-structure` and `extra-not-scanned` are findings.

### Compatibility mode

- **A compatibility package cannot set `memory-only`,** and refuses caps that do not hold required content's worst case: start refuses `P` below `S_w + S_o` for the limits it maps, and so does each request whose limits it maps, with an error, never a verdict. So I1 holds for every compatibility scan, no limit of Debar's own room is ever reported to a compatibility client, and a shortage reaches it only by the failure rule.
- **`limits.scan-time` is charged for required content only,** in both modes, and is calibrated to at least the reference scanner's time; extra content's work has its own budget (its contract).
- **Alerts.** The signature-format part compiles its format's trigger rules for the limits-exceeded, encrypted-content and broken-content alerts into the image, as data: which records and facts raise each alert, such as counts, declared sizes and the site and kind of each check, and at what threshold. The scan core evaluates them over the scan's records and facts, format-blind, with running totals per kind of rule in a closed match with no catch-all arm, each alert behind its option, so a threshold the format alerts on is seen even where Debar scans past it. Nothing at scan time calls a part (Constitution §10, §11). The format's rules are in its study notes.
- **From cause to compatibility result:** a limit the format defines gives the format's result with its alert; Debar's own bounds (below) never bind before required content is matched; not built is a known floor gap; unsupported or encrypted content gives the format's result, with an alert only by its rules; damage gives the format's result, or the reference scanner's own error where it returns one; and a scan not wholly scanned gives what the format's report gives it.

| Debar's own bound | Why it never binds first |
| --- | --- |
| `limits.depth` | at most 99; the study folder's "Scan limits" note shows it never binds before the format's own limit |
| `limits.module-outputs` | a harness case at the default |
| `limits.reads-per-scanned-byte` | only required content's logical reads count; the harness re-checks its default once build step 2 changes what it counts |
| `limits.walk-size` | its default follows `limits.scan-size`, and a package applies that rule to the limits it maps; a harness case at the default and at a raised `limits.scan-size`, set from the study's notes on what the reference keeps while it walks an object |
| `limits.intermediate-size` | its default rule (below) |
| the kept bound | required content never passes `W` |
| `spill.space` and `memory.produced-bytes` | a package refuses caps below required content's worst case, so they act only by waiting, a load failure or a 503 at admission; a package sets `spill.space` from its mapped limits, or `unbounded` when a limit is |
| `memory.budget` | it acts only by a 503 at admission, and start refuses one below a scan's peak |
| `daemon.scan-wall-time` | off by default; a fault, never a limit |

### The oracle

The produced-bytes oracle, under "What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held", compares runs of the same bytes and settings, one scan at a time. It covers records, findings, the verdict and ending, work charged, read allowance used, the cut of a tight scan time limit and productions per pass (I4).

| Run | Settings | Must give |
| --- | --- | --- |
| A | `memory.produced-bytes` unbounded | — |
| B | `memory.produced-bytes` 0, `temp-file`, `spill.space` ample | exactly A, or, for a scan that spills, A up to a scan time stop that the pages it opens from the spill bring sooner |
| B′ | as B, with `spill.space` below required content's worst case | A, less the required content the caps cannot hold, each refused at the same point on every run with `spill.space` reached |
| C | `memory-only`, a cap that holds the largest producer chain with its histories and intermediates | A's records, findings, verdict and ending, or the scan time limit reached; when it completes, work charged and productions per pass are A's plus the regenerations its residence needs, every one charged (above); when it reaches the scan time limit, they are A's up to its cut plus the regenerations before it |
| C′ | `memory-only`, `memory.produced-bytes` 0 | as C, or `memory.produced-bytes` reached where producers, histories or an intermediate do not fit |
| D, E | as a stream, the smallest `stream.memory`, `temp-file` with `spill.space` holding `S_o + S_w`, or `memory-only` | exactly A; or, under `memory-only`, a subset with each gap `stream.memory` reached |

Fuzz inputs are bounded in length, limits and run time.

### Settings and memory

The settings this design adds, each joining the settings table in the build step that adds it ([ROADMAP.md](./ROADMAP.md), "Where an object's bytes live: build order"), with the one statement of its default:

| Setting | What it bounds or decides | Default |
| --- | --- | --- |
| `spill.mode` | whether a scan may write required content to disk (`temp-file`) or produces it again instead (`memory-only`) | `temp-file` |
| `spill.directory` | where the private spill directory is made | `/var/tmp`, which the filesystem standard keeps on disk, since `/tmp` is often memory |
| `spill.space` | the spill all of one process's scans hold at once | one scan's worst case, `S_o + S_w` steps from the process's effective limits with `O` at `⌈max(0, limits.file-size − stream.memory) ÷ 128 KiB⌉` chunks, which scans run at once share through the spill wait; unbounded when a limit in `W` is |
| `spill.wait` | how long one scan waits for spill space in all | 30 s, kept under callers' timeouts |
| `stream.memory` | the streamed input the input gate holds in memory as it arrives, beyond which a stream's own bytes spill within `spill.space`: a bound on input, not a third cap on where produced content lives | 16 MiB, the window the input gate holds today |
| `limits.walk-size` | the auxiliary content and walk state one scan's module walks keep at once | `(1 + R) × limits.scan-size`, with `R` the most walk state any module built keeps per byte it walks, so it binds only after the format's own limits; unbounded when `limits.scan-size` is |
| `limits.extra-size` | the extra content one scan keeps at once | 4 MiB, so that, beside the rest of the peak, every 32 MiB memory requirement holds at the defaults |
| `limits.extra-files` | the extra objects one scan scans | the default of `limits.files` |
| `limits.added-scan-time` | the work on extra content | the default of `limits.scan-time` |
| `limits.intermediate-size` | one decoder's state that is not output | the largest such state the format allows |
| `memory.read-ahead` | the plain pages the store keeps open for a worker | the touch model's size, the least start accepts |
| `memory.page-pool`, `memory.whole-object-search` | per worker, whole-object matching's page pool and the object it holds whole | 4 MiB each, the sizes fixed today |
| `memory.budget` | the peak memory of all the scans one process runs at once | none |
| `threads.scans` | the scans one process runs at once | the cores the process may use |
| `daemon.scan-wall-time` | the watchdog on one scan's wall-clock time | off |

`daemon.queue` and `threads.per-scan` come with the designs of native steps 4 and 9, which give their defaults.

Not settings: the kept bound, computed from the limits; the module constants `T` and `R`; the touch model's size and a miss's weight, constants of the charge like its rates; and a producer's fixed state, which the modules built decide and which bounds nothing.

**Peak memory.** A running scan holds at most its fixed state; `memory.produced-bytes`, which holds the stack's units, auxiliary content and walk state among them, and under `memory-only` a regenerated chain's producers and histories; its chunk table, 16 bytes per kept or stream chunk; a stream's `stream.memory`; and, for its one worker, `memory.page-pool + memory.whole-object-search + memory.read-ahead`, the stack's two top chunks (below) and the worker's fixed state, which holds the one live producer under `temp-file`; and `limits.extra-size` of extra content, held apart from all of these. The byte store is built to keep every 32 MiB memory requirement (in `specs/start-and-memory.lazyspec.md`, `specs/container-parts.lazyspec.md` and `specs/scan-limits.lazyspec.md`) at the defaults, and measured against them.

**When the spill directory is in memory,** the spill is memory, and `spill.space` is memory the operator sizes beside the peak. Debar never derives it from the machine, which would make a result depend on the container it runs in: start and `debar settings` warn that the spill directory is memory, and start is never refused for it.

**Setting the spill up.** Nothing of the spill is made at start except by a `temp-file` daemon, and by the sweep that `debar scan` runs at start with `spill.check-at-start` on, which the serverless recipe sets so a warm sandbox is swept before its space is checked (native-interfaces.md, "Serverless and one-shot"): a process that never spills, and every `memory-only` process, makes no directory, sweep, probe or key page, and a read-only spill directory matters only to a scan that spills. The first spill in a process makes them, outside the start-time budget; an out-of-space answer there is a shortage of disk, like any claim (the spill wait, then `spill-disk-full`), and any other failure is `spill-write-failed`, naming why; a `temp-file` daemon makes them when it starts, and refuses to start when it cannot. They are made in this order:

0. **The spill directory** is the operator's, and trusted only to keep other users from rearranging what Debar makes in it. `spill.directory` is opened one component at a time without following a link, and a symbolic link or a parent step (`..`) anywhere in it is refused, so whoever could plant a link along the path cannot point the spill at another directory. The directory reached must be owned by the user Debar runs as or by the administrator, and, if a group or other users may write it, carry the sticky bit, as `/tmp` does; one that does not is refused, naming why, and nothing is made in it. Checked on the descriptor Debar then works through.
1. **The private directory** is made exclusively in the spill directory, mode 0700, under a name drawn at random, and drawn again on a clash, so no other user can take its name first. It is opened by that name without following a link, through a handle that needs no permission on the directory itself, so no umask stops it, and taken only if what was opened is a directory this user owns; anything else put at the name in between, a link, a file or another user's directory, is left as it is and another name is drawn. Its mode is then set to 0700 through that handle, and it is opened for use from the handle and its mode read back. Its lock is a file of its own inside it, made exclusively and then locked, while the directory still has a name of its own for being made; then it is renamed, never over another, to its random name, drawn apart from the being-made name so it cannot be read off it, and drawn again while the name is taken, and Debar checks that the name now holds the directory it made and that the directory still holds its lock. Setup never removes anything by name, so nothing put at a name between a check and a removal can be removed. From then on Debar works in the directory through the descriptor it made it with, never its name: the probe and every spill file are made there, even if another directory is put at the name. So no directory under a spill directory's name is ever without its lock, and if a sweep removed one being made, setup starts again under a new name.
2. **The sweep** removes earlier directories, being made or made, whose lock it can take, or that have none, which it first claims by making their lock itself; it touches only its own name patterns, its own user and mode 0700, by descriptor, following no symbolic link, and keeps and counts an entry it cannot check.
3. **The key pages**, below, which lock no page until a scan takes a key.
4. **The probe** makes a spill file the way scans do and writes and reads back a chunk sealed under a key from those pages, whose page is released when the probe ends.

A setup that fails at any step holds no key page: the probe's is released with the error, so a failed setup leaves the memory-lock limit as it found it, and its directory, whose lock is released with it, goes with the next sweep. Since the sweep comes before the probe takes a key, a memory-lock limit too small for one page never stops leftovers being swept.

Each spill file is created unnamed or, where the filesystem has no unnamed files, exclusively under a random name and unlinked at once; one left by a process killed in between goes with the next sweep.

**Recipes.** On a serverless function: `spill.directory=/tmp`, with temporary storage raised to cover `spill.space`. On a container platform whose filesystem is memory: `temp-file`, memory sized to the peak plus `spill.space`, and request concurrency equal to `threads.scans`. Neither lowers `limits.scan-size`. The documentation's "Sizing memory and disk" page, linked from the settings reference and `debar settings`, gives each cap's bound, how to size it, what happens past it in each mode, and that a spill shortage is a retryable error; the sizing calculator uses the same formulas.

### Encryption of the spill

The spill is always encrypted; there is no setting to turn it off.

- **Each 4 KiB page of a chunk is sealed on its own** with AES-256-GCM, chosen over ChaCha20-Poly1305 by measurement on both architectures, so a read opens only the pages it needs. The nonce is 96 bits: a 64-bit seal counter, kept in memory per scan, that only increases and so never repeats within a scan's key, followed by the page's 32-bit index in its chunk. The associated data binds a page to what it belongs to (the stack, or a stream's own bytes), its chunk's position there, its index, its length and the counter, and to nothing else, since a chunk holds parts of many units.
- **A chunk is sealed once per filling.** The stack's top two chunks stay in memory, in the worker's fixed state, and a chunk is sealed, with the counter's next value, only when the stack grows past the chunk above it. A sealed chunk is opened back into memory only when the stack shrinks back into it, so a chunk is sealed again only after a whole chunk's worth of bytes has been freed and produced again above it: sealing never costs more than once per byte produced. A signature program's buffers, which are written in place, are the one exception: a buffer page is sealed again at most once per miss the touch model charges ([signature-programs.md](./signature-programs.md), "Buffers a program allocates"). A stream's own bytes are sealed once, as they arrive.
- **A page opens only with its chunk's last seal.** The scan's chunk table keeps, for each spilled chunk, its slot and the counter value of its last seal, and a page is opened only with that value, so an older ciphertext of the same chunk, or one from another slot, written back fails to open (I8).
- **A page that fails to open** ends the scan with the fault `spill-unreadable`; nothing is produced again in its place.
- **The keys** come from the randomness gate, one per scan, drawn straight onto a page of the scan's own and never written. The scan's cipher is made from its key once: it is built on the stack, then written into its page, and never moved again, so its key schedule lives on that page for as long as the scan uses it. The key's scratch bytes on the page are wiped once the cipher is made, and the stack the cipher was built on is overwritten; that wipe is best effort, since it cannot reach vector registers or what the cipher spills to the stack inside its own calls. The pages are locked in memory so they are never swapped, excluded from core dumps, and wiped when a scan gives its page back. A scan's page is made and locked when the scan first spills, for at most `threads.scans` scans at once, and is wiped, unlocked and released when the scan gives its key back, so a process holds locked pages only for the scans spilling at that moment. A lock refused for want of locked memory is the retryable load failure `spill-short`, naming the memory-lock limit, and so is a scan that spills while every key is taken; any other refusal fails the setup with `spill-write-failed`.
- **Only the platform layer's spill makes spill files,** and the dependency bans keep the cipher crates there.
- **Its cost** is measured in instructions per MiB and wall-clock time, sealing and opening, against a cipher that does nothing; ROADMAP.md gives the figures. A cost above 1 % of a spilled byte's scan on any corpus kind is taken to the owner before the spill gate merges.

## Native mode's interfaces

Native mode's library, streamed input, daemon, HTTP, early verdict, serverless and deployment setups, and the compatibility package built on them, are designed in [native-interfaces.md](./native-interfaces.md).

## What is not settled here

This document fixes the layers, the direction of dependency, and where an object's bytes live. The inside of each layer is designed when its piece of work starts, agreed with a person, and what it builds is specified in `specs/`. How layers map to crates is decided with the first crate. The candidates under consideration are in [ROADMAP.md](./ROADMAP.md).
