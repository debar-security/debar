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

One design decides where every object's bytes are kept during a scan, what the scan time limit charges for them, how content not handed to matching is reported, and how bytes written to disk are protected. It spans the platform layer (the spill), the scan core (the byte store) and the format-module interface. The principles are in [PRODUCT.md](../PRODUCT.md), "Where a scan's bytes live"; the build order is in [ROADMAP.md](./ROADMAP.md).

Two words are used throughout:

- **Required content** is what the loaded signatures expect to see: members, decoded streams, page text, macro text, and every other object and view Debar must hand to matching so that no detection is lost (Constitution §1, §2). `limits.scan-size` counts it as the signature format counts it.
- **Extra content** is what Debar hands matching beyond that (Constitution §2, "Debar may hand matching more").

A scan's outcome is told in the scan report's words: its **verdict** (nothing found, detected, or not wholly scanned) and how it **ends** (complete; limit-reached, naming each limit reached; or incomplete, naming its failure).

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
| **held** | memory | produced content, chunk by chunk, while `memory.produced-bytes` has room |
| **spilled** | the scan's encrypted spill file | under `spill.mode = temp-file`, produced chunks `memory.produced-bytes` cannot hold, and a stream's own bytes beyond `stream.memory` |
| **regenerated** | produced again from its start | under `spill.mode = memory-only`, produced objects `memory.produced-bytes` cannot hold |
| **stream window** | memory | a stream's last `stream.memory` bytes |
| **gone** | nowhere | a stream's earlier bytes under `memory-only` |

- **Held or spilled is decided per 128 KiB chunk,** by the store, which fills `memory.produced-bytes` before it spills. A window reads its parent wherever the parent lives: the scanned file by position, a kept parent through the store.
- **Under `temp-file`, a part is produced to its end before it is scanned.** Its production runs to its end, unless the scan stops, and its producer is dropped before the part's first pass, so a worker has one decoder live at most. Every later read of the part reads the store.
- **Under `memory-only`, a part the cap cannot hold is regenerated** for each pass, by one live producer kept across the pass's reads, so a chain of decoders, one per level, is live at once, held within `memory.produced-bytes`.
- **A decoder's history is the object it produces.** A short history (deflate, deflate64) sits in the decoder's fixed state; a longer one, such as an LZMA dictionary, is read back from the object in the store, as random access (below). Under `memory-only`, a regenerated object's history is held within `memory.produced-bytes`.
- **An intermediate** is decoder state that is not output and grows with the input, such as a PPMd model. It is kept by the store, at most one per worker, and bounded by `limits.intermediate-size`, which arrives with the first decoder that has such state, its default the largest state that format allows. A declared state above it is that limit reached, never a matter of room.
- **Only the store reads again.** Holding, spilling, reading back, decoding again and read-ahead go through the store's own reads, which the read allowance (`limits.reads-per-scanned-byte`) does not count. Each logical read counts once: a pass, or a module's read of a range.
- **Under `memory-only`, content produced from a stream is read once, front to back.** A second read finds the bytes gone: `stream.memory` reached.

### The work charge

`limits.scan-time` is charged at the rates of "Every Stage That Works On Scanned Content Counts Against The Scan Time Limit" (`specs/scan-limits.lazyspec.md`), for reading, decoding, digesting and matching. One rule decides what is charged:

- **The charge follows the scan's plan, not the store.** Each object's and view's first production is charged, and each pass's reads, digests and matching, as if everything produced were kept. Work repeated only because of where bytes live is not charged: holding, spilling, reading back and verifying; normalising a page again to produce its next view; producing an object again after a spilled chunk fails to open. Each repeat is bounded: a page is normalised again at most once per view, an object produced again at most once after a failed opening. Under `temp-file` the charge therefore never depends on residence or on any memory setting, and is never more than the plan's own work, so a tight limit never cuts sooner than the reference scanner's calibrated time would.
- **Under `memory-only`, regeneration is the plan,** and every production is charged. That mode's result depends on `memory.produced-bytes` by design (I2).
- **Random access is charged by a touch model.** A read of a kept object out of a pass's order (a decoder's history, a chain window, an intermediate) is charged per page missed in a fixed model: least recently used, of 4 KiB pages, one per scan, reset when the scan starts, and touched in object order. Its size is a constant of the charge, like the rates, set when the byte store is built; no setting changes it. A miss weighs no more than the reference scanner's measured cost of one random read into memory it holds, set with the rates, so random access never makes the limit cut sooner than the reference's calibrated time would. A chain of ranges of lengths Lᵢ misses at most `Σ(⌈Lᵢ / 4 KiB⌉ + 1)` pages; a single range is read straight through, charged as passes are.
- **The real work behind a charged miss is one page's read and opening at most.** The store's cache of open plain pages, `memory.read-ahead`, holds at least the model's pages (start refuses less) and is least recently used in the same order, so every page the store opens for random access is a page the model charged (the inclusion property of least-recently-used caches), whether its chunk is held or spilled. A scan runs on one worker; threads within one scan (native step 9) keep this bound in their own design.

### Kept bytes

The store counts what one scan keeps in **chunks**: each kept object, view, intermediate and piece of extra content counts `⌈length ÷ 128 KiB⌉`, held or spilled alike, in object order. Small objects are not packed into shared chunks, so each chunk is freed with its object. Nothing physical is counted here (a page's tag and a spill step belong to the pool, below), so every count in this section depends only on the bytes and the settings, never on residence, timing or other scans.

**Required content's worst case.** Parts are pulled one at a time and each is scanned before the next; windows are never kept, and a module keeps nothing between pulls except through the store. So at most three kept units per level are alive at once (the object being read, the part or view produced from it, and a part emitted while a view is produced), and one intermediate per worker. For a scan's effective limits, per request, with `D = limits.depth + 1`, required content never keeps more than

`W = ⌈(limits.scan-size + V + limits.intermediate-size + D × T) ÷ 128 KiB⌉ + 3 × D + 1` chunks, where:

- `V = (⌊limits.depth ÷ 2⌋ + 1) × limits.file-size` bounds the live views: each kept up to `limits.file-size` and no further, one per pass, and a view below another at least two levels down;
- `T` is the largest step any module built writes past a limit before checking it (8,192 bytes for gzip and bzip2), once per level;
- `3 × D + 1` bounds the rounding: each live unit is less than one chunk over its bytes.

At the default limits `W` is 10,454 chunks (1.28 GiB). Any unbounded limit among its terms makes `W` unbounded.

**The kept bound** is `K = W + X`, where `X = ⌊limits.extra-size ÷ 128 KiB⌋`. It is computed for each scan from its effective limits and is no setting of its own, since each of its terms is one. Every kept chunk is admitted against it before it is written; a chunk past it is a defect in Debar, and the scan fails with `store-bound-exceeded` (Constitution §15).

**Extra content gets its allowance and no more.** A scan's extra allowance, in chunks, is

`A = min(X, max(0, 128 × P + M − W − O))`,

where `P` is `spill.space` in whole steps, `M` is `⌊memory.produced-bytes ÷ 128 KiB⌋`, and `O` is a stream's own bytes beyond `stream.memory` in chunks (its announced length, or `limits.file-size` when it is not announced; 0 for a file); `A` is `X` when either cap is unbounded. Extra content is admitted in object order while it keeps at most `A` chunks, and its work is charged to `limits.added-scan-time`; extra content that would pass the allowance, or whose work would pass that budget, is not matched and gets an `extra-not-scanned` finding. `A` is reserved in the pool when the scan is admitted (below), so extra content never waits for room, never adds to what required content asks of the pool, and never makes a scan fail. `limits.extra-size` bounds extra content even when every other limit is unbounded.

**Required content is refused only by caps set below its worst case.** When `128 × P + M` is less than `W + O`, `A` is 0, and required content that would take the scan's kept chunks past `128 × P + M − O` is not kept: `spill.space` is reached there, at once, without waiting, and at the same point on every run, since kept chunks are counted in object order whatever is held, spilled or done by other scans. A stream whose own bytes alone pass `128 × P` is refused as below.

### The spill

A scan's spill file is created at its first spilled chunk, in the private spill directory, and grows in **steps**. A chunk's slot holds its 128 KiB of ciphertext followed by its 32 page tags, 131,584 bytes; a step is 128 slots, 16,842,752 bytes; and `P = ⌊spill.space ÷ 16,842,752⌋`. Slots freed inside a scan are reused within its own steps, and its steps return to the pool when it ends. A scan that never spills uses no space.

- **The pool is shared by all of one process's scans:** `P` steps. A scan is admitted with a **reservation** of `⌈(A + O′) ÷ 128⌉` steps, never more than `P`, where `O′` is an announced stream's own bytes beyond `stream.memory` in chunks (0 otherwise). A reservation is the pool's accounting only, claimed on disk as it is used. A scan's steps come first from its reservation, at once; it asks the pool for another under the spill wait only when its spilled chunks would pass its holding. Its extra content and announced bytes fit its reservation, and the store fills memory before it spills, so that happens only for required content beyond `memory.produced-bytes` or an unannounced stream's bytes, never for extra content.
- **`spill.space`'s default**, in whole steps, is `⌈O ÷ 128⌉ + ⌈max(0, W − M) ÷ 128⌉ + threads.scans × ⌈X ÷ 128⌉`, from the process's effective limits with `O` at `limits.file-size − stream.memory`: a stream's own bytes and one scan's required content beyond memory, never counting produced-byte memory toward a stream's bytes, and an extra reservation for each scan run at once. At the defaults that is 91 steps (1.43 GiB) for one scan at a time, so a scan within the process's limits never reaches `spill.space`; it is unbounded when a limit in `W` is. A request that raises its own limits past what the caps hold gets the result above. Start and `debar settings` warn when the caps are below the effective limits' `W + X + O`, and when the directory's free space is below `spill.space`.
- **Space is claimed on disk when a step is granted:** by preallocation where the filesystem offers it, and where it does not, by the step's own writes. An out-of-space answer, at the claim or on a write a copy-on-write filesystem can still refuse, is a shortage of disk (the spill wait, then `spill-disk-full`); any other write error is `spill-write-failed`.
- **At start** Debar makes its private directory and probes the spill the way scans use it (below). Start is refused, naming the directory, only when the spill cannot be used at all: the directory cannot be made, or a spill file cannot be created, written and read back. Too little free space is a warning, since space may be freed before a scan needs it.

Two waits bound a scan's need for room:

| Wait | When | Bound | Order | When it runs out |
| --- | --- | --- | --- | --- |
| **The admission queue** | before a scan starts: every scan permit is taken (`threads.scans`), its peak memory does not fit what is left of `memory.budget`, or its reservation does not fit what is left of the pool | `daemon.queue` places and the queue's time | by first admission time | 503 with `Retry-After` and an admission ticket. `debar scan` waits with no time bound, being its only caller |
| **The spill wait** | during a scan whose required content or unannounced stream needs another step while the pool or the disk is short | `spill.wait`, a total per scan across all its waits | by first admission time, oldest first | `spill-short`, or `spill-disk-full` when the disk is what is short |

The spill wait's rule is wound-wait:

1. **One order, by age.** Steps and reservations are served oldest first, by first admission time; while an older scan waits, no younger request is granted. A retried scan keeps its first admission time: `debar scan` and the library re-queue it with it, and the daemon's 503 carries an admission ticket a retry presents; a retry without one is admitted as new.
2. **The oldest scan never fails for the pool.** When the oldest waiter has waited `spill.wait` and younger scans hold steps or reservations, they fail with `spill-short`, youngest first, until its step fits. A scan alone always fits its need (above), so the oldest always proceeds.
3. **A younger scan's wait is bounded too.** A younger waiter fails with `spill-short` when its own `spill.wait` runs out, and when every scan holding space is waiting, the youngest of them fails at once, freeing its holding.
4. **A shortage of disk is outside Debar.** It never fails another scan: the waiter waits up to `spill.wait`, then gets `spill-disk-full`.
5. **Freed space** returns to the pool and is granted again in age order.

Waiting scans never deadlock, and waiting changes timing only, never a result.

By interface:

- **`debar scan` and the library's scan of paths** put a file scan ended by `spill-short` back in the admission queue with its first admission time, instead of reporting it. This ends: the oldest scan is never failed for the pool, and a retried scan grows older until it is the oldest. `spill-disk-full` is reported at once as an error record naming the spill directory, and `debar scan` exits 3; re-queueing it could loop on a disk that stays full.
- **Streams cannot start over.** Standard input, the library's streamed scan and the daemon give a retryable error (the daemon a 503 with `Retry-After` and its ticket).
- **An announced stream's own bytes** beyond `stream.memory`, up to its announced length, are in its reservation and claimed on disk as they arrive, so its reception never waits for spill. A stream whose own bytes can never fit the pool is refused at once like a file over `limits.file-size`: the daemon answers 413 naming `spill.space`; `debar scan` and the library report `spill.space` reached and the file not wholly scanned.
- **An unannounced stream** claims its own bytes under the spill wait. While it waits Debar stops reading the socket, and only then does the daemon pause the sender's stall, rate and idle clocks, because the stall is Debar's.

Longer `spill.wait` means fewer `spill-short` errors under bursts and slower answers; shorter means faster failures that the caller retries. It is kept under callers' timeouts.

### The invariants

| # | Invariant | Checked by |
| --- | --- | --- |
| **I1** | **Under `temp-file`, the caps never change a scan's result while they hold its worst case,** `128 × P + M ≥ W + X + O`: for the same bytes and settings, every memory cap and disk cap gives the same objects and views handed to matching, with the same bytes; the same records, findings (`spill-fallback` aside), verdict and ending; the same work charged and read allowance used; and the same cut by a tight scan time limit. Caps below that change the result only as "Kept bytes" says, the same on every run: extra content past its allowance first, then required content past the caps | the oracle, runs A, B, B′ and B″ |
| **I2** | **Under `memory-only`, a result depends only on the bytes and the settings.** Its three possible losses are limits reached, each leaving a file with nothing detected not wholly scanned: the scan time limit, since producing again is charged; `memory.produced-bytes`, when a chain's decoders or histories, or an intermediate, do not fit; and `stream.memory`. `memory-only` with `limits.scan-time` unbounded is refused: at start when it is set for the process, and with an error naming both settings, never a verdict, when a request sets it | runs C, C′ and E |
| **I3** | **Load may make a scan wait, or fail with a retryable error, and never changes a verdict** (Constitution §16). The waits are the admission queue and the spill wait; the retryable errors are `spill-short`, `spill-disk-full`, `spill-write-failed`, `spill-unreadable` and the watchdog's `scan-wall-time`, which is off by default. A detection made before such an error is reported with it. Extra content never waits and never makes a scan fail | the spill and admission tests |
| **I4** | **Under `temp-file` each object is produced once,** and once more at most after a failed opening; **under `memory-only` a pass costs one production** | the oracle counts productions per pass |
| **I5** | **Everything Debar knows it did not hand to matching is a record with its cause,** of one closed type matched with no catch-all arm. Parts never yielded are caught only by the comparison harness's object comparison; a packed executable's unpacked content is the known exception | the records requirement; the harness |
| **I6** | **A compatibility alert is decided by the trigger rules the signature-format part compiled into the image,** evaluated by the scan core over the scan's records and facts; nothing at scan time calls a part | the part's tests per trigger rule; the scan core's tests per kind of rule; the harness |
| **I7** | **A scan's kept chunks never pass `W` for required content, nor `K` in all** | a property test over generated files nested as deep as `limits.depth` allows, with a view at every other level, every limit's overshoot taken and extra content filling its allowance, at the default limits and lowered ones |
| **I8** | **Only a chunk's last sealed ciphertext opens** | the ciphertext-replay test: a chunk sealed again (appended to, or its slot reused) with an older ciphertext of it, or another slot's, written back fails to open, and its object is produced again or the scan gives `spill-unreadable` |

A file that changes in place while keeping its length is not detected, and is outside I1 and I2; a change of length is the error `changed-while-scanned`.

### What is not scanned, and how it is reported

Everything Debar knows it did not hand to matching is a **record** with its cause, folded to one per parent object and cause, with a count and the first and last index. A scan ends limit-reached when a limit is reached, naming it, incomplete when it fails, naming the failure, and complete otherwise. Its verdict is **nothing found** only when nothing was detected and the whole file was scanned (no limit reached, no failure and no record), or the file is too small to scan; with nothing detected otherwise, it is **not wholly scanned**. A detection is never thrown away: one made before a limit or a failure is reported, and detected wins over not wholly scanned.

| Cause | Meaning | How the scan ends |
| --- | --- | --- |
| **a limit** (the setting) | a limit stopped or cut content there: the scan time limit, `limits.depth`, `limits.file-size` and the like; under `memory-only`, `memory.produced-bytes` and `stream.memory`; `spill.space`, when the caps are below required content's worst case; and for extra content, `limits.extra-size`, `spill.space` where the caps shrink its allowance, or `limits.added-scan-time` | limit-reached |
| **a bound that fails the scan** (the setting) | `limits.reads-per-scanned-byte` or `limits.module-outputs` passed | incomplete, naming the setting |
| **not built** | required content Debar does not produce yet, a Constitution §1 floor gap tracked per part | as the rest of the scan |
| **unsupported** | inside a supported structure, content stored by a method no supported format defines a way to open, such as a member compressed by an unknown method | as the rest of the scan |
| **encrypted** | content that needs a key; whatever the signatures expect to see without one is still matched | as the rest of the scan |
| **damage** | a data error that ends a walk or a decode before its object's end, leaving the rest; it also gives a `broken-structure` finding | as the rest of the scan |

- **Not records.** An object of no recognised kind: its own bytes are all it holds, and they are matched whole. Content whose decoding gives only pixels or sound samples: its encoded bytes are the object. Damage a module reads past, losing nothing: only the `broken-structure` finding.
- **Extra content left out** is reported as an `extra-not-scanned` finding with its cause; being content left unscanned, it leaves a file with nothing detected not wholly scanned, and it never changes what required content gives.
- **Encrypted, per format.** A ZIP entry is matched header and ciphertext together; a password from a password database, and a PDF with an empty user password, are *not built*.
- **Not built.** A missing kind of object (RAR, 7z, CAB) is always reported. A missing view, step or fact is reported only when the image holds a signature that could observe it (Constitution §2).
- **Failures.** A failed scan keeps every detection made before it, and with nothing detected is not wholly scanned. Retryable, caused by load or the machine's state: `spill-short`, `spill-disk-full`, `spill-write-failed`, `spill-unreadable`, `scan-wall-time`. Not retryable: `unopenable`, `unreadable`, `changed-while-scanned`, `store-bound-exceeded`, and the bounds that fail a scan. The daemon answers a failed scan with nothing detected 503 with `Retry-After` when its failure is retryable and 500 when not, and a failed scan with a detection with its result: the detections, ended incomplete. Disk failure is any read or write error on the spill other than a shortage.
- **In the result stream,** a `not-scanned` finding has `parent`, `what` (`parts`, `object`, `rest`, `view`, `step`, `fact`), `count`, `first`, `last` and `cause` (`setting`, `not-built`, `unsupported`, `encrypted`, `damage`); `broken-structure`, `spill-fallback` and `extra-not-scanned` are findings; and each result has its verdict and how it ended, with its failure's `type` when it is incomplete.

### Compatibility mode, and the two work budgets

- **A compatibility package cannot set `memory-only`,** and refuses caps that do not hold the worst case: start refuses `128 × P + M` below `W + X + O` for the limits it maps, and so does each request whose limits it maps, with an error, never a verdict. So I1 holds for every compatibility scan.
- **Two work budgets, in both modes.** `limits.scan-time` is charged for producing and matching required content, and is calibrated to at least the reference scanner's time. `limits.added-scan-time` (equal to `limits.scan-time` by default) is charged for extra content, in object order; when it is spent only extra content ends, with `extra-not-scanned`.
- **The limits ledger** counts required content as the signature format counts it. Reading again and extra content never count.
- **Alerts.** The signature-format part compiles its format's trigger rules for the limits-exceeded, encrypted-content and broken-content alerts into the image, as data: which records and facts raise each alert, such as counts, declared sizes and the site and kind of each check, and at what threshold. The scan core evaluates them over the scan's records and facts, format-blind, with running totals per kind of rule in a closed match with no catch-all arm, each alert behind its option, so a threshold the format alerts on is seen even where Debar scans past it. Nothing at scan time calls a part (Constitution §10, §11). The format's rules are in its study notes.
- **From cause to compatibility result:** a limit the format defines gives the format's result with its alert; Debar's own bounds (below) never bind before required content is matched; not built is a known floor gap; unsupported or encrypted content gives the format's result, with an alert only by its rules; damage gives the format's result, or the reference scanner's own error where it returns one; and a scan not wholly scanned gives what the format's report gives it.

| Debar's own bound | Why it never binds first |
| --- | --- |
| `limits.depth` | at most 99, below the format's own recursion cap (study, "Scan limits") |
| `limits.module-outputs` | a harness case at the default |
| `limits.reads-per-scanned-byte` | only logical reads count; a harness case |
| the kept bound | required content never keeps more than `W` |
| `limits.intermediate-size` | its default is the largest state the format allows |
| `spill.space` and `memory.produced-bytes` | a package refuses caps below the worst case, so they act only by waiting, a retryable error or a 503 at admission; a package sets `spill.space` from its mapped limits, or `unbounded` when a limit is |
| `memory.budget` | it acts only by a 503 at admission |
| `daemon.scan-wall-time` | off by default; a retryable error, never a result |

### The oracle

The produced-bytes oracle, under "What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held", compares runs of the same bytes and settings, one scan at a time. It covers records, findings, the verdict and ending, work charged, read allowance used, the cut of a tight scan time limit and productions per pass.

| Run | Settings | Must give |
| --- | --- | --- |
| A | `memory.produced-bytes` unbounded | — |
| B | `memory.produced-bytes` 0, `temp-file`, `spill.space` ample | exactly A |
| B′ | as B, with `spill.space` below required content's worst case | A, less the required content the caps cannot hold, each refused at the same point on every run with `spill.space` reached |
| B″ | as B, with `spill.space` holding required content's worst case but not the whole extra allowance | A's required content exactly; extra content past the smaller allowance `extra-not-scanned`, with the verdict and ending the report's rules give |
| C | `memory-only`, a cap that holds the largest decoder chain | exactly A, or the scan time limit reached |
| C′ | `memory-only`, `memory.produced-bytes` 0 | as C, or `memory.produced-bytes` reached where decoders, histories or an intermediate do not fit |
| D, E | as a stream, the smallest `stream.memory`, `temp-file` or `memory-only` | exactly A; or, under `memory-only`, a subset with each gap `stream.memory` reached |

Fuzz inputs are bounded in length, limits and run time.

### Settings and memory

The settings this design adds join the settings table (`crates/interfaces/src/settings_table.rs`), the home of every setting's default and description, in the build step that adds each ([ROADMAP.md](./ROADMAP.md), "Where an object's bytes live: build order"):

| Setting | What it bounds or decides |
| --- | --- |
| `spill.mode` | whether a scan may write to disk (`temp-file`) or produces again instead (`memory-only`) |
| `spill.directory` | where the private spill directory is made |
| `spill.space` | the spill all of one process's scans hold at once |
| `spill.wait` | how long one scan waits for spill space in all |
| `stream.memory` | the window of a stream's own bytes held in memory |
| `limits.extra-size` | the extra content one scan keeps at once |
| `limits.added-scan-time` | the work on extra content |
| `limits.intermediate-size` | one decoder's state that is not output |
| `memory.read-ahead` | the plain pages the store keeps open for a worker, at least the touch model's |
| `memory.page-pool`, `memory.whole-object-search` | per worker, whole-object matching's page pool and the object it holds whole |

Not settings: the kept bound, computed from the limits; the touch model's size and a miss's weight, constants of the charge like its rates; and a decoder's fixed state, which the decoders built decide and which bounds nothing.

**Peak memory.** A running scan holds at most its fixed state; `memory.produced-bytes`; its chunk table, 16 bytes per kept chunk, so `16 × K` bytes at most (171 KiB at the default limits); a stream's `stream.memory`; and, for its one worker, `memory.page-pool + memory.whole-object-search + memory.read-ahead` and the worker's fixed state, which under `temp-file` holds the one live decoder. Under `memory-only` a regenerated chain's decoders and histories are inside `memory.produced-bytes`. The process holds one locked page of keys for every 128 scans. The byte store is built to keep every 32 MiB memory requirement (in `specs/start-and-memory.lazyspec.md`, `specs/container-parts.lazyspec.md` and `specs/scan-limits.lazyspec.md`) at the defaults, and measured against them.

**When the spill directory is in memory,** the spill is memory. Debar reads the ceiling from the cgroup's memory limit and takes as `P` the smaller of `spill.space` and that ceiling less the process's peak without spill, so a scan never spills into an out-of-memory kill: what the ceiling cannot hold is `spill.space` reached, the same on every run, or a shortage of disk. Start is never refused for it; start and `debar settings` warn when that `P` is below the worst case, and `debar settings` says the spill is in memory. A deployment that scans small files spills nothing, so it spends nothing there.

**The spill directory** defaults to `/var/tmp`, which the filesystem standard keeps on disk, where `/tmp` is often memory. At start Debar makes a private 0700 directory in it under a random name, created exclusively and made again under a new name on a clash, holds a lock on it, and first sweeps earlier directories whose lock is free, touching only its own name pattern, its own user and mode 0700, by descriptor, following no symbolic link. Each spill file is created unnamed or, where the filesystem has no unnamed files, exclusively under a random name and unlinked at once; one left by a process killed in between goes with the next start's sweep. The start probe makes a file the same way and writes and reads back a sealed chunk.

**Recipes.** On a serverless function: `spill.directory=/tmp`, with temporary storage raised to cover `spill.space`. On a container platform whose filesystem is memory: `temp-file`, memory sized to the peak plus `spill.space`, and request concurrency equal to `threads.scans`. Neither lowers `limits.scan-size`. The documentation's "Sizing memory and disk" page, linked from the settings reference and `debar settings`, gives each cap's bound, how to size it, what happens past it in each mode, and that a spill shortage is a retryable error; the sizing calculator uses the same formulas.

### Encryption of the spill

The spill is always encrypted; there is no setting to turn it off.

- **Each 4 KiB page of a chunk is sealed on its own** with an authenticated cipher (AES-256-GCM or ChaCha20-Poly1305, chosen by measurement on both architectures), so a read opens only the pages it needs. A chunk is sealed whole each time it is written, with the next value of a per-scan seal counter kept in memory that only increases; a page's nonce is that value and the page's index. The associated data binds a page to its object, whose identifier is never reused within a scan, to its chunk's position in the object, and to its index and length.
- **A page opens only with its chunk's last seal.** The scan's chunk table keeps, for each spilled chunk, its slot and the counter value of its last seal, and a page is opened only with that value, so an older ciphertext of the same chunk, or one from another slot, written back fails to open (I8).
- **A page that fails to open** frees its object's spilled chunks, and the object is produced once again, uncharged and outside the touch model, with a `spill-fallback` finding. A second failure, or a failure in a stream's own bytes, is the error `spill-unreadable`.
- **The keys** come from the randomness gate, one per scan, and are never written. They sit on a page of their own, locked in memory so it is never swapped, excluded from core dumps and cleared when dropped; one page holds the keys of 128 scans. Start is refused, naming the memory-lock limit, when that page cannot be locked.
- **Only the platform layer's spill makes spill files,** and the dependency bans keep the cipher crates there.
- **Its cost** is measured in instructions per MiB and wall-clock time, sealing and opening, against a cipher that does nothing. A cost above 1 % of a spilled byte's scan on any corpus kind is taken to the owner before the spill gate merges.

## What is not settled here

This document fixes the layers, the direction of dependency, and where an object's bytes live. The inside of each layer is designed when its piece of work starts, agreed with a person, and what it builds is specified in `specs/`. How layers map to crates is decided with the first crate. The candidates under consideration are in [ROADMAP.md](./ROADMAP.md).
