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

One design decides where every object's bytes are kept during a scan, how content not handed to matching is reported, and how bytes written to disk are protected. It spans the platform layer (the spill), the scan core (the byte store) and the format-module interface. The principles are in [PRODUCT.md](../PRODUCT.md), "Where a scan's bytes live"; what is built so far is in [ROADMAP.md](./ROADMAP.md).

Two words are used throughout:

- **Required content** is what the loaded signatures expect to see: members, decoded streams, page text, macro text, and every other object and view Debar must hand to matching so that no detection is lost (Constitution §1, §2). `limits.scan-size` counts it as the signature format counts it.
- **Extra content** is what Debar hands matching beyond that (Constitution §2, "Debar may hand matching more").

### Sources and residences

Every object has a source:

- a scanned file, read again by position;
- a stream, which arrives once;
- a window: one range of its parent, or a chain of ranges of its parent (such as an OLE2 stream following its sector chain), read in place and never kept;
- produced bytes: decoded, extracted or normalised by a format module.

The scan core alone gives each object a residence. Format modules never see the caps: a module hands the scan core a producer, or asks it to keep an intermediate, and every module walk ends with an outcome value.

| Residence | Where | When |
| --- | --- | --- |
| **in place** | the scanned file, or a parent in place, held or spilled | the scanned file, and a window of such a parent |
| **held** | memory | chunk by chunk, while `memory.produced-bytes` has room |
| **spilled** | the scan's encrypted spill file | under `spill.mode = temp-file`, chunks `memory.produced-bytes` cannot hold |
| **regenerated** | decoded again from its start | under `spill.mode = memory-only`, objects `memory.produced-bytes` cannot hold |
| **stream window** | memory | a stream's last `stream.memory` bytes |
| **gone** | nowhere | a stream's earlier bytes under `memory-only` |

- **Held or spilled is decided per 128 KiB chunk.** A window of a parent that is spilled or regenerated takes the same order; the window held in memory is the first rung of this one ladder.
- **Only the store reads again.** Holding, spilling, reading back, decoding again, pages and read-ahead go through the store's own reads, which the read allowance (`limits.reads-per-scanned-byte`) does not count. Each logical read counts once: a pass, or a module's read of a range.
- **The work charge is taken above the store.** The scan time limit is charged where an object's content is read, decoded, digested and matched, never for what the store does to keep, spill or read back bytes, so under `temp-file` the charge does not depend on residence. Under `memory-only`, decoding again is a decode like any other and is charged.
- **The first production of an object runs to its end, unless the scan stops.** A sequential pass costs one production: an object read again has one live producer, kept across the pass's reads.
- **Decoder history reads back from the store, within a bound.** Under `temp-file`, a decoder whose history fits in two chunks (deflate, deflate64) reads it from the object's current and previous chunk, kept in plain form in the worker's fixed state. A longer history, such as an LZMA dictionary, is an intermediate.
- **Access to a kept intermediate is charged per chunk touched,** held or spilled alike. A touch is a miss in a fixed model of a cache of plain chunks: least recently used, one per scan, reset when the scan starts, holding `⌊memory.read-ahead ÷ 128 KiB⌋` chunks and at least one, and touched in object order also when a scan runs on several threads. `memory.read-ahead` is a fixed input of the charge, not a cap. Each miss is charged a light weight, set when the byte store is built so that reading an ordinary large dictionary at random stays within the reference scanner's reach at the scan time limit's calibration.
- **A chain window is charged by the same model, whether its parent is held or spilled.** A chain of ranges of lengths Lᵢ misses at most `Σ(⌈Lᵢ / 128 KiB⌉ + 1)` chunks. A single range needs no model: it is read straight through by passes already charged per chunk.
- **Under `temp-file`, two productions repeat work, each named and bounded:**
  - **A spilled chunk that fails verification.** Its failed chunks are freed and its object is produced again once, uncharged and leaving the touch model untouched, with a `spill-fallback` finding and the verdict unchanged. A second failure, or a failure in a stream's own bytes, is the error `spill-unreadable`.
  - **A web page's views.** The web-page module produces its views on demand, one at a time, in the format's order: the CSS `url(data:)` objects, scanned during the first pass; the page without comments; the page without tags; its scripts, produced once and matched as a web page and as text; then the `data:` URI files, in a fourth pass run only for a page whose first pass found a `data:` URI. The first pass runs the whole normaliser and emits the CSS objects; each later pass normalises the page again, carries the CSS objects' outcome, and emits no objects but the `data:` files. Each pass is charged like any other work on the page, so a page is normalised at most four times. The `data:` files are skipped after any view that ends other than in success (a refused push, the scan time limit, a detection without every match, a trusted match), and not for an empty view or a view left out for `limits.page-without-tags-size`.
- **Under `memory-only`, content produced from a stream is read once, front to back.** A second read gives a `stream.memory` record.

### Kept bytes

`limits.kept-size` bounds the bytes one scan keeps at once, held or spilled: produced objects, kept intermediates, views and extra content. It counts physical units: each object rounded up to whole 128 KiB chunks with a 16-byte tag per chunk, intermediates the same way inside `limits.intermediate-size`, and the scan's holding of spill in whole steps. Small objects are not packed into shared chunks, so each chunk is freed with its object.

Parts are pulled one at a time and each is scanned before the next; windows are never kept, and a module keeps nothing between pulls except through the store. So at most three kept objects per level are alive at once, intermediates aside: the object being read, the part being produced from it, and, during a web page's first pass, a CSS object. Rounding therefore costs at most `3 × (limits.depth + 1)` chunks.

**Required content is never refused for room.** Start refuses a `limits.kept-size` below the most required content can keep alive at once, naming the setting. That most is the sum, in chunks with their tags, of:

- `limits.scan-size`;
- `limits.intermediate-size`;
- the live views: each kept up to `limits.file-size` and no further, one per pass, and a view below another sits at least two levels down, so at most `(⌊limits.depth / 2⌋ + 1) × limits.file-size`;
- the rounding term, `3 × (limits.depth + 1)` chunks;
- the overshoot: a module may write up to one step past a limit before checking it, so `(limits.depth + 1) ×` the largest step among the modules built (8,192 bytes for gzip and bzip2).

The default of `limits.kept-size` is that sum at the default limits plus `limits.extra-size`, the headroom for extra content. A large value costs nothing by itself: space is used only as content is kept.

**Extra content gets only the headroom.** It is admitted against `limits.kept-size` less required content's worst case, in object order, which threads within one scan keep. It is never kept at the cost of required content, and required content never waits for it. An addition that does not fit is not matched and gets an `extra-not-scanned` finding; the verdict is unchanged. `limits.extra-size` also bounds extra content when every other limit is unbounded.

Every kept byte is admitted against `limits.kept-size` before it is written. A construction bound exceeded anyway is a defect in Debar: the scan ends with the error `store-bound-exceeded` (Constitution §15), never a verdict.

### The spill

A scan's spill file is created at its first spilled chunk, unnamed, in the private spill directory, and grows in steps of 16 MiB, a layout unit. A scan that never spills uses no spill space. All scans' spill together is capped by `spill.space`. Chunks freed inside a scan are reused within its own steps; whole steps return to the shared pool when the scan ends.

- **Each step is claimed on disk when it is granted.** At start, a probe creates a file the way the spill will (unnamed, or else named exclusively in the private directory and unlinked at once) and tests claiming space on it; start is refused, naming the directory, only where that fails on the path the spill would actually use. A later out-of-space error, which a copy-on-write filesystem can still give, is `spill-write-failed`.
- **`spill.space`'s default** is the `limits.kept-size` default, plus a stream's own bytes (`limits.file-size − stream.memory`), less `memory.produced-bytes`, plus one step, rounded up to whole steps. At the defaults the two caps together cover one scan's worst case, so no record naming `spill.space` can be reached. Start and `debar settings` warn when `spill.space + memory.produced-bytes` is below that worst case, and when the directory's free space is below `spill.space`.

Two waits bound a scan's need for room:

| Wait | When | Bound | Order | When it runs out |
| --- | --- | --- | --- | --- |
| **The admission queue** | before a scan starts: every scan permit is taken (`threads.scans`), its worst case does not fit what is left of `memory.budget`, or a stream's own-bytes reservation does not fit what is left of `spill.space` | `daemon.queue` places and the queue's time | arrival order | 503 with `Retry-After`. `debar scan` waits with no time bound, being its only caller |
| **The spill wait** | during a scan that needs another step while `spill.space` or the disk is short | `spill.wait`, a total per scan across all its waits | by admission time, oldest first | `spill-short`, or `spill-disk-full` when the disk is what is short |

The spill wait's rule:

1. **Can it ever fit?** A scan whose holding (its granted steps, plus a stream's own-bytes reservation) plus the step exceeds `spill.space` never can. The content it cannot keep gets a record naming `spill.space`, and the verdict is *incomplete*, at once, without waiting. This depends only on the file and the settings.
2. **One order, by age.** Steps asked for by running scans and admission reservations for new streams are served oldest first; while an older scan waits, no younger request is granted. A retried scan is admitted afresh, as the youngest.
3. **Wound-wait, for a shortage in the pool only.** When `spill.space` is short and every scan holding space is itself waiting, the youngest waiter that holds space fails with `spill-short` and frees its holding; the rule is then checked again. The oldest waiter, and a waiter holding nothing, are never failed this way, and a shortage on the disk never fails another scan.
4. **A waiter short of disk.** A scan waiting while no other scan holds space, or whose claim on disk was refused, is short of disk, which is outside Debar. It waits up to `spill.wait`, then gets `spill-disk-full`.
5. **Freed space** returns to the pool and is granted again in age order.

Whenever enough is freed for its step, the oldest waiter makes progress: waiting scans never deadlock, and waiting changes timing only, never a result.

By interface:

- **`debar scan` and the library's scan of paths** put a file scan ended by `spill-short` back in the admission queue instead of reporting it. This ends: `spill-short` comes only from other scans holding space, the oldest scan is never wounded, and a scan alone fits, so each round completes at least the oldest file. `spill-disk-full` is reported at once as an error record naming the spill directory, and `debar scan` exits 3; re-queueing it could loop on a disk that stays full.
- **Streams cannot start over.** Standard input, the library's streamed scan and the daemon give a retryable error (the daemon a 503 with `Retry-After`).
- **An announced stream's own bytes** beyond `stream.memory`, up to its announced length, are reserved and claimed on disk at admission, in the same age order, so its reception continues while its scan waits for spill for produced content. A disk too full for it waits in the admission queue. A reservation that can never fit is refused at once like a file over `limits.file-size`: the daemon answers 413 naming `spill.space`; `debar scan` and the library report *incomplete* naming it.
- **An unannounced stream** claims its own bytes on demand under the spill wait. While it waits Debar stops reading the socket, and only then does the daemon pause the sender's stall, rate and idle clocks, because the stall is Debar's.

Longer `spill.wait` means fewer `spill-short` errors under bursts and slower answers; shorter means faster failures that the caller retries. It is kept under callers' timeouts.

### The invariants

| # | Invariant | Checked by |
| --- | --- | --- |
| **I1** | **Under `temp-file`, the caps never change the result of a scan that completes,** while `spill.space + memory.produced-bytes` covers required content's worst case plus `limits.file-size − stream.memory`. For the same bytes and settings, with `memory.read-ahead` held equal, every memory cap and disk cap gives the same objects and views handed to matching, with the same bytes; the same records and verdict, `spill-fallback` findings aside; the same work charged and read allowance used; and the same cut by a tight scan time limit | the oracle, runs A and B |
| **I2** | **Under `memory-only`, a result depends only on the bytes and the settings.** Its three possible losses are each a record and *incomplete*: the scan time limit, since decoding again is charged; `memory.produced-bytes`, when a chain's decoders or an intermediate do not fit; and `stream.memory`. `memory-only` with `limits.scan-time = unbounded` refuses to start | run C |
| **I3** | **Load may make a scan wait, or fail with a retryable error, and never changes a verdict** (Constitution §16). The waits are the admission queue and the spill wait; the retryable errors are `spill-short`, `spill-disk-full`, `spill-write-failed`, `spill-unreadable` and the watchdog's `scan-wall-time`, which is off by default | the spill and admission tests |
| **I4** | **A sequential pass costs one production** | the oracle counts productions per pass |
| **I5** | **Everything Debar knows it did not hand to matching is a record with its cause,** of one closed type matched with no catch-all arm. Parts never yielded are caught only by the comparison harness's object comparison; a packed executable's unpacked content is the known exception | the records requirement; the harness |
| **I6** | **A compatibility alert is decided only by the signature-format part, from the format's own running totals** | the part's tests per trigger; the harness |

A file that changes in place while keeping its length is not detected, and is outside I1 and I2; a change of length is the error `changed-while-scanned`.

### What is not scanned, and how it is reported

Records are folded to one per parent object and cause, with a count and the first and last index. A record whose cause makes the verdict *incomplete* does so only when nothing is detected: detected wins, and a scan that leaves required content unscanned is never reported as nothing found.

| Cause | Meaning | Verdict |
| --- | --- | --- |
| **a limit** (the setting and its value) | a limit stopped there, such as the scan time limit, the read allowance or `limits.module-outputs` | *incomplete* |
| **`memory.produced-bytes`** | under `memory-only`, a chain's decoders or an intermediate do not fit | *incomplete* |
| **`stream.memory`** | under `memory-only`, a stream's bytes had left the window | *incomplete* |
| **not built** | required content Debar does not produce yet, a Constitution §1 floor gap tracked per part | *incomplete* |
| **unsupported** | content no supported format defines a way to open | *incomplete* |
| **encrypted** | content that needs a key; whatever the signatures expect to see without one is still matched | *incomplete* |
| **damage** | a supported structure or method meets a data error | a `broken-structure` finding; the verdict is unchanged |

- **Encrypted, per format.** A ZIP entry is matched header and ciphertext together; a password from a password database, and a PDF with an empty user password, are *not built*.
- **Not built.** A missing kind of object (RAR, 7z, CAB) is always reported. A missing view, step or fact is reported only when the image holds a signature that could observe it (Constitution §2).
- **Errors are not verdicts.** Retryable, caused by the machine's state, the daemon answering 503 with `Retry-After`: `spill-short`, `spill-disk-full`, `spill-write-failed`, `spill-unreadable`, `scan-wall-time`. Not retryable, the daemon answering 500: `unopenable`, `unreadable`, `changed-while-scanned`, `store-bound-exceeded`. Disk failure is any read or write error on the spill other than a shortage.
- **In the result stream,** a `not-scanned` finding has `parent`, `what` (`parts`, `object`, `rest`, `view`, `step`, `fact`), `count`, `first`, `last` and `cause` (`setting`, `not-built`, `unsupported`, `encrypted`); `broken-structure`, `spill-fallback` and `extra-not-scanned` are findings; an error record has its `type`.

### Compatibility mode, and the two work budgets

- **A compatibility package cannot set `memory-only`,** so I1 holds for every compatibility scan that completes.
- **Two work budgets, in both modes.** `limits.scan-time` is charged for producing and matching required content, and is calibrated to at least the reference scanner's time. `limits.added-scan-time` (equal to `limits.scan-time` by default) is charged for extra content, in object order; when it is spent only extra content ends, with a record.
- **The limits ledger** counts required content as the signature format counts it. Reading again and extra content never count.
- **Alerts.** The signature-format part evaluates its format's trigger rules for the limits-exceeded, encrypted-content and broken-content alerts, each behind its option, from facts the modules report (counts, declared sizes, and the site and kind of each check), keeping its own running totals in a closed match with no catch-all arm. The format's rules are in its study notes.
- **From cause to compatibility result:** a limit the format defines gives the format's result with the part's alert; Debar's own bounds (below) never bind before required content is matched; not built is a known floor gap; unsupported or encrypted content gives the format's result, with an alert only by the part's rules; damage gives the format's result, or the reference scanner's own error where it returns one.

| Debar's own bound | Default | Why it never binds first |
| --- | --- | --- |
| `limits.depth` | 16, at most 99 | below the format's own recursion cap (study, "Scan limits") |
| `limits.module-outputs` | 100,000 | a harness case at the default |
| `limits.reads-per-scanned-byte` | 8 | only logical reads count; a harness case |
| `limits.kept-size` | required content's worst case plus `limits.extra-size` | start refuses a value below the worst case |
| `limits.intermediate-size` | measured with the byte store | a harness case |
| `memory.decoder` | the largest fixed state among the decoders built | it bounds fixed state only; state that grows with the input is an intermediate, so no valid stream is refused for it |
| `spill.space` | as above | under a compatibility package start refuses `spill.space + memory.produced-bytes` below the worst case, so it acts only by waiting, a retryable error or a 503 at admission; a package sets it from its mapped limits, or `unbounded` when a limit is |
| `memory.budget` | unset | it acts only by a 503 at admission |
| `daemon.scan-wall-time` | off | a retryable error, never a result |

### The oracle

The produced-bytes oracle, under "What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held", compares runs of the same bytes and settings. It covers records, work charged, read allowance used, the cut of a tight scan time limit and productions per pass.

| Run | Settings | Must give |
| --- | --- | --- |
| A | `memory.produced-bytes` unbounded | — |
| B | `memory.produced-bytes` 0, `temp-file`, `spill.space` ample | exactly A |
| B′ | as B with `spill.space` too small, through the library's scan of one file, which reports rather than re-queues | exactly A; or `spill-short`; or, when the need can never fit, *incomplete* with a `spill.space` record |
| C | `memory-only`, a cap that holds the largest decoder chain | exactly A, or *incomplete* at the scan time limit with its record |
| C′ | `memory-only`, `memory.produced-bytes` 0 | as C, or a `memory.produced-bytes` record for decoders or an intermediate that do not fit |
| D, E | as a stream, the smallest `stream.memory`, `temp-file` or `memory-only` | exactly A; or, under `memory-only`, a subset with each gap a `stream.memory` record |

Fuzz inputs are bounded in length, limits and run time.

### Settings and memory

| Setting | Default | What it bounds |
| --- | --- | --- |
| `memory.produced-bytes` | 16 MiB | produced bytes and intermediates held in memory; under `memory-only`, also a regenerated chain's decoders |
| `spill.space` | as above | the spill all of one process's scans use at once |
| `spill.mode`, `spill.directory` | `temp-file`, `/var/tmp` | whether a scan may write to disk, and where |
| `spill.wait` | 30 s | how long a scan waits for spill space in all |
| `limits.kept-size` | as above | the bytes one scan keeps, held or spilled |
| `limits.extra-size` | 64 MiB | extra content within `limits.kept-size` |
| `limits.intermediate-size` | measured with the byte store | the intermediates one scan keeps |
| `limits.added-scan-time` | equal to `limits.scan-time` | work on extra content |
| `memory.decoder` | the largest fixed state among the decoders built; start refuses less | one live decoder's fixed state |
| `memory.page-pool`, `memory.whole-object-search`, `memory.read-ahead` | 4 MiB, 4 MiB, measured with the byte store | per scan worker; `memory.read-ahead` also sizes each scan's touch model |

A running scan's peak memory is its fixed state, plus `memory.produced-bytes`, plus, for each of its workers (`threads.per-scan`), `memory.page-pool + memory.whole-object-search + memory.read-ahead + memory.decoder` and the worker's fixed state. The byte store is built to keep every 32 MiB memory requirement (in `specs/start-and-memory.lazyspec.md`, `specs/container-parts.lazyspec.md` and `specs/scan-limits.lazyspec.md`) at the defaults, and measured against them.

When the spill directory is in memory, the spill is memory: Debar reads the ceiling from the cgroup's memory limit, counts `spill.space` in the peak, refuses start when that exceeds the ceiling or `memory.budget` (on a serverless platform the message links the serverless recipe), and `debar settings` says the spill is in memory.

**The spill directory** defaults to `/var/tmp`, which the filesystem standard keeps on disk, where `/tmp` is often memory. At start Debar makes a private 0700 directory in it, holds a lock on it, and first sweeps earlier directories whose lock is free, touching only its own name pattern, its own user and mode 0700, by descriptor, following no symbolic link. Each scan's spill file is created unnamed, or else with a random name exclusively and unlinked at once.

**Recipes.** On a serverless function: `spill.directory=/tmp`, with temporary storage raised to cover `spill.space`. On a container platform whose filesystem is memory: `temp-file`, memory sized to the peak plus `spill.space`, and request concurrency equal to `threads.scans`. Neither lowers `limits.scan-size`. The documentation's "Sizing memory and disk" page, linked from the settings reference and `debar settings`, gives each cap's bound, how to size it, what happens past it in each mode, and that a spill shortage is a retryable error; the sizing calculator uses the same rule.

### Encryption of the spill

The spill is always encrypted; there is no setting to turn it off.

- **Each 128 KiB chunk is sealed on its own** with an authenticated cipher (AES-256-GCM or ChaCha20-Poly1305, chosen by measurement on both architectures). The nonce is a per-scan counter kept in memory that only increases. The associated data binds a chunk to its object, whose identifier is never reused within a scan, and to its position and length.
- **The key** comes from the randomness gate for each scan and is never written. It sits on a page of its own, excluded from core dumps and cleared when dropped. It is not locked in memory; keeping swap private is the deployment's part.
- **Only the platform layer's spill makes spill files,** and the dependency bans keep the cipher crates there.
- **Its cost** is measured in instructions per MiB and wall-clock time, sealing and opening, against a cipher that does nothing, and is expected to be 0.1 to 5 % of a spilled byte's scan.

## What is not settled here

This document fixes the layers, the direction of dependency, and where an object's bytes live. The inside of each layer is designed when its piece of work starts, agreed with a person, and what it builds is specified in `specs/`. How layers map to crates is decided with the first crate. The candidates under consideration are in [ROADMAP.md](./ROADMAP.md).
