# Native mode's interfaces

One design for native steps 3 to 7 and the library a compatibility package links: how a stream is scanned, how the daemon runs scans for many clients at once, what it speaks over HTTP, when a stream is answered before it ends, how a one-shot scan runs on a serverless platform, and how a compatibility package reuses all of it. The principles are in [PRODUCT.md](../PRODUCT.md) ("Two modes", "Deployments", "Security model"); the build order is "Build order" at the end of this document, and piece 9's line in [ROADMAP.md](./ROADMAP.md) points here. It builds on [ARCHITECTURE.md](./ARCHITECTURE.md), "Where an object's bytes live", called "the byte-store design" below, and adds to it only the two failures in "Failures this design adds". The image a running process scans with is piece 8's ([updater.md](./updater.md)); this design only calls it.

**Against the security model**, this design touches scanned content (a stream is scanned under the same limits as a file), configuration and settings (the settings below, and what a request may set), results and logs (the daemon's results, logs, metrics and trace context), the daemon and its clients (every rule below), compatibility packages (the runtime and library they reuse, and the entry points they add) and temporary space (a stream's own bytes in the spill). It opens three entry points, each named there: the daemon's listeners, a descriptor a compatibility package receives, and a serverless invocation's input.

## The library

The interfaces layer has one library crate, `debar`, and everything else in the layer is built on it: `debar scan`, `debar serve`, `debar comparison-report`, `debar measure-scan` and every compatibility package. Its public interface is the stable contract a package links, versioned by semantic versioning and checked for breaking changes on every change. It holds:

- **A scanner**: the process's effective settings and piece 8's image, opened once. Each scan takes its image from piece 8's swap when it is admitted and keeps it to its end ("The image, and the seam with piece 8").
- **Four ways in**, each giving one result per file in the result stream's shape (`specs/scan-results.lazyspec.md`):
  - paths, walked as `debar scan` walks them, under the `walk.*` settings (the library opens a path only when its caller names it, which the daemon never does);
  - an opened file, which a package hands in for each file its own walk reaches and for each descriptor a client passes, checked to be a regular file before any read;
  - a stream, read from anything that reads bytes, with its length when announced;
  - settings per scan, only those marked per request, which may tighten a bound and never lift one past the process's own value.
- **Detections as they were made.** Beside each result, as a detail a caller may ask for, every detection in the order Debar's scan made it, repetitions included, so a package can write a line for each detection made. How often a name repeats and in what order follow Debar's own scan, not any other scanner's; native mode's own result stays the set of names Constitution §1 defines.
- **Admission**: the scan permits (`threads.scans`), `memory.budget`, the spill pool's reservations and the admission queue of the byte-store design's "The spill", the strict order, and the admission ticket. Every interface admits through it, so a package's queue behaves as the daemon's.
- **The daemon runtime** (below), which a package reuses with its own protocol.
- **The platform's directory gate**, re-exported for a package's own walk: open a directory, list its entries with their kind and file identity, and open an entry relative to its directory without following a link.

A C interface and bindings for other languages stay in [DEFERRED.md](../DEFERRED.md).

## Streamed input

A stream is a top-level object whose source is the stream (the byte-store design's "Sources and residences"). It arrives once, in order, through the input gate.

- **The scan pulls.** Nothing receives ahead of the scan: the scan's first pass asks for the stream's next bytes, and whoever supplies the stream (the daemon's connection thread, below, or standard input) reads them from their source only then, through the gate, under that supplier's stall bounds (the daemon's below; standard input has none). So a stream costs no memory beyond its scan's, and a sender is slowed by the scan, through the transport's own flow control, never buffered without bound. Once the first pass has read the stream to its end, the stream's source is free; the scan's later passes read the store.
- **What arrives is kept for the scan's later reads,** as the byte-store design says: the last `stream.memory` bytes in the stream window, and under `temp-file` the stream's earlier bytes in the spill, sealed once as they arrive, at most `S_o` steps; under `memory-only` they are gone, and a later read that needs them reaches `stream.memory`.
- **Announced or not.** A stream whose length is announced (an HTTP `Content-Length`, a library caller's length) has its spill steps reserved at admission and is refused there, before a byte is read, when it cannot fit: longer than `limits.file-size` gives at once the result a file of that length gets, and `S_o` above `P` the 413 of the byte-store design's "The spill". An unannounced stream (chunked HTTP, standard input, a package's chunked stream) claims its steps as it grows, under the spill wait, and reaching `limits.file-size` ends its reception with the result a file of that length gets. Until the byte store's step 4 builds the pool and the spill wait, a process spills for one scan at a time, as that build order says, which changes timing only.
- **A stream gets the result its bytes would get as a file,** whatever its chunking, the pauses between its bytes and the size of `stream.memory` under `temp-file` (oracle runs D and E). Its whole-file digests are taken on the first pass; its whole-file trust check runs when its last byte has arrived, so a stream is read to its end before it is answered, except where its answer is decided first (a refusal, `limits.file-size`, early verdict).
- **A stream that ends early** (fewer bytes than announced, or a sender gone) is the fault `stream-cut-short`; it carries every detection made, and nothing is answered to a sender that is gone beyond its log record.
- `debar scan -` scans standard input as one unannounced stream, named `stdin` in its result, or announced with `--stdin-length`.

## The daemon runtime

One runtime serves every daemon protocol: `debar serve`'s HTTP and a package's socket protocol. It runs on a fixed set of threads started through the threads gate, with blocking I/O through the platform's listener gate (the network gate's listening half) and deadlines on every read and write, and no asynchronous runtime.

| Thread | How many | Its one job |
| --- | --- | --- |
| **Acceptor** | one per listener | accept a connection and hand it to a free connection thread; when none is free, first reclaim the connection thread whose keep-alive connection has been idle longest, if any; otherwise apply the protocol's saturation rule (below) |
| **Connection threads** | `daemon.connections` | read requests through the protocol, admit their scans, supply each stream's bytes as its scan asks for them, and write replies as scans finish |
| **Scan workers** | `threads.scans` | run admitted scans, one at a time each; a scan permit is a worker |
| **Watchdog** | one | the deadlines that cannot be set on a socket, `daemon.scan-wall-time`, the admission queue's time and the drain |

- **Saturation, by protocol.** HTTP: the acceptor keeps the connections it cannot hand on in a set of at most `daemon.saturated-connections`, polled, never read beyond one request head, for at most 1 s each; it answers `GET /health`, `GET /ready` and `GET /metrics` among them from the runtime's own state, so probes are answered however busy the daemon is, and everything else with `503` and `Retry-After`, closed gracefully (below); the oldest is dropped when the set is full. A protocol whose clients expect to wait: the connection stays in the listen backlog (`daemon.backlog`) until a thread is free.
- **Several scans per connection.** A connection thread may have up to `daemon.scans-per-connection` scans in flight, each admitted on its own and run on its own worker, and writes each reply as its scan finishes, in completion order, numbered as its protocol numbers them. HTTP uses one at a time; a package's multi-file and session commands use as many as admission grants, so their parallelism stays. A stream's scan holds its connection's reads only until its first pass has read the stream's end, so later commands on the connection are read while it finishes.
- **Back-pressure.** A request waiting in the admission queue reads nothing of its body, so the sender is held by flow control while it waits. Connections beyond `daemon.connections` meet the saturation rule; requests beyond `daemon.queue`, or past `daemon.queue-time` in the queue, meet the protocol's retry answer with an admission ticket, or, for a protocol with no retry answer, wait their turn holding their connection, which `daemon.connections` still bounds (the byte-store design's "The spill").
- **Every sender is bounded in time, and only for its own slowness.** A request head must arrive within `daemon.head-time`. The gap and rate clocks count only time a connection thread spends blocked in a read waiting for bytes a scan asked for: a gap of `daemon.idle-time` with no byte, or fewer bytes than `daemon.minimum-rate` per second of that waiting, measured over each 10 s of it, ends the connection. The scan's own processing, admission and the spill wait never count, so the same sender gets the same answer on any machine (Constitution §16). Between requests on a keep-alive connection, `daemon.keep-alive-time` applies instead. A reply must be taken within `daemon.send-time`. Each of these is a log record naming the client's address and the clock that ran out, never a scan result.
- **A reply sent before the body ends is followed by a graceful close.** A refusal, a retry answer, a result decided before the stream's end (`limits.file-size`, early verdict) and a saturation answer each shut down the connection's writing side, then read and discard input for at most `daemon.discard-time` and `daemon.discard-bytes`, then close, so the client reads the reply instead of a reset. Such a connection never carries another request.
- **Per-scan limits.** Each scan carries the process's effective settings, tightened by the request where the protocol carries settings; admission computes the scan's peak and its spill need from those, so a request that tightens its limits is admitted sooner.
- **A scan that runs too long in wall-clock time,** past `daemon.scan-wall-time` when set, is stopped at the scan core's next work charge with the fault `scan-wall-time`.
- **Draining.** On `SIGTERM`, `/ready` answers `503` at once and new requests get the retry answer, while the listeners stay open so a load balancer still routing to the process is answered rather than refused; the scans in flight finish within `daemon.drain-time`, the queued requests get the retry answer, and the process exits 0. Scans still running at the end of the drain end with `shutting-down`, which is retryable.
- **Start.** The daemon prepares the spill under `temp-file` (the byte-store design), opens its listeners, starts its threads, applies its confinement ("Deployment setups and confinement") and asks piece 8's swap for its first image. Any failure of the other steps exits with a code naming which step failed; a missing image is not one. As updater.md says, a daemon with no image reports "no image" in its health, is not ready, answers a scan with the retry answer saying so, and becomes ready when the swap has its first image. A package keeps its own scanner's start failure for no databases, as its own stated behaviour.
- **Nothing kept.** No cache of results across requests, no content in logs or metrics, and a scan's memory and spill freed when it ends; one request's state never reaches another's result.
- **Its own footprint is budgeted** (Constitution §12): the time from start to ready, and the private memory of a ready daemon holding `daemon.connections` idle connections (each thread's stack and head buffer), are requirements of slice D2 within the readiness and private-memory budgets.

## The image, and the seam with piece 8

Piece 8 owns the image a running process scans with, format-neutral and in the library, so that any long-running program linking `debar` (the daemon, a package, a mail gateway's own process) switches image the same way: the shared image handle each scan holds from start to end, the check for a newly published image between scans, opening it off the scan path and swapping, draining scans on the old image, what happens when a new image will not open, holding at most two images within the memory budget, and the image's name, its databases' versions and its signatures' age. Its design is in [updater.md](./updater.md); nothing here specifies its internals.

Piece 9 only calls it:

- **A scan takes its image from the swap at admission** and gives it back when it ends, so every scan the daemon runs uses one image, and the daemon's own drain on `SIGTERM` is independent of an image drain.
- **The daemon gives the swap its points between scans,** wherever the swap's interface asks for them, and never opens, maps or swaps an image itself.
- **A package's reload command means "check now":** it asks the swap to check at once, and replies as its protocol says without waiting for the result.
- **Readiness and results report what the swap reports:** every result names its image, and `/ready` gives the current image's digest, its databases' versions, its signatures' age and a new image's failure to open, so a stale scanner is visible. A process is ready once its first image is mapped; a later failure to open a new image, and signatures older than `image.stale-after`, are reported there and never make `/ready` fail.

## HTTP

`debar serve` speaks HTTP/1.1 on the runtime. TLS, authentication and HTTP/2 are not in Debar: a proxy in front provides them (the deployment setups). The request head is read by a maintained parser with no I/O of its own, bounded as PRODUCT.md says; the body, `Content-Length` or chunked, is read by Debar's own reader through the gate.

| Request | Answer |
| --- | --- |
| `POST /v1/scan`, body the file's bytes, `Content-Type: application/octet-stream` or none | `200` with the file's result, as one JSON object in the result stream's shape: a verdict, or an error record for a fault. The verdict is in the body, never in the status, so every final result is a `200` |
| `GET /health` | `200` while the process runs its threads, answered by the acceptor when every connection thread is busy |
| `GET /ready` | `200` with the image's digest, its databases' versions, its signatures' age and the confinement in force once ready; `503` before ready and while draining; answered by the acceptor when every connection thread is busy |
| `GET /metrics` | when `daemon.metrics` is on, counts only, in the Prometheus text format: scans by verdict and ending, the admission queue's depth, retry answers by cause, connections ended by each clock, scan time by size class, and the image's signatures' age; never a name, a path or content |

- **The `v1` in a path is the HTTP API's surface version,** part of the compatible surface its clients depend on, so it is state, not journey (Constitution §17): it names the contract the daemon serves now. A contract that breaks it would be served beside it under its own version, never in its place.
- **A request carries no path and changes no state.** Per-scan settings come as query parameters by their scoped names (`?limits.scan-time=5s`), only those marked per request; any other is a `400` naming it. A `Debar-Name` header gives the name the result reports, escaped as results escape names. A W3C `traceparent` and `tracestate` are checked for size and form, carried into the scan's log records and returned on the reply, never interpreted.
- **Refusals,** each before a byte of the body is read and each followed by a graceful close: `421` for a `Host` outside `daemon.hosts`; `403` for any `Origin`; `415` for another content type, `multipart/*` or any `Content-Encoding`; `400` for a head that breaks HTTP/1.1, both `Content-Length` and `Transfer-Encoding`, two lengths, or a transfer coding other than `chunked`; `413` for an announced stream whose spill need passes `P` (a stream longer than `limits.file-size` is answered with its result, as a file is); `404` and `405` for anything else; `408` for a head past `daemon.head-time`.
- **Chunked bodies are bounded.** A chunk-size line longer than 1 KiB, a size of more than 16 hexadecimal digits or above `limits.file-size`, or trailers beyond the head's own bounds (16 KiB and 64 fields) is a `400`; chunk extensions are ignored within that line, and trailers are read and discarded.
- **Retry answers.** A full queue, a load failure and draining answer `503` with `Retry-After`, the admission ticket in `Debar-Admission-Ticket`, and, for a load failure, the detections so far marked partial; a client presents the ticket on its retry. A defect (`store-bound-exceeded`) answers `500`. Saturation at the acceptor answers `503` with `Retry-After` and no ticket.
- **`Expect: 100-continue`** is answered only once the scan is admitted, so a client that waits for it sends nothing while queued and reads any refusal before sending its body. The documentation recommends it for every upload larger than a few MiB.
- **Keep-alive.** A connection carries further requests in turn, idle between them no longer than `daemon.keep-alive-time`, and the acceptor reclaims the longest-idle one before it refuses a new connection; any reply sent before its request's body ended closes it gracefully.
- **The client.** `debar scan --daemon URL PATH...` sends each file to a daemon as a stream, never its path, and writes the daemon's results exactly as `debar scan` writes its own, with the same exit codes; it retries a `503` with its ticket after `Retry-After`, up to `daemon.client-retries` times.
- **Its overhead is budgeted** (Constitution §12): the throughput of scans through `POST /v1/scan` against `debar scan` over the same files is a requirement of slice H, its floor set from H's first measurement.

## Early verdict

With `stream.early-verdict` on, set per request, a stream is answered before its end only when no later byte could change the answer:

- one detection is asked for (not `matching.every-match`), and the detection is strong, with no heuristic-precedence rule that could still put another before it;
- **no trust rule of any kind could still apply** to the detecting object or to any object containing it whose bytes have not all arrived. Every object below the stream is produced to its end before it is scanned (the byte-store design), so its trust checks have run; the one object still arriving is the stream itself. It is ruled out in the simple safe form: the stream's length is announced; the image holds no false-positive hash for that length or for any length, so none could cover the stream as a parent; and, when the stream is typed as an executable, the image holds no certificate trust entry, since such trust covers the executable as a whole.

Then the answer is the one detection the whole scan would report first, as a final result (I3: a later load failure gives that answer). The daemon sends it and closes the connection gracefully without reading the rest. A compatibility package never answers early, since the protocols it translates expect the stream's end first.

## Serverless and one-shot

A serverless function scans one object per invocation with `debar scan`, in a process of its own; the daemon is not used. The image is mapped, not loaded, so a cold start is the process's start, the image's mapping and the pages the scan touches, within the readiness budget; the image ships inside the function's container image, on a read-only path, built by the operator's pipeline as [updater.md](./updater.md) says. The function's handler, outside Debar, fetches the object with the platform's own client and streams it into `debar scan -` with `--stdin-length`, and returns the result line, so Debar opens no network connection. Isolation is the platform's: one process per invocation, with nothing of a scan kept after it (the spill's keys die with the process).

**Sized or refused, after a sweep.** At start, under `temp-file`, `debar scan` first runs the byte-store design's sweep of the spill directory, removing what an earlier invocation killed at its time limit left behind, and only then checks its sizes: it refuses, naming the documentation's recipe, when the memory the process may use (its control group's limit, read through the filesystem gate) is below one scan's peak, or the spill directory's free space is below `spill.space`. Neither changes a result, only whether the process starts. One scan's bounds are its limits and caps, so a bomb ends its own invocation not wholly scanned.

## Deployment setups and confinement

Debar ships, beside its programs, each tested in CI by starting it and scanning through it:

- **A systemd service with its socket unit:** the listener passed in, the socket's group set by `SocketGroup=` so the users the operator chooses can reach it, the service run under a dynamic user with a read-only filesystem but for its spill directory, no new privileges, and no address family but the one it listens on; and piece 8's updater on a timer.
- **A container image** (no shell, a user other than root, a read-only root filesystem, the spill directory a writable volume) **with Kubernetes manifests:** probes on `/health` and `/ready`, a security context to match, `daemon.hosts` set to the Service's names, a `preStop` delay so endpoints are removed before the drain, and piece 8's updater as one per node (a DaemonSet) writing a volume on the node's own filesystem that the scanner pods map read-only, never an updater in every pod.
- **A proxy in front,** for TLS and authentication: it strips a browser's `Origin`, streams the body to the daemon unbuffered, and allows bodies as large as `limits.file-size` (for nginx, `proxy_request_buffering off` and `client_max_body_size`).
- **The serverless recipe** above, run in CI under gVisor as well as a plain container, as updater.md's recipes are.

**Debar confines itself too,** through the platform layer's **confinement gate**, the one place that installs the operating system's filters, whose unsafe code is reviewed and run under Miri as Constitution §18 requires. Once its listeners are open and its image mapped, the daemon and `debar scan` refuse starting a program and opening any further socket, and limit the filesystem to the image's directory, `image.copy-directory` (where piece 8's swap copies an image from a filesystem it does not map in place), the spill directory and, for `debar scan`, the paths named; `debar scan --daemon`, a daemon's client, opens new connections to its daemon on retries, so it is confined from programs and the filesystem but not from sockets. Where the operating system lacks a filter (an older kernel, gVisor, some container runtimes), Debar runs unconfined, writes a log record naming what is missing, and reports the confinement in force in `/ready` and in `debar settings`; with `confinement.required` on, it refuses to start instead.

## The compatibility package

A package is a program of its own linking `debar`: its protocol on the daemon runtime, its configuration translated into settings, its commands over the library's ways in. It holds no scanning logic and decides nothing about a scan (Constitution §11). What its scanner's users depend on, and so what it must reproduce, is listed as surface in [PRODUCT.md](../PRODUCT.md), "The first format's compatibility package". The rules every package keeps:

- **Exact where programs read.** Replies, result lines and exit codes byte for byte, built from the library's results and its detections as they were made, proved by the comparison harness against the reference at its pinned version; an all-match listing is exact in the set of names for each file, and how often a name repeats and in what order follow Debar's own scan, a stated difference outside the harness's checks.
- **The package owns its walk.** Which files a path command reaches, in what order, and the lines a walk writes (a closing `OK`, a link not followed, a special file) are surface, so the package walks with the platform's directory gate, in its scanner's order, and hands each file to the library's opened-file way in. The keys that shape a walk translate to native `walk.*` settings, which `debar scan`'s walk honours too, so their meaning is defined once in native mode: a directory depth to `walk.depth`, excluded paths to `walk.exclude`, staying on one filesystem to `walk.one-filesystem`, and following links met inside a directory to `walk.follow-file-links` and `walk.follow-directory-links`.
- **Its configuration is translated or refused.** Every key is one of: translated into settings (limits, scan switches, alerts, listeners, threads, queue, timeouts and walks); accepted with no effect, only where no result and no reply can change (a cache size, since Debar keeps no cache; an idle-thread timeout, since Debar's threads are fixed); or refused at start with a message naming the key and what to use instead, such as a key that would start a program. None is ignored in silence. An unknown key is an error (exit 1); a deprecated one is a warning.
- **Its timeouts translate onto the runtime's clocks:** a command-read timeout to `daemon.head-time`, a read timeout to `daemon.idle-time`, a send timeout to `daemon.send-time`, threads to `threads.scans`, the queue to `daemon.queue`, the connection queue to `daemon.backlog`; `daemon.minimum-rate` is off, since the scanner it replaces has no rate floor and a slow mail stream must not be cut.
- **Its databases come through piece 8.** The database directory a configuration names is the updater's `--from` folder for signed databases, and the operator's own unsigned files go in `update.own-databases`; the updater builds each image from a generation of what it verified (updater.md). The package's replacement for its scanner's updater runs `debar update` and then notifies the daemon, whose reload asks the swap to check now. A scanner never compiles, so a database file dropped into either folder takes effect after the next `debar update`, not at a reload alone, and an unsigned file in the signed folder makes that update refuse, naming it; those differences are stated in the package's documentation and printed by its reload in the log.
- **Its own entry points are named.** A path a client names is opened with the package's rights; a descriptor a client passes is scanned as an opened file; each is held against the security model in PRODUCT.md.
- **Whatever it cannot translate is a gap in native mode, closed there,** never worked around in the package.

## Settings this design adds

Each joins the settings table in the step that builds it. `stream.memory`, `memory.budget`, `threads.scans` and `daemon.scan-wall-time` are given in the byte-store design's "Settings and memory"; `image.*` are piece 8's.

| Setting | What it bounds or decides | Per request | Default |
| --- | --- | --- | --- |
| `stream.early-verdict` | whether a stream is answered before its end when no later byte could change the answer | yes | off |
| `daemon.listen` | the addresses the daemon listens on, `tcp:HOST:PORT` or `unix:PATH`, more than one allowed | no | `tcp:127.0.0.1:8311` and `tcp:[::1]:8311` |
| `daemon.socket-mode` | the permissions of a Unix socket the daemon makes | no | `0660` |
| `daemon.hosts` | the `Host` values the daemon answers; start refuses a wildcard listen address without it set | no | `localhost` and the literal addresses it listens on |
| `daemon.backlog` | the connections the kernel holds before one is accepted | no | 128 |
| `daemon.connections` | the connections held at once, each with its thread | no | four times `threads.scans`, at least 16 |
| `daemon.saturated-connections` | the connections the acceptor holds to answer while every connection thread is busy | no | 64 |
| `daemon.scans-per-connection` | the scans one connection may have in flight at once | no | `threads.scans` |
| `daemon.queue` | the requests waiting for admission at once | no | `threads.scans` |
| `daemon.queue-time` | how long a request waits for admission before its retry answer | no | 5 s |
| `daemon.head-time` | the time for a whole request head | no | 10 s |
| `daemon.idle-time` | the longest a read waits for bytes a scan asked for | no | 30 s |
| `daemon.minimum-rate` | the fewest bytes per second of waiting, over each 10 s of it; `off` turns it off | no | 16 KiB/s |
| `daemon.keep-alive-time` | the longest a connection waits idle between requests | no | 2 s |
| `daemon.send-time` | the time for a client to take a whole reply | no | 30 s |
| `daemon.discard-time`, `daemon.discard-bytes` | how long, and how much, a graceful close reads and discards | no | 2 s, 1 MiB |
| `daemon.drain-time` | how long scans in flight may finish after `SIGTERM` | no | 30 s |
| `daemon.metrics` | whether `GET /metrics` answers | no | off |
| `daemon.client-retries` | how many times `debar scan --daemon` retries a `503` | no | 3 |
| `walk.exclude` | paths a walk does not enter, as regular expressions | no | none |
| `walk.one-filesystem` | whether a walk stays on the filesystem of the path named | no | off |
| `walk.follow-file-links`, `walk.follow-directory-links` | whether a walk follows a link met inside a directory, to a file or to a directory | no | off |
| `confinement.required` | whether start is refused when the operating system cannot confine Debar | no | off |
| `log.format` | `json` or `text` log records, on standard error | no | `json` |
| `log.records-per-second` | the log records written per second, beyond which they are counted and summarised | no | 100 |

## Failures this design adds

Two failures join the byte-store design's failure rule ("What is not scanned, and how it is reported"), in the step that builds each:

- **`stream-cut-short`**, a fault: a stream that ended before its announced length, or whose sender went. It carries every detection made and, with nothing detected, leaves the stream not wholly scanned.
- **`shutting-down`**: a scan a daemon's drain ended, answered as a load failure is, a retryable result with its detections so far marked partial and no verdict, unless early verdict had already made its answer final.

## Build order

Part of the native-mode track in [ROADMAP.md](./ROADMAP.md): native steps 3 to 7 of piece 9, the library and the first format's compatibility package. Not started. Each slice is one outcome a reviewer can check: it writes its requirements through `/lazyspec` with the code that meets them, adds its settings to the settings table with the defaults the design gives, and is held against the security model before it merges. "After" names what a slice waits for; slices with nothing between them run in parallel, each in its own worktree.

| Slice | Outcome, and how it is checked | After |
| --- | --- | --- |
| **L. The library** | The `debar` crate's public interface: a scanner over settings and an image, the four ways in (paths, an opened file, a stream held whole as today, settings per scan that only tighten), the result stream's records, detections as they were made, the directory gate re-exported, and the points where piece 8's swap is called; every command built on it alone; a check of its semantic version on every change | nothing: runs beside the byte store's steps |
| **K. Self-confinement** | The confinement gate: `debar scan`, once its image is mapped, cannot start a program, open a socket or reach a file outside the image's directory, `image.copy-directory`, the spill directory and the paths named; unconfined where the system lacks a filter, logged and reported, and refused with `confinement.required`; checked by a test that tries each from a confined process, on both architectures, and one where the filter is missing | nothing |
| **W. Walk settings** | `walk.exclude`, `walk.one-filesystem` and the two `walk.follow-*` settings in `debar scan`'s walk; checked by one requirement each | L |
| **S. Streamed input** (native step 3) | A stream scanned as it arrives, through the library and `debar scan -`: the stream window, its own bytes in the spill (one spilling scan at a time until the byte store's step 4), announced and unannounced lengths, `limits.file-size` and the 413 at admission, `stream-cut-short`; checked by oracle runs D (and E once the byte store's step 5 is in), and "A Stream Gets The Result Its Bytes Would Get As A File, Whatever Its Chunking" | L; the byte store's step 2 |
| **F. Serverless** (#163) | The recipe, the sweep before the start refusals for too little memory or spill space, and requirements with tests for cold start to the first result and peak memory per invocation, for a decompression bomb ending its invocation not wholly scanned within its bounds, and for a warm sandbox started after an invocation killed while spilling; run under gVisor and a plain container | S, K |
| **G. The listener gate** | The network gate's listening half, in the platform layer, named apart from its client half that piece 8's updater uses to reach a mirror: TCP and Unix listeners, a listener passed in by the service manager, reads and writes with deadlines, a graceful close, peer credentials and a descriptor received with one byte; checked by its own tests and Miri where Miri runs | nothing |
| **D. The daemon runtime** (native step 4) | The acceptor, connection threads, scan workers and watchdog; several scans per connection with replies in completion order; admission with the queue, its time and the ticket; the stall clocks counting only waiting; the reclaiming of idle connections; draining; the start order, with no image as updater.md says; the calls into piece 8's swap; checked through a minimal test protocol by requirements on saturation, a stalled sender, a slow scan never cut as a stalled sender, admission order under load, concurrent scans on one connection, a drain, a start with no image, a swap while confined (once piece 8's swap is in), and "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once" | S, G, K; the byte store's step 4 |
| **D2. The daemon's budgets** | The start-to-ready time and the private memory of a ready daemon with every connection idle, as requirements within the readiness and private-memory budgets, measured the same way on every run | D |
| **H. HTTP** (native step 5) | `debar serve` with `POST /v1/scan`, `/health`, `/ready` (the confinement in force among its fields) and `/metrics`, every refusal with its graceful close, chunked bounds, settings per request, trace context, keep-alive, and probes answered under saturation; checked by one requirement per row of the design's tables, its throughput against `debar scan`, and a fuzz target over request heads and chunked bodies | D |
| **J. The daemon's client** | `debar scan --daemon`: each file sent as a stream, results and exit codes as `debar scan`'s, retries with the ticket; checked by requirements comparing its output with `debar scan`'s over the same files | H |
| **C2. The package's configuration** | In its own repository: every configuration key translated, accepted with no effect, or refused naming what to use instead, unknown keys an error and deprecated ones a warning, and its programs' start failures and exit codes; checked by the harness and a test per class of key | L |
| **C3a. The one-shot scanner's commands** | Its result lines, summaries, exit codes and commonly used options; checked by the harness | L |
| **C1a. Framing and single commands** | The three framings, every command that scans nothing or one stream (`INSTREAM` with its size limit), replies, saturation and timeouts as its configuration sets them; checked by the harness, reply for reply | D, C2 |
| **C1b. Path commands** | The package's walk and every path command's replies; checked by the harness | C1a, W |
| **C1c. Sessions and parallel commands** | Sessions with numbered replies, the multi-file command's parallel scans, and descriptor passing; checked by the harness | C1a |
| **C3b. The client's commands** | Its result lines, summaries, exit codes and the commands it sends for each option; checked by the harness against both daemons | C1b, C1c |
| **E. Early verdict** (native step 6) | `stream.early-verdict` as the design defines it; checked by requirements that an early answer is always the whole scan's first-match answer, and that no early answer is given for a stream whose whole file could be trusted, for a detection inside a nested parent the image holds a false-positive hash for, or for a signed executable when the image holds certificate trust | H |
| **P1. The systemd setup** (native step 7) | The service and socket units and the updater's timer; checked by starting it in CI and scanning through it, its confinement observed | H, K; updater.md's step 1 |
| **P2. The container image** | The image, run with a read-only root and a spill volume; checked by starting it in CI and scanning through it, its confinement observed | H, K |
| **P3. Kubernetes** | The manifests with probes, `daemon.hosts`, `preStop` and the per-node updater; checked by deploying them to a cluster in CI and scanning through the Service while an image is published | P2; updater.md's step 1 |
| **P4. The proxy in front** | The proxy setup; checked by scanning a browser-style upload through it in CI | H |

So, from now: L, K and G run beside each other and beside the byte store. After L: W, C2 and C3a. S follows L and the byte store's step 2; after S and K, F; after S, G and the byte store's step 4, D. After D, D2, H and, with C2, C1a; after C1a, C1b (with W) and C1c beside each other, then C3b. After H, J, E, P1, P2 and P4 beside each other (P1 also after piece 8's step 1); after P2, P3. Native steps 8 (the documentation site) and 9 (threads within one scan) follow, each with its own design. D calls piece 8's image swap (#188) as "The image, and the seam with piece 8" says: until piece 8's swap step is in, a daemon keeps the image it started with, and D's requirement that a reload or a newly published image reaches the next scan is written once the swap exists.
