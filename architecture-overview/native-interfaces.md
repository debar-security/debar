# Native mode's interfaces

One design for native steps 3 to 7 and the library a compatibility package links: how a stream is scanned, how the daemon runs scans for many clients at once, what it speaks over HTTP, when a stream is answered before it ends, how a one-shot scan runs on a serverless platform, and how a compatibility package reuses all of it. The principles are in [PRODUCT.md](../PRODUCT.md) ("Two modes", "Deployments", "Security model"); the build order is "Build order" at the end of this document, and piece 9's line in [ROADMAP.md](./ROADMAP.md) points here. It builds on [ARCHITECTURE.md](./ARCHITECTURE.md), "Where an object's bytes live", called "the byte-store design" below, and adds to it only the two failures in "Failures this design adds".

**Against the security model**, this design touches scanned content (a stream is scanned under the same limits as a file), configuration and settings (the settings below, and what a request may set), results and logs (the daemon's results, logs and trace context), the daemon and its clients (every rule below), compatibility packages (the runtime and library they reuse, and the entry points they add) and temporary space (a stream's own bytes in the spill). It opens three entry points, each named there: the daemon's listeners, a descriptor a compatibility package receives, and a serverless invocation's input.

## The library

The interfaces layer has one library crate, `debar`, and everything else in the layer is built on it: `debar scan`, `debar serve`, `debar comparison-report`, `debar measure-scan` and every compatibility package. Its public interface is the stable contract a package links, versioned by semantic versioning and checked for breaking changes on every change. It holds:

- **A scanner**: an image and the process's effective settings, opened once. Scans take the image current when they are admitted (below) and keep it to their end.
- **Four ways in**, each giving one result per file in the result stream's shape (`specs/scan-results.lazyspec.md`): paths, walked as `debar scan` walks them (the library opens a path only when its caller names it, which the daemon never does); an opened file, which a package that receives a descriptor hands in, checked to be a regular file before any read; a stream, read from anything that reads bytes, with its length when announced; and settings per scan, only those marked per request, which may tighten a bound and never lift one past the process's own value.
- **Admission**: the scan permits (`threads.scans`), `memory.budget`, the spill pool's reservations and the admission queue of the byte-store design's "The spill", the strict order, and the admission ticket. Every interface admits through it, so a package's queue behaves as the daemon's.
- **The daemon runtime** (below), which a package reuses with its own protocol.
- **The current image** (below), the one seam piece 8 switches.

A C interface and bindings for other languages stay in [DEFERRED.md](../DEFERRED.md).

## Streamed input

A stream is a top-level object whose source is the stream (the byte-store design's "Sources and residences"). It arrives once, in order, through the input gate.

- **The scan pulls.** No thread receives ahead of the scan: the scan's first pass reads the stream as it arrives, and a read past what has arrived waits on the source, through the gate, under the stall bounds of whoever supplies it (the daemon's below; standard input has none). So a stream costs no thread and no memory beyond its scan's, and a sender is slowed by the scan, through the transport's own flow control, never buffered without bound.
- **What arrives is kept for the scan's later reads,** as the byte-store design says: the last `stream.memory` bytes in the stream window, and under `temp-file` the stream's earlier bytes in the spill, sealed once as they arrive, at most `S_o` steps; under `memory-only` they are gone, and a later read that needs them reaches `stream.memory`.
- **Announced or not.** A stream whose length is announced (an HTTP `Content-Length`, a library caller's length) has its spill steps reserved at admission and is refused there, before a byte is read, when it cannot fit: longer than `limits.file-size` gives at once the result a file of that length gets, and `S_o` above `P` the 413 of the byte-store design's "The spill". An unannounced stream (chunked HTTP, standard input, a package's chunked stream) claims its steps as it grows, under the spill wait, and reaching `limits.file-size` ends its reception with the result a file of that length gets.
- **A stream gets the result its bytes would get as a file,** whatever its chunking, the pauses between its bytes and the size of `stream.memory` under `temp-file` (oracle runs D and E). Its whole-file digests are taken on the first pass; its whole-file trust check runs when its last byte has arrived.
- **A stream that ends early** (fewer bytes than announced, or a sender gone) is the fault `stream-cut-short`; it carries every detection made, and nothing is answered to a sender that is gone beyond its log record.
- `debar scan -` scans standard input as one unannounced stream, named `stdin` in its result, or announced with `--stdin-length`.

## The daemon runtime

One runtime serves every daemon protocol: `debar serve`'s HTTP and a package's socket protocol. It runs on a fixed set of threads started through the threads gate, with blocking I/O through the platform's network gate and deadlines on every read and write, and no asynchronous runtime.

| Thread | How many | Its one job |
| --- | --- | --- |
| **Acceptor** | one per listener | accept a connection and hand it to a free connection thread; when none is free, do what the protocol says of saturation: answer its saturation reply at once, without reading the request, with a write that cannot block, and close (HTTP), or leave the connection in the listen backlog until a thread is free (a protocol whose clients expect to wait) |
| **Connection threads** | `daemon.connections` | read a request through the protocol, admit its scan, run the scan on this thread, write the reply; then the next request on the connection, or the next connection |
| **Watchdog** | one | the stall deadlines that cannot be set on a socket, `daemon.scan-wall-time`, the admission queue's time and the drain |

- **A scan runs on its connection's thread,** so the stream it pulls is the connection it reads, and scans in flight are bounded by the scan permits, not by threads. A connection thread waiting in the admission queue reads nothing of the body, so the sender is held by flow control while it waits. Connections beyond `daemon.connections` meet the protocol's saturation rule; requests beyond `daemon.queue`, or past `daemon.queue-time` in the queue, meet the protocol's retry answer with an admission ticket, or, for a protocol with no retry answer, wait their turn holding their connection, which `daemon.connections` still bounds (the byte-store design's "The spill").
- **Every sender is bounded in time.** A request head must arrive within `daemon.head-time`; while Debar reads, a gap of `daemon.idle-time` with no byte, or a body slower than `daemon.minimum-rate` over each 10 s, ends the connection; a reply must be taken within `daemon.send-time`. While Debar waits (admission, the spill wait) these clocks stop, since the stall is Debar's. Each of these is a log record naming the client's address and the clock that ran out, never a scan result.
- **Per-scan limits.** Each scan carries the process's effective settings, tightened by the request where the protocol carries settings; admission computes the scan's peak and its spill need from those, so a request that tightens its limits is admitted sooner.
- **A scan that runs too long in wall-clock time,** past `daemon.scan-wall-time` when set, is stopped at the scan core's next work charge with the fault `scan-wall-time`.
- **Draining.** On `SIGTERM` the runtime stops accepting, reports itself not ready, lets the scans in flight finish within `daemon.drain-time`, answers the queued requests with the retry answer, and exits 0; scans still running at the end of the drain end with the fault `shutting-down`, which is retryable.
- **Start.** The daemon maps the image, prepares the spill under `temp-file` (the byte-store design), opens its listeners, starts its threads, applies the confinement under "Deployment setups and confinement", and only then reports ready. Any failure before ready exits with a code naming which step failed.
- **Nothing kept.** No cache of results across requests, no content in logs, and a scan's memory and spill freed when it ends; one request's state never reaches another's result.

## The current image, and the seam with piece 8

The daemon and the library hold the image through one value, the **current image**: a shared handle to a mapped image and its digest. Each scan takes the current image when it is admitted and holds it to its end, so a scan uses one image from start to end.

**The seam.** Piece 8 owns fetching, verifying, compiling, publishing and rolling back an image, and the one signal that a new image is ready: a newly published image file in the image directory, announced as its design says. Piece 9 owns everything after that signal, in a running process:

1. **Open the new image** through the filesystem gate, as at start: mapped only if no one else may change it, its header and section checksums checked, bounded by its length. A new image that does not open is refused: the current image stays, readiness stays as it was, and the refusal is a log record naming the image and why; nothing is retried until the next signal.
2. **Swap.** Replacing the current image is one atomic operation; every scan admitted after it takes the new image, and no admission waits for it.
3. **Drain the old image.** Scans in flight finish on the image they started with, so no scan is lost or restarted, and the old image is unmapped when the last of them ends. A process holds at most two images at once: a signal that arrives while an old image still drains is acted on once that drain ends.
4. **Within the memory budget.** An image is mapped read-only and shared with every process mapping it, so a swap adds no private memory beyond the new image's handle; the resident pages two images hold during a drain are what piece 8's switch budget bounds, measured by that piece's requirement.

A package's reload command is the same signal, given by a client; until piece 8, a running daemon keeps the image it started with. Every result names its image's digest, and readiness reports the current image's digest and its publication time, so a stale scanner is visible.

## HTTP

`debar serve` speaks HTTP/1.1 on the runtime. TLS, authentication and HTTP/2 are not in Debar: a proxy in front provides them (the deployment setups). The request head is read by a maintained parser with no I/O of its own, bounded as PRODUCT.md says; the body, `Content-Length` or chunked, is read by Debar's own reader through the gate.

| Request | Answer |
| --- | --- |
| `POST /v1/scan`, body the file's bytes, `Content-Type: application/octet-stream` or none | `200` with the file's result, as one JSON object in the result stream's shape: a verdict, or an error record for a fault. The verdict is in the body, never in the status, so every final result is a `200` |
| `GET /health` | `200` while the process runs its threads |
| `GET /ready` | `200` with the current image's digest and publication time once ready; `503` before ready and while draining |

- **A request carries no path and changes no state.** Per-scan settings come as query parameters by their scoped names (`?limits.scan-time=5s`), only those marked per request; any other is a `400` naming it. A `Debar-Name` header gives the name the result reports, escaped as results escape names. A W3C `traceparent` and `tracestate` are checked for size and form, carried into the scan's log records and returned on the reply, never interpreted.
- **Refusals,** each before a byte of the body is read: `421` for a `Host` outside `daemon.hosts`; `403` for any `Origin`; `415` for another content type, `multipart/*` or any `Content-Encoding`; `400` for a head that breaks HTTP/1.1, both `Content-Length` and `Transfer-Encoding`, two lengths, or a transfer coding other than `chunked`; `413` for an announced stream whose spill need passes `P` (a stream longer than `limits.file-size` is answered with its result, as a file is); `404` and `405` for anything else; `408` for a head past `daemon.head-time`.
- **Retry answers.** A full queue, a load failure and draining answer `503` with `Retry-After`, the admission ticket in `Debar-Admission-Ticket`, and, for a load failure, the detections so far marked partial; a client presents the ticket on its retry. A defect (`store-bound-exceeded`) answers `500`. Saturation at the acceptor answers `503` with `Retry-After` and no ticket.
- **`Expect: 100-continue`** is answered only once the scan is admitted, so a client that waits for it sends nothing while queued.
- **Keep-alive.** A connection carries further requests in turn, idle no longer than `daemon.idle-time`; it is closed after any refusal, any retry answer and any early verdict, since its body may not have been read to its end.
- **The client.** `debar scan --daemon URL PATH...` sends each file to a daemon as a stream, never its path, and writes the daemon's results exactly as `debar scan` writes its own, with the same exit codes; it retries a `503` with its ticket after `Retry-After`, up to `daemon.client-retries` times.

## Early verdict

With `stream.early-verdict` on, set per request, a stream is answered before its end when no later byte could change the answer: one detection is asked for (not `matching.every-match`); the detection is strong, and no heuristic-precedence rule could still put another before it; and the whole file cannot be trusted, which, since its whole-file digest needs every byte, holds only when its length is announced and the image holds no whole-file trust entry for that length or for any length. Then the answer is the one detection the whole scan would report first, as a final result (I3: a later load failure gives that answer). The daemon sends it and closes the connection without reading the rest. A compatibility package never answers early, since the protocols it translates expect the stream's end first.

## Serverless and one-shot

A serverless function scans one object per invocation with `debar scan`, in a process of its own; the daemon is not used. The image is mapped, not loaded, so a cold start is the process's start, the image's mapping and the pages the scan touches, within the readiness budget; the image ships inside the function's container image, on a read-only path. The function's handler, outside Debar, fetches the object with the platform's own client and streams it into `debar scan -` with `--stdin-length`, and returns the result line, so Debar opens no network connection. Isolation is the platform's: one process per invocation, with nothing of a scan kept after it (the spill's keys die with the process, and its directory is swept by the next process's first spill). One scan's bounds are its limits and caps, so a bomb ends its own invocation not wholly scanned. At start, `debar scan` refuses, naming the documentation's recipe, when the memory the process may use (its control group's limit, read through the filesystem gate) is below one scan's peak, or the spill directory's free space is below `spill.space`; neither changes a result, only whether the process starts.

## Deployment setups and confinement

Debar ships, beside its programs: a systemd service with its socket unit (the listener passed in, the service run under a dynamic user with a read-only filesystem but for its spill directory, no new privileges, and no address family but the one it listens on); a container image (no shell, a user other than root, a read-only root filesystem, the spill directory a writable volume) with Kubernetes manifests (probes on `/health` and `/ready`, a security context to match, and the updater of piece 8 beside it writing the shared image); and the serverless recipe above. Each is tested by starting it and scanning through it.

**Debar confines itself too.** Once its listeners are open and its image mapped, the daemon and `debar scan` install a filter, through the platform layer, that refuses starting a program and opening any further socket, and limit the filesystem to the image's directory, the spill directory and, for `debar scan`, the paths named (`debar scan --daemon`, a daemon's client, keeps its sockets and reads only the paths named); so a parser bug cannot be turned into either whatever the deployment.

## The compatibility package

A package is a program of its own linking `debar`: its protocol on the daemon runtime, its configuration translated into settings, its commands over the library's four ways in. It holds no scanning logic and decides nothing about a scan (Constitution §11). What its scanner's users depend on, and so what it must reproduce, is listed as surface in [PRODUCT.md](../PRODUCT.md), "The first format's compatibility package". The rules every package keeps:

- **Exact where programs read.** Replies, result lines and exit codes byte for byte, proved by the comparison harness against the reference at its pinned version.
- **Its configuration is translated or refused.** Every key is one of: translated into settings (limits, scan switches, alerts, listeners, threads, queue and timeouts); accepted with no effect, only where no result and no reply can change (a cache size, since Debar keeps no cache); or refused at start with a message naming the key and what to use instead, such as a key that would start a program. None is ignored in silence.
- **Its own entry points are named.** A path a client names is opened with the package's rights; a descriptor a client passes is scanned as an opened file; each is held against the security model in PRODUCT.md.
- **Whatever it cannot translate is a gap in native mode, closed there,** never worked around in the package.

## Settings this design adds

Each joins the settings table in the step that builds it. `stream.memory`, `memory.budget`, `threads.scans` and `daemon.scan-wall-time` are given in the byte-store design's "Settings and memory".

| Setting | What it bounds or decides | Per request | Default |
| --- | --- | --- | --- |
| `stream.early-verdict` | whether a stream is answered before its end when no later byte could change the answer | yes | off |
| `daemon.listen` | the addresses the daemon listens on, `tcp:HOST:PORT` or `unix:PATH`, more than one allowed | no | `tcp:127.0.0.1:8311` and `tcp:[::1]:8311` |
| `daemon.socket-mode` | the permissions of a Unix socket the daemon makes | no | `0660` |
| `daemon.hosts` | the `Host` values the daemon answers | no | `localhost` and the literal addresses it listens on |
| `daemon.connections` | the connections held at once, each with its thread | no | four times `threads.scans`, at least 16 |
| `daemon.queue` | the requests waiting for admission at once | no | `threads.scans` |
| `daemon.queue-time` | how long a request waits for admission before its retry answer | no | 5 s |
| `daemon.head-time` | the time for a whole request head | no | 10 s |
| `daemon.idle-time` | the longest gap with no byte while Debar reads, and between requests on one connection | no | 30 s |
| `daemon.minimum-rate` | the slowest body accepted, over each 10 s | no | 16 KiB/s |
| `daemon.send-time` | the time for a client to take a whole reply | no | 30 s |
| `daemon.drain-time` | how long scans in flight may finish after `SIGTERM` | no | 30 s |
| `daemon.client-retries` | how many times `debar scan --daemon` retries a `503` | no | 3 |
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
| **L. The library** | The `debar` crate's public interface: a scanner over an image and settings, the four ways in (paths, an opened file, a stream held whole as today, settings per scan that only tighten), the result stream's records, and the current image; every command built on it alone; a check of its semantic version on every change | nothing: runs beside the byte store's steps |
| **K. Self-confinement** | `debar scan`, once its image is mapped, cannot start a program, open a socket or reach a file outside the image's directory, the spill directory and the paths named; checked by a test that tries each from a confined process, on both architectures | nothing |
| **S. Streamed input** (native step 3) | A stream scanned as it arrives, through the library and `debar scan -`: the stream window, its own bytes in the spill, announced and unannounced lengths, `limits.file-size` and the 413 at admission, `stream-cut-short`; checked by oracle runs D (and E once the byte store's step 5 is in), and "A Stream Gets The Result Its Bytes Would Get As A File, Whatever Its Chunking" | L; the byte store's step 2 |
| **F. Serverless** (#163) | The recipe, the start refusals for too little memory or spill space, and requirements with tests for cold start to the first result and peak memory per invocation, and for a decompression bomb ending its invocation not wholly scanned within its bounds | S, K |
| **D. The daemon runtime** (native step 4) | The network gate's listeners (TCP, Unix, a socket passed in), the acceptor, connection and watchdog threads, admission with the queue, its time and the ticket, the stall clocks, the watchdog, draining, the start order and the current image; checked through a minimal test protocol by requirements on saturation, a stalled sender, admission order under load, a drain and "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once" | S; the byte store's step 4 |
| **H. HTTP** (native step 5) | `debar serve` with `POST /v1/scan`, `/health` and `/ready`, every refusal, settings per request, trace context, keep-alive, and `debar scan --daemon`; checked by one requirement per row of the design's tables, and a fuzz target over request heads and chunked bodies | D |
| **C1. The package's protocol** | The first format's compatibility package, in its own repository: its socket protocol on the runtime, every command, framing and reply, the stream size limit, sessions, descriptor passing and path commands; checked by the comparison harness against the reference daemon, reply for reply | D |
| **C2. The package's configuration** | Every configuration key translated, accepted with no effect, or refused naming what to use instead, and its programs' start failures and exit codes; checked by the harness and a test per class of key | L |
| **C3. The package's commands** | The client's and the one-shot scanner's result lines, summaries and exit codes, and their commonly used options; checked by the harness | L |
| **E. Early verdict** (native step 6) | `stream.early-verdict` as the design defines it; checked by a requirement that an early answer is always the whole scan's first-match answer, and that a stream whose whole file could be trusted is never answered early | H |
| **P. Deployment setups** (native step 7) | The systemd service and socket units, the container image and Kubernetes manifests; checked by starting each in CI and scanning through it, with its confinement observed | H, K |

So, once L is in: K, C2 and C3 run beside it and beside the byte store; S follows the byte store's step 2; after S, F runs beside D; after D, H and C1 run beside each other; after H, E and P run beside each other. Native steps 8 (the documentation site) and 9 (threads within one scan) follow, each with its own design. Piece 8 (#188) signals a new image; D builds the swap and drain of "The current image, and the seam with piece 8", and needs nothing else from piece 8 to be built and tested, with a test that publishes a second image by hand.
