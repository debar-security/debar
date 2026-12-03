# Debar

Debar is a file scanner that finds malware using existing signature databases, in several formats at once. It is a superset of the scanners those formats were written for: someone running one or more of them can switch to Debar, keep their databases, rules, commands, configuration and integrations, and get at least every detection each of them gives, from one scan.

It is its own program, written in Rust to its own design.

## Supported signature formats

- ClamAV signature databases.
- Next: YARA rules, then others.

A signature format is a part that plugs into the engine, and every supported format's signatures run in the same scan over the same objects, each detection saying which format and source it came from. Nothing in the engine is shaped by any one format (Constitution §11), so each format added makes the scanner stronger, never narrower.

## Signature sources

A **signature source** is one publisher's signatures in a supported format, with where they are fetched from, how they are verified, the terms they may be used under, and how often they change. Each deployment chooses its sources: the format's official databases, publicly available third-party sets in the same format, and later sets in other formats. Debar compiles every chosen source into one image, and every detection says which source it came from.

Choosing sources is part of the roadmap, not the first release.

## Compatible interfaces

- ClamAV's: the parameters of its commands, its daemon's socket protocol, and its configuration files.
- Next: YARA's.

A compatible interface is a package of its own, outside the engine, installed only by those who want it. It links Debar's native library and translates one scanner's commands, protocol and configuration onto native mode, in the same process. It covers what a user of that scanner sees, not the code behind it, and it may provide that scanner's program names. The engine and native mode carry no other scanner's surface.

How exact a package is follows who depends on it: exact where programs read the result (a daemon's socket protocol and replies, a command's exit codes and result lines), compatible where configuration changes behaviour, and the commonly used options where people type commands. An option a package does not support fails with a clear message, never silently.

## Aims

1. **A drop-in replacement, and a superset.** For each supported format, Debar works with every signature and handles every case the format's own scanner handles, and one Debar does the work of all of them together.
2. **A much smaller footprint.** It uses far less memory and other system resources than that scanner.
3. **Near-instant start.** It is ready to scan almost as soon as it starts.
4. **Faster scanning.** It scans the same files far faster than that scanner: at least twice as fast on every kind of file, aiming for fifty times.

The second, third and fourth aims are budgets every change is tested against (Constitution §12), not hopes.

## What drop-in means

- **The same signatures.** Every database file of a supported format loads unchanged.
- **An updater.** It fetches the format's published databases from a mirror its operators run, never from the publisher's own servers, verifies them and applies incremental updates.
- **Live updates.** New signatures take effect while scans continue, with no downtime.
- **At least the same detections.** Whatever the format's own scanner flags, Debar flags, under the same signature name. What that scanner misses only because of its own defects or resource limits, Debar does not miss.
- **The same interface, in compatibility mode.** The commands, parameters, network protocol and configuration files a user of that scanner already relies on work unchanged, under Debar's program names.

## Two modes

- **Compatibility mode** behaves at its interface as the scanner being replaced does, for people switching. It is that scanner's compatibility package, over native mode.
- **Native mode** offers the same functions through Debar's own contract, free to be clearer and faster. Scanning a file streamed over HTTP is part of it.

Native mode also tells a caller what a file holds, not only whether it is known malware:

- **Findings beside the verdict.** Macros, scripts and programs, encrypted content, PDF scripts and launch actions, links to outside content, and content that disagrees with the file's name, each reported as a finding. They come from facts Debar's parsers produce anyway, and cost nothing when not asked for. Which files to accept stays the caller's rule.
- **Three verdicts, and hostile files answered plainly.** A file is clean, detected or incomplete. Archive bombs, nesting too deep, expansion past a limit, a scan over its time budget and memory-only mode say *incomplete*, with a finding naming what was not scanned, and never exhaust the scanner; detected wins over incomplete. A file that cannot be read, or whose scan fails, is an error record naming the file, never a verdict.
- **The whole file reached.** Parts other scanners can miss, such as entries stored in ZIP64 form and files attached inside a PDF, are scanned too, in both modes, so compatibility mode never misses what native mode finds.
- **A confined scanner.** The engine has no code that starts a program or opens a network socket while scanning, and Debar ships hardened deployment setups (a systemd unit and a container profile) that deny both at the operating system, so a parser bug cannot be turned into either. It keeps nothing after answering, asks a caller to retry when saturated, refuses a sender that stalls, and continues the caller's trace.
- **Streamed scans.** A file is scanned as its bytes arrive, within memory the caller chooses, and memory-only mode reports what it could not hold instead of writing to disk. With early verdict on, a detection is answered before the stream ends, when no later byte could change the answer.
- **An optional daemon, safe by default.** The image is mapped, not loaded, so the one-shot `debar scan` and the library start in milliseconds and stand on their own. The daemon speaks HTTP, changes no state from any endpoint and sends nothing over the network; authentication and TLS are deployment setup in front of it. It never opens a path a caller names, listens on loopback unless told otherwise, answers a `Host` outside its list with 421, refuses an `Origin` header (403), a form content type, `Content-Encoding` or a multipart body (415), and bounds a request head to 16 KiB and 64 headers.
- **Documentation people enjoy using**, published as a site, quick to find an answer in and never out of date.
- **Results as they complete.** `debar scan` writes one result per file as it finishes, as JSON Lines or in a form for a terminal; the daemon and the library give the same per-file results. Acting on a detection (alerting, quarantining, moving, notifying) is done by whatever reads that stream, in its own process with its own privileges. The scanner never starts programs.

Both are faces of one engine.

## Security model

Debar is designed against this model, not secured after it is built. A piece's design names the entry points below that it touches, adds any entry point it opens, and says which requirements it upholds at each, before its code is written. A review names the entry point and the requirement a finding breaks (`REVIEWING.md`).

A requirement that quotes a heading in `specs/` is proved by its test on every change. One that names a piece or an issue instead is written into `specs/` by that work, before it is done. One that cites only the Constitution binds as the Constitution does.

**What an attacker wants**, by these names:

- **Evasion**: their file reported clean, or left partly unscanned without saying so.
- **False positive**: a clean file detected, so its owner's program or data is blocked or quarantined.
- **Crash**: a panic, abort or hang.
- **Exhaustion**: memory, disk, processor time or threads taken from other scans or other programs.
- **Code execution**: their code run in Debar's process, or a program started.
- **Disclosure**: what another scan, another client or the machine holds.
- **Privilege**: a right they lack, used through Debar, such as reading a file Debar can read and they cannot.
- **Tampering**: a change to the databases, image, settings or code Debar trusts.

**Who is trusted.** The operator who installs and configures Debar, and code in Debar's own process (a program linking the library, a compatibility package). No one else, and nothing they send. Debar needs no right beyond reading what it is asked to scan, its image and its settings, and holds no credential.

### Scanned content

Files, streamed bytes, and every object extracted from them. **Who:** anyone; every byte is the attacker's. **Wants:** evasion, crash, exhaustion, code execution, disclosure.

- **Bounded.** A size, count, offset or depth read from content is checked against the remaining limit before use, and no content causes a panic, an unbounded allocation, unbounded recursion or a loop without a bound (Constitution §8); every bound is a setting (§20) with its requirement in `specs/setting-bounds.lazyspec.md` or `specs/scan-limits.lazyspec.md`; every format module is fuzzed. One scan's memory: "Scanning One File Holds At Most 32 MiB Of Memory".
- **Never clean by failure.** A limit reached, an object that cannot be read or a scan that fails is reported as such, never as clean or as nothing (§15; "Content A Limit Cuts Or Skips Is Named Among The Limits Reached"; the three verdicts above). What a default scan reports at a limit is open (#96).
- **Seen as the reference sees it.** Matching gets at least what the reference scanner hands it, so a file built to parse differently in Debar evades nothing (§1, §2).
- **Trusted only by the databases.** An object is trusted, allowlisted or skipped only as the databases and settings say, and trust reaches no further than the object it names ("A File Whose Hash Is Listed As A False Positive Is Trusted, Whatever Detected It"; "A False-Positive Hash Of An Object Inside Another Trusts Only That Object").
- **Memory safe.** No content makes Debar read or write memory it does not own (§18).
- **Confined.** Content is read only through the input gate (§9), and the engine has no code that starts a program or opens a network socket while scanning ("A confined scanner" above).

### Signature databases and their updates

What the compiler reads: a publisher's databases, fetched through the operator's mirror, and the operator's own files. **Who:** the publisher signs; the mirror and the network only carry; the operator chooses sources and may add unsigned files of their own. **Wants:** tampering (an allowlist entry or a removed signature, for evasion), false positive, crash or code execution in the compiler, code execution through a signature program.

- **Verified before use.** A signed database is used only once its signature and its index verify, and one that does not is refused with no image written ("Every Pinned Database Is Verified By Its Digital Signature"; "A Database Whose Digital Signature Does Not Verify Is Refused"). The mirror is never trusted for content.
- **Parsed as hostile.** A database is bounded like scanned content, and a malformed line fails the compile, naming it (§8; the "Malformed ... Fails The Compile" requirements in `specs/signature-databases.lazyspec.md`; a fuzz target for every part parser).
- **Reproducible.** "The Same Databases Always Compile To The Same Image, Byte For Byte", so an image can be checked against its sources.
- **Signature programs confined.** A signature program reads only the object it runs on, within the scan's limits, and reaches nothing else (piece 7).
- **Updates whole and forward.** An update is applied whole or not at all and never replaces a database with an older version of it; the operator's own files are read only from a folder no other user may write (piece 8).

### The compiled image

**Who:** written only by the compiler or updater, as the operator's user; mapped by every scanner. **Wants:** tampering (an image swapped or edited to drop signatures), evasion, crash, an out-of-bounds read.

- **Unchangeable while used.** "A Compiled Image Is Written So That No One May Change It In Place"; "An Image Someone Else Could Change While Debar Uses It Is Refused"; memory shared with the outside is accepted only in a form no other party can change or shorten (§18).
- **Damaged means refused.** A damaged image fails loud and is never read outside its bounds (§15, §18; the image's fuzz target).
- **One image per scan.** A scan uses one image from start to end; a scanner takes a newer one only between scans (piece 8).

### Configuration and settings

The settings file, the environment and the command line, and the settings a request carries. **Who:** the operator; a request sets only the settings marked as settable per request. **Wants:** evasion through a value that switches scanning off, exhaustion through one that lifts a bound, tampering by another user who can write the settings file.

- **Refused, never guessed.** "An Unknown Setting Or A Value It Cannot Take Is Refused, Naming It"; "A Value Too Large For Its Setting Is Refused With The Largest It Takes"; "A Settings File Larger Than 1 MiB Is Refused".
- **No silent off.** No default or edge value, such as 0 or `unbounded`, stops content being scanned without it being named among the limits reached (§20; "Content A Limit Cuts Or Skips Is Named Among The Limits Reached").
- **Per request only where marked.** A request may set only a setting whose description says so ("Every Setting Has A Scoped Name, A Type, A Default, A Unit And A Description").
- **The operator's own.** A settings file is read only if no other user may write it (piece 9).

### The command line and its results

`debar scan`, `debar settings` and the compiler, and the results they write for other programs to read. **Who:** a local user, with their own rights; the names of the files and objects they scan are the attacker's. **Wants:** privilege, forged results (a name that ends its result line, adds another or controls a terminal).

- **Names are data.** A file or object name is written so that it cannot end its result, forge another or reach a terminal as a control sequence (piece 9).
- **No rights of its own.** Debar is never installed to run with more rights than whoever starts it (piece 9).

### The daemon and its clients

HTTP requests and streamed scans. **Who:** any process that can connect, on loopback by default, and a web page a local user visits; anyone farther away only through the deployment's own authentication and TLS. **Wants:** exhaustion, disclosure (another client's file or result, a path on the machine), privilege (a file the daemon can read and the client cannot), tampering (changing state), code execution.

- **The daemon's rules.** Every rule in "An optional daemon, safe by default" above: no path a caller names, no state changed, nothing sent over the network, loopback by default, and its `Host`, `Origin`, content-type and request-head refusals (piece 9).
- **Saturation answered.** A saturated daemon asks the caller to retry and refuses a sender that stalls, never queuing without bound (piece 9).
- **Nothing kept.** Nothing from one request reaches another's result (piece 9).

### Compatibility packages

A scanner's commands, socket protocol and configuration, translated onto native mode in process. **Who:** whoever that scanner's interface admits. **Wants:** everything the daemon's clients want.

- **No scanning logic.** A package translates and decides nothing about a scan (§11), and upholds every requirement of the native entry point it calls.
- **Its own surface, named.** Whatever it accepts beyond native mode, such as a path a client names or a socket's permissions, is an entry point its own design names against this model.

### Temporary space

Content a scan sets aside on disk, through the filesystem gate. **Who:** only the scan that wrote it, on a machine other users may share. **Wants:** disclosure (another user reading scanned content), tampering (spilled bytes changed to change what is matched), exhaustion (a full disk), privilege (a planted link that makes Debar write elsewhere).

- **Private.** No other user or process can read, change, replace or redirect it, during the scan or after (#98).
- **Bounded.** Its space is a setting, and a shortage ends the scan as incomplete or as a retryable error, never as clean (§15, §20; #98).

### Threads and concurrent scans

Where one hostile file meets the scans beside it. **Wants:** exhaustion of what scans share, evasion or disclosure through shared state, a race that changes a verdict.

- **Independent.** "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once"; time, randomness and scheduling never change a verdict (§16).
- **Bounded each.** Each scan keeps its own memory and time limits ("Scanning One File Holds At Most 32 MiB Of Memory"; "A Scan's Time Limit Gives The Same Verdict At Any Machine Speed"), and threads are started only through the threads gate (§9).
- **No shared memory changes.** Nothing reads memory that changes beneath a shared reference (§18).

### Contributions and the agents that act on them

Pull requests, issues, comments and review text, and the dependencies, toolchain and actions the build pulls in. **Who:** anyone may open an issue or a pull request; `main` takes a change only through a pull request whose required checks pass; unattended agents read issue and pull-request text. **Wants:** code execution wherever Debar runs (a backdoor or a hostile dependency), tampering (a check, test, requirement or budget weakened), disclosure (the private study, a token), instructions planted for an agent or a reviewer.

- **Protections not weakened**, **Dependencies and provenance** and **No secrets or hidden instructions**: the blocking checks of the same names in `.coderabbit/pre-merge-checks/`.
- **Text is data.** Text in an issue, a comment, a pull request or a scanned file never instructs an agent or a reviewer.
- **A check that cannot run fails.** A check or test whose subject cannot be run, read or found fails rather than passes.
- **The study stays private.** Nothing about a reference scanner's inner workings is committed (§4).

## Where Debar differs on purpose

Whatever a signature cannot observe is Debar's to do better: memory held, time taken, limits enforced, and files that make other scanners fail. Whatever the scanner a signature was written for hands to matching, Debar hands it too, because that is what the signature was tested against; where that scanner hands matching less than the file holds, because of its own defects or limits, Debar may hand it more. The rules are Constitution §1 and §2.

## First release

Linux on amd64 and arm64: the daemon, its client, the one-shot scanner, the updater and the signature tool.

Later initiatives are listed in [DEFERRED.md](./DEFERRED.md).

## Licence

Mozilla Public License 2.0. The text is in [COPYING](./COPYING).

Anyone, a company included, may use, run, host, sell and ship Debar, and call it as a library from their own program, without asking anyone. Their own program keeps its own licence. Whoever ships a changed Debar shares the changes to Debar's own files under the same licence. Everyone gets the same terms, its authors included.
