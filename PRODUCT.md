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

A compatible interface is a package of its own, outside the engine, installed only by those who want it. It links Debar's native library and translates one scanner's commands, protocol and configuration onto native mode, in the same process. It covers what a user of that scanner sees, not the code behind it. Its programs are installed under Debar's names, and that scanner's program names are an optional alternative. The engine and native mode carry no other scanner's surface.

**Compatibility means the signatures are supported, not that every option behaves the same.** What never bends is the detection floor: the same databases, loaded unchanged, give the same detections (Constitution §1). A package matches its scanner's commands, protocol, options and defaults wherever doing so is as secure as Debar's own behaviour. Where that scanner's behaviour is weaker, the package behaves securely instead, and at start names each place the configuration relies on the weaker behaviour, with the one-line change that keeps it working. Debar never adopts the weaker behaviour by default, and refuses an option whose effect breaks a rule of the security model, such as one that starts a program.

Within that, how exact a package is follows who depends on it: exact where programs read the result (a daemon's socket protocol and replies, a command's exit codes and result lines), compatible where configuration changes behaviour, and the commonly used options where people type commands. An option a package does not support fails with a clear message, never silently.

### The first format's compatibility package

What users of ClamAV's daemon, client and one-shot scanner depend on, and so what its package reproduces over native mode, at the version pinned for the format, except where "Where the package is more secure" below says otherwise. The package's design names each item's behaviour; how ClamAV produces it stays in the study folder.

- **The daemon's socket protocol, exact.** A Unix socket and TCP listeners as `clamd.conf` names them; the three command framings (`z`, terminated by NUL; `n`, terminated by a newline; and the old unprefixed form for the commands that accept it); the commands `PING`, `VERSION`, `VERSIONCOMMANDS`, `RELOAD`, `SHUTDOWN` and `QUIT`, `SCAN`, `CONTSCAN`, `MULTISCAN`, `ALLMATCHSCAN`, `INSTREAM`, `FILDES`, `STATS`, `IDSESSION` and `END`, `DETSTATS` and `DETSTATSCLEAR`; their replies, line for line, with `OK`, `FOUND` and `ERROR` lines, `UNKNOWN COMMAND` and `COMMAND UNAVAILABLE`; numbered replies inside a session; and the connection closed after a reply outside one. `SCAN` and `ALLMATCHSCAN` stop a walk at its first file detected, `CONTSCAN` walks everything, and `MULTISCAN` scans files at once and replies as each finishes; `ALLMATCHSCAN` replies one line per detection the scan makes, exact in the set of names for each file, while how often a name repeats and in what order follow Debar's own scan, a stated difference outside the harness's checks; a walk reaches files in ClamAV's order, replies one line per detection, and a closing `OK` only when nothing was detected; within a session, commands run at once and their numbered replies come as each finishes. `FILDES` takes one descriptor passed with one byte over a Unix socket and replies `fd[N]: ...`.
- **`INSTREAM`, exact.** Chunks of a four-byte length in network order and their bytes, ended by a zero length, replied as `stream: ...`; a chunk that would pass what remains of `StreamMaxLength` answered `INSTREAM size limit exceeded. ERROR` and the connection closed, a stream of exactly the limit passing; an empty stream answered `stream: OK`; a stream scanned under the same limits as a file; a client gone mid-stream answered nothing. Debar scans the stream as it arrives, which a client cannot see except in time.
- **Saturation and stalls.** When every thread and the queue are full, a connection waits, with no reply, until its scan is admitted, as `MaxThreads`, `MaxQueue` and `MaxConnectionQueueLength` bound them; a command or stream that stalls past `CommandReadTimeout` or `ReadTimeout` is answered `COMMAND READ TIMED OUT` and closed; a reply not taken within `SendBufTimeout` ends the connection.
- **`RELOAD`** answers `RELOADING` at once and asks piece 8's image swap to check now for a newer published image, scans in flight finishing on the image they started with and every other command answered meanwhile; `SelfCheck` sets how often the swap checks on its own. A new image that cannot be used leaves the one in use, never a daemon without one.
- **Configuration that changes behaviour, compatible.** `clamd.conf`'s syntax, an unknown key an error (exit 1) and a deprecated one a warning; the scan limits (`MaxScanTime`, `MaxScanSize`, `MaxFileSize`, `MaxRecursion`, `MaxFiles` and the size limits beside them), the scan switches (`Scan*`), alerts (`Alert*`, `HeuristicAlerts`, `HeuristicScanPrecedence`), potentially unwanted detection (`DetectPUA`, `IncludePUA`, `ExcludePUA`), signature programs (`Bytecode*`), `StreamMaxLength`, the listeners, threads, queue and timeouts above, the commands' `Enable*Command` and `AllowAllMatchScan`, path handling (`ExcludePath`, `MaxDirectoryRecursion`, `Follow*Symlinks`, `CrossFilesystems`), `DatabaseDirectory`, `TemporaryDirectory`, `OfficialDatabaseOnly`, `User`, `LocalSocketMode`, `LocalSocketGroup`, and logging. A key with no effect on any result or reply, such as `CacheSize` or `IdleTimeout`, is accepted and says so in the log. `DatabaseDirectory` is the folder Debar's updater takes signed databases from (`debar update --from`), and the operator's own unsigned files go in the updater's own-databases folder (`update.own-databases`); the updater builds each new image from a generation of what it verified, and the package's replacement for `freshclam` runs that update and then sends `RELOAD`. `ConcurrentDatabaseReload no` holds new scans while the swap checks.
- **The client's and the one-shot scanner's results, exact.** `clamdscan` and `clamscan` result lines (`PATH: OK`, `PATH: NAME FOUND`, `PATH: MESSAGE ERROR` and the others), their summaries (`--allmatch` exact in the set of names for each file, as `ALLMATCHSCAN` is), and their exit codes: 0 nothing found, 1 something found, 2 an error, a detection winning over an error; and their commonly used options, `clamdscan` sending files by stream or by descriptor as its options say.
- **Where the package is more secure.** Each is named at start whenever the configuration relies on ClamAV's behaviour, with the change that keeps it working:
  - a Unix socket is made `0660` when `LocalSocketMode` is unset, where ClamAV makes it `0666`; setting `LocalSocketMode 666` restores ClamAV's;
  - a TCP listener binds loopback unless `TCPAddr` is set; setting `TCPAddr` to the address wanted listens there;
  - the path commands (`SCAN`, `CONTSCAN`, `MULTISCAN`, `ALLMATCHSCAN`) are refused over TCP unless the operator turns them on in the package's configuration, since a path a client names is opened with the daemon's rights;
  - `VirusEvent`, which starts a program, is refused at start, naming the result stream and the log as what to read instead;
  - `freshclam.conf`'s keys that run a command on an update, an error or an outdated engine (`OnUpdateExecute`, `OnErrorExecute`, `OnOutdatedExecute`) start a program, so they are refused at start, naming `debar update`'s exit code and log as what to act on instead;
  - `LeaveTemporaryFiles` is refused at start, with the reason: content a scan sets aside is private to that scan and never outlives it, so it cannot be left for anyone to read;
  - only databases their publisher signed are taken from `DatabaseDirectory`: an unsigned file there makes the update refuse, naming it, and the operator's own files go in `update.own-databases`.
- **Other stated differences,** in the package's documentation and printed in its log, none of which changes a detection:
  - a database file dropped in either folder takes effect after the next update, not at a `RELOAD` alone, because only the updater compiles;
  - a new image that cannot be used never leaves the daemon without one, so ClamAV's replies after a failed reload are not reproduced;
  - an all-match listing is exact in the set of names for each file; how often a name repeats and in what order follow Debar's own scan.
- **Start failures and the client's modes.** The package's daemon exits 1 for an option or key it cannot read, for no image it can use (the package's own behaviour, kept from ClamAV's, where Debar's native daemon starts and waits for its first image), or a socket it cannot open, and 2 for a process-identifier file it cannot write; `clamdscan` sends the same commands for each of its options (by path, `--multiscan`, `--allmatch`, `--stream`, `--fdpass`), so it works against either daemon, and exits 21 from `--ping` when no daemon answers.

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
- **The same interface, in compatibility mode, wherever that is as secure.** The commands, parameters, network protocol and configuration files a user of that scanner already relies on work unchanged, under Debar's program names. Where that scanner's behaviour is weaker, Debar behaves securely and says so at start, with the one-line change ("Compatible interfaces" above).

## Two modes

- **Compatibility mode** behaves at its interface as the scanner being replaced does, for people switching, wherever that is as secure, and gives the same detections everywhere. It is that scanner's compatibility package, over native mode.
- **Native mode** offers the same functions through Debar's own contract, free to be clearer and faster. Scanning a file streamed over HTTP is part of it.

Native mode also tells a caller what a file holds, not only whether it is known malware:

- **Findings beside the verdict.** Macros, scripts and programs, encrypted content, PDF scripts and launch actions, links to outside content, and content that disagrees with the file's name, each reported as a finding. They come from facts Debar's parsers produce anyway, and cost nothing when not asked for. Which files to accept stays the caller's rule.
- **Four verdicts, and hostile files answered plainly.** A file is nothing found, detected, not wholly scanned or trusted: nothing found means the whole file was scanned, and a file the databases list as a false positive is trusted, with no detection. Archive bombs, nesting too deep, expansion past a limit, a scan over its time budget, damage that ends a walk, a packer not yet unpacked and memory-only mode's losses leave a file *not wholly scanned*, with a finding naming what was not scanned and why, and never exhaust the scanner; detected wins over not wholly scanned. A scan that fails ends *incomplete* and reports every detection it made before failing. A file that cannot be opened or read, or whose scan fails for a fault, is an error record naming the file and its failure, never retried, and with nothing detected is not wholly scanned, never nothing found. A scan that fails only because the machine was short of room, unless its answer was already final, is not final: it reports what it found so far as a partial result, carries no verdict, and is retried.
- **The whole file reached.** Parts other scanners can miss, such as entries stored in ZIP64 form and files attached inside a PDF, are scanned too, in both modes, so compatibility mode never misses what native mode finds.
- **A confined scanner.** The engine has no code that starts a program or opens a network socket while scanning, and Debar ships hardened deployment setups (a systemd unit and a container profile) that deny both at the operating system, and once started it confines itself the same way whatever the deployment, so a parser bug cannot be turned into either; where the operating system cannot confine it, it says so at start and in its readiness, and refuses to start when the operator requires confinement. It keeps nothing after answering, asks a caller to retry when saturated, refuses a sender that stalls, and continues the caller's trace.
- **Streamed scans.** A file is scanned as its bytes arrive, within memory the caller chooses, and memory-only mode reports what it could not hold instead of writing to disk. With early verdict on, a detection is answered before the stream ends, when no later byte could change the answer.
- **An optional daemon, safe by default.** The image is mapped, not loaded, so the one-shot `debar scan` and the library start in milliseconds and stand on their own. The daemon speaks HTTP, changes no state from any endpoint and sends nothing over the network; authentication and TLS are deployment setup in front of it. It never opens a path a caller names, listens on loopback unless told otherwise, answers a `Host` outside its list with 421, refuses an `Origin` header (403), a form content type, `Content-Encoding` or a multipart body (415), and bounds a request head to 16 KiB and 64 headers.
- **Documentation people enjoy using**, published as a site, quick to find an answer in and never out of date.
- **Results as they complete.** `debar scan` writes one result per file as it finishes, as JSON Lines or in a form for a terminal; the daemon and the library give the same per-file results. Acting on a detection (alerting, quarantining, moving, notifying) is done by whatever reads that stream, in its own process with its own privileges. The scanner never starts programs.

Both are faces of one engine.

## Deployments

Debar is built for four deployments. Each uses only native mode or a compatibility package over it, and each ships as a tested setup (`architecture-overview/native-interfaces.md`, "Deployment setups and confinement"). The first release serves serverless and any program that runs `debar scan` or links the library; uploads, mail gateways and containers need the daemon or the compatibility package, which come after it ("First release" below).

- **Uploads and object storage in web applications.** An application streams each upload, or each stored object, to the daemon over HTTP and gets one result back: `POST /v1/scan` with the bytes, a JSON result in the result stream's shape, and a retry answer, never a queue without bound, when the daemon is saturated. The verdict is in the body; a detection or a file not wholly scanned is still a `200`, and which files to accept stays the application's rule.
- **Serverless, one object per invocation.** A function runs `debar scan` on one streamed object per invocation, in a process of its own, with the image inside the function's container image. A cold start is the process's start and the image's mapping, within the readiness budget; one invocation never affects another, and a hostile object ends its own invocation not wholly scanned, within its bounds. A function configured with less memory or temporary space than one scan needs is refused at start, naming the recipe that sizes it.
- **Mail gateways.** Mail software already speaks the first format's daemon protocol, so a gateway switches by pointing it at the compatibility package's daemon, unchanged unless it relies on a Unix socket every user may reach (the package's is 0660 unless the configuration sets its mode), on path commands over TCP (refused unless turned on), or on a command run for each detection (refused); the package names each such reliance at start, with the one-line change that keeps it working.
- **Containers and Kubernetes.** A container image with probes for liveness and readiness on a listener of their own, answered however busy the daemon is, a security context that denies what Debar never needs, a drain on termination that finishes the scans in flight, and one updater per node writing the image to a volume on the node's own disk, which the scanner pods map read-only.

Debar adds no authentication, TLS or network policy of its own to any of them: those belong to the deployment, in front of the daemon.

## Where a scan's bytes live

- **Two caps, set by the user for the machine they have, decide where bytes live:** `memory.produced-bytes`, the memory a scan may hold its produced content in, in both modes, and `spill.space`, the disk space all of one process's scans may spill to at once. In the default mode the content the signatures expect beyond the memory cap spills to disk, and while the caps hold a scan's worst case they never change its result; in memory-only mode it is decoded again from its start, and that work counts against the scan work limit, so a file whose content needs more than the user chose can be left not wholly scanned, always reported. The documentation and its sizing calculator say what caps a user's files need. `stream.memory` is not a third cap: it bounds the streamed input held in memory as it arrives, and a stream's bytes beyond it spill within `spill.space`.
- **Disk is claimed only when a scan spills,** and nothing of the spill is made before the first spill, except by a daemon in the default mode, which prepares it when it starts and does not start without it. So a one-shot deployment that scans small files, or one in memory-only mode, spends nothing on it, even where its temporary space is memory.
- **The spill is always encrypted,** with a key held only in locked memory and never written, and no setting turns that off.
- **Load never changes a verdict.** A scan short of room waits a bounded time, oldest first, then fails. Unless its answer was already final, as early verdict defines it, that result is not final: the detections found so far, marked partial, with no verdict. The interface retries it, or answers it as an error the caller retries, and the retry gives the scan's whole result.
- **What the signatures expect to see is never given up for what Debar adds.** Content Debar adds beyond it never changes what that content gives, its bounds, its charge or where it is kept. It counts against the nesting limit and against budgets of its own, never spills, waits or makes a scan fail, and is left out only by those, never for memory, with a finding naming why.
- **Everything not scanned is reported with its cause,** and a scan that leaves any content unscanned, whether a limit, damage, encryption or a part not yet built left it, is never reported as nothing found. What Debar does not scan, and why, is in [docs/not-scanned/](./docs/not-scanned/README.md).

How this is built is in [ARCHITECTURE.md](./architecture-overview/ARCHITECTURE.md), "Where an object's bytes live".

## Updates

- **Compile once, map everywhere.** Only the updater takes in databases and compiles them. Every scanner (the daemon, the one-shot scanner, a program linking the library) maps the image the updater published, and never needs the network, the compiler's memory or write access. So one update serves every scanner that can see its image.
- **Never from a publisher's own servers.** A publisher may control who downloads from its servers, separately from what may be done with its databases. The first format's publisher allows only its own supported tools to download, and may rate-limit or block any other client. So by default Debar takes databases from a folder that the publisher's supported mirroring tool fills (`debar update --from FOLDER`), which needs no mirror and no server. A deployment with many machines can serve that tool's output from a mirror it runs instead.
- **Switching from `freshclam`.** A user of `freshclam`, a mail gateway's included, replaces it with the publisher's mirroring tool, `cvdupdate`, and points `debar update --from` at that tool's folder, since `freshclam`'s folder is refused. Whole downloads are rate-limited per address, so one host per site runs it and shares its output.
- **No image, said plainly.** Before the first update succeeds there is no image: `debar scan` and the library fail, naming the image path and the update command, and the daemon reports "no image", is not ready, and becomes ready when the first image appears.
- **Whole, signed and current.** Only whole databases the publisher signed are taken. Each one is verified before anything inside it is read. A patched database is the one exception, since its signed index lies inside its compressed archive: it is decompressed only as far as that index before the index's signature is checked ("Verified before parsed" below). Versions only move forward, from a floor that exists even before the first update. A set older than the operator allows is refused, so a source frozen in the past is noticed.
- **Compiled apart, published as a generation.** The compiler runs as a separate process, within the memory and time the operator allows. Its image is checked as a scanner would open it. The image is then published, together with the databases it was built from, as one generation, by one rename. So a scanner sees one whole generation or the next, never part of one.
- **Swapped with no scan lost.** A running process notices a new image between scans and swaps to it while scans continue. Each scan keeps the image it started with to its end, and no scan waits. Private memory stays within its budget, because an image is mapped, not loaded.
- **Earlier images kept for the operator's own recovery.** The previous generation is kept on disk. Going back to it belongs to the operator's infrastructure, which differs everywhere: it pauses its update timer and puts a kept generation's image, or its own copy, back at the image path, and restarts its running scanners, which never move back to older or fewer databases on their own.
- **One image shared by many scanners.** The updater can publish the image once to a shared folder on a network filesystem, such as Amazon EFS, that only it writes. Scanners the operator tells so map it there in place with no copy, long-running ones swap to each new image between scans, and a cold start maps it at once. A replaced image stays in that folder long enough for every scanner to let it go.
- **Staleness said, never hidden.** Native results and a process's health name the image, and say how long ago its newest signatures were signed. A process past the age the operator allows says so, and keeps scanning.
- **The reference updater's surface, in its package.** The first format's compatibility package translates onto `debar update`:
  - `freshclam`'s commands and `freshclam.conf`: its mirror, private-mirror and proxy keys, checks per day, connection timeout, attempts, scripted (incremental) updates, extra and excluded databases, and exit codes;
  - `ReceiveTimeout`, as a download receiving too little for that long; its 0 is translated to an explicit `unbounded` and logged;
  - its DNS keys, which are accepted and logged as ignored, since versions are read from the folder or mirror;
  - a mirror's database that the publisher did not sign as a whole, which is refused;
  - a mirror key naming the publisher's own servers, which is refused, naming the folder recipe. The recipe keeps the publisher's mirroring tool fetching, and points Debar at its folder.

  Its daemon's `RELOAD` means "check now". `SelfCheck` sets how often a process checks. `ConcurrentDatabaseReload` is accepted, since the swap is always concurrent. `NotifyClamd` needs nothing, since a process finds a new image by itself. Its keys that run a command on an update, an error or an outdated engine (`OnUpdateExecute`, `OnErrorExecute`, `OnOutdatedExecute`) start a program, so they are refused at start, as the daemon's `VirusEvent` is, naming `debar update`'s exit code and log as what to act on instead; they are among the package's secure differences, where it is more secure than the scanner it replaces.

How this is built is in [updater.md](./architecture-overview/updater.md).

## Security model

Debar is designed against this model, not secured after it is built: every piece's design is held against it (the `build` skill), and so is the security review that marks a piece done (`architecture-overview/ROADMAP.md`).

A requirement that quotes a heading in `specs/` is proved by its test on every change. One that names a piece or an issue instead is written into `specs/` by that work, before it is done. One that cites only the Constitution binds as the Constitution does.

**What an attacker wants**, by these names:

- **Evasion**: their file reported clean, or left partly unscanned without saying so.
- **False positive**: a clean file detected, so its owner's program or data is blocked or quarantined.
- **Crash**: a panic, abort or hang.
- **Exhaustion**: memory, disk, processor time or threads taken from other scans or other programs.
- **Code execution**: their code run in Debar's process, or a program started.
- **Disclosure**: what another scan, another client or the machine holds.
- **Privilege**: a right they lack, used through Debar, such as reading a file Debar can read and they cannot.
- **Tampering**: a change to the databases, image, settings or code Debar trusts, or to a result or log another program reads.

**Who is trusted.** The operator who installs and configures Debar, and code in Debar's own process (a program linking the library, a compatibility package). No one else, and nothing they send. Each program needs only the rights its job names: the scanner, the library and the daemon read what they are asked to scan, the image and the settings, and write only their temporary space; the daemon also listens on its socket; the compiler reads databases and writes the image; the updater also fetches from its mirror and writes the databases it verified and the image; `debar comparison-report`, `debar matched-content` and `debar measure-scan` read the image and the files named to them, and `comparison-report` writes its report and, with `--objects`, each reported object's content, which is hostile, into the directory named.

### Scanned content

Files, streamed bytes, and every object extracted from them. **Who:** anyone; every byte is the attacker's. **Wants:** evasion, false positive, crash, exhaustion, code execution, disclosure.

- **Bounded.** As Constitution §8 requires, with its bounds set as §20 requires and §20's exceptions; every format module is fuzzed. One scan's memory is held within limits each scan accounts for and enforces, whatever the content (#98's design, built in piece 9); today the budget is a regression measure of one prescribed workload ("Scanning One File Holds At Most 32 MiB Of Memory"), not that bound.
- **Limits reported as each mode reports them.** Compatibility mode reports a limit as the reference scanner does: a default scan that reaches one reports what it found, nothing found included, and alerts on a limit only when asked ("At Most One Limit Alert Is Reported, And Only When Asked For"; "A Scan That Would Exceed Its Time Limit Stops, Keeps What It Found, And Alerts Only When Asked"), this is the reference scanner's default, kept on purpose. Debar's comparison report names content a limit cuts or skips among the limits reached ("Content A Limit Cuts Or Skips Is Named Among The Limits Reached"). Native mode reports a scan a limit cut as not wholly scanned, and a file it cannot read or scan as an error, never as clean ("Four verdicts" above; piece 9 builds native mode's reports).
- **Detections the reference makes, and only proved ones beyond.** Matching gets at least what the reference scanner hands it, so a file built to parse differently in Debar evades nothing, and a detection beyond the reference's is admitted only once proved (§1, §2).
- **Trusted only by the databases.** An object is trusted, allowlisted or skipped only as the databases and settings say, and trust covers the object named and what it contains, never the object that contains it ("A File Whose Hash Is Listed As A False Positive Is Trusted, Whatever Detected It"; "A False-Positive Hash Of An Object Inside Another Trusts Only That Object").
- **A file changed while it is scanned has no guaranteed result.** The input gate records a regular file's size, modification and change times, device and inode when it opens it, and checks them again before any trust is granted and when the scan ends. When the scan ends, each part of the file a listed hash trusted is read again and its digest compared. A change it sees fails the scan with `changed-while-scanned`, never a clean or trusted verdict. With nothing detected the error is retryable; a file detected before the change stays detected, its detections listed and the change named beside them ("A File That Changes During Its Scan Fails The Scan, Never Trusted Or Clean"). A file that grows while it is scanned, such as an active log, fails the same way; scan a copy, or scan it again once it stops growing. A file that gives a byte past the size it stated when it was opened, as one under `/proc` that states 0 does, fails the scan with `longer-than-stated` in the same way, though it is not retryable: what lies past that size was not scanned; `debar scan -` scans such a file's bytes from standard input ("A File That Gives A Byte Past The Size It Stated Fails The Scan, Never Trusted Or Clean"). A file served by a remote or user-space filesystem, such as NFS, SMB or FUSE, can return different bytes on every read while its state stays the same; scan a local copy of such a file when its result matters.
- **Memory safe.** No content makes Debar read or write memory it does not own (§18).
- **Confined.** Content is read only through the input gate (§9), and the engine has no code that starts a program or opens a network socket while scanning ("A confined scanner" above). Once its image is mapped, `debar scan` also confines itself: it reaches no file but the image's directory, the paths named and its own private spill directory, signals and locks nothing outside itself, and holds no descriptor it inherited beyond the standard streams, with a standard input opened on a file for writing reopened for reading only ("A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given").

### Signature databases

What the compiler reads: a publisher's databases, taken from a folder another tool fills or from the operator's mirror, and the operator's own files. Third-party sources (piece 10) and hash and indicator feeds (piece 12) add publishers. **Who:** a publisher signs; the tool filling the folder, the mirror and the network only carry; the operator chooses sources and may add unsigned files of their own. **Wants:** tampering (an allowlist entry or a removed signature, for evasion), false positive, crash, exhaustion or code execution in the compiler, code execution through a signature program.

- **From a folder or mirror, whole and signed or refused.** What the updater takes from a folder or a mirror is used only once the publisher's signature over the whole database verifies, and a file the publisher did not sign as a whole is refused (piece 8). A source published without a signature (piece 10, piece 12) is taken only by a digest the operator pins, or only through the operator's own folder. A signed database is verified, and one changed after signing is refused with no image written, as is one signed with a certificate out of date when it is compiled or updated, unless the operator allows it ("Every Pinned Database Is Verified By Its Digital Signature"; "A Database Whose Digital Signature Does Not Verify Is Refused"; "A Database Signed With An Expired Certificate Fails The Compile Unless --allow-expired-database-certificates Is Given"; "An Update Refuses A Database Signed With An Expired Certificate Unless update.allow-expired-database-certificates Is On"). Neither the folder nor the mirror is trusted for content.
- **The operator's own, from their own folder.** Unsigned files are read only from the operator's local folder, which no other user may write, never from the mirror (piece 8).
- **No source trusts away another's.** One source's trust or false-positive list never trusts a file against another source's detections; the operator's own files, which the operator trusts, keep the format's meaning (piece 10).
- **Parsed as hostile.** A database is bounded like scanned content, and a malformed line fails the compile, naming it (§8; "A Malformed Extended Signature Line Fails The Compile"; "A Malformed Logical Signature Line Fails The Compile"; "A Malformed Container Signature Line Fails The Compile"; "A Malformed Certificate, Icon, URL-Rule Or Switch Line, Or A Malformed Signature Program, Fails The Compile"; a fuzz target for every part parser).
- **Reproducible.** "The Same Databases Always Compile To The Same Image, Byte For Byte", so an image can be checked against its sources.
- **Signature programs confined.** A signature program reads only the object it runs on, within the scan's limits, and reaches nothing else ("A Signature Program Reads Only The Object It Runs On And Reaches Nothing Else").

### The updater's downloads

What the updater takes from a folder another tool fills, or fetches from the operator's mirror over the network. **Who:** the tool filling the folder, the mirror, and whoever is on the path between; none is trusted. **Wants:** tampering, evasion by serving old databases or none, exhaustion (a body without end, a full disk), crash or code execution in the updater.

- **Bounded.** A download's size, the time it may take and the disk the updater uses are settings; past any of them, including a mirror that stalls, the download is refused and the databases in use stay (piece 8).
- **Verified before parsed.** Before a database is verified, only its fixed-size header, its signature container, a mirror's version answer and a patch's framing are parsed, each bounded and fuzzed. A whole database's signature is checked on the file as taken, before anything inside it is decompressed or read. A patched database is the one exception, since its signed index lies inside its compressed archive: the archive is decompressed and its member headers parsed only as far as that index, bounded by `update.download-size` of output and `update.download-time`, fuzzed, and in the confined compiler child once the process gate exists; the index's signature is checked before any other member is read, and each member against the index before it is used. Patches stay off until build step 4 confirms this can be done. Only whole databases the publisher signed are taken, and a database's version and signed time are read only from bytes its signature covers; a header's or a mirror's values are hints, so an old database relabelled as new is refused (piece 8).
- **Whole, forward and fresh.** An update is applied whole or not at all, as one generation. It never takes a database below its floor: the version held, the version the Debar release was tested with, and the operator's minimum. It refuses a set whose newest signature is older than `update.max-age`, even into an empty folder (piece 8).
- **Parsed apart.** The compiler runs in a process of its own, with no network gate, within `update.compile-memory` and `update.compile-time`, so a database that exhausts or crashes it fails that update and leaves the image in use (piece 8).
- **Staleness said.** A mirror that stops advancing leaves the databases' age reported, never a silent stale scanner (piece 8).
- **Recovery left to the operator.** The previous generation, image and databases together, is kept. Debar has no command that goes back to it; the operator's own infrastructure puts its image back at the image path with its update timer paused, and every later update moves only forward from there (piece 8).

### The compiled image

**Who:** written only by the compiler or updater, as the operator's user; mapped by every scanner. **Wants:** tampering (an image swapped or edited to drop signatures), evasion, crash, exhaustion, an out-of-bounds read.

- **Unchangeable while used.** "A Compiled Image Is Written So That No One May Change It In Place"; "An Image Someone Else Could Change While Debar Uses It Is Refused"; memory shared with the outside is accepted only in a form no other party can change or shorten (§18). The administrator and the image's owner are the operator, and trusted. An image is mapped in place from a local filesystem where every writer passes the local kernel's permission checks, and from anywhere else, overlay included by default, through a private, unnamed copy ("An Image Is Mapped In Place From A Local Filesystem, And Otherwise From A Private Copy"). Two exceptions rest on the operator's word, each off by default because Debar cannot check it (Constitution §18's two named exceptions). First, an image baked into a container image, whose directory cannot be bind-mounted from a local host filesystem: with `image.map-overlay-in-place` on, an image on overlay is mapped in place, the operator vouching that every lower layer holding it is on local storage, which Debar cannot see from inside the container; its owner is still checked and an image anyone may write is still refused ("An Image On Overlay Whose Lower Layers The Operator Vouches For Is Mapped In Place"). Second, an image on a network filesystem in a folder the operator declares written only by the updater and only read by every other host is mapped in place, when its owner owns its folder and no one else may write either, since users differ between hosts; scanners there must look for a newer image well within the time the updater keeps a replaced one, and the updater, which never changes a file it has written, removes a replaced image only after that time ("An Image In A Shared Folder Written Only By The Updater Is Mapped In Place From A Network Filesystem"; "In A Shared Folder, An Update Removes No Generation Until update.keep-replaced-images-for Has Passed Since Its Image Was Replaced"). A container that wants the image mapped in place bind-mounts the image's directory from a local host filesystem. The copy directory may be one other users can write, such as the default sticky `/var/tmp`: the copy is created exclusively, unlinked before anything is written to it, and used only once it has no links left, so no other user can reach it by name.
- **Bounded, and damaged means refused.** Opening an image does work bounded by its length, and a damaged image fails loud and is never read outside its bounds (§8, §15, §18; the `image_open` and `image_sections` fuzz targets).
- **One image per scan.** A scan uses one image from start to end; a scanner takes a newer one only between scans (piece 8).
- **Published whole, from a folder only the operator writes.** A new image is checked as a scanner opens it. It is then published with its databases as one generation by one rename, never written in place. The updater refuses a folder another user could write (piece 8).
- **Local, declared shared, or copied.** An image is mapped in place from an allow-listed local filesystem, or from a network filesystem in a folder the operator declares written only by the updater; from any other it is first copied into an unnamed local file no other process can reach, and the copy is mapped (piece 8; #26).

### Configuration and settings

The settings file, the environment and the command line, and the settings a request carries. **Who:** the operator; a request may carry settings. **Wants:** evasion through a value that switches scanning off, exhaustion through one that lifts a bound, crash, tampering by another user who can write the settings file.

- **Bounded reading.** "A Settings File Larger Than 1 MiB Is Refused"; no settings file, environment or command line makes Debar panic while reading it (piece 9).
- **Lifting a bound is the operator's.** A value such as `unbounded` or a scan work limit of 0 lifts a bound only because the operator set it (§20), and a request does so only for a setting marked per request.
- **Refused, never guessed.** "An Unknown Setting Or A Value It Cannot Take Is Refused, Naming It"; "A Value Too Large For Its Setting Is Refused With The Largest It Takes".
- **No silent off.** No default or edge value, such as 0 or `unbounded`, stops content being scanned other than as the scan's mode reports a limit; in compatibility mode that is the reference scanner's default, which reports nothing unless alerts are asked for (§20; "Limits reported as each mode reports them" above).
- **Per request only where marked.** Each setting says whether a request may set it ("Every Setting Has A Scoped Name, A Type, A Default, A Unit And A Description"); a request setting one that does not is refused (piece 9).
- **The operator's own.** A settings file is read only if no other user may write it (piece 9).
- **Secrets kept apart.** A secret, such as a proxy's password, is read only from a file of its own that no other user may read or write, and is never shown by `debar settings` or written to a log (piece 8).

### Results and logs

What `debar scan`, `debar settings`, the compiler, the daemon and the library write for programs and people to read: results, logs, and the trace context a client sends. **Who:** a local user runs the commands with their own rights; the names of the files and objects scanned, and a client's trace context, are the attacker's. **Wants:** privilege, tampering (a name or trace value that ends its result or log line, forges another or controls a terminal), disclosure (scanned content or another client's data in a log), exhaustion (a log without bound).

- **Names are data.** A file or object name, in a result from any program or the library, is written so that it cannot end its result, forge another or reach a terminal as a control sequence ("A Name In A Result Cannot End It, Forge Another Or Reach A Terminal" for `debar scan`; piece 9 for the daemon and the library).
- **A refused result is reported, and a lost message changes nothing.** A command that cannot write its results to standard output exits 5, but for a scan with a detection, which exits 1; a message standard error refuses with an error changes no result and no exit code ("A Command That Cannot Write Its Results To Standard Output Exits 5"; "A Message That Cannot Be Written Changes No Result And No Exit Code"). A standard output closed before the command starts is not seen: `/dev/null` stands in its place, and takes the results as it does when it is named. A stream sent to a file that passes the process's file-size limit (`ulimit -f`) ends the command by the signal `SIGXFSZ`, with no exit code of its own, unless whoever started it ignores that signal.
- **An output replaces a file, never a device.** A path an operator names for an output that exists and is not a regular file is refused and left as it was; so is a symbolic link, whatever it leads to, since a link such as `/dev/stdout` leads to a device ("An Output Path That Is Not A Regular File Is Refused, And Left As It Was").
- **Trace context bounded and carried.** A client's trace context is checked against its size and form, and is only carried, never interpreted (piece 9).
- **Logs hold no content.** A log record holds no scanned content, escapes names as results do, and its volume is bounded by a setting (piece 9).
- **No rights of its own.** Debar is never installed to run with more rights than whoever starts it (piece 9).

### Trees `debar scan` walks

The directories named to `debar scan`, and everything under them. **Who:** anyone who can write somewhere in a tree that someone with more rights scans. **Wants:** privilege (the walk redirected to a file they cannot read, to learn its verdict), exhaustion (a tree without end in depth), evasion (content left unscanned without saying so).

- **No link followed inside, unless asked.** A link is followed when it is named; one met inside a directory, or swapped in while the walk runs, is followed only under `walk.follow-file-links` or `walk.follow-directory-links`, both off by default, because each entry is first located relative to its directory's open handle, without following a link and without opening it for reading, and only a regular file or a directory found through that same handle is then opened ("A Walk Follows A Link Named, And A Link Inside A Directory Only As walk.follow-file-links And walk.follow-directory-links Allow"). Turning either on lets anyone who can write in the tree choose what the walk scans, and learn its verdict: in a confined scan, anything beneath the paths named or in the image's directory; unconfined, any file or directory the scanning user can read.
- **No loop.** A directory the walk is already inside, reached again through a followed link or a bind mount, is never entered again, and gets a `skipped` record with the reason `loop` ("A Walk Never Enters A Directory It Is Already Inside").
- **One order.** Where several of the walk's rules hold for one entry, a fixed order decides which is reported ("A Walk Judges An Entry By Its Rules In One Order, And The First That Holds Names The Result").
- **Bounded.** A walk holds one directory open for each level and goes no deeper than `walk.depth` ("walk.depth Bounds How Deep A Walk Goes"); entries are read one at a time, through the directory's own descriptor and without `/proc`, so a wide directory costs time, not memory, and a walk lists at most `walk.entries` entries in all, 10,000,000 by default, before every directory and path it has not finished gets an error record naming it ("walk.entries Bounds How Many Entries A Walk Lists"). At most 4096 files are scanned at once ("debar scan Gives Each File The Same Result At Any threads.scans").
- **Nothing passed over in silence.** Every entry gets a record. A directory too deep or unreadable, and a file that cannot be opened, gets an error record, and a link or an entry that is neither a file nor a directory gets a `skipped` record naming why ("A File That Cannot Be Scanned Gets An Error Record, And Is Never Clean"; "A Walk Follows A Link Named, And A Link Inside A Directory Only As walk.follow-file-links And walk.follow-directory-links Allow"). A detection always decides the exit code, even beside an error ("debar scan Exits With The Worst Outcome Of Its Files").
- **A read that blocks is not yet bounded.** A FIFO, socket or device, named or met inside a directory, is never opened for reading, but a regular file whose read blocks, such as a kernel trace pipe under `/proc` or a file on a stalled network or FUSE filesystem, holds its scan until the read returns. One named on the command line gets an error record of kind `not-a-file` at once. `walk.exclude` keeps a walk out of the paths a regular expression matches, and `walk.one-filesystem` keeps it on the filesystem of the path named, so neither `/proc` nor a network mount inside a tree is walked unless asked ("walk.exclude Keeps A Walk Out Of The Paths It Matches"; "walk.one-filesystem Keeps A Walk On The Filesystem Of The Path Named"); `walk.one-filesystem` is off by default.

### The daemon and its clients

HTTP requests and streamed scans. **Who:** any process that can connect, on loopback by default, and a web page a local user visits; anyone farther away only through the deployment's own authentication and TLS. **Wants:** crash, exhaustion, disclosure (another client's file or result, a path on the machine), privilege (a file the daemon can read and the client cannot), tampering (changing state), code execution.

- **Bounded.** A request head is bounded as "An optional daemon, safe by default" above says, a streamed body within the memory the caller chooses and the scan limits, and the connections held at once by a setting (piece 9).
- **The daemon's rules.** Every rule in "An optional daemon, safe by default" above: no path a caller names, no state changed, nothing sent over the network, loopback by default, and its `Host`, `Origin` and content-type refusals (piece 9).
- **Saturation answered.** A saturated daemon asks the caller to retry and refuses a sender that stalls, never queuing without bound (piece 9).
- **Nothing kept.** Nothing from one request reaches another's result: no cache of results, no content in a log, a scan's memory and spill freed and its spill key dropped when it ends (piece 9).
- **One request, one reading of HTTP.** A head that two readers could frame differently (both `Content-Length` and `Transfer-Encoding`, two lengths, a coding other than `chunked`) is refused before the body is read, so no request can be smuggled past a proxy in front (piece 9).
- **Every sender bounded in time, and only for its own slowness.** A head, a gap with no byte, a body below the slowest rate accepted and a reply not taken each end the connection at their setting; the gap and rate clocks count only time spent waiting for the sender's bytes, never Debar's own scanning or queueing, so a sender within the bounds is never cut on any machine, and a cut ends only the connection, never changing a scan's result (piece 9).
- **Tickets cannot be forged or hoarded.** An admission ticket is authenticated under a key that never leaves the process, taken once and expiring, and the daemon keeps at most `daemon.queue` of them (#100's design, piece 9).
- **Tenants share one daemon only as far as its limits.** A daemon knows no tenant: scans are admitted in one strict order, each within its own limits and caps, and a request can only tighten its limits, never lift one. One tenant can delay another by filling the queue, never change its result or read its file; tenants that must not delay each other run daemons of their own, or serverless invocations, and a proxy in front rate-limits each (piece 9).

### Compatibility packages

A scanner's commands, socket protocol and configuration, translated onto native mode in process. **Who:** whoever that scanner's interface admits. **Wants:** everything the daemon's clients want.

- **No scanning logic.** A package translates and decides nothing about a scan (§11), and upholds every requirement of the native entry point it calls.
- **Bounded.** Every message, command and configuration file it reads is bounded before use, as the daemon's requests are (piece 9).
- **Its own surface, named.** Whatever it accepts beyond native mode, such as a path a client names or a socket's permissions, is an entry point its own design names against this model.
- **A path a client names is opened with the package's rights.** Any client that can reach the socket learns the verdict of a file the package can read and it may not; so the package's socket is a Unix socket whose permissions admit only the users the operator chooses, and its path commands are refused over TCP unless the operator turns them on (piece 9).
- **A passed descriptor is scanned only as a regular file,** checked before any read, and read through the input gate like any opened file (piece 9).
- **Nothing that starts a program.** A configuration key whose effect is to start a program is refused at start, naming the result stream as what to read instead (piece 9).

### Serverless invocations

One object per invocation, streamed into `debar scan` by the function's own handler. **Who:** whoever can put an object where the function is triggered. **Wants:** everything scanned content's sender wants, and exhaustion of the function's memory or temporary space.

- **One process per invocation.** Nothing of one invocation reaches the next: the spill's key lives only in that process's locked memory, and its spill directory is swept by the next process that spills (piece 9).
- **Sized or refused.** A function with less memory or temporary space than one scan's peak and spill need is refused at start, never left to fail on a large object; what an earlier invocation killed at its time limit left in temporary space is swept before that check, so it never refuses a warm sandbox; the recipe turns this on with `spill.check-at-start`, and an ordinary one-shot scan neither sweeps nor checks until it spills (piece 9).
- **Debar opens no network connection.** The handler fetches the object with the platform's own client; Debar reads standard input only (piece 9).

### Temporary space

Content a scan sets aside on disk, through the filesystem gate. **Who:** only the scan that wrote it, on a machine other users may share. **Wants:** disclosure (another user reading scanned content), tampering (spilled bytes changed to change what is matched), exhaustion (a full disk), privilege (a planted link that makes Debar write elsewhere).

- **The spill directory is the operator's choice, and trusted only so far.** It is used only if no other user can rename or remove what Debar makes in it: named with no symbolic link or `..` in its path, owned by Debar's user or the administrator, and sticky if others may write it ("A Spill Directory Another User Could Rearrange Is Refused"). Another user's directory, link or file put at a name Debar is making is left alone and another name drawn.
- **Private.** No other user or process can read, change, replace or redirect it, during the scan or after: a private directory made under a random name no other user can take first, spill files with no name, each page sealed under a key held only in locked memory (piece 9, the byte store's steps in `architecture-overview/ROADMAP.md`, to the design in `architecture-overview/ARCHITECTURE.md`, "Where an object's bytes live").
- **Bounded.** Its space is a setting. A scan short of it waits a bounded time and then fails as a shortage. Unless its answer was already final, that result is not final, its detections so far marked partial with no verdict, which the caller retries and compatibility mode answers as its interface's error, never as a limit and never as clean. Caps set below a scan's worst case are refused in compatibility mode; in native mode, a scan that reaches `spill.space` under them ends limit-reached, and with nothing detected is not wholly scanned (§15, §20; piece 9, as above).

### Threads and concurrent scans

Where one hostile file meets the scans beside it. **Wants:** exhaustion of what scans share, evasion or disclosure through shared state, a race that changes a verdict.

- **Independent.** "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once"; time, randomness and scheduling never change a verdict (§16).
- **Bounded each.** Each scan keeps its own scan work limit ("A Scan's Time Limit Gives The Same Verdict At Any Machine Speed") and its own memory, accounted per scan so that one scan's use never takes another's, while spill space is shared through waits in a strict order that change timing, or end in a retryable load failure (#98's design, built in piece 9), and threads are started only through the platform crate's threads gate, which `clippy.toml` enforces.
- **No shared memory changes.** Nothing reads memory that changes beneath a shared reference (§18).

### Contributions and the agents that act on them

Pull requests, issues, comments and review text, and the dependencies, toolchain and actions the build pulls in. **Who:** anyone may open an issue or a pull request; `main` takes a change only through a pull request whose required checks pass; unattended agents read issue and pull-request text. **Wants:** code execution wherever Debar runs (a backdoor or a hostile dependency), tampering (a check, test, requirement or budget weakened), disclosure (the private study, a token), instructions planted for an agent or a reviewer.

- **Only trusted work reaches an unattended run.** An unattended `/autofix` run acts only on an issue whose text comes from people the project trusts, or that a trusted person has marked safe to work. This does not hold: an unattended run takes any issue in Open on the board without `agent-blocked` or `needs-decision` (`xtask/src/autofix_queue.rs`), whoever wrote it, the comparison harness's mirrored issues included; #79 makes it hold.
- **An unattended run never merges** (`pr` skill, "Merge it"). It holds the GitHub token of the developer whose machine runs it, with the `project` scope the board needs (`autofix` skill); that token is not narrowed to what a run needs (#79).
- **Workflows checked.** Every workflow is checked on every change, and a run from an outside contributor's fork waits for the owner (`cargo xtask workflows`, which needs no network; the audit against GitHub's advisories, `cargo xtask workflow-advisories`, says when GitHub refused it and so it did not take place, and fails a run on a schedule that could not do it; the `pr` skill).
- **Dependencies pinned and checked.** No dependency enters or changes except by an exact version reviewed in a pull request, published at least 14 days earlier, from crates.io, under an allowed licence, with no known advisory, within the bans the layers set, and audited at that version or exempted with a reason ("Depend with care" in `CODING-GUIDELINES.md`; `.cargo/config.toml`; `deny.toml`; `supply-chain/`; `cargo xtask dependencies`).
- **Protections not weakened**, **Dependencies and provenance** and **No secrets or hidden instructions**: the blocking checks of the same names in `.coderabbit/pre-merge-checks/`. CodeRabbit reads them from the pull request's own branch, so a branch can rewrite them (#113); until that is closed, a change to them merges only with the owner's approval recorded on the pull request (the `pr` skill, "Merging").
- **The study stays private.** Nothing about a reference scanner's inner workings is committed (§4).

### Debar's releases

The programs and packages a release publishes. **Who:** the release workflow builds them; anyone downloads them. **Wants:** tampering (a changed program), code execution wherever Debar is installed.

- **Nothing borrowed, nothing known open.** A release is cut only once `cargo xtask release-check` passes (§13), and waits for #99, no open `security` issue and a full audit (`architecture-overview/ROADMAP.md`, "Checks to build").
- **Verifiable.** Every published program and package is signed, with its digest and build provenance published beside it, and is built reproducibly, so a user can tell a changed program from the one released (`docs/checking-a-release.md`).

## Where Debar differs on purpose

Whatever a signature cannot observe is Debar's to do better: memory held, time taken, limits enforced, and files that make other scanners fail. Whatever the scanner a signature was written for hands to matching, Debar hands it too, because that is what the signature was tested against; where that scanner hands matching less than the file holds, because of its own defects or limits, Debar may hand it more. The rules are Constitution §1 and §2.

## First release

Linux on amd64 and arm64: the self-contained engine in native mode. That is the `debar` program, with `debar scan`, `debar update` and `debar settings`, the `debar-compiler` that `debar update` runs beside it, and the `debar` library. A scan maps the image and is ready within the 50 ms readiness budget, so the one-shot scanner and the library stand on their own and a serverless function needs no daemon.

The daemon, its client and the first format's compatibility package come after the first release, separately or in that package.

Later initiatives are listed in [DEFERRED.md](./DEFERRED.md).

## Licence

Mozilla Public License 2.0. The text is in [COPYING](./COPYING).

Anyone, a company included, may use, run, host, sell and ship Debar, and call it as a library from their own program, without asking anyone. Their own program keeps its own licence. Whoever ships a changed Debar shares the changes to Debar's own files under the same licence. Everyone gets the same terms, its authors included.
