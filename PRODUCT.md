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
- **An updater.** It fetches the format's published databases, verifies them and applies incremental updates.
- **Live updates.** New signatures take effect while scans continue, with no downtime.
- **At least the same detections.** Whatever the format's own scanner flags, Debar flags, under the same signature name. What that scanner misses only because of its own defects or resource limits, Debar does not miss.
- **The same interface, in compatibility mode.** The commands, parameters, network protocol and configuration files a user of that scanner already relies on work unchanged, under Debar's program names.

## Two modes

- **Compatibility mode** behaves at its interface as the scanner being replaced does, for people switching. It is that scanner's compatibility package, over native mode.
- **Native mode** offers the same functions through Debar's own contract, free to be clearer and faster. Scanning a file streamed over HTTP is part of it.

Native mode also tells a caller what a file holds, not only whether it is known malware:

- **Findings beside the verdict.** Macros, scripts and programs, encrypted content, PDF scripts and launch actions, links to outside content, and content that disagrees with the file's name, each reported as a finding. They come from facts Debar's parsers produce anyway, and cost nothing when not asked for. Which files to accept stays the caller's rule.
- **Hostile files answered plainly.** Archive bombs, nesting too deep, expansion past a limit and scans over their time budget are refused with a finding naming what was exceeded, and never exhaust the scanner.
- **The whole file reached.** Parts other scanners can miss, such as entries stored in ZIP64 form and files attached inside a PDF, are scanned too, in both modes, so compatibility mode never misses what native mode finds.
- **A confined scanner.** The engine has no code that starts a program or opens a network socket while scanning, and Debar ships hardened deployment setups (a systemd unit and a container profile) that deny both at the operating system, so a parser bug cannot be turned into either. It keeps nothing after answering, asks a caller to retry when saturated, refuses a sender that stalls, and continues the caller's trace.
- **Three verdicts: clean, detected or incomplete.** A scan that reached a limit, or could not read part of a file, says *incomplete* with a finding naming why, never a silent clean. An error is not a verdict.
- **Streamed scans.** A file is scanned as its bytes arrive, within memory the caller chooses, and memory-only mode reports what it could not hold instead of writing to disk. With early verdict on, a detection is answered before the stream ends, when no later byte could change the answer.
- **Every bound is a setting.** Each has a scoped name (`limits.file-size`, `threads.scans`) that is the same in the settings file, on the command line, in the environment and in a request, and the documentation gives its default and its effect on memory, disk and processor. Threads are automatic and configurable, and one thread or many give the same result.
- **The daemon is optional.** The image is mapped, not loaded, so the one-shot `debar scan` and the library start in milliseconds and stand on their own. The daemon speaks HTTP, no endpoint changes its state, and it sends nothing over the network. Authentication and TLS are deployment setup in front of it, not part of it.
- **Documentation people enjoy using**, published as a site, quick to find an answer in and never out of date.
- **Results as they complete.** `debar scan` writes one result per file as it finishes, as JSON Lines or in a form for a terminal; the daemon and the library give the same per-file results. Acting on a detection (alerting, quarantining, moving, notifying) is done by whatever reads that stream, in its own process with its own privileges. The scanner never starts programs.

Both are faces of one engine.

## Where Debar differs on purpose

Whatever a signature cannot observe is Debar's to do better: memory held, time taken, limits enforced, and files that make other scanners fail. Whatever the scanner a signature was written for hands to matching, Debar hands it too, because that is what the signature was tested against; where that scanner hands matching less than the file holds, because of its own defects or limits, Debar may hand it more. The rules are Constitution §1 and §2.

## First release

Linux on amd64 and arm64: the daemon, its client, the one-shot scanner, the updater and the signature tool.

Later initiatives are listed in [DEFERRED.md](./DEFERRED.md).

## Licence

Mozilla Public License 2.0. The text is in [COPYING](./COPYING).

Anyone, a company included, may use, run, host, sell and ship Debar, and call it as a library from their own program, without asking anyone. Their own program keeps its own licence. Whoever ships a changed Debar shares the changes to Debar's own files under the same licence. Everyone gets the same terms, its authors included.
