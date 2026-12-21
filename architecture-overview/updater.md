# The updater and live update

Piece 8's design: how a format's published databases reach a running scanner.

- They are taken from a folder or a mirror, verified, and compiled into an image.
- The image and its databases are published together as one generation. Earlier generations stay on disk, so the operator's own infrastructure can put one back ("Recovering from a bad update" below).
- Every running process swaps to the new image between scans, with no scan lost.

It spans:

- the platform layer: the process gate ("Child processes and resource limits" below), file identity and folder locks through the filesystem gate, and the network gate;
- the updater and the compiler beside the layers;
- the format parts;
- the interfaces layer's image handle, which the library and the daemon both use.

The principles are in [PRODUCT.md](../PRODUCT.md), "Updates". The requirements this design upholds are in its "Security model".

**Compile once, map everywhere.** The updater is the only program that takes in databases and the only one that runs the compiler. A scanner (the one-shot scanner, a program linking the library, the daemon) never fetches, never compiles and never parses a database. It maps the image the updater published, and swaps to a newer one between scans. So a scanner needs no network, no compiler memory and no write access, and one compile serves every scanner that can see its image.

## Where databases come from

A publisher may control who downloads from its servers, separately from what may be done with its databases. The first format's publisher allows its two supported tools to download and may block any other client. So Debar never fetches from a publisher's servers. It takes databases from one of two places:

- **A folder** (`debar update --from FOLDER`), filled by the publisher's supported mirroring tool on the same machine or a shared one. **This is the documented default**: it needs no mirror, no HTTP server and no network in Debar, and the publisher's own tool keeps its access rules.
- **A mirror the operator runs** (`update.mirrors`), serving that same tool's output over HTTP or HTTPS, for many machines behind one address.

**Either way, only whole databases the publisher signed are taken**, by the same rules: signed or refused, forward only, fresh enough (below). A database the publisher did not sign as a whole is refused, whatever tool made it, so a folder or mirror holding anything but the mirroring tool's output is refused. The format part verifies a whole database by its publisher's signature, in the forms named in "Verify" below, with nothing inferred. Patches stay off until build step 4 confirms they can be verified.

**Switching.** A deployment that runs the format's own updater today replaces it with the publisher's mirroring tool and points `--from` at that tool's folder. The first format's compatibility package does this in its recipe.

**One fetching host per site.** A publisher may limit whole downloads per address, and the mirroring tool takes whole files. So one host per site runs it, and shares its folder or serves it as a mirror to the rest.

The operator's own unsigned files are never taken from either place. They are read only from `update.own-databases`, a folder no other user may write.

## Generations

A **generation** is one image together with every input it was built from: the verified databases, and a copy of the operator's own files from `update.own-databases` as they were when it was compiled. A generation is never changed once made, and the updater compiles only from a generation's own folder.

- Generations live in `update.directory`, each a folder of its own holding its `databases`, its `own-databases` copy and its `image`, read-only.
- An `update.directory` serves one `image.path`. The first update to publish records it there, as its folder's real path and its file name, so a link in a folder above it cannot pass for the same path. It writes the record as pending before its publishing rename and completes it after; the next update completes a pending record whose path holds one of the store's generations, and discards any other, so a crash between the two neither unbinds the store nor binds it to a path nothing was published to. Once it holds the locks, the updater refuses an `image.path` whose folder, or any folder above it, is `update.directory` by device and inode, so no alias of the store can take the place of what the updater keeps there. An update that finds its current generation records the binding if it is missing; and an update naming another `image.path` with the same `update.directory` is refused, naming both: retention of one image's generations would otherwise remove the earlier images kept for the other.
- **The current generation is the one whose image is the file at `image.path`**: the same file, by a hard link, so one rename publishes a generation whole, and nothing else records which generation is current. `image.path` must be on the same filesystem as `update.directory`, or the updater refuses to start, naming both.
- A new generation starts from hard links to the current generation's databases, with the newly verified databases beside them. It is complete, its image built and checked, before it is published.
- After a publish, the updater keeps `update.keep-previous` earlier generations beside the current one: first the generation `image.path` served when the update started, then the newest others that were published. An update that finds the current generation without its published record writes the record before it builds. It removes the rest, a generation never published among them whatever its number, each renamed to an unfinished name before it is removed, and removes none when the publish's rename was not flushed to disk.
- **When a generation stopped being current** is recorded beside it, from the clock gate, the first time an update in a declared shared folder finds it published and no longer current; an update that finds a generation current again, or finds the generation gone, forgets that record. In a shared folder (`image.shared-folder-written-only-by-updater`, "A shared folder written only by the updater" below), a generation that stopped being current less than `update.keep-replaced-images-for` ago is kept as well, whatever `update.keep-previous` says, since a scanner on another host may still map its image. A generation never published is never kept by time: no scanner was given it.
- A process still mapping a removed image on this host keeps a whole, unchanging file until it unmaps it: removing a name never touches the file a mapping holds, on the filesystems an image is mapped in place from ("Local only, or copied" below). On a network filesystem that is not so for a mapping on another host, which is what the time kept in a shared folder is for.

## The steps of an update

`debar update` runs one update and ends. `debar update --every` runs one in each `update.interval`, starting each at a random offset within it.

**Locks.** Each updater takes an advisory lock (`flock`) on a lock file in `update.directory`, and another, `.debar-publishing.lock`, in the folder of `image.path`. The updater's own names in that folder all start `.debar-publishing`, so none depends on the image's name or its length, and an `image.path` named so is refused. Each lock file is opened or created, never created exclusively, so a crash leaves nothing to clear: the kernel releases the lock with the process. An updater that cannot take a lock ends at once, naming the folder.

**Folders.** `update.directory`, `update.own-databases` and the folder of `image.path` must be owned by the operator's user and writable by no other user. Otherwise the updater refuses to start, naming the folder: a folder others could write would let them rename another file over `image.path`.

1. **Ask each format part what is wanted.** A format part owns its format's update rules (Constitution §11):
   - which databases it publishes;
   - how a folder or mirror states their current versions;
   - the incremental patches it offers, and how one is applied;
   - how a database is verified;
   - how old a database may be.

   The updater knows none of these, and needs no service other than the folder or mirror. It hands the part the current generation's databases and a way to read from the source. The part answers with what to take: nothing, a patch from the version held, or a whole database. Separately, the updater compares `update.own-databases` with the current generation's copy, by each file's name and digest; a change there alone makes a new generation and image, even when every part answers "nothing".
2. **Take it into a private staging folder.** The staging folder is made exclusively under a random name inside `update.directory`, with mode 0700. It is swept as the spill's private directory is ([ARCHITECTURE.md](./ARCHITECTURE.md), "Setting the spill up"). Before anything is taken, the updater checks that the filesystem has room for the downloads and for the two files the compile writes, its image and account, each as large as `update.image-size`, and refuses the update otherwise, naming the space it needs.
   - **From a folder,** the updater lists it, its names counted against the folder's byte total, and classifies every name before it reads a byte. An entry that is neither a regular file nor a pipe (a symbolic link, a device, a socket) is refused before it is opened, and an entry is opened without following links and must be the one the listing saw. The folder need not be this user's alone, unlike the other folders: the publisher's mirroring tool often runs as another user, and nothing in it is trusted until its signature verifies. a database file the format does not take whole and signed refuses the folder, and only whole databases and the detached signatures that name them are read, anything else being left unread. The folder has one budget: every listing and read through the filesystem gate shares one deadline, `update.download-time`, and one byte total, `update.download-size`, and each file is checked against the free space before it is written to staging. A read still blocked at that time, as on a stalled shared filesystem, fails the update loud, naming the file and the bound: the staging folder is discarded, the current generation stays, and the updater unlocks both locks itself before it ends, leaving the stalled read behind, so no stalled filesystem holds the locks.
   - **From a mirror,** every request goes through the network gate:
     - the response head is bounded to 16 KiB and 64 headers;
     - each download's size is bounded by `update.download-size` and its time by `update.download-time`;
     - a download receiving less than one byte a second for `update.receive-timeout` is ended;
     - at most 3 redirects are followed, and never from HTTPS to HTTP;
     - proxy credentials are sent only to a proxy reached over HTTPS or at a literal loopback address (a name such as `localhost` does not count); a proxy configured otherwise with credentials is refused at start, naming `update.proxy`, so the password never crosses a network in clear;
     - each mirror is tried at most `update.attempts` times before the next one in `update.mirrors`, each attempt with its own `update.download-size` and `update.download-time`.

     A mirror whose files are refused is passed over for the next without another attempt: a database that fails verification, a version below the current generation's, a whole-file header that is not understood, or a database the current generation holds that the mirror does not serve. Each mirror's files are verified on their own, so one generation never mixes files from two mirrors. When a later mirror serves the update, it is published, or found current, with a warning naming each passed-over mirror and what was refused, and exit code 2; when every mirror fails, the update exits 1 naming each failure.

     When a mirror answers with a retry-later status, the updater keeps that time across runs. It stays away from that mirror until then, and reports the wait in its result and its exit status, never as an update made. The staging folder is bounded by `update.disk-space`. HTTP is allowed: integrity rests on the publisher's signature, not on the connection.
3. **Verify, parsing only what verification needs.** The updater copies the folder's files into the private staging folder and verifies each database itself, in its own process, through the format part's update rules: a small library holding only the header and signature-field parse, the signature check and what a verified database tells the updater. The signature is the trust boundary that decides whether signatures from outside are installed, so it is checked where an exploited compiler cannot speak for it: the confined child (step 4) only decompresses and compiles input the updater has already verified, and reports nothing the updater trusts about it. The `debar` program links the updater and those rules, never the compiler or the format part that compiles. Before a database is verified, only these are parsed, each bounded and fuzzed:
   - the database's fixed-size header, whose values are only hints until verified;
   - its detached signature container, at most `update.download-size`;
   - a mirror's version answer, which is a header read by range;
   - a patch's framing.

   Then:
   - **Signed.** Each database's signature must verify over the file as taken, before anything inside it is decompressed or read. A patched database is the one exception, since its signed index lies inside its compressed archive: it is decompressed only as far as that index before the index's signature is checked (build step 4). The format part accepts the forms its publisher signs with. For the first format, there are two:
     - the detached signature, which covers the whole file, header included;
     - when no detached signature verifies, the older signature in the header, which covers only the contents after the header. Its header is then used for nothing: every value Debar takes from the database comes from the signed contents, so all that Debar uses of it is signed, which is what "signed as a whole" means here.

     A patch is applied only once its own signature verifies, and only as build step 4 allows.
   - **Name, version and time only from what is signed.** A database's name, its version and the time the publisher signed it are read only from bytes its verified signature covers. Under either signature, once it has verified, the updater decompresses the signed contents as a stream, bounded at the format's largest payload, only as far as the first index member: that member's name is the database's name, and the file's name must be the same, or the database is refused, so a database renamed to another's cannot take its place or dodge its floor. That member's first line, no longer than a header, repeats the version, which must equal the header's. That reader is fuzzed. The version and time come:
     - under the detached signature, from the header itself;
     - under the older form, from the copy of those fields in that first line, since the header is not signed. When the signed contents carry a version copy and no time copy, the database is taken, since the format's reader loads it, but it has no signed time: it contributes nothing to the freshness check below, and its age is reported as unknown. A set in which no database has a signed time is refused by `update.max-age`, unless that is `unbounded`.

     The header's values before verification, the detached signature's file name, and a mirror's version answer are hints for what to take, never trusted. So an old database relabelled with a newer version or time is refused.
   - **Listed by the format.** Only a database the format part lists is taken; any other name is refused, however new or recently signed, so every database taken has a floor of this release's own.
   - **Forward only.** A database's version must be at least its floor: the version the current generation holds, the version this Debar release was built and tested with, and any minimum the operator sets in `update.minimum-versions`. A version below its floor is refused, whether the folder offers the database or the current generation holds it, and one equal to the current generation's is nothing new. A mirror cannot take a deployment back to signatures it has moved past, even when no generation exists yet.
   - **Fresh enough.** A database carries the time the publisher signed it. A set whose newest signed time is older than `update.max-age` is refused, so a source frozen in the past cannot pass itself off as current to a pipeline that builds from an empty folder each time. Each database the format part declares its publisher moves often (for the first format, `daily`) must itself be no older than `update.max-age`, or the set is refused, so a mirror cannot withhold it at an old version beside one fresh database; a database its publisher rightly leaves unchanged for months, such as `main`, is held only by its floor.

   Any failure discards the staging folder, leaves the current generation as it is, and fails the update loud.
4. **Compile in a separate process.** The updater makes the new generation's folder and runs the compiler as a child process through the process gate. The compiler reads only that generation's folder: its databases, and its copy of `update.own-databases`, made before the compile starts.
   - Before it reads a byte, the child limits its own memory to `update.compile-memory`, and each file it writes to `update.image-size`, through the process gate. It refuses an image larger than `update.image-size` before writing it, which fails the update naming the setting; the file-size limit holds a compromised compiler to the same bound.
   - The updater ends the child after `update.compile-time`.
   - The child holds no network gate. It starts with no inherited descriptors except its input and output folders. The process gate marks every other descriptor to close as the child starts, in one system call Linux has offered since 5.11, and refuses to start the child where that call fails, so the updater does not run on an older kernel.
   - **The child is confined by the process gate** (a requirement on that gate, built with build step 1): before its first read it is limited, by Landlock or the operating system's equivalent as Debar's own self-confinement is (`native-interfaces.md`, "Deployment setups and confinement"), to reading its generation's folder and writing its output folder, with no socket and no program started. Where the operating system lacks the filter, the update refuses, since an unconfined compiler that a crafted database exploits could open any file this user can, another process's memory among them: `confinement.required` is on unless the operator turns it off, and only then does the compile run unconfined, logged and reported.
   - **What the child can write is bounded.** It makes its image and account files before it confines itself, and confined it can neither make another file nor truncate one, so it writes those two files only, each no larger than `update.image-size`. The updater then sets the image read-only by all, whatever mode it was made with, before it checks and publishes it.

   A compiler that fails, runs out of memory or time, or refuses a line fails the update loud. The new generation is removed, and the current generation stays unchanged.

   Why the compile needs a child process and a limit it sets on itself is in "Child processes and resource limits" below.
5. **Check the new image as a scanner would.** The updater opens the new image through the same path a scanner uses, verifies every section's checksum, and scans the format part's test object, which must be detected. An image that fails any of these is never published, and its generation is removed.
6. **Publish whole.** The updater publishes over an image at `image.path` only when one of its generations accounts for it; an image another update directory published, which could hold newer databases than this one's set, is refused, naming `--replace-unaccounted-image`, which replaces it for that run. The updater hard-links the new generation's image under a partial name in `image.path`'s folder (`.debar-publishing-` and 16 random hexadecimal digits), flushes the generation and the folder to disk, and moves the link over `image.path` by one rename. That rename is the only commit: a step after it that fails, such as the second flush or removing the staging folder, reports the image as published with a warning and exit code 2, never as refused. A crash at any point leaves `image.path` naming one whole generation's image, never part of one, and never an image without the databases it was built from. Before making the link, the updater records where it will be in the generations folder. Every update starts by removing each recorded link that still names its generation's image, then the record, then, once it has flushed the image's folder so that a rename the last update made is on disk, the generations it no longer keeps, whether or not it goes on to publish; so a link left by a crash, or by a refused publication that could not remove it, is removed before its generation, in whatever folder it is.

## Recovering from a bad update

Debar finds, verifies, compiles, publishes and uses signatures. Going back to an earlier set belongs to the operator's own infrastructure, which differs everywhere: a fleet's deployment pipeline, a Lambda function's configuration, a host's own tools. Debar has no command that goes back, and never skips a version an update would take.

- **What Debar keeps for it.** Each kept generation is a whole image with the databases it was built from, read-only in `update.directory`, for as long as `update.keep-previous` and, in a shared folder, `update.keep-replaced-images-for` keep it.
- **How infrastructure recovers.** It pauses its update timer, so no update runs meanwhile, then puts a kept generation's image, or its own copy of an image, at `image.path`: a hard link to it under a temporary name in the same folder, renamed over `image.path`, the same commit a publish makes. Running scanners refuse it, since its databases are older than those of the image they hold, and report the refusal (as they refuse an image that drops a database); the infrastructure restarts them, and a new process, `debar scan` among them, maps it as it starts.
- **What the updater does after.** A kept generation put back is the current generation, so the next update builds from it and keeps it as an earlier generation once it publishes. An image no generation accounts for, such as the operator's own copy, is refused by the next update until `--replace-unaccounted-image` is given. An update forward only ever takes databases at or past the current generation's versions, so the timer stays paused until the source has moved past the bad set.

## The swap

The format-neutral swap belongs to piece 8, in the interfaces layer's image handle. The library and the daemon both use it, and a long-running program linking the library gets it as the daemon does. Piece 9's daemon calls it, and a compatibility package's reload command means "check now".

- **One image per scan.** A process holds its current image as one shared handle (`debar::Image`). Each scan takes the handle when it starts and keeps it to its end. The handle owns the mapping and the image parsed from it together, through `self_cell`, so a held image can outlive the scan that opened it and is unmapped with its last holder.
- **The signal.** A new image is ready exactly when the identity of the file at `image.path` (its device and file number, read through the filesystem gate) differs from the identity of the file the process opened its image from. For an image copied before it is mapped, that is the source it copied, never the copy's own identity, so an unchanged source is never copied again; and the process keeps that source open for as long as its copy is current, so the source's file number cannot be reused by a later image after retention removes the source's name, and a new image never looks unchanged. Between scans, and at most once each `image.check-interval`, the process reads that identity. The image path is reached through its folder, held open since the image was first opened, so a folder above it replaced or renamed later is never noticed: the process goes on watching the folder it first opened, and an operator who moves the image to another folder restarts the process. Nothing is sent to a process, so the updater needs no route into one, and the daemon changes no state from any endpoint.
- **Opening.** On the signal, the process opens the new image off the scan path, as a scanner opens one at start. It reads the header and the start tables and verifies their checksums. The open has a budget of its own, measured while a scan holds the older image, not as a start: "Opening A Newer Image Takes At Most 600,000 Instructions". A check due between scans opens the new image on a thread of its own; `Image::check_now` opens it on the caller's. It does not read every section: the updater verified those before publishing, and every access is still bounds-checked. A file at the image path that is not a regular file is refused before it is opened, so a device or a pipe there is never opened. Before it swaps, the process reads the identity at `image.path` again: an image whose file is no longer there once it is open, as when an operator rolls an update back meanwhile, is let go, and a check that finds the current image's own file there again, before the open or after it, keeps the current image and holds no second one. Once it is open, the process also compares the databases each image records: a new image recording any database at a lower version than the current image records it, or recording no version of a database the current image records, is refused ("A new image that will not open" below), naming the database and its versions, so a running process never moves back to older or fewer signatures, whoever put them at `image.path`. A new image may add a database; dropping one, like going back to an older set, takes a restart. Then the process swaps the handle.
- **Draining.** Scans admitted before the swap finish on the old image, and every scan admitted after takes the new one. No scan is lost, waits or is refused. The old image is unmapped when its last scan ends. A process holds at most two images: it does not open a third while scans still hold the oldest, and checks again once they have ended. `Image::newer_image_delay` says, for the process's health, how long a newer image has waited for scans on the oldest to end, or how long a check has waited on the image path's filesystem: a lookup, open or copy on a filesystem that stops answering blocks only that check and the checks queued behind it, never a scan, which keeps the current image.
- **A new image that will not open** (damaged, refused, or for a newer engine) is reported in the process's health (`Image::refusal`). The process keeps the image it has and tries again at the next check. The refusal stays until a check takes a newer image or finds the current image's file at `image.path` again; a check that finds no file there leaves it. A refused image that must be copied is copied again at each check until it is taken, so a copy refused for room is taken once room is made.
- **Native mode names the image.** Each native result, and the process's health, names the image's digest, its databases' versions and its signatures' age. Compatibility mode's output stays exactly the reference scanner's.

**Memory.** An image is a shared, read-only, file-backed mapping, outside private memory as the budget counts it. A swap holds a second image's start tables in private memory while two images are held. "Holding A Newer Image Beside The Older Adds At Most 256 KiB Of Private Memory" bounds that cost on the pinned databases. Resident image pages are page cache: at most the pages scans touched in each of the two images, shared and reclaimable. Address space grows by one image's size while two are held. Nothing that grows with the databases is built in memory to swap: that cost was paid once, by the updater, on disk.

## With no image

A first install has no image until its first update succeeds, and an update that is refused leaves none.

- **`debar scan` and a program opening the library** with no image at `image.path` fail loud at start, naming `image.path` and `debar update --from FOLDER`. They never scan without signatures.
- **The daemon** starts, reports "no image" in its health, and is not ready. It answers a scan with a retryable error saying so. It keeps checking each `image.check-interval`, and becomes ready when the first image appears.
- **The image handle** (build step 2) holds no image until one is published, and says so.

## Staleness

**The signatures' age** is how long ago the publisher signed the newest database in the current generation, not when the image was built. Health and native results also give each database's own version and signed time (or unknown), so one database that stops advancing is visible beside fresher ones. Staleness is judged on the newest, since a publisher's databases advance at different rates and one may rightly stay unchanged for months. So an image rebuilt every night from a frozen source shows its signatures' true age. A process whose signatures are older than `image.stale-after` says so in its health and in each native result, and keeps scanning. `update.max-age` refuses a stale set at the updater, before it is compiled.

## Deployment shapes

| Shape | Who updates | How scanners get the image |
| --- | --- | --- |
| **A host** running the daemon, a program linking the library, or `debar scan` | the publisher's mirroring tool on a timer, then `debar update --from` (the systemd timer of the deployment setups) | a running process swaps at its next check; each `debar scan` maps the newest image when it starts |
| **Containers on one host** (a shared volume) | an updater container, the only one with network | the scanner containers map the image read-only from a volume on the host's local filesystem; they need no network and no write access |
| **Kubernetes** | one updater per node (a DaemonSet) writing a host-local volume, or the fleet shape; never an updater in every pod, which would compile once per pod | as containers on one host |
| **A fleet** | one updater, in the operator's build pipeline | the image ships as an artefact of the deployment (in the container image, or copied to each machine's local disk and renamed into place), carried and verified by the deployment's own artefact pipeline |
| **Serverless, one scan per invocation** | the operator's build pipeline, on its own schedule | the image is baked into the function's container image, so a cold start maps it, pages in only what the scan touches, and never swaps. Or, to keep detection lag apart from deploys, a cold start copies the newest image from the operator's storage to the function's local `/tmp`, at the cost of that copy's time and `/tmp` space. Either way each native result names its signatures' age |
| **Serverless or a fleet, from a shared folder** | one updater on a timer, the only writer of a folder on a network filesystem such as EFS | every function or host mounts the folder read-only and sets `image.shared-folder-written-only-by-updater`, so a cold start maps the image in place with no copy. A warm function's handler that keeps the library's `Image` across invocations calls `Image::check_now` at the start of each invocation, so it swaps to a newer image before it scans and lets a replaced one go within the invocation; a long-running process swaps at its next `image.check-interval` |

**Local only, or copied.** An image is mapped in place from a filesystem on an allow-list of local ones, read through the filesystem gate: the local disk filesystems (ext2, ext3 and ext4, XFS, Btrfs, F2FS, ZFS) and tmpfs. On these, every writer passes the local kernel's permission checks, which "An Image Someone Else Could Change While Debar Uses It Is Refused" relies on.

An image on any other filesystem (overlay, NFS, SMB, FUSE, 9p, virtiofs, vboxsf, a cluster filesystem, or one not yet named) is copied first, into an unnamed file in `image.copy-directory`, which must be on a listed filesystem or on overlay, and the copy is mapped. No other process can name, change or shorten that file, so the copy's mapping meets Constitution §18 wherever the image came from (#26). Two exceptions are opt-in, each one of §18's named exceptions: with `image.map-overlay-in-place` on (off by default), an image on overlay is not copied but mapped in place, and §18 then rests on the administrator's attestation that its lower layers are local, which Debar does not verify; and an image in a shared folder written only by the updater, below. The cost is one copy of the image, about 496 MB today, of time and of space in `image.copy-directory`, at each start and each swap on such a filesystem. During a swap the copy of the newer image is made while the older copy is still mapped, so `image.copy-directory` needs room for two copies per process. A serverless cold start that copies the image to `/tmp` already pays it, and gVisor sandboxes, which serve files over 9p, map the copy. The signal is still read from `image.path` itself.

Overlay is copied because its lower layers may sit on a shared filesystem, such as a container image served from a network or host-shared volume, whose other writers the local kernel never checks; the type overlay reports does not say. A copy is still held on overlay, since an unnamed new file lives only in its own local upper layer. A container that wants the image mapped in place bind-mounts the image's directory from a local host filesystem, and pays no copy (#273). Where it cannot, as with an image baked into a container image, the administrator turns on `image.map-overlay-in-place`, attesting that every lower layer holding the image is on local storage, and the image on overlay is mapped in place. Debar does not check that attestation: the lower layers cannot be seen from inside the container.

**A shared folder written only by the updater.** Many short-lived or separate scanners, such as Lambda functions or a fleet of containers, can share one image: the updater publishes it once to a folder on a network filesystem, such as Amazon EFS over NFS, and every scanner uses it from there. The operator declares this with `image.shared-folder-written-only-by-updater`, given to the updater and to every scanner. It states three things Debar cannot see from any one host: the folder holding `image.path`, with `update.directory` beside it, is written only by `debar update`, as one user; every other host only reads it, best through a read-only mount or an access policy that grants only reads; and no host's administrator writes it through a mount that does not squash root. With the declaration:

- **A scanner maps an image there in place** when it is on NFS, CephFS or Lustre, instead of copying it into `image.copy-directory`, which saves one copy of the image, about 0.5 GB of time and space, at each start and each swap. On any other filesystem the declaration changes nothing: a local one is mapped in place as always; overlay, FUSE, 9p, virtiofs and vboxsf, whose content another process on the host serves, are still copied; and so is SMB, whose permission bits a client takes from its mount options unless the mount sets `cifsacl` or `modefromsid`, so that the owner and write checks below could pass while another party can write the file on the server.
- **The image's owner need not be the scanner's user there,** since user numbers belong to each host and a Lambda function runs as a user the updater's host never sees. What every host can check stands in for it: the image must give no one write permission, its owner must own the image's folder, and that folder must give no other user or group write permission, which is what the updater already requires of the folder it publishes into. Its header and start tables' checksums are verified as it is opened, as on any filesystem, and every access is bounds-checked.
- **A scanner looks for a newer image well within the keep time.** With the declaration, Debar refuses to start unless `image.check-interval` is bounded and at most a tenth of `update.keep-replaced-images-for`, which takes no less than 15 minutes, the longest a Lambda invocation runs. A scan due a check runs it on its own thread before it takes the image, rather than beside it, so no scan starts on an image replaced longer ago than one `image.check-interval`. A scan of a stream takes its image only once it holds the whole stream, so a stream's sender, however slow, never holds an image the updater will remove.
- **A newer image that will not open moves the image in use off the folder.** If the image at `image.path` changed and the newer one is refused, the process copies the image it is using into a private copy in `image.copy-directory`, as it would copy an image from any other network filesystem, swaps to the copy, and reports the refusal in its health; the copy is never removed under it. A process that cannot make the copy (confined, or with no room) keeps the image in place and says in its refusal that the image will be removed once `update.keep-replaced-images-for` has passed.
- **Health and native results say so:** each native result carries `image_from_a_shared_folder`, and the image handle answers `Image::mapped_from_a_shared_folder`.
- **The updater keeps a replaced image** for `update.keep-replaced-images-for` after it stopped being current ("Generations" above).

**Why mapping in place there meets Constitution §18.** §18 names this case as one of its two exceptions and lists its conditions; this is how Debar meets them. In a declared shared folder, four facts give the form §18 asks for, one no other party can change or shorten while it is mapped. First, the operator guarantees that the updater is the folder's only writer, as the operator is already trusted to own the image on a local filesystem. Second, Debar checks what every host can: the image's owner owns its folder, and nobody else may write either. Third, the updater never changes a file it has written: it makes each image read-only before checking it, publishes it by linking and one rename, and never writes, truncates or renames over a generation's files; a new image is always a new file. Fourth, a file is only ever removed, never shortened, and on a network filesystem the server frees a file once its last name is gone even while another host maps it, after which that host's next read of an unread page fails with a bus error. That is a crash, not a read of changed bytes, and the updater delays it past any reader's use: it removes no generation until `update.keep-replaced-images-for` has passed since its image stopped being current. So §18's form rests, here as for a local image, on the operator's word for who writes, and on the updater's own rules for what it writes. If the declaration is false, another writer could change or shorten the image beneath a scan, which is why the setting is off by default and named for what it promises.

**The time a replaced image is kept** defaults to 6 hours, and takes no less than 15 minutes. A long-running scanner lets an image go within one `image.check-interval` (5 seconds by default, at most a tenth of the keep time) and its longest scan after a publish. A warm Lambda function that checks for a newer image as each invocation starts (`Image::check_now`, the serverless recipe) holds a replaced image for at most one invocation, which Lambda ends at 15 minutes. Six hours outlasts both by far, leaves room for a scanner paused with its host, and at the default `update.interval` of 2 hours keeps about three extra images, 1.5 GB, in the shared folder.

**What the keep time cannot bound.** `limits.scan-time` counts a scan's charged work, not the time it spends waiting, so a scan held up on a filesystem can outlast any keep time. A scan reads a file it is given as it goes, so a file on a filesystem that stops answering, such as a hung network mount, holds the scan, and its image, until it answers; nothing in the process can end a read the kernel is waiting on. On a shared folder the filesystem itself can hold a scan up too: while the server or the network is out, every read of a page not yet in memory waits, without end on a hard mount (the NFS default) and until the mount's timeout on a soft one, after which the read fails and the process ends with a bus error. Either way the scan neither finishes nor returns a result while the outage lasts. A scan that touches a page the server has already freed, because it ran longer than the keep time, ends the same way. Debar cannot bound or recover from these from inside the process; an operator who needs scans that never wait on the network copies the image instead, by leaving the declaration off.

**A newer image may be noticed late on a network filesystem.** The signal reads `image.path`'s identity through the client's attribute cache, which NFS keeps for up to a minute by default, so a scanner may take a newer image that much later. Lowering the mount's `actimeo` shortens it.

## Child processes and resource limits

The updater needs two things from the operating system that no scanner needs. Constitution §9 reaches both through the process gate: a child process, and the resource limits a process sets on itself. `clippy.toml` forbids starting a process outside the platform crate. Inside it, only the process gate starts one for Debar; the one other program that starts processes is the probe the gate's own tests run as a child.

- **A child process for the compiler.** The compiler is the one program that parses databases in full, and a database is hostile until its signature verifies and a parser bug is possible after. Running the compile in a process of its own gives four things a thread in the updater cannot:
  - **A failure stays in the child.** A crash, an abort or memory corrupted through a parser bug ends only the child; the updater reports a failed update and the current generation stays.
  - **What the child can reach is only what it is given,** once the process gate confines it. Holding no network gate and inheriting no descriptor but its folders does not stop code run in it through a parser bug from opening a path, so the gate must also confine the child's filesystem to its generation's folder and its output folder (step 4). That is a requirement on the gate, which build step 1 builds.
  - **It can be stopped, with everything it started.** The updater ends it at `update.compile-time` whatever it is doing; a thread cannot be ended from outside. The child leads a process group that no descendant can leave, since the gate refuses the calls that leave one, and however the child ends, the gate ends that group and reaps every member before it reports the end.
  - **Its memory goes back when it ends.** An updater run with `--every` holds none of the compile's memory between updates.
- **A limit the child sets on its own memory.** Before it reads a byte, the child asks the kernel to refuse its allocations past `update.compile-memory`. However a database is crafted, the compile then fails loud at that bound, instead of growing until the operating system's out-of-memory killer picks a process to end, which on a shared host may be a scanner.

**As a gate.** The process gate is the one place in the platform layer that starts a child: a fixed program path, no shell, an empty environment, no inherited descriptor but those named (marked to close in one call Linux has offered since 5.11; the gate refuses to start a child where it fails), and the limits set before the child's first read: its memory, and the size of each file it writes; with the files it makes before confining itself, the only ones it can write, that bounds what a compromised compiler can put on the filesystem. It is also the one place a process sets limits on itself. Only the updater and the compiler use it; a scanner's confinement refuses starting a program outright.

**The gate's precondition.** The gate ends a child's whole group by the group's number, which stays the child's only while the child's status is not yet taken. So the process that calls the gate must be the only one that takes its children's status: it must not ignore `SIGCHLD` or set `SA_NOCLDWAIT`, which the gate checks and refuses to start a child under, and it must not run a reaper that waits for any child, which the gate cannot see. The updater meets this; no other caller exists.

## Against the security model

This design touches these entry points of [PRODUCT.md](../PRODUCT.md), "Security model":

- **The updater's downloads:** bounded, verified before anything but the fixed framing is parsed, forward only from a floor that exists before the first generation, fresh enough, staleness reported.
- **Signature databases:** whole and signed, or refused; the operator's own files only from their own folder.
- **The compiled image:** published whole with its databases by one rename, never changed in place, from folders only the operator can write, mapped in place from an allow-listed local filesystem, or from a network filesystem in a folder the operator declares written only by the updater, and otherwise from a private copy.
- **Configuration and settings:** the mirror list, and the proxy's credentials, read only from a file no other user may read or write.
- **Temporary space:** the private staging folder, within `update.disk-space`.
- **Threads and concurrent scans:** one image per scan.

**Rollback through the image folder.** A user who may write the folder of `image.path` cannot change the image in use, but can put another file there, such as an older genuine image hard-linked from elsewhere, which passes the checksum and owner checks. A running scanner refuses it, since its databases are older than those of the image it holds. A process that starts has no image to compare with and maps whatever image is at `image.path`; what bounds that is `update.max-age`, which refuses a stale set at the updater, and `image.stale-after`, which reports stale signatures in health and native results. Nor does a running scanner compare loose database files, which record no version: an image may change them freely. Keeping that folder writable only by the operator remains what keeps older images away from a starting process.

It opens one new entry point: the process gate, which starts the compiler child and through which that child limits itself. Only the updater and the compiler use it, never a scanner ("Child processes and resource limits" above).

By design, an attacker on the network or in control of a mirror can still withhold updates: serve nothing new, serve the version the current generation has, or stall. The updater then keeps the current generation and says how old its signatures are. `update.max-age` refuses anything older than the operator allows, but nothing can make a deployment newer than its source. A false positive or a broken image from the publisher itself is answered by the operator's own infrastructure, which puts a kept generation back ("Recovering from a bad update" above).

## Settings

| Setting | What it bounds or decides | Default |
| --- | --- | --- |
| `image.path` | the image a scanner maps and the updater publishes; `--image` becomes it | the image in Debar's data folder |
| `image.check-interval` | how often a running process reads the image's identity | 5 s |
| `image.copy-directory` | where an image on a filesystem outside the allow-list is copied before it is mapped; it must be on a listed filesystem | `/var/tmp` |
| `image.largest-copied` | the largest image copied before it is mapped; only the length its header declares is copied, and a copy `image.copy-directory` has no room for is refused | 4 GiB |
| `image.map-overlay-in-place` | map an image on overlay in place instead of copying it; the operator vouches that its lower layers are on local storage | off |
| `image.shared-folder-written-only-by-updater` | declares the folder of `image.path`, and `update.directory` beside it, a shared folder on a network filesystem written only by `debar update` and only read by every other host: a scanner then maps an image there in place when its owner owns that folder and no one else may write it, Debar refuses to start unless `image.check-interval` is at most a tenth of `update.keep-replaced-images-for`, and the updater keeps a replaced image for that long | off |
| `image.stale-after` | the signatures' age past which health and native results say they are stale; scanning never stops for it | 7 days |
| `update.directory` | the generations, locks and staging | Debar's data folder |
| `update.own-databases` | the operator's own unsigned files | none |
| `update.mirrors` | the mirrors, in order, that the updater fetches from when not run with `--from` | none; `debar update` without `--from` refuses to run without one, naming the setting and the folder recipe |
| `update.proxy` | the HTTP proxy; its user and password are read only from `proxy-credentials` in `update.directory`, a file no other user may read or write, never from a path a setting names, so no settings source can send another of this user's files to a proxy it chooses | none |
| `update.minimum-versions` | a floor per database, beside the current generation's and the release's | none |
| `update.max-age` | the oldest newest-signed-time a set may have to be taken; `unbounded` lets an operator run a frozen set on purpose, still reported stale | 3 days, below `image.stale-after`, so a set taken at the limit has days before it is stale |
| `update.interval` | the time between updates under `--every` | 2 h |
| `update.attempts` | tries per mirror before the next | 3 |
| `update.connect-timeout`, `update.receive-timeout` | a connection's setup, and how long a download may receive less than one byte a second | 30 s, 60 s |
| `update.download-size`, `update.download-time` | the bytes taken in from one source, and the time taking them in takes | 512 MiB; 10 min |
| `update.disk-space` | the staging folder | the downloads' sizes plus one image, as the format part reckons them |
| `update.compile-memory`, `update.compile-time` | the compiler child's memory and time | build step 1's recorded peak on the pinned databases, with room for growth; 10 min |
| `update.image-size` | the largest image an update accepts, and each file the compiler child writes; an update needs room for twice it, for the image and the account the compile writes. It should not exceed `image.largest-copied`, or an image the update accepts could be refused where it is copied before it is mapped | 2 GiB (the pinned databases compile to 493 MiB) |
| `update.keep-previous` | the earlier generations kept, for the operator's own infrastructure to put back | 1 |
| `update.keep-replaced-images-for` | in a shared folder, the time a generation is kept after its image stopped being current, whatever `update.keep-previous` says; at least 15 min; `unbounded` removes none by time | 6 h (written `360min`) |
| `update.incremental` | whether patches are fetched where the format offers them | off until build step 4 shows patched databases can be verified |

## Build order

Build step 1 is built, but for three of its parts: the free-space check has no test, since no test can fill a filesystem without privileges; the image's identity and its signatures' age are not yet read from the image, and come with build step 2; and the private copy of an image outside the allow-list is #26's. A database whose signed contents carry no time copy is handled, but no published database lacks one, so no test shows it. The compile of the pinned databases peaks at 2.55 GiB of address space (2.28 GiB resident) on aarch64 and 3.36 GiB (2.46 GiB resident) on x86_64, so `update.compile-memory` defaults to 5 GiB. A shared folder written only by the updater is built with build steps 1 and 2: `image.shared-folder-written-only-by-updater` and `update.keep-replaced-images-for`, with their requirements; no test runs on a network filesystem, so the choice of filesystem is checked by its type alone. Each build step is one outcome a reviewer can check. It writes its requirements through `/lazyspec` together with the code that meets them, and adds its settings to the settings table with the defaults above. Build steps 1 to 3 meet the piece's done-when; build step 5 completes what the first release promises.

1. **Publish a generation from a folder.**
   - **Builds:**
     - `debar update --from FOLDER`;
     - the locks, and the refusal of a folder others could write;
     - verification: whole and signed, the floor (including the release's own), `update.max-age`;
     - generations;
     - the process gate, with the compiler as a child within its memory and time ("Child processes and resource limits");
     - the new image checked as a scanner opens it and by the test object;
     - the free-space check;
     - publication by one rename;
     - the image's identity and its signatures' age read from it;
     - the filesystem allow-list, and the private copy of an image from any other filesystem.
   - **Records** the compile's peak memory on the pinned databases, on both architectures, beside the requirement that bounds it, and sets `update.compile-memory`'s default from it.
    - **Settings:** `image.path`, `image.copy-directory`, `image.largest-copied`, `image.map-overlay-in-place`, `update.directory`, `update.own-databases`, `update.minimum-versions`, `update.max-age`, `update.compile-memory`, `update.compile-time`, `update.image-size`, `update.keep-previous`, `update.download-size`, `update.download-time` (which bounds a folder read's time).
   - **Checked by:**
     - a folder holding an older, a tampered, an unsigned, a locally patched and a too-old database, and an old database under a relabelled header (with its detached signature, renamed to match, and without it), each refused with the current generation unchanged, including when no generation exists;
     - a database signed only by the older form in its header, accepted with its version and time from the signed contents, and one whose signed contents carry no time copy, accepted with its age unknown;
     - a compile that fails, is killed, or runs out of memory or time;
     - a change to `update.own-databases` alone, which publishes a new generation;
     - a folder read that never returns, which fails the update within `update.download-time` and releases both locks;
     - a crash between any two operations, after which `image.path` names one whole generation;
     - an image outside the allow-list copied, and the copy mapped;
     - a first install with no image: `debar scan` fails loud naming `image.path` and the update command, and a failed first update leaves no image and says so;
     - fuzz targets over the header and the signature container.
2. **The swap.**
   - **Builds:** the shared image handle in the interfaces layer, the identity check between scans, opening off the scan path, draining, and at most two images held.
   - **Measures** an open's private memory and its time while scans run, on both architectures, before the memory requirement is written.
   - **Setting:** `image.check-interval`.
   - **Checked by:**
     - an image copied from a filesystem outside the allow-list, unchanged across several checks, and copied once; and a new image published after retention removed the copied source's name, which is noticed;
     - concurrent scans across a publish: `debar scan` over a tree at several `threads.scans`, and the library under a test harness, every scan getting a result that names one image and the detections that image gives it;
     - "Holding A Newer Image Beside The Older Adds At Most 256 KiB Of Private Memory" and "Opening A Newer Image Takes At Most 600,000 Instructions";
     - a run of publishes faster than a long scan, never holding a third image;
     - a handle with no image reporting none, and taking the first image published.

   Built, but for three of its parts: a handle with no image (opening one still fails loud, as a one-shot scanner must; the daemon needs the empty handle, piece 9); concurrent `debar scan` over a tree across a publish (the library's scans across 40 publishes on four threads are checked); and a native result naming its databases' versions and signatures' age beside the image's digest. On CI the open took 23,694 instructions in place and 25,158 copied first on arm64, and 293,202 in place and 294,791 copied first on x86_64, where nearly all of it is the header checksum, hashed in software under the measurement; the second image added 124 KiB of private memory on arm64 and 120 KiB on x86_64.

   This build step and build step 1 bring a running scanner from one published set of databases to the next.
3. **The network gate, and whole databases from a mirror.**
   - **Builds:**
     - the network gate: HTTP and HTTPS, a proxy, every bound above, and a retry-later time that is kept and reported;
     - its crate, chosen by "Depend with care", with its unsafe code reviewed;
     - the format part's reading of a mirror's versions;
     - the staging folder;
     - `debar update` from `update.mirrors`.
   - **Settings:** `update.mirrors`, `update.proxy`, `update.attempts`, `update.connect-timeout`, `update.receive-timeout`, `update.disk-space`; `update.download-time` arrives in build step 1.
   - **Checked by:**
     - a mirror served on loopback by the test that serves an older version, a tampered file, an unsigned file, a too-old set to an empty folder, an old database under a relabelled header and version answer, a body without end, a stall, an oversized head, a redirect from HTTPS to HTTP, and a retry-later answer, each leaving the current generation in use, and refused mirrors passed over for a later one that serves the update, with a warning naming each;
     - a proxy with credentials over plain HTTP to a remote address, refused at start;
     - a fuzz target over the part's reading of a mirror's version answer.

   Built. HTTPS is verified against the system's certificate authority bundle, or the one `SSL_CERT_FILE` names. A retry-later answer without a time keeps the mirror away for an hour, and no wait is kept, or read back, longer than a day from now. A mirror that serves none of the listed databases has failed, so the next one is asked. The version answer only decides what to take: a mirror is asked for a whole database whenever the version it states differs from the current generation's, and the database is then verified as from a folder.
4. **Incremental patches.**
   - **Before anything else,** confirm on a real official patch, recorded in the study folder, whether patches keep the signed index of a database's contents, so that a patched database can be verified before it is used.
     - **If they do:** the format part applies its format's patches and verifies the signed index before it reads anything else of the result. The index lies inside the compressed archive, so the archive is decompressed, and its member headers parsed, only as far as the index: bounded by `update.download-size` of output and `update.download-time`, fuzzed, and run in the confined compiler child once the process gate exists. The index's signature is checked, and only then is any other member read, each checked against the index before it is used. A patched database is the one exception, since its signed index lies inside its compressed archive: that decompression is the one exception to "verified before parsed", stated the same way in PRODUCT.md and in step 3 above. The whole database is fetched when a patch is missing, fails or is too far behind.
     - **If they do not:** patches are not used, `update.incremental` is removed, and every update takes whole signed databases.
   - **Setting:** `update.incremental`.
   - **Checked by:**
     - a set reached by patches compiling to the same image, byte for byte, as the whole databases of the same versions;
     - a fuzz target over a patch's framing and script.
5. **Cadence, staleness and the deployment recipes.**
   - **Builds:**
     - `debar update --every`, at a random offset within `update.interval`;
     - an engine too old for a database, reported as outdated;
     - the signatures' age in health and native results, with `image.stale-after`;
     - the recipes, in the deployment setups (piece 9's step 7; the serverless recipe with #163): the mirroring tool and `--from` on a systemd timer, a shared volume, a Kubernetes DaemonSet, and a serverless image.
   - **Settings:** `update.interval`, `image.stale-after`.
   - **Checked by:** its requirements, and each recipe run in CI, the serverless one under a gVisor runtime.

The first format's compatibility package translates its updater's configuration and commands, and its daemon's reload keys and command, onto these in its own repository, as part of piece 9.
