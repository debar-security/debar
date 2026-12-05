# The updater and live update

Piece 8's design: how a format's published databases reach a running scanner. They are fetched and verified, compiled into an image, the image is published and can be rolled back, and the published image signals every scanner that it is ready. It spans the platform layer (the network and process gates, and file identity through the filesystem gate), the updater and the compiler beside the layers, and the format parts. The principles are in [PRODUCT.md](../PRODUCT.md), "Updates"; the requirements it upholds are in its "Security model".

**Compile once, map everywhere.** The updater is the only program that fetches databases and the only one that runs the compiler. A scanner (the one-shot scanner, the library, the daemon) never fetches, never compiles and never parses a database. It maps an image the updater published and switches to a newer one between scans. So a scanner needs no network, no compiler memory and no write access, and one compile serves every scanner that can see its image.

## The seam with piece 9

Piece 8 ends at a published image and the signal that it is ready. Piece 9 owns how a running process swaps to it.

**Piece 8 provides:**

- **A published image is whole and checked.** Only an image that opened as a scanner opens it, passed every section's checksum and detected the format part's test object is ever at `image.path`.
- **It is never changed in place.** Each image is a new file, moved over `image.path` by one rename. A process that maps the old one keeps a whole, unchanging file until it unmaps it.
- **The signal.** A new image is ready exactly when the identity of the file at `image.path` (its device and file number, read through the filesystem gate) differs from the identity of the image a process maps. Rollback is a publish like any other, so it gives the same signal. Nothing is sent to a scanner, so the updater needs no route into one and the daemon changes no state from any endpoint.
- **An image says what it is.** Its digest, the versions of the databases it was built from, and when it was built, all read from its header. So a result can name the image that judged it, and how old that image is.
- **`image.path`, `image.check-interval` and `image.stale-after`,** the settings below, which piece 9's processes read.

**Piece 9 owns:**

- In each process, holding the current image as one shared handle. Each scan takes the handle when it starts and keeps it to its end.
- Checking for the signal between scans, at most once each `image.check-interval`. Opening the new image off the scan path, then swapping the handle.
- Draining: scans admitted before the swap finish on the old image, and every scan admitted after takes the new one, with no scan lost, waiting or refused. A process holds at most two images, and does not open a third while scans still hold the oldest.
- What a process does with a new image that will not open (damaged, refused, or for a newer engine): it keeps the image it has, reports the failure in its health, and tries again at the next check.
- What a compatibility package's reload command means: check now.
- Naming the image, and its age, in every result and in the process's health.

**What the swap must hold,** written into `specs/` by the piece 9 step that builds it. That step is also the end-to-end test of piece 8's done-when, against images piece 8 publishes:

- **One image per scan.** A scan uses one image from start to end.
- **No scan lost.** Every scan admitted around a swap gets a result, naming one image and the detections that image gives it.
- **Memory.** An image is a shared, read-only, file-backed mapping, outside private memory as the budget counts it. A swap adds one image's start tables, a few KiB, while two images are held, so private memory stays within "Debar Holds At Most 64 MiB Of Private Memory Once Ready" throughout. Resident image pages are page cache: at most the pages scans touched in each of the two images, shared and reclaimable. The old image's pages are freed when its last mapping goes. Address space grows by one image's size while two are held. Nothing is built in memory to switch: the cost that grows with the databases was paid once, by the updater, on disk.

## The steps of an update

`debar update` runs one update and ends. `debar update --every` runs one in each `update.interval`, starting each at a random offset within it. Two updaters never work on one database folder at once. Each takes the folder's lock, a file of its own made exclusively and then locked. One that cannot take the lock ends at once, naming the holder.

1. **Ask each format part what is wanted.** A format part owns its format's update rules (Constitution §11):
   - which databases it publishes;
   - how a mirror states their current versions;
   - the incremental patches it offers, and how one is applied;
   - how a database is verified.

   The updater knows none of these. Versions are read from the mirror itself, so the updater needs no other service and no gate for one. The updater hands the part the verified databases it holds and a way to read from the mirror. The part answers with what to fetch: nothing, a patch from the version held, or a whole database.
2. **Fetch into a private staging folder.** Every read from a mirror goes through the network gate, which applies these bounds:
   - each download's size, by `update.download-size`;
   - each download's time, by `update.download-time`;
   - a stall, by `update.receive-timeout`;
   - the staging folder, by `update.disk-space`.

   Each mirror is tried at most `update.attempts` times before the next one in `update.mirrors`. When a mirror answers with a retry-later status and its time, the updater stays away from that mirror until then, across runs. The staging folder is made exclusively under a random name inside the database folder, with mode 0700. It is swept as the spill's private directory is ([ARCHITECTURE.md](./ARCHITECTURE.md), "Setting the spill up").
3. **Verify before anything is parsed.** The part checks each fetched file's digital signature, and the signed index of its contents, on the bytes as fetched, before it decompresses anything or reads a line.
   - A patch is applied only once its own signature verifies. The database it builds is used only once the signed index of its contents verifies.
   - Each database's new version must be greater than the version held. An older or equal version is refused, so a mirror cannot take a deployment back to signatures it has moved past.
   - An unsigned file from a mirror is refused.

   Any failure discards the staging folder and leaves the databases in use unchanged.
4. **Compile in a separate process.** The updater runs the compiler as a child process through the process gate. Its input is the staged set (what was fetched, plus the verified databases kept), with the operator's own folder of unsigned files beside it.
   - Before it reads a byte, the child limits its own memory to `update.compile-memory` through the platform gate.
   - The updater ends the child after `update.compile-time`.
   - The child holds no network gate. It starts with no inherited descriptors except its input and output folders.

   A compiler that fails, runs out of memory or time, or refuses a line fails the update loud, and the databases and image in use stay unchanged.
5. **Check the new image as a scanner would.** The updater opens the new image through the same path a scanner uses, verifies every section's checksum, and scans the format part's test object, which must be detected. An image that fails any of these is never published.
6. **Publish whole.**
   - The new image is written under a partial name in the image's folder, read-only (`publish_read_only_file`), and flushed to disk together with its folder.
   - The image it replaces is moved to the previous image's name. The updater keeps `update.keep-previous` images beside the current one and removes the oldest beyond that.
   - The new image is moved over `image.path` by one rename.
   - Only then are the staged databases moved over the ones they replace, each by a rename. So a database folder holds a version its image was not built from only for as long as those renames take.

   A crash at any point leaves either the old image or the new one at `image.path`, never part of one.

The image's folder and the database folder must be owned by the operator's user and writable by no other user, or the updater refuses to start, naming the folder. A folder that others could write would let them rename another file over `image.path`.

## Rollback

`debar update --rollback` exchanges the current and the previous image in one atomic rename. It records the versions it rolled back from as held: later updates skip exactly those versions and take the next newer one, until the operator releases the hold with `debar update --release`. The databases stay at their newest verified versions, which a later patch starts from; only the image goes back. Scanners see the rollback through the same signal as any publish.

## Deployment shapes

| Shape | Who updates | How scanners get the image |
| --- | --- | --- |
| **A host** running the daemon or `debar scan` | `debar update` on a timer (the systemd timer of the deployment setups) | the daemon swaps at its next check; each `debar scan` maps the newest image when it starts |
| **Containers on one host** (a sidecar, or a pod's shared volume) | an updater container, the only one with network | the scanner containers map the image read-only from a volume on the host's local filesystem; they need no network and no write access |
| **A fleet** | one updater, in the operator's build pipeline | the image ships as an artefact of the deployment (in the container image, or copied to each machine's local disk and renamed into place), carried and verified by the deployment's own artefact pipeline |
| **Serverless, one scan per invocation** | the operator's build pipeline, on its own schedule | the image is baked into the function's container image; a cold start maps it, pages in only what the scan touches, and never swaps; each result names the image and its age |

An image is mapped only from a local filesystem, and an image on a network filesystem is refused. A writer on another machine, through a network filesystem, is outside the local kernel's checks (#26). So an image shared across machines is first copied onto each machine's own disk.

## Against the security model

This design touches these entry points of [PRODUCT.md](../PRODUCT.md), "Security model":

- **The updater's downloads:** bounded, verified before parsing, forward only, staleness reported.
- **Signature databases:** signed or refused; the operator's own files only from their own folder.
- **The compiled image:** published whole by rename, never changed in place, from folders only the operator can write, mapped only from a local filesystem.
- **Configuration and settings:** the mirror list, and the proxy's credentials, which are read only from a file no other user may read or write.
- **Temporary space:** the private staging folder, within `update.disk-space`.

It opens one new entry point, the process gate, which only the updater uses, to start the compiler, and a scanner never uses (Constitution §9).

By design, an attacker on the network or in control of a mirror can still withhold updates: serve nothing new, serve the version already held, or stall. The updater then keeps the image in use and says how old it is; it cannot make a deployment newer than its mirror. A false positive or a broken image from the publisher itself is answered by rollback.

## Settings

| Setting | What it bounds or decides | Default |
| --- | --- | --- |
| `image.path` | the image a scanner maps and the updater publishes; `--image` becomes it | the image in Debar's data folder |
| `image.check-interval` | how often a running process looks for a newer image | 5 s |
| `image.stale-after` | the age past which a result and the process's health say the image is stale; scanning never stops for it | 7 days |
| `update.database-directory` | the verified databases the updater keeps and patches from | Debar's data folder |
| `update.mirrors` | the mirrors, in order, that the updater fetches from | none; `debar update` refuses to run without one, naming the setting |
| `update.proxy`, `update.proxy-credentials-file` | the HTTP proxy, and a file holding its user and password | none |
| `update.interval` | the time between updates under `--every` | 2 h |
| `update.attempts` | tries per mirror before the next | 3 |
| `update.connect-timeout`, `update.receive-timeout` | a connection's setup, and the longest wait for the next bytes of a download | 30 s, 60 s |
| `update.download-size`, `update.download-time` | one download's size and time | twice the largest database the format part names; 10 min |
| `update.disk-space` | the staging folder | the downloads' sizes plus one image, as the format part reckons them |
| `update.compile-memory`, `update.compile-time` | the compiler child's memory and time | the compile's measured peak on the pinned databases, with room for growth, set by the step that measures it; 10 min |
| `update.keep-previous` | the earlier images kept for rollback | 1 |
| `update.incremental` | whether patches are fetched where the format offers them | on |

## Build order

Not started. Each step is one outcome a reviewer can check. It writes its requirements through `/lazyspec` together with the code that meets them, and adds its settings to the settings table with the defaults above. Steps 1 and 2 bring the piece within reach of its done-when, which the piece 9 swap then proves end to end. Steps 3 and 4 complete what the first release promises.

1. **Publication, rollback and the signal, from a local folder.**
   - **Builds:**
     - `debar update --from FOLDER`, over databases already on disk;
     - the folder lock, and the refusal of a folder others could write;
     - the process gate, and the compiler as a child within its memory and time;
     - the new image checked as a scanner opens it and by the format part's test object;
     - publication by rename, with `update.keep-previous` images kept;
     - `--rollback` and `--release`, with the held versions;
     - the image's identity and age read from its header;
     - the file-identity read that is the signal;
     - the refusal of an image on a network filesystem.
   - **Measures** the compile's peak memory on the pinned databases, on both architectures, and sets `update.compile-memory`'s default from it.
   - **Settings:** `image.path`, `update.database-directory`, `update.compile-memory`, `update.compile-time`, `update.keep-previous`.
   - **Checked by:**
     - an update whose compile fails, is killed, or runs out of memory or time, which leaves the image in use;
     - a crash between any two renames, which leaves one whole image at `image.path`;
     - a publish and a rollback, each of which changes the signal while a process that mapped the old image keeps reading it whole.
2. **The network gate, and whole databases from a mirror.**
   - **Builds:**
     - the network gate: HTTP and HTTPS, a proxy, every bound above, and a retry-later time that is kept;
     - its crate, chosen by "Depend with care", with its unsafe code reviewed;
     - the format part's update rules for whole databases: versions read from the mirror, signed or refused, verified before parsed, forward only;
     - the staging folder;
     - `debar update` from `update.mirrors`.
   - **Settings:** `update.mirrors`, `update.proxy`, `update.proxy-credentials-file`, `update.attempts`, `update.connect-timeout`, `update.receive-timeout`, `update.download-size`, `update.download-time`, `update.disk-space`.
   - **Checked by:**
     - a mirror, served on loopback by the test, that serves an older version, a tampered file, an unsigned file, a body without end, a stall and a retry-later answer, each of which leaves the databases and image in use;
     - a fuzz target over the part's reading of a mirror's version answer.
3. **Incremental patches.**
   - **Builds:** the format part applies its format's patches to the databases held and verifies the result. It fetches the whole database when a patch is missing, fails, or is too far behind.
   - **Setting:** `update.incremental`.
   - **Checked by:**
     - a set reached by patches compiling to the same image, byte for byte, as the whole databases of the same versions;
     - a fuzz target over a patch.
4. **Cadence, staleness and the deployment recipes.**
   - **Builds:**
     - `debar update --every`, at a random offset within `update.interval`;
     - an engine too old for a database, reported as outdated;
     - the systemd timer, sidecar volume and serverless image recipes, in the deployment setups (piece 9's step 7; the serverless recipe with #163).
   - **Settings:** `update.interval`, `image.check-interval`, `image.stale-after`. Piece 9's processes read the last two.
   - **Checked by:** its requirements, and each recipe run in CI.

The first format's compatibility package translates its updater's configuration and commands, and its daemon's reload keys and command, onto these in its own repository, as part of piece 9.
