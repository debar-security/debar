# Serverless: one object per invocation

A function scans one object per invocation by running `debar scan` in a process of its own. This page is the recipe: what goes in the function's container image, the settings, how large the function must be, and what the handler does. `debar scan` with `spill.check-at-start` on names this page when it refuses to start.

## What the function's container image holds

- The `debar` program.
- The compiled image, built by your own pipeline with `debar update` and copied in at a read-only path such as `/var/task/debar.image`. Every cold start maps it; nothing loads or parses it.
- A settings file, such as `/var/task/debar.toml`, holding the settings below. Only its owner may write it, and that is root or the user Debar runs as; Debar refuses any other, and says what to change. The same holds for a settings file mounted into any container: mount it owned by root, or by the user Debar runs as, with no write permission for its group or others (`chmod go-w`). A file of an ordinary user of the host keeps that owner inside, so a container that runs Debar as root refuses it.

Debar maps an image in place only from a filesystem no other party can change beneath it. On any other, it copies the image into `image.copy-directory` first, which costs a cold start the copy and the temporary space it takes. A container image whose root filesystem is overlay maps in place with `image.map-overlay-in-place = true`, on your word that nothing else writes the image's lower layers, which holds for a function's own image.

A pipeline that starts from an empty `update.directory` each time needs every one of the publisher's databases in its source each time: an update that lacks one is refused and the pipeline fails ([a source that lacks a database](./signature-databases.md#a-source-that-lacks-one-of-the-publishers-databases)).

## Settings

```toml
[spill]
directory = "/tmp"
check-at-start = true

[threads]
scans = 1

[image]
path = "/var/task/debar.image"
map-overlay-in-place = true
copy-directory = "/tmp"
```

- `spill.directory = "/tmp"`: the function's temporary space holds what a scan spills.
- `threads.scans = 1`: one object, one scan. The start check sizes for every scan that can run at once: as many as `threads.scans` allows, or fewer where `memory.budget` holds fewer of one scan's peaks. At its default, one for each core, a function can be asked for several times one scan's room.
- `spill.check-at-start = true`: before it scans, `debar scan` removes the spill directories an earlier invocation left (one killed at its time limit, for example), then refuses to start when the memory the process may use is below one scan's peak for each scan that can run at once (at most `memory.budget`), or when `/tmp` has less free space than `spill.space` for each of them. At `auto`, both are sized from what the function has (below), so it refuses only when even the minimum cannot fit: memory below one scan's peak, or a `/tmp` too small to give each scan one 16 MiB spill step. Memory or free space it cannot read, such as a control group limit it is not allowed to read, refuses the start too. A refused start scans nothing, exits 4 and names both amounts. Without it, an under-sized function fails only on the large object that needs the room.
- `confinement.required` stays on where the platform offers Landlock and seccomp. A platform that does not makes `debar scan` refuse to start, naming what is missing; turn it off there only knowing that a parser a crafted object exploits is then not confined ([gVisor](#on-gvisor) is one).

## Which user Debar runs as

This holds wherever Debar runs, not only in a function. In a container that maps users, as one without root on the host does, or behind a mount that maps them, do not run Debar as 65534 (`nobody`): every user without a number there is shown as that one. Run it as a user with a number of its own. As 65534 there:

- **Another user's files pass for Debar's own**: a spill directory, the daemon's socket, the folder `debar update` publishes into, a file of credentials, or a shared folder declared written only by the updater. Debar does not detect it.
- **An image is refused unless the kernel confirms that it is Debar's own or it is shown as root's.** The message says what to change. A scanner already running keeps the image it has.

## How large the function must be

**The defaults fit a function with 4 GiB of memory and the default 512 MiB `/tmp`.** Both sizing settings default to `auto`, resolved from what the function has when `debar scan` starts:

- `memory.budget` takes 7/8 of the memory the function may use, after 64 MiB for the ready process. The eighth left over is for the image pages a scan touches. At 4 GiB that is 3,699,376,128 bytes, above one scan's peak at the defaults, 3,028,902,020 bytes. At 10 GiB it is 9,336,520,704.
- `spill.space` takes one scan's worst case, 4,092,788,736 bytes, at most 7/8 of the free space in `spill.directory` for each scan at once, in whole 16,842,752-byte steps. The default 512 MiB `/tmp` gives 27 steps, 454,754,304 bytes; 4 GiB gives 223 steps; 10 GiB gives the whole worst case. Content a scan produces past those steps and `memory.produced-bytes` is not scanned, and `spill-space` is named among the limits reached.

`debar settings` prints both resolved values and where they came from. A result's settings digest covers `spill.space`, the one of the two that can change a result, so a verdict is reproduced elsewhere by setting those bytes explicitly.

**A function with 1 or 2 GiB of memory** is still refused at the defaults: 7/8 of it is 880,803,840 or 1,820,327,936 bytes, below one scan's peak. Until `memory.picture-or-script` also sizes itself from the function ([#725](https://github.com/debar-security/debar/issues/725)), lower the limits. Every limit lowered leaves an object past it not wholly scanned, always reported with the limit it reached, never clean. For example, these hold one scan within 521,885,060 bytes of memory, which fits `memory.budget` at `auto` in a function of 1 GiB (880,803,840 bytes) or more. Where `/tmp` is memory, what it holds counts against the function's memory too, and the start check does not add the two: give the function 1.5 GiB. Their worst-case spill is 960,036,864 bytes. A `/tmp` of at least 1.1 GB holds it whole, and a smaller one gives a share of it, as above:

```toml
[limits]
scan-size = "100MiB"
file-size = "50MiB"
objects = 1000
decoded-solid-archive-size = "128MiB"

[memory]
decoder = "64MiB"
picture-or-script = "64MiB"
type-finds = 16384
```

Text and web pages up to `file-size` are matched whole at these settings, but for one thing: a script inside a web page needs memory of up to about six times its size, with what it unpacks, to normalise, or fifteen where it is nearly all declarations. This `picture-or-script` is enough for a script of 10 MiB of ordinary code that unpacks nothing, and for any of 4 MiB. A page with one that needs more is `incomplete`, naming `memory.picture-or-script`. Raise it, and the function's memory by as much, if you scan such pages.

A 7z archive packed with PPMd at 7-Zip's levels 7, 8 or 9 can declare a model of 64, 128 or 256 MiB, which this `decoder` does not hold: it is `incomplete`, naming `memory.decoder`, where the default opens it. A RAR archive with a model or window that large is the same. Raise it, and the function's memory by as much, if you scan such archives.

To find what a set of settings needs, run `debar settings --describe` with them (its last lines give one scan's peak memory and temporary space; [sizing-memory-and-disk.md](./sizing-memory-and-disk.md) explains each figure), or run `debar scan --spill.check-at-start=true` with them in a sandbox smaller than the peak: the refusal names the memory the process may use and the peak, or the free space and `spill.space`, in bytes. Making the defaults fit a common function size is open work, [#694](https://github.com/debar-security/debar/issues/694).

## How long a scan may take

A function killed at its time limit returns no result, so set `limits.scan-work` below it: a scan that spends it ends with a result saying it was not wholly scanned. As a start, give it a third of the function's time limit, and `limits.extra-content-work`, which counts extra content's work apart, no more than that: `limits.scan-work = "100s"` and `limits.extra-content-work = "100s"` for a function of 300 s.

The signature programs a scan runs have an allowance of their own, `limits.all-programs-work`, which comes on top: `limits.all-programs-work = "50s"` for the same function. Once it is spent, a reserve of one eighth more opens for the programs still to run, so this allows 56.25 s.

These settings count work, not the clock. One second of any of them took about 0.1 s on a fast processor and 0.15 to 0.25 s on a 2.1 GHz cloud server, so with these, and the default 10 s of `limits.certificate-trust-work`, a scan of a function of 300 s takes at most about 67 s on such a server, and stays within the function's time on a processor share three or four times slower, with room left for the start and for fetching the object. Lower limits leave more large files not wholly scanned: an ordinary 60 MB installer needs about 150 s of `limits.scan-work`.

## The handler

The function's handler, outside Debar, fetches the object with the platform's own client, runs `debar scan --settings-file /var/task/debar.toml` on it, as below, and returns the result line it writes on standard output. Debar opens no network connection. The exit code says the outcome: 0 clean, 1 detected, 2 not wholly scanned, 3 could not be scanned, 4 refused at start, 5 the result could not be written.

How the handler gives Debar the object depends on its size:

- **Up to 16 MiB**: run `debar scan --settings-file /var/task/debar.toml --stdin-length "$LENGTH" -`, with `LENGTH` the object's size in bytes, write the object to its standard input and close it. Nothing of the object is written to `/tmp`. A stream that ends before that length or goes on past it gets an error record and exit code 3, never a verdict. Close standard input even when the object has been written whole: Debar reads one byte past the length to tell a stream that ends there, and waits for as long as the stream stays open.
- **Larger**: write the object to `/tmp` and scan it by path, so `/tmp` needs room for the object, at most `limits.file-size`, beside `spill.space`. Before the scan, compare what was written with the object's length: scanned by path, an object cut short on its way is scanned as it is, and can be called clean. Remove it after the scan, and before the next one if an invocation was killed: Debar removes only what it made itself, and the start check finds that much less space. Given as a stream, it gets a `stream-too-large` error record and exit code 3, never a verdict; reading larger streams is open work ([#692](https://github.com/debar-security/debar/issues/692)).

Two rules hold for every handler. `serverless-recipe/handler`, a small one in shell, is an example:

- **One invocation at a time in a sandbox.** The function is sized for one scan. Set the platform to give a sandbox one object at a time, or make the others wait. Give each object a file of its own, never a shared name.
- **A failure of the handler itself is never a verdict.** A full `/tmp`, an object cut short, a length that is wrong or a process that cannot start ends as an error, never with a code that means clean, detected or not wholly scanned. Take a verdict only from the result line, never from the exit code alone: the shell or the system can fail before the handler has a say.

A platform that ends an invocation early must end all its processes, and the sandbox's first process must reap those it is left with, as `docker run --init` does: a scan that is killed and never reaped can keep its object's space in `/tmp`.

## On gVisor

gVisor, which some function platforms run containers in, gives a function less than Linux does:

- **It has no Landlock, so with `confinement.required` on, `debar scan` refuses to start**: exit 4, naming what is missing, with nothing scanned. To scan there, turn it off:

  ```toml
  [confinement]
  required = false
  ```

  Every result then says `"confinement":"unconfined"`, and standard error names what is missing. Starting a program and opening a socket are still refused, by the system call filter, which gVisor does have. What is lost is the rule on which files: a parser that a crafted object exploits could read every file the function's user can read, and change or remove the files that user may write. So keep nothing in the function that such a parser should not read, and rely on the platform to give each caller's objects a sandbox of their own.
- **The image is mapped in place only when the container's root filesystem is writable**, as it is by default. Debar runs as a user who can write neither the image nor its directory. With a read-only root, gVisor shows the root as 9p, not overlay, so `image.map-overlay-in-place` does nothing, and every invocation, not only a cold start, first copies the whole image into `image.copy-directory`, about 0.5 GB with the official databases. A `/tmp` of 1 GiB is then too small, and the start is refused ([#875](https://github.com/debar-security/debar/issues/875)).
- **A scanner that goes on running takes a newer image only when root owns it.** Once its system call filter is on, gVisor answers no question about who owns a file, so a newer image of Debar's own user is refused and the image in use stays. A function that starts `debar scan` for each object is not touched by this.
- Memory and temporary space limits are read as on Linux, a function short of either is refused at start, and the directory a killed invocation left is swept.

## Try the recipe in a container

`serverless-recipe/check [RUNTIME...]` builds a function's container image from the settings on this page and starts it as a function would run: no network, a user other than root, 1.5 GiB of memory and a 1 GiB `/tmp` that counts against it. It scans a detected object, a clean one, one too large to stream and a decompression bomb, kills an invocation while it spills and scans again in the same sandbox, and checks that a function with too little memory or temporary space, or that cannot be confined, is refused at start. `RUNTIME` is `runc`, the default, or `runsc`, gVisor. It needs Docker, and builds Debar in the toolchain image. CI runs it under both, on amd64 and arm64.

## Isolation

Each invocation is a process of its own, and nothing of one scan outlives it: its spill is sealed with keys held only in that process's locked memory, its spill files have no name, and the next invocation that starts in the same sandbox removes the private directory it left. A hostile object, such as a decompression bomb, ends its own invocation not wholly scanned within its limits, and cannot reach another.
