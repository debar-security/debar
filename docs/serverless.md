# Serverless: one object per invocation

A function scans one object per invocation by running `debar scan` in a process of its own. This page is the recipe: what goes in the function's container image, the settings, how large the function must be, and what the handler does. `debar scan` with `spill.check-at-start` on names this page when it refuses to start.

## What the function's container image holds

- The `debar` program.
- The compiled image, built by your own pipeline with `debar update` and copied in at a read-only path such as `/var/task/debar.image`. Every cold start maps it; nothing loads or parses it.
- A settings file, such as `/var/task/debar.toml`, holding the settings below.

Debar maps an image in place only from a filesystem no other party can change beneath it. On any other, it copies the image into `image.copy-directory` first, which costs a cold start the copy and the temporary space it takes. A container image whose root filesystem is overlay maps in place with `image.map-overlay-in-place = true`, on your word that nothing else writes the image's lower layers, which holds for a function's own image.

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
- `threads.scans = 1`: one object, one scan. The start check sizes for every scan `threads.scans` lets run at once, so at its default, one for each core, a function is asked for that many times one scan's room.
- `spill.check-at-start = true`: before it scans, `debar scan` removes the spill directories an earlier invocation left (one killed at its time limit, for example), then refuses to start when the memory the process may use is below one scan's peak for each scan `threads.scans` runs at once (at most `memory.budget`), or when `/tmp` has less free space than `spill.space` for each of them. Memory it cannot read, such as a control group limit it is not allowed to read, refuses the start too. A refused start scans nothing, exits 4 and names both amounts. Without it, an under-sized function fails only on the large object that needs the room.
- `confinement.required` stays on where the platform offers Landlock and seccomp. A platform that does not makes `debar scan` refuse to start, naming what is missing; turn it off there only knowing that a parser a crafted object exploits is then not confined.

## How large the function must be

At the default limits one scan's peak memory is 3,350,354,052 bytes and `spill.space` at `auto`, one scan's worst case, is 4,092,788,736 bytes. Give the function memory above the peak, with room for the process itself (at most 64 MiB once ready) and the image pages a scan touches, and temporary space of at least `spill.space`: 4 GiB of memory and 4 GiB of temporary space hold one scan at the defaults.

A smaller function needs lower limits. Every limit lowered leaves an object past it not wholly scanned, always reported with the limit it reached, never clean. For example, these hold one scan within 1,053,052,292 bytes of memory and 960,036,864 bytes of spill, and fit a function with 1.5 GiB of memory and 1 GiB of temporary space:

```toml
[limits]
scan-size = "100MiB"
file-size = "50MiB"
files = 1000
extra-files = 1000
solid-blocks-kept = "128MiB"

[memory]
picture = "64MiB"
type-finds = 16384
```

To find what a set of settings needs, run `debar scan --spill.check-at-start=true` with them in a sandbox smaller than the peak: the refusal names the peak and `spill.space` in bytes. Making the defaults fit a common function size is open work, [#694](https://github.com/debar-security/debar/issues/694).

## The handler

The function's handler, outside Debar, fetches the object with the platform's own client, runs `debar scan --settings-file /var/task/debar.toml` on it, and returns the result line it writes on standard output. Debar opens no network connection. The exit code says the outcome: 0 clean, 1 detected, 2 not wholly scanned, 3 could not be scanned, 4 refused at start, 5 the result could not be written.

Until `debar scan` reads a stream from standard input ([#692](https://github.com/debar-security/debar/issues/692)), the handler writes the object to `/tmp` and scans it by path, so `/tmp` needs room for the object, at most `limits.file-size`, beside `spill.space`.

## Try the recipe in a container

`serverless-recipe/check [RUNTIME]` builds a function image from this page's settings (it reads the two `toml` blocks above) and the handler's steps, then starts it with a read-only root, 1.5 GiB of memory, a 1 GiB `/tmp` and no network, as a function would run. It scans a detected object, a clean one and a decompression bomb through it, and checks that a function with too little memory or temporary space is refused at start. `RUNTIME` is `runc` (the default) or `runsc`, gVisor. It needs Docker and builds Debar in the toolchain image. CI runs it under both, on amd64 and arm64.

## Isolation

Each invocation is a process of its own, and nothing of one scan outlives it: its spill is sealed with keys held only in that process's locked memory, its spill files have no name, and the next invocation that starts in the same sandbox removes the private directory it left. A hostile object, such as a decompression bomb, ends its own invocation not wholly scanned within its limits, and cannot reach another.
