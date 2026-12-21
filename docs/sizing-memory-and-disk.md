# Sizing memory and disk

How much memory and temporary disk one scan can need, which settings decide it, and what a file built to blow up reaches first. Every figure on this page was printed by `debar settings --describe` or measured with `debar scan`, at the commit that added the page. Each section says which.

## The short answer

**What one scan needs is set by the settings, not by the size of the file.** A crafted file of a few kilobytes can decode into gigabytes. A gzip file of 1,846 bytes holding a gzip file of 1 GiB of zeros reaches the same limits as a 100 MiB file. So:

- The worst case for a 1 KB upload is the same as for a `limits.file-size` upload.
- To bring memory and disk down, lower the settings. A smaller upload cap on its own does not lower them.
- A file that reaches a limit and has no detection is never reported clean. Its verdict is `incomplete`, and the result names each limit reached, for example `{"kind":"not-scanned","limit":"file-size","setting":"limits.file-size"}`. `debar scan` exits 2 when that is the worst outcome of the files it scanned: a detection in any file gives exit 1, and a file that could not be scanned at all gives exit 3, ahead of it.
- A file with a detection is `detected` even when a limit was reached, and its result still names the limit. The one file reported clean past a limit is one whose hash is on the false-positive list, which is clean by its hash.

`debar settings --describe` ends with a pointer to this page and three figures that give one scan's needs at the settings it is given:

```
# What one scan may need at these settings; docs/sizing-memory-and-disk.md explains each figure.
# one scan's peak memory: 3350354052 bytes
# one scan's kept content, in memory and its spill together: 4082106368 bytes
# one scan's temporary space, its spill: 4092788736 bytes
```

These are the figures at the defaults, for one scan. Run it with your own settings file, or with `--limits.scan-size=...` and similar options, to get your figures. They do not change with `threads.scans`: scans running at once each need their own, so multiply them by the scans at once (below).

`debar scan --spill.check-at-start=true` makes these figures a check before it scans anything. It refuses to start, exits 4 and names both amounts when the memory the process may use (the least of its control groups' limits and the machine's memory) is below one scan's peak for each of the `threads.scans` scans running at once, at most `memory.budget`, or when `spill.directory` has less free space for this user than one scan's temporary space for each of them. Without it, a shortage of free space is only warned of, and an under-sized machine fails on the object that needs the room. The serverless recipe, [serverless.md](./serverless.md), turns the check on.

## What the spill is

A scan decodes and extracts content: the members of an archive, a decompressed stream, a PDF's decoded objects, a web page's normalised text. It keeps what it decodes until it has finished scanning it, so that every signature sees the same bytes.

- **In memory first.** Up to `memory.produced-bytes` (16 MiB by default) of that content is held in memory.
- **The spill takes the rest.** Content beyond `memory.produced-bytes` goes to the scan's **spill**: a temporary file in a private directory under `spill.directory` (`/var/tmp` by default). The file has no name, and it is encrypted under a key that never leaves the process. It is gone when the scan ends.
- **`spill.space`** is how much temporary space **one scan** may take. Each scan a process runs at once has its own spill and its own `spill.space`; none is shared. Scans running at once can take `threads.scans` times it together, and `spill.directory` needs room for all of them. At its default, `auto`, it is one scan's worst case: the third figure above.

The spill is space on disk, unless `spill.directory` is a memory filesystem. On many serverless platforms `/tmp` is memory, and then the spill is memory as well: add the temporary space to the memory figure, for each scan at once. `spill.directory` also holds whatever else is put there; in the serverless recipe that is the object being scanned, at most `limits.file-size`, and the copy of the image where it cannot be mapped in place, so give it room beside the spill.

A scan that keeps less than `memory.produced-bytes` writes nothing to disk.

## Memory: one scan's peak

One scan's peak memory is the sum of these terms (`SCAN_PEAK_SIZING` in `crates/interfaces/src/settings_table.rs`, computed by `ScanSettings::peak_memory` in `crates/scan/src/peak_memory.rs`):

- **Fixed amounts:**
  - a fixed state of 8 MiB;
  - the 384.5 KiB the byte store works in.
- **Settings counted as they are set:**
  - `memory.matching-state` (128 MiB);
  - `memory.produced-bytes` (16 MiB);
  - `memory.read-ahead`, with 256 bytes more for each of its 4 KiB pages;
  - `memory.whole-object-bytes`, or 128 KiB if that is larger;
  - `memory.decoder` (64 MiB);
  - `memory.regenerated-reading` (40 MiB);
  - `memory.signature-trust`;
  - `memory.program-state`;
  - `memory.picture` (2 GiB);
  - `limits.extra-size` (4 MiB).
- **Bookkeeping, per unit of a setting:**
  - 16 bytes for each 128 KiB chunk one scan can keep;
  - 32 bytes for each 4 KiB page of `limits.program-buffers`, and 64 KiB beside them;
  - 320 bytes for each of `memory.waiting-candidates`;
  - the second pass's index for `memory.second-pass-programs`;
  - 352 bytes for each of the 65,536 hits one matching pass holds, and for each of `memory.second-pass-programs`;
  - 32 bytes for each entry of `limits.regular-expression-stack`.
- **For each level of nesting, from the file down to `limits.depth`:**
  - 96 bytes for each of `memory.type-finds`, `limits.files` and `limits.extra-files`;
  - the walk state a format holds there, at most about 36 MiB;
  - 4 KiB.

The biggest terms at the defaults, from `debar settings --describe`:

| Change from the defaults | Peak memory | Change |
| --- | --- | --- |
| none | 3,350,354,052 | |
| `memory.picture=64MiB` | 1,269,979,268 | −2,080,374,784 (exactly the 2 GiB − 64 MiB lowered) |
| `limits.depth=8` (from 16), with `memory.picture=64MiB` and the upload limits below | 855,691,652 | −413,857,792, that is 51,732,224 a level |
| the serverless profile ([serverless.md](./serverless.md)) | 1,053,052,292 | |

The peak is an upper bound. Measured peak resident memory, including the image pages a scan touches, was at most 33,920 KiB for every crafted file below, at every profile on this page.

## Temporary space: what one scan may keep

Everything one scan keeps at once, in memory and spill together, is at most its **kept bound** (`ScanSettings::kept_bound`, `crates/scan/src/settings.rs`). It is the sum of these terms, with their values at the defaults:

| Term | What it is | At the defaults |
| --- | --- | --- |
| `limits.scan-size` | extracted and decoded objects being scanned | 419,430,400 |
| (⌊`limits.depth` ÷ 2⌋ + 1) × `limits.file-size` | views, such as a web page's normalised text, one every other level | 9 × 104,857,600 = 943,718,400 |
| `limits.scan-size` again | content a format keeps while it walks an object, such as a PDF's decoded object streams | 419,430,400 |
| `limits.program-buffers`, in whole 128 KiB chunks | buffers that signature programs allocate | 134,217,728 |
| (`limits.depth` + 1) × 1 MiB | how far a decoder may write past a limit before it stops, once per level | 17,825,792 |
| `limits.solid-blocks-kept` | solid archive folders (7z, LZX CAB), kept decoded while their files are scanned | 2,147,483,648 |
| **total** | | **4,082,106,368** |

The kept bound is the most that can be kept, not what a typical file keeps. Each term is the cap of one kind of content. A file built to reach every cap at once needs nesting the limits allow, such as a PDF holding a 7z archive holding web pages, so treat the sum as the worst case. It is unbounded when any term is.

The spill takes what the kept bound has beyond `memory.produced-bytes`, in whole **steps**. A step is 16,842,752 bytes on disk: 128 chunks of 128 KiB of content, each with 512 bytes of authentication tags. So one scan's temporary space at `spill.space=auto` is:

⌈ max(0, ⌈kept bound ÷ 131,072⌉ − ⌊`memory.produced-bytes` ÷ 131,072⌋) ÷ 128 ⌉ × 16,842,752

At the defaults that is ⌈(31,144 − 128) ÷ 128⌉ = 243 steps, or 4,092,788,736 bytes. It is 0 when `memory.produced-bytes` holds all of the kept bound, such as at 10 GiB, and when `memory.produced-bytes` is `unbounded`, since nothing then spills; the peak memory is then far larger (14,070,995,076 bytes at 10 GiB) or `unbounded`.

Because the steps are whole, lowering a limit by less than a step leaves the figure as it was: `limits.scan-size=399MiB` lowers the kept bound by 2 MiB (`limits.scan-size` counts twice) and the temporary space not at all. `limits.file-size` counts once for each of its 9 views at the default depth, so 1 MiB off it takes 9 MiB off the kept bound.

A `spill.space` that is a size is the figure shown whatever the limits are, even with a limit `unbounded`; the spill keeps whole steps within it, so a little less than that figure can be used. At `unbounded` the figure is `unbounded`. Below one scan's worst case, content past it is not kept, and `spill.space` is named among the limits reached. `debar settings` warns when that can happen.

## What a crafted file reaches first

Measured with `debar scan` and the compiled official databases (3,647,104 signatures), one file at a time, at each profile. "Spill" is the largest size of the scan's spill file, sampled every 20 ms or so, so the true peak may be a little higher.

| File (size on disk) | Decodes to | Defaults | Serverless profile | Serverless profile with `scan-size`, `file-size` and `solid-blocks-kept` at 100MiB |
| --- | --- | --- | --- | --- |
| gzip of zeros (1,043,656 bytes) | 1 GiB, ratio 1,029 : 1 | `file-size`; spill 30,001,248 | `file-size`; spill 30,081,120 | `scan-size`; spill 79,085,664 |
| gzip of zeros (10,436,260 bytes) | 10 GiB | `file-size`; spill 88,292,960 | `file-size`; spill 35,659,360 | `scan-size`; spill 77,766,240 |
| that 1 GiB gzip, gzipped again (1,846 bytes) | 1 GiB through two layers | `file-size`; spill 89,345,632 | `file-size`; spill 30,003,296 | `scan-size`; spill 71,318,624 |
| tar of 1 GiB of zeros, xz-compressed (157,184 bytes) | 1 GiB, ratio 6,831 : 1 | `file-size`; spill 82,108,512 | `file-size`; spill 36,185,696 | `scan-size`; spill 78,555,744 |
| zip of 20 members of 100 MiB of zeros (2,038,162 bytes) | 2,000 MiB | `scan-size`; spill 88,161,376 | `scan-size`; spill 35,527,776 | `scan-size`; spill 86,187,616 |
| zip of 4 zips of 8 copies of the 1 GiB gzip (33,402,350 bytes) | 32 GiB | `file-size`; spill 88,424,544 | `scan-size`; spill 35,790,944 | `scan-size`; spill 45,264,992 |
| 60 MiB of random bytes | itself | scanned whole: `clean`, exit 0 | `file-size`: not scanned, `incomplete`, exit 2 | |

Every row with a limit was reported `incomplete` with exit code 2, naming the limit shown. None was reported clean, and none had a detection. The order in which limits are reached:

- **`limits.file-size`** stops any one decoded object past it. A decompression bomb usually reaches it first: decoding stops a little past the limit, and that object is not scanned whole.
- **`limits.scan-size`** stops the scan once the decoded objects scanned add up to it. Many members, or nesting, reach it first.
- **`limits.depth`** stops nesting deeper than it.
- **`limits.files`** stops a scan once it has acted on that many objects.
- **`limits.scan-time`** stops a scan that has spent its time.
- **`limits.solid-blocks-kept`** stops a solid folder that does not fit.
- **`memory.picture`** leaves an oversized picture without a fingerprint.
- **`spill.space`**, when set below the worst case, stops what does not fit.

## Worst case by input size

Because a crafted file of any size reaches the limits, the worst case is the same for every input up to `limits.file-size`. An input larger than `limits.file-size` is not scanned at all, and `limits.file-size` is named. From `debar settings --describe`:

| Input | Defaults: memory / temporary space | Serverless profile: memory / temporary space |
| --- | --- | --- |
| 1 MB | 3,350,354,052 / 4,092,788,736 | 1,053,052,292 / 960,036,864 |
| 10 MB | 3,350,354,052 / 4,092,788,736 | 1,053,052,292 / 960,036,864 |
| 50 MB | 3,350,354,052 / 4,092,788,736 | 1,053,052,292 / 960,036,864 (50 MiB is its `limits.file-size`) |
| 100 MB | 3,350,354,052 / 4,092,788,736 | not scanned, `limits.file-size` named |
| `limits.file-size` (defaults 100 MiB, serverless 50 MiB) | 3,350,354,052 / 4,092,788,736 | 1,053,052,292 / 960,036,864 |

The serverless profile is `limits.scan-size=100MiB`, `limits.file-size=50MiB`, `limits.files=1000`, `limits.extra-files=1000`, `limits.solid-blocks-kept=128MiB`, `memory.picture=64MiB` and `memory.type-finds=16384`.

## Sizing for your uploads

Take a site that accepts uploads up to 10 MB, archives included, and assumes that what it accepts decodes to at most 10 times its size. Size the limits from the upload cap U and the assumed ratio r:

- **`limits.scan-size` = U × r**: everything decoded from one upload that is scanned.
- **`limits.file-size` = U × r**: the largest single decoded object scanned whole, such as one member. Set it to U instead to save disk, but a member decoding to more than U is then not scanned whole.
- **`limits.solid-blocks-kept` = U × r**: a solid archive folder is at most what the upload decodes to.
- **`memory.picture`**: the largest term of the memory peak at its default of 2 GiB. 64 MiB leaves only pictures that need more to decode without a fingerprint.

From `debar settings --describe` (memory / temporary space, in bytes):

| Upload cap U | All three limits at U × 10 | Same, with `memory.picture=64MiB` | `scan-size` and `solid-blocks-kept` at U × 10, `file-size` at U, `memory.picture=64MiB` |
| --- | --- | --- | --- |
| 1 MiB | 3,349,889,668 / 269,484,032 | | 1,269,504,516 / 185,270,272 |
| 10 MiB | 3,350,027,908 / 1,414,791,168 | 1,269,653,124 / 1,414,791,168 | 1,269,549,444 / 555,810,816 |
| 50 MiB | 3,350,642,308 / 6,467,616,768 | | 1,269,749,124 / 2,189,557,760 |
| 100 MiB | 3,351,410,308 / 12,783,648,768 | | 1,269,998,724 / 4,244,373,504 |

For the 10 MiB site, `limits.scan-size=100MiB`, `limits.file-size=100MiB`, `limits.solid-blocks-kept=100MiB` and `memory.picture=64MiB` need about 1.3 GB of memory and 1.4 GB of temporary space for each scan running at once (`threads.scans`). Beside that, the process holds at most 64 MiB of private memory once ready, and the pages of the image that scans touch count as memory too. Where `spill.directory` is a memory filesystem, the temporary space is memory as well: about 2.7 GB for each scan (1,269,653,124 + 1,414,791,168 bytes). `limits.file-size=10MiB` brings the temporary space to about 0.56 GB, at the cost of members over 10 MiB. `limits.depth=8` as well brings it to 505,282,560 bytes and the memory to 855,691,652, at the cost of nesting deeper than 8 levels.

`limits.file-size` weighs most on disk, because the views term multiplies it by ⌊`limits.depth` ÷ 2⌋ + 1. `memory.picture` and `limits.depth` weigh most on memory. Every limit lowered leaves content past it not wholly scanned, and the scan names that limit; a file with nothing detected is never reported clean.

Several scans at once multiply these figures by the number of scans running at once, at most `threads.scans` (`auto` is the cores the process may use). Memory is held within `memory.budget` when it is set: a scan is admitted only once its peak fits what the scans running leave of it. Temporary space has no shared budget: each scan has its own `spill.space`, so `spill.directory` needs `threads.scans` times it.
