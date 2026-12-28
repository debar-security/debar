# Sizing memory and disk

How much memory and temporary disk one scan can need, which settings decide it, and what a file built to blow up reaches first. Every figure on this page was printed by `debar settings --describe` or measured with `debar scan`, at the commit that last changed the page. A test (`acceptance/tests/sizing_figures_quoted.rs`) fails when a figure here differs from what `debar settings --describe` prints, so the figures are not typed in from memory.

## The short answer

**What one scan needs is set by the settings, not by the size of the file.** A crafted file of a few kilobytes can decode into gigabytes. A gzip file of 1,831 bytes holding a gzip file of 1 GiB of zeros reaches the same limits as a 100 MiB file. So:

- The worst case for a 1 KB upload is the same as for a `limits.file-size` upload.
- To bring memory and disk down, lower the settings. A smaller upload cap on its own does not lower them.
- A file that reaches a limit and has no detection is never reported clean. Its verdict is `incomplete`, and the result names each limit reached, for example `{"kind":"not-scanned","limit":"file-size","setting":"limits.file-size"}`. `debar scan` exits 2 when that is the worst outcome of the files it scanned: a detection in any file gives exit 1, and a file that could not be scanned at all gives exit 3, ahead of it.
- A file with a detection is `detected` even when a limit was reached, and its result still names the limit. The one file reported clean past a limit is one whose hash is on the false-positive list, which is clean by its hash.

`debar settings --describe` ends with a pointer to this page and three figures that give one scan's needs at the settings it is given:

```
# What one scan may need at these settings; docs/sizing-memory-and-disk.md explains each figure.
# one scan's peak memory: 842193984 bytes
# one scan's kept content, in memory and its spill together: 4186963968 bytes
# one scan's temporary space, its spill: 4193845248 bytes
```

These are the figures at the defaults, for one scan, on a machine whose free space in `spill.directory` holds one scan's worst case for each scan at once (see `auto` below). Run the command with your own settings file, or with `--limits.scan-size=...` and similar options, to get your figures. They do not change with `threads.scans`: scans running at once each need their own, so multiply them by the scans at once (below).

## What `auto` means

Two settings default to `auto` and fit themselves to the machine that starts the process. Each is resolved once, at start, into bytes that are then the setting; `debar settings` prints the bytes and where they came from. The settings digest in every result covers `spill.space`, the one of the two that can change a result.

**`spill.space` at `auto` depends on the disk that is free when the process starts.** Where the disk holds one scan's worst case for each scan at once, it is always the same. Where it does not, it can differ from one run to the next, and so can the digest and, for a file that needs more, the result. What always holds:

- The same file, databases and settings, `spill.space` among them as a size, give the same result on every run, as long as the disk has room for it. A disk that fills up during a scan gives an error naming `spill-disk-full` instead of a result, and the file can be scanned again.
- A file whose content did not fit names `spill-space`, and is never reported clean.
- Two results with the same settings digest were made under the same limits.

Give `spill.space` a size where the digest must not change. `memory.budget` at `auto` takes the memory the process may use, not what is free, and never changes a result.

- **`memory.budget`** is the most memory all the scans one process runs at once may hold together. At `auto` it is 7/8 of the memory the process may use (the least of its control groups' limits and the machine's memory) after 64 MiB for the ready process. The eighth left over is for what one scan's peak does not count, such as the image pages a scan touches and the memory that ended scans leave (below). It is never less than one scan's peak, so a machine with less runs one scan at a time, and `debar scan` warns that a scan can need more than the process has. A scan is admitted only once its peak fits what the scans running leave of it. `debar scan` starts no more scan threads than it holds of one scan's peaks, however many `threads.scans` allows.
- **`spill.space`** is how much temporary space one scan may take. At `auto` it is one scan's worst case, but no more than an equal share of 7/8 of the free space this user has in `spill.directory` for each of the most scans that can run at once, in whole steps. That number is `threads.scans`, or the number of one scan's peaks `memory.budget` holds where that is fewer, and `debar settings` shows it. No more scans run at once than that disk holds, even where tighter settings for one scan would let memory hold more. Where the share holds the worst case it never refuses content. Where it does not, the share is the setting, and content a scan produces past it is not scanned: `spill-space` is named among the limits reached. `debar settings` and `debar scan` warn when that can happen.

The figures at the defaults on this page are the worst case, which a machine with a free 4.8 GB in `spill.directory` for one scan holds. [serverless.md](./serverless.md) gives what `auto` resolves to in functions of 1, 4 and 10 GiB and for a `/tmp` of 512 MiB, 4 GiB and 10 GiB.

`debar scan --spill.check-at-start=true` checks, before it scans anything, that the machine can hold what the settings ask. At `auto` it sizes from what the machine has, so it refuses (exit 4, naming both amounts) only when even the minimum cannot fit: the memory the process may use is below one scan's peak, or `spill.directory` cannot give each scan one 16,842,752-byte step. With explicit sizes it refuses when the memory is below one scan's peak for each of the `threads.scans` scans at once, at most `memory.budget`, or when `spill.directory` has less free space for this user than `spill.space` for each of them. Without it, a shortage of free space is only warned of, and an under-sized machine fails on the object that needs the room. The serverless recipe turns the check on.

## What the spill is

A scan decodes and extracts content: the members of an archive, a decompressed stream, a PDF's decoded objects, a web page's normalised text. It keeps what it decodes until it has finished scanning it, so that every signature sees the same bytes.

- **In memory first.** Up to `memory.produced-bytes` (16 MiB by default) of that content is held in memory.
- **The spill takes the rest.** Content beyond `memory.produced-bytes` goes to the scan's **spill**: a temporary file in a private directory under `spill.directory` (`/var/tmp` by default). The file has no name, and it is encrypted under a key that never leaves the process. It is gone when the scan ends.
- **`spill.space`** is how much temporary space **one scan** may take. Each scan a process runs at once has its own spill and its own `spill.space`; none is shared. With a size, scans running at once can take `threads.scans` times it together, and `spill.directory` needs room for all of them. At `auto` the scans of one scanner add up to at most 7/8 of the free space.
- **Several scanners or processes on one disk** each take a share of their own, as if the free space were theirs alone. Together they can ask for more than there is, so give each a `spill.space` that fits.

The spill is space on disk, unless `spill.directory` is a memory filesystem. On many serverless platforms `/tmp` is memory, and then the spill is memory as well: add the temporary space to the memory figure, for each scan at once. `spill.directory` also holds whatever else is put there; in the serverless recipe that is the object being scanned, at most `limits.file-size`, and the copy of the image where it cannot be mapped in place, so give it room beside the spill.

A scan that keeps less than `memory.produced-bytes` writes nothing to disk.

## Memory: one scan's peak

One scan's peak memory is the sum of these terms (`SCAN_PEAK_SIZING` in `crates/interfaces/src/settings_table.rs`, computed by `ScanSettings::peak_memory` in `crates/scan/src/peak_memory.rs`):

- **Fixed amounts:**
  - a fixed state of 8 MiB;
  - 1 MiB for the accounts of which bytes of each object were scanned;
  - about 0.3 MiB for the macros found to hold nothing, so that the same one is not matched twice;
  - 128 KiB for the content found to tell nothing, so that an archive met again in the same file is not opened twice;
  - the 384.5 KiB the byte store works in;
  - about 19 MiB for a PDF stream's chain of 64 filters while it decodes.
- **Settings counted as they are set:**
  - `memory.produced-bytes` (16 MiB);
  - `memory.read-ahead`, with 256 bytes more for each of its 4 KiB pages;
  - `memory.container-reading` (40 MiB);
  - `memory.certificate-trust`;
  - `memory.program-state`;
  - `memory.extra-content` (4 MiB);
  - `memory.results` (16 MiB), for the detections and findings a scan lists and what its signatures still ask for.
- **The larger of two amounts, since a scan never holds both at once:**
  - `memory.picture-or-script` (576 MiB), while a picture is decoded or a script normalised, and `memory.decoder` up to 64 MiB: what the decoders around the picture or script hold past 64 MiB is taken from its room, down to what matching one object holds;
  - the whole of `memory.decoder` (264 MiB) and what matching one object holds, 191,753,220 bytes at the defaults: `memory.matching-state` (128 MiB); `memory.whole-object-bytes`, or 128 KiB if that is larger; 320 bytes for each of `memory.waiting-candidates`; the second pass's index for `memory.second-pass-programs`; 352 bytes for each of the 65,536 hits one matching pass holds, and for each of `memory.second-pass-programs`; 32 bytes for each entry of `limits.regular-expression-stack`; and 96 bytes for each of `memory.type-finds`, `limits.objects` and `limits.extra-content-objects`.
- **Bookkeeping, per unit of a setting:**
  - 16 bytes for each 128 KiB chunk one scan can keep;
  - 32 bytes for each 4 KiB page of `limits.program-buffers`, and 64 KiB beside them;
  - 24 bytes for each of `memory.type-finds`, once for all the objects open together;
  - about 600 bytes at the default `limits.depth` for each of `limits.extra-content-objects`, while it waits to be scanned;
  - 416 bytes for each of `limits.objects` and `limits.extra-content-objects`, for an object of the scanned file a hash trusts.
- **For each level of nesting, from the file down to `limits.depth`:**
  - 104 bytes for each of `limits.objects` and `limits.extra-content-objects`;
  - 32 KiB for the scan's and the format's place in it, and in the same object read again as another format; 48 bytes for each kind of object, and about 9 KiB for one rescan as each kind. What a format keeps between the parts it hands on is held within `memory.container-reading` and `memory.decoder`, once for the whole scan.

The biggest terms at the defaults, from `debar settings --describe`:

| Change from the defaults | Peak memory | Change |
| --- | --- | --- |
| none | 842,193,984 | |
| `memory.picture-or-script=64MiB` | 639,682,628 | −202,511,356: `memory.decoder` and what matching one object holds then decide, so any value up to 382 MiB gives this peak |
| `memory.picture-or-script=64MiB` and `memory.decoder=64MiB` | 429,967,428 | −412,226,556: any `memory.picture-or-script` up to 182 MiB gives this peak |
| `memory.picture-or-script=1GiB` | 1,311,956,032 | +469,762,048 |
| `memory.picture-or-script=2GiB` | 2,385,697,856 | +1,543,503,872 |
| `limits.depth=8` (from 16), with `memory.picture-or-script=64MiB` and the upload limits below | 622,060,100 | −17,181,184, that is 2,147,648 a level |
| the lowered limits (below) | 369,360,308 | |
| `memory.produced-bytes=10GiB` | 11,562,835,008 | the spill is then 0 bytes: everything is held in memory |

The peak is an upper bound. Measured peak resident memory, including the image pages a scan touches, was at most 33,864 KiB for every crafted file below, at every profile on this page.

## Temporary space: what one scan may keep

Everything one scan keeps at once, in memory and spill together, is at most its **kept bound** (`ScanSettings::kept_bound`, `crates/scan/src/settings.rs`). It is the sum of these terms, with their values at the defaults:

| Term | What it is | At the defaults |
| --- | --- | --- |
| `limits.scan-size` | extracted and decoded objects being scanned | 419,430,400 |
| (⌊`limits.depth` ÷ 2⌋ + 1) × `limits.file-size` | views, such as a web page's normalised text, one every other level | 9 × 104,857,600 = 943,718,400 |
| `limits.file-size` | the source of one macro of an Office document, matched by itself | 104,857,600 |
| `limits.scan-size` again | content a format keeps while it walks an object, such as a PDF's decoded object streams | 419,430,400 |
| `limits.program-buffers`, in whole 128 KiB chunks | buffers that signature programs allocate | 134,217,728 |
| (`limits.depth` + 1) × 1 MiB | how far a decoder may write past a limit before it stops, once per level | 17,825,792 |
| `limits.decoded-solid-archive-size` | solid archive folders (7z, LZX and Quantum CAB) and the compressed sections of Windows help files, kept decoded while their files are scanned | 2,147,483,648 |
| **total** | | **4,186,963,968** |

The kept bound is the most that can be kept, not what a typical file keeps. Each term is the cap of one kind of content. A file built to reach every cap at once needs nesting the limits allow, such as a PDF holding a 7z archive holding web pages, so treat the sum as the worst case. It is unbounded when any term is.

The spill takes what the kept bound has beyond `memory.produced-bytes`, in whole **steps**. A step is 16,842,752 bytes on disk: 128 chunks of 128 KiB of content, each with 512 bytes of authentication tags. So one scan's worst-case temporary space, which `spill.space=auto` gives where the free space holds it, is:

⌈ max(0, ⌈kept bound ÷ 131,072⌉ − ⌊`memory.produced-bytes` ÷ 131,072⌋) ÷ 128 ⌉ × 16,842,752

At the defaults that is ⌈(31,944 − 128) ÷ 128⌉ = 249 steps, or 4,193,845,248 bytes. It is 0 when `memory.produced-bytes` holds all of the kept bound, such as at 10 GiB, and when `memory.produced-bytes` is `unbounded`, since nothing then spills; the peak memory is then far larger (11,562,835,008 bytes at 10 GiB) or `unbounded`.

Because the steps are whole, lowering a limit by less than a step leaves the figure as it was: `limits.scan-size=399MiB` lowers the kept bound by 2 MiB (`limits.scan-size` counts twice) and the temporary space not at all. `limits.file-size` counts once for each of its 9 views at the default depth and once for a macro, so 1 MiB off it takes 10 MiB off the kept bound.

A `spill.space` that is a size is the figure shown whatever the limits are, even with a limit `unbounded`; the spill keeps whole steps within it, so a little less than that figure can be used. At `unbounded` the figure is `unbounded`. At `auto` with a limit `unbounded`, the worst case is unbounded and the setting is the machine's share. Below one scan's worst case, content past it is not kept, and `spill.space` is named among the limits reached.

## What a crafted file reaches first

Measured with `debar scan` and the compiled official databases (3,647,104 signatures), one file at a time, at each profile. "Spill" is the largest size of the scan's spill file, sampled every 20 ms or so, so the true peak may be a little higher and a repeated run differs by some megabytes.

| File (size on disk) | Decodes to | Defaults | Lowered limits | Lowered limits with `scan-size`, `file-size` and `decoded-solid-archive-size` at 100MiB |
| --- | --- | --- | --- | --- |
| gzip of zeros (1,043,656 bytes) | 1 GiB, ratio 1,029 : 1 | `file-size`; spill 88,292,864 | `file-size`; spill 33,292,288 | `scan-size`; spill 87,240,192 |
| gzip of zeros (10,436,260 bytes) | 10 GiB | `file-size`; spill 88,292,864 | `file-size`; spill 25,790,464 | `scan-size`; spill 77,766,144 |
| that 1 GiB gzip, gzipped again (1,831 bytes) | 1 GiB through two layers | `file-size`; spill 89,345,536 | `file-size`; spill 22,895,616 | `scan-size`; spill 62,193,664 |
| tar of 1 GiB of zeros, xz-compressed (157,192 bytes) | 1 GiB, ratio 6,831 : 1 | `file-size`; spill 89,213,952 | `file-size`; spill 32,238,080 | `scan-size`; spill 80,924,160 |
| zip of 20 members of 100 MiB of zeros (2,038,162 bytes) | 2,000 MiB | `scan-size`; spill 88,161,280 | `file-size` and `scan-size`; spill 35,527,680 | `scan-size`; spill 86,187,520 |
| zip of 4 zips of 8 copies of the 1 GiB gzip (33,402,302 bytes) | 32 GiB | `file-size`; spill 88,424,448 | `file-size` and `scan-size`; spill 35,790,848 | `scan-size`; spill 45,264,896 |
| 60 MiB of random bytes | itself | scanned whole: `clean`, exit 0 | `file-size`: not scanned, `incomplete`, exit 2 | scanned whole: `clean`, exit 0 |

The files are made with `head -c 1073741824 /dev/zero | gzip -9` (the 10 GiB one from 10737418240 bytes; the twice-gzipped one with `gzip -9 -n` of the first), `tar -cf - zeros.bin | xz -9` for a 1 GiB `zeros.bin`, `zip -9` of 20 hard links to a 100 MiB zero file, `zip -0` of eight copies of the gzip four times and `zip -0` of those four zips, and `head -c 62914560 /dev/urandom`.

Every row with a limit was reported `incomplete` with exit code 2, naming the limits shown. None was reported clean, and none had a detection. The order in which limits are reached:

- **`limits.file-size`** stops any one decoded object past it. A decompression bomb usually reaches it first: decoding stops a little past the limit, and that object is not scanned whole.
- **`limits.scan-size`** stops the scan once the decoded objects scanned add up to it. Many members, or nesting, reach it first.
- **`limits.depth`** stops nesting deeper than it.
- **`limits.objects`** stops a scan once it has acted on that many objects.
- **`limits.scan-work`** stops a scan that has spent its time. At the default of 300 s, scanning with the official databases, one 7z archive of Windows programs reaches it from about 200 MiB of unpacked programs compressed by PPMd, about 260 MiB by BCJ2, and about 250 MiB as 7-Zip packs programs by itself (LZMA2 behind the x86 filter). These sizes are projected from scans on either side of them; other programs and databases move them. What lies past that point is not matched: with nothing found, the file is reported `incomplete`, naming `scan-work`. A higher `limits.scan-work` scans more of it.
- **`limits.all-programs-work`**, once spent, leaves the signature programs of a scan a reserve of one eighth more, of which each program may take a small share. A run that has taken its share ends; the scan goes on, and other programs still run in what is left. With its reserve, 180 s at the default of 160 s, its work comes on top of `limits.scan-work`: with the 50 s of `limits.certificate-trust-work`, a scan does at most 530 s of work at the defaults, up to `limits.extra-content-work` more when it has extra content, and up to 30 s more when it reads an Office document's macros: 18.75 s, a sixteenth of `limits.scan-work`, to find and match them, and 11.25 s, a sixteenth of the 180 s, for signature programs that run on them.
- **`limits.decoded-solid-archive-size`** stops a solid folder that does not fit.
- **`memory.picture-or-script`** leaves an oversized picture without a fingerprint, at a smaller size inside an archive whose decoder holds more than 64 MiB.
- **`spill.space`**, when it is below the worst case, stops what does not fit.

## Worst case by input size

Because a crafted file of any size reaches the limits, the worst case is the same for every input up to `limits.file-size`. An input larger than `limits.file-size` is not scanned at all, and `limits.file-size` is named. From `debar settings --describe`:

| Input | Defaults: memory / temporary space | Lowered limits: memory / temporary space |
| --- | --- | --- |
| 1 MB | 842,193,984 / 4,193,845,248 | 369,360,308 / 1,010,565,120 |
| 10 MB | 842,193,984 / 4,193,845,248 | 369,360,308 / 1,010,565,120 |
| 50 MB | 842,193,984 / 4,193,845,248 | 369,360,308 / 1,010,565,120 (50 MiB is its `limits.file-size`) |
| 100 MB | 842,193,984 / 4,193,845,248 | not scanned, `limits.file-size` named |
| `limits.file-size` (defaults 100 MiB, lowered 50 MiB) | 842,193,984 / 4,193,845,248 | 369,360,308 / 1,010,565,120 |

The lowered limits are an example of settings that need less of both: `limits.scan-size=100MiB`, `limits.file-size=50MiB`, `limits.objects=1000`, which `limits.extra-content-objects` follows, `limits.decoded-solid-archive-size=128MiB`, `memory.decoder=64MiB`, `memory.picture-or-script=64MiB` and `memory.type-finds=16384`.

## Pictures

A picture whose decoding needs more than `memory.picture-or-script` gets no fingerprint, and a file with nothing detected holding it is `incomplete`, naming `picture`. What it needs is computed from its header, and three times its file's size is counted beside it, so a large file lowers these figures a little. In megapixels:

| Picture | At 576 MiB, the default | At 1 GiB | At 2 GiB |
| --- | --- | --- | --- |
| PNG, GIF, BMP, baseline JPEG of one scan | every size | every size | every size |
| TIFF | every size, but about 49 where one JPEG strip holds it all | every size, but about 87 there | every size |
| progressive JPEG, 4:2:0 | every size | every size | every size |
| progressive JPEG, 4:2:2 | about 141 | every size | every size |
| progressive JPEG, 4:4:4 | about 94 | about 168 | every size |
| progressive JPEG, grey | about 283 | about 503 | every size |
| progressive JPEG, four components | about 70 | about 126 | every size |
| colour JPEG whose components arrive in separate scans | about 66 | about 118 | every size |
| JPEG of four components in separate scans | about 53 | about 96 | every size |

"Every size" is every size the signatures fingerprint: up to 512 MiB of decoded picture, which is 178 megapixels in colour, and 256 MiB for a TIFF.

**An A4 page scanned at 1200 dpi** is 9,921 by 14,031 pixels, about 139 megapixels. Saved by scanner software as a progressive JPEG, it fits the default at 4:2:0. At 4:4:4 it does not: its scan ends `incomplete`, naming `picture`, until `memory.picture-or-script` is raised to `1GiB`, which raises one scan's peak to 1,311,956,032 bytes. Both were checked by scanning such pages, of 8 to 28 MB, at both values.

**Inside an archive whose decoder holds more than 64 MiB, a picture has less room**, since what the decoders around it hold past 64 MiB is taken from `memory.picture-or-script`. A 7z archive packed with PPMd at 7-Zip's highest level holds a model of 256 MiB, which leaves 384 MiB at the default: a progressive JPEG at 4:4:4 of 60 megapixels is fingerprinted there and one of 90 is not, and the A4 page above ends `incomplete` at 4:2:0 too, naming `picture`. A script of a web page there has the same room. However much `memory.decoder` is raised, 182 MiB are always left at the defaults. A 7z archive packed with LZMA2, 7-Zip's default, holds no such memory.

## Sizing for your uploads

Take a site that accepts uploads up to 10 MiB, archives included, and assumes that what it accepts decodes to at most 10 times its size. Size the limits from the upload cap U and the assumed ratio r:

- **`limits.scan-size` = U × r**: everything decoded from one upload that is scanned.
- **`limits.file-size` = U × r**: the largest single decoded object scanned whole, such as one member. Set it to U instead to save disk, but a member decoding to more than U is then not scanned whole.
- **`limits.decoded-solid-archive-size` = U × r**: a solid archive folder is at most what the upload decodes to.
- **`memory.picture-or-script`**: the largest term of the memory peak at its default of 576 MiB. 64 MiB leaves pictures that need more to decode without a fingerprint, and scripts inside a web page that need more to normalise, up to about six times their size with what they unpack, or fifteen where they are nearly all declarations, unmatched as normalised script. Either makes a file with nothing detected `incomplete`. 382 MiB gives the same peak and leaves fewer; [Pictures](#pictures) gives what each value holds.

From `debar settings --describe` (memory / temporary space, in bytes):

| Upload cap U | All three limits at U × 10 | `scan-size` and `decoded-solid-archive-size` at U × 10, `file-size` at U, `memory.picture-or-script=64MiB` |
| --- | --- | --- |
| 1 MiB | 841,718,080 / 286,326,784 | 639,195,204 / 185,270,272 |
| 10 MiB | 841,867,840 / 1,515,847,680 | 639,241,284 / 572,653,568 |
| 50 MiB | 842,533,440 / 6,989,742,080 | 639,446,084 / 2,256,928,768 |
| 100 MiB | 843,365,440 / 13,827,899,392 | 639,702,084 / 4,362,272,768 |

For the 10 MiB site, `limits.scan-size=100MiB`, `limits.file-size=100MiB`, `limits.decoded-solid-archive-size=100MiB` and `memory.picture-or-script=64MiB` need about 0.6 GB of memory and 1.5 GB of temporary space for each scan running at once (639,356,484 and 1,515,847,680 bytes). Beside that, the process holds at most 64 MiB of private memory once ready, and the pages of the image that scans touch count as memory too. Where `spill.directory` is a memory filesystem, the temporary space is memory as well: about 2.2 GB for each scan. `limits.file-size=10MiB` brings the temporary space to about 0.57 GB, at the cost of members over 10 MiB. `limits.depth=8` as well brings it to 522,125,312 bytes and the memory to 622,060,100, at the cost of nesting deeper than 8 levels.

`limits.file-size` weighs most on disk, because the views and a macro multiply it by ⌊`limits.depth` ÷ 2⌋ + 2. `memory.picture-or-script` and `limits.depth` weigh most on memory. Every limit lowered leaves content past it not wholly scanned, and the scan names that limit; a file with nothing detected is never reported clean.

Several scans at once multiply these figures by the number of scans running at once, at most `threads.scans` (`auto` is the cores the process may use) and at most as many of one scan's peaks as `memory.budget` holds. At `auto`, `memory.budget` holds the scans' memory within 7/8 of what the process may use, and each scan's `spill.space` is an equal share of 7/8 of the free space in `spill.directory`, so more scans at once give each a smaller share, never more than the worst case. Set either to a size and nothing fits them to the machine: `spill.directory` then needs `spill.space` for each scan that can run at once, and the memory is what `memory.budget` allows.

**What ended scans leave in memory.** The C library's allocator keeps memory a scan has freed, for the next scan to use. `debar scan` and glibc hold what is kept within an eighth of `memory.budget`, beside it, which at `auto` is inside the eighth left over; with a size of your own, leave that much more. A scan's peak is counted while it runs, and before it gives that back `debar scan` returns every free page to the system if the process holds more private memory than that eighth and the 64 MiB of the ready process. Where the eighth is less than 64 MiB for each scan at once, which is below about 512 MiB for one scan's peak, large blocks are also returned as soon as they are freed, which costs processor time on large pictures. At `memory.budget=unbounded` nothing is returned beyond what the allocator returns by itself.

**A program that links the library** keeps its own allocator and its own settings for it: the library changes none and gives no freed memory back for it. `memory.budget` then bounds what the scans running at once hold, and what the allocator keeps after them comes on top. With glibc that is by default up to 64 MiB, and more where small allocations stay among freed ones, for each thread that has scanned. So scan from no more threads than `memory.budget` holds of one scan's peaks, as the library's own scan of paths does, or have the program bound its allocator, with `malloc_trim` after scans or `M_TRIM_THRESHOLD` at its start.
