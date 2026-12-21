# Image fuzzy hash

How Debar computes the fact that image fuzzy hash subsignatures test (issue #325, roadmap piece 6). PNG, GIF, JPEG, BMP and TIFF are built. What it promises is written as requirements in `specs/picture-fingerprints.lazyspec.md` by the slices that build it (below). This file says only what Debar does and why; the evidence for what the signatures observe is in the study folder (Constitution §4, §5).

## What exists, and what is missing

The signature-format part already compiles every image fuzzy hash subsignature into the image (a sorted table per signature group), and matching already counts one, once per report window, when the scan hands it an object's hash (`debar-matching`, `PatternRequest::image_fuzzy_hash`). The scan core hands it the fingerprint of every PNG, GIF, JPEG, BMP and TIFF a loaded signature could test.

The pinned databases hold 109 such signatures, each a single subsignature with the expression `0`, half with the any-kind target and half with the graphics target. Their names point at lure images inside Office documents, so the images that matter arrive mostly as members of archives and documents, not as files on their own.

What is missing is one fact: the 64-bit hash of an image object.

## What a signature observes

This is the contract with the signatures (Constitution §2). Debar must produce exactly this, quirks included; everything else (memory, speed, errors, structure) is Debar's to do better.

1. **Which objects have a hash.** An object whose kind is one of the five image kinds (`Graphics`, `Gif`, `Png`, `Jpeg`, `Tiff`), when the databases' engine switches for image hashing and for that kind are on, at any depth: every extracted object is typed afresh, so a picture in a ZIP, an Office document, a PDF's JPEG stream, a gzip file or a web page's `data:` URI is hashed like a file. No other object ever has one, whatever its bytes, and a hash is never inherited from a parent. A hash is computed from the object's whole bytes, from its first byte; bytes after the picture are ignored.
2. **Which bytes decode.** The format is chosen from the object's leading bytes by the decoder's own magic, which agrees with the object's kind or finds no format at all; it never picks a different one. So five decoders matter: PNG, GIF, JPEG, TIFF and BMP (the one `Graphics` format that decodes). An object of an image kind whose bytes the decoder's magic does not recognise, a JPEG 2000 file or a `GIF` mark with an unknown version, gets no hash.
3. **What is hashed.** The first picture of the object: the first frame of a GIF placed on its logical screen, the default image of a PNG, the first page of a TIFF; no orientation tag, colour profile or gamma is applied, and alpha is dropped without compositing, so a transparent pixel's hidden colour counts. Its pixels are taken to 8-bit RGB with any alpha dropped, to 8-bit grey with fixed coefficients and rounding, shrunk to 32 × 32 by a Lanczos filter of radius 3, transformed by a two-dimensional DCT of type II, and the top-left 8 × 8 coefficients are compared with their median, each coefficient strictly above it giving a 1 bit, packed into 8 bytes in a fixed bit and byte order. The 16 hexadecimal digits of a signature are those 8 bytes. Each step's arithmetic (types, rounding, the filter's support and normalisation, the sine the filter is built from, the DCT's algorithm and twiddles, the median of an even count, the bit order) is reproduced to the bit.
4. **When there is no hash.** A decode that fails for any reason, damaged data, an unsupported variant (12-bit, arithmetic-coded or lossless JPEG; palette or YCbCr TIFF; old-style JPEG, Group 3 or ZSTD TIFF compression), a JPEG of more than 100 scans, a picture over the decoder's own allocation bound, or an internal failure, leaves the object with no hash, and the signature cannot match. Nothing else about the scan changes: the object's bytes are still matched as usual, and no detection or alert comes from the failure itself. PNG, GIF, TIFF and BMP give no picture from damaged data; a truncated or corrupt JPEG does, its missing rows grey, and that picture is hashed.
5. **How it counts.** One hit per report window of the object, in every pass, already built. Only `0` or `0>0` tests it robustly, and every pinned signature uses `0`.
6. **The same everywhere.** The hash must not depend on the machine (Constitution §16): the same bits on amd64 and arm64, whichever vector or scalar path the JPEG decoder takes, and from the filter's sine whatever C library the build links. Debar's CI runs on an AVX2 x86_64 runner and an arm64 one, so the platform requirement (below) measures both; should the JPEG decoder's paths differ, Debar runs one path on every platform.

## Options for the decoders

The hash is only as exact as the decoded pixels: a JPEG decoder whose inverse DCT or upsampling rounds differently moves pixels by one level and flips bits near the median. Damaged files matter most, because hostile files are damaged on purpose.

| | Same hash on damaged files (§2) | Safety (§8, §18) | Size | Verdict |
| --- | --- | --- | --- | --- |
| **The decoder crates whose output the signatures observe, pinned at exactly those versions**, built with only the formats the five kinds reach | Same code, so the same pixels, failures and partial pictures by construction; the comparison harness confirms it | Maintained, fuzzed upstream (OSS-Fuzz), pure Rust; their `unsafe` reviewed and recorded; panics caught at one place | Several crates, no new C code, MIT or Apache-2.0 | **Chosen** |
| The same crates at their latest versions | Fixes upstream change what damaged files decode to: each a difference a signature can observe, found only by the harness | Same | Same | Rejected: a bump would be a §2 change, so versions move only with the study pin |
| Debar's own decoders for PNG, GIF, BMP, JPEG and TIFF | Each must reproduce another library's rounding and its handling of every kind of damage, JPEG most of all (its inverse DCT, upsampling, colour conversion and the progressive and restart paths), and TIFF's many compressions | Safe Rust of our own, fuzzed | Several thousand lines, most of them a JPEG decoder | Rejected: "Depend with care" prefers a maintained crate unless it cannot produce what the signatures observe, and here the crate is the definition of what they observe |
| A C library such as libjpeg-turbo or libpng | Different pixels from the definition; not the same hash | C code in the process | Large | Rejected |

**What Debar writes itself** is everything after decoding, where the steps are short, fixed and arithmetic, and where owning them keeps the memory and the work bounded and charged (below): the conversion to RGB and to grey, done in place; the 32 × 32 resampling, fed row by row and holding at most 8 rows of floats ("Memory" below), never a copy of the picture; the 32-point DCT, a fixed split-radix network with fifteen constant twiddles; and the bits. Two details decide whether this is exact:

- **The filter's sine.** The resampling weights need a single-precision sine whose bits the signatures observe. Rust's `f32::sin` is whatever library Debar links, which a static or musl build changes. So Debar carries its own sine over exactly the domain the filter passes (arguments below 3π in magnitude), as it carries its own `pow` for icons; a test over every such argument, run on its own, proves it, and a sampled test keeps it.
- **Order of operations.** Every sum runs in a fixed order, in `f32`, with no fused multiply-add (Rust never contracts one on its own).

Each step is proved by the study's fixtures through the comparison harness, and by a test that runs Debar's steps beside the pinned crates' own pipeline on generated pictures, the crates linked as a dev-dependency only. If writing the DCT or the resampling to the bit proves harder than expected, the fallback is the image crate's resampling and the DCT crate at their pinned versions, reviewed like the decoders.

### The dependency and its blast radius

- **Crates and versions.** `image` 0.25.9 with default features off and only `png`, `gif`, `jpeg`, `tiff` and `bmp`, which reaches `png` 0.18.0 (inflating with `fdeflate` 0.3.7), `gif` 0.14.1 (`weezl` 0.1.10), `zune-jpeg` 0.5.8, and `tiff` 0.10.3 with its default compressions (LZW, Deflate, PackBits, JPEG through `zune-jpeg` 0.4.21, CCITT Group 4 through `fax` 0.2.6), each at an exact version; all were published months before the 14-day floor, and the licences are MIT, Apache-2.0 or a choice including them (`cargo deny` checks each at the build). Leaving the other formats and the thread-pool feature out changes no hash and keeps decoding on the scan's worker (Constitution §16). The colour-management crate `image` always links is reached on this path only to compute coefficients the conversions never use.
- **Versions held by the study pin.** Cargo's 14-day rule and exact `=` pins already stop silent bumps. The decoder versions move only when the study pin moves (Constitution §6), with the harness's fixtures run again.
- **Second versions.** Two shared crates would be linked twice, which `deny.toml` forbids today: `miniz_oxide` 0.8 (the PNG crate's encoder, never called on this path) and `zune-jpeg` 0.4 with `zune-core` 0.4 (JPEG inside TIFF). `deny.toml` gains a `skip` for exactly those versions, with the reason. TIFF's Deflate goes through `flate2`, which resolves to the version Debar already pins (inflating with `miniz_oxide` 0.9.1), not the one the signatures' decoder was built with. The two give the same bytes on every well-formed stream and every damaged one the fixtures and the study's cases hold but one shape: a Deflate block whose distance code table holds a single code longer than one bit, which the newer inflater refuses as corrupt and the older inflates. Such a TIFF gets no fingerprint in Debar, cause `damage`, where the signatures' decoder fingerprints it; a fixture pins it.
- **Who may link it.** One new crate, `debar-image-decoding`, in the format-modules layer, is the only crate that depends on the image crate; `deny.toml` bans the image crate and each format crate with that crate as their only wrapper, and `xtask/src/layers.rs` places it in the format-modules layer, used only by `debar-formats`. No platform gate is involved: the crates decode from a reader and a buffer Debar gives them and reach nothing outside the process, which the existing bans (no `libc`, no `rand`, no threads) already prove.
- **Unsafe code.** Each crate with `unsafe` gets its review in `unsafe-reviews.toml` before it merges (Constitution §18; `cargo xtask dependencies` fails without one). The JPEG crates' vector paths are the largest part; `fdeflate`, `weezl`, `bytemuck` and the image crate's own buffer casts are the rest.
- **Panics.** Debar's code never panics, but a dependency may on hostile input. The one call into the decoder runs inside `std::panic::catch_unwind` (Debar's release profile unwinds, and keeps doing so while this catch exists), in `debar-image-decoding` and nowhere else, and a caught panic is a decode that failed (point 4): no hash, and a record (below). Debar's own steps after decoding cannot panic. Every panic a PNG or GIF fuzz target finds is still a defect, filed upstream and worked around: those targets run the decoders without the catch, so the fuzzer sees it. The JPEG decoder panics on pictures that occur (a luma component sampled below its colour components panics in the signatures' decoder too), so a caught JPEG decoder panic is the signatures' own outcome, no hash, and the JPEG path catches panics around the decoder's calls alone, so a panic in Debar's own steps is never taken for damage; BMP is read by Debar's own reader, with no catch, so its fuzz target sees any panic; the JPEG fuzz target silences only panics raised in the decoder's source, and a panic anywhere else is still a finding.

## Bounded and charged

Every scanned byte is hostile (Constitution §8). The signatures observe three bounds on what is hashed: 512 MiB of decoded picture (about half that for TIFF), BMP's 65,535-pixel width and height (a BMP stored top row first has no height cap but the 512 MiB) and JPEG's 100 scans. A picture within them can be a few dozen bytes declaring a huge size. Debar hashes every such picture, in a fraction of the memory a naive pipeline needs: it streams the picture through its own steps wherever a decoder gives rows, holds a whole picture only where a decoder gives no rows, bounds each decode from the picture's header before it starts, and charges it to the scan time limit.

### Before anything is allocated

1. **The header first.** The decoder for the format is opened and reads only its header: width, height and the colour type it will produce (for GIF, the logical screen, always RGBA). Opening reads a bounded prefix of the object.
2. **The size bound the signatures observe.** A picture refused for its size (more than 512 MiB of decoded picture; about 256 MiB for TIFF; a GIF frame larger than what the screen leaves of that bound) gets no hash in Debar either, though Debar would not need that memory, since hashing it would observe something no signature was written against (Constitution §2).
3. **Memory.** Debar's need is a formula per format and path (below), computed with checked arithmetic, an overflow "too large". A picture whose need is more than what remains of `memory.picture` is not decoded. The decoders are given limits no looser than this, so an allocation the header did not predict fails inside the decoder.
4. **Work.** Debar computes the decode's charge (below), and a decode the remaining scan time cannot pay for is not started.

A picture refused at step 3 or 4 is a limit reached (below), never a decode attempted and abandoned.

### Memory: rows wherever a decoder gives them

The grey conversion is per pixel, and the resampling runs its vertical pass first, each output row a sum over a window of input rows taken in order, then its horizontal pass over each finished row So Debar never needs the picture whole: it keeps one accumulator row of floats for each of the 32 output rows whose window the current input row falls in, adds each input row's grey values into them as the row arrives, in the same order and with the same `f32` operations as the whole-picture pass, and runs the horizontal pass on an output row as soon as its window is complete, freeing it. The sums are the same operations in the same order, so not a bit changes. When the picture is shrunk (32 rows or more), the windows span at most 6 × ratio + 2 rows, spaced ratio apart, so **at most 8 accumulator rows are live: 32 bytes per pixel of width**, whatever the height. A picture of fewer than 32 rows is enlarged instead, and every output row's window can cover it; then Debar keeps the grey picture (one byte a pixel, never more than the decoded picture) and forms each output row's vertical sums as the horizontal pass asks for them, again in the same order.

What each decoder gives, and what Debar holds:

| Format, path | What the decoder gives | What Debar holds | Pixels unchanged because |
| --- | --- | --- | --- |
| PNG, not interlaced | rows | the band, and the decoder's two raw rows and scratch row | the reader is set up and its rows converted exactly as the image crate's own whole-picture path does, so each row is the same pixels |
| PNG, interlaced (Adam7) | the seven passes' rows, in pass order | the grey picture, one byte a pixel | each pass row's pixels are converted where the whole-picture path would place them |
| GIF, first frame not interlaced | lines in order | the band, and the LZW state | the screen is composed per line as the image crate composes it: zero outside the frame, the frame's RGBA inside; a fill cut short is the same error |
| GIF, first frame interlaced | lines in interlace order | the frame's grey values, one byte a pixel | as for PNG |
| TIFF in strips or tiles | one chunk at a time | the band, and one strip, or one row of tiles, decoded | the whole-picture path decodes the same chunks into one buffer, and the image crate's CMYK and 1-bit expansions are per pixel and per row. A TIFF stored as one strip is held whole; planar TIFFs keep the whole-picture path's first-plane behaviour. A differential test proves chunk = image on every fixture and the fuzz corpus |
| BMP | no rows: the image crate's BMP decoder offers only the whole picture, and most BMPs store their bottom row first | with Debar's own BMP row reader (the "Depend with care" exception: the crate's decoder breaks the memory bound): uncompressed rows read by their position, top row first, a block of rows at a time, so the band and one block of 64 KiB; RLE, the grey picture | the fixtures' outcomes are the reference's, and the `picture_bmp` fuzz target compares Debar's outcome and fingerprint with those of the image crate's own decoder on every input, the crate's picture fingerprinted through Debar's PNG path |
| JPEG | no rows: the decoder refuses an output buffer smaller than the whole picture and has no row or MCU-row output | the decoded picture, converted to grey in place (1 byte a pixel for grey JPEGs, 3 for colour), and, for a progressive JPEG or a baseline one whose components arrive in separate scans, every component's coefficients, 2 bytes a sample; a single-scan baseline JPEG holds one MCU row of coefficients | the same decoder, called as the image crate calls it |

The JPEG decoder's input: Debar holds the whole object, as the image crate does, so the decoder reads exactly the bytes it reads there, damaged ends included; the object, and the decoder's copies of its metadata segments, are counted in the need. The need counts every component's coefficients, 2 bytes a sample over its picture padded to whole blocks, unless the decoder is shown to take its single-scan baseline path, which holds one MCU row of them. The decoder does not say which path it will take, so Debar shows it from the headers the decoder reads: Debar walks the segments to the end of the first scan header, the decoder reads its headers from exactly those bytes and not from one byte fewer (so its first scan header ends there, and its length, which the decoder requires to be 6 plus twice the scan's components, gives one component count only), no progressive frame is marked in them, and that scan holds every component of the frame. Anything else, a walk that fails included, counts the coefficients. A test caps the heap of every JPEG fixture and of large pictures of every sampling, restarted, progressive, a scan for each component, four components and cut short, at the least `memory.picture` that admits it, and another shows a single-scan grey picture admitted below what its coefficients alone would need. At the signatures' bound of 512 MiB of picture the largest need, a progressive four-component picture, stays under the 2 GiB default for every shape while the object is small, the grey picture being made in place in the decoded one (a test proves it, square, widest and tallest). The object is held three times over (Debar's copy and the decoder's two), so at the bound a large object can pass the default: a progressive four-component picture of 13,377 × 13,377 fits with an object of 40 MiB and is declined with one of 70 MiB (a test proves the boundary), and is then named through `memory.picture`.

All other input reaches the decoders through a reader over the object (the input gate for a file, the byte store for a produced object), so an image inside an archive is not copied for the decoder's sake; each read is a logical read, charged and counted like any other.

**What that needs** (Debar's figures computed from the table):

| Picture | Debar holds |
| --- | --- |
| PNG, RGB, 13,000 × 13,000 (493 KB file) | about 0.6 MiB (band 416 KB, rows 117 KB) |
| GIF, 1 × 1 frame on an 11,500 × 11,500 screen (35 bytes) | about 0.4 MiB |
| JPEG, grey baseline, 23,000 × 23,000 (134 bytes) | 505 MiB (the picture) |
| Any streamed picture 65,535 pixels wide | under 4 MiB |
| Streamed, at the 512 MiB size bound | never more than the decoded picture, plus decoder rows |
| PNG or GIF interlaced, BMP RLE, TIFF in one strip, at the bound | at most the decoded picture (512 MiB for a grey PNG, 128 MiB for a GIF, 256 MiB for TIFF) |
| JPEG baseline at the bound | 512 MiB and one MCU row |
| JPEG progressive or multi-scan at the bound | 1.0 GiB (4:2:0 colour), 1.5 GiB (grey or 4:4:4 colour), 1.84 GiB (CMYK or YCCK: 512 MiB of picture and 1.33 GiB of coefficients) |

So streamed pictures fit inside the existing memory requirements at every width that occurs in practice, and only a whole picture held by a decoder with no rows needs more than "Scanning One File Holds At Most 32 MiB Of Memory" measures: a JPEG above about 10 million colour pixels, an interlaced PNG or GIF, an RLE BMP or a one-strip TIFF above about 32 million. That requirement's workloads hold no picture and keep holding; the ready-memory budget is untouched, since nothing is allocated until a picture is decoded. The memory a picture needs is its own allowance, `memory.picture` (below), counted in the scan's peak like every other memory setting and released when the hash is made.

A test proves the bound: over every fixture and the fuzz corpus, the peak heap of a decode, measured with `cap` as the memory requirements are, never passes what step 3 admitted; and a requirement proves the streamed peak for a greyscale picture of 65,535 × 8,192 declared in a few hundred bytes, the widest that stays within the 512 MiB refusal of step 2 (536,862,720 bytes).

**Decompression bombs.** A picture that declares huge dimensions over a few bytes costs a streamed path only its band and its charged work, and costs a whole-picture path its need, refused at step 3 when the allowance cannot hold it; past the size bound the signatures observe it is refused at step 2. The output is sized from the header, never by what the decoder writes.

### Work

Decoding is charged like every other decode ("Every Stage That Works On Scanned Content Counts Against The Scan Time Limit"), but before it runs, because the decoder is called once and returns once. The charge is a formula per format over what the header and the object's length give:

- every format: a share per byte of the object read, and a share per decoded pixel, covering decoding, conversion, resampling and the DCT; a picture of fewer than 32 rows, whose vertical sums are formed as the horizontal pass asks for them, is charged for each time it forms one;
- JPEG: a share per block per scan, since each scan of a progressive picture walks its blocks again, and a scan can be a few bytes. A progressive JPEG of more than 100 scans has no fingerprint; a progressive frame's decoder walks at most 101 scans' blocks, while a sequential frame has no scan limit: each scan after one that lacks a component restarts a pass, and each restart marker lets the decoder fill a whole restart interval of units without data. Debar counts the scan marks (`FF DA`), the restart marks (`FF D0` to `FF D7`) and the longest restart interval declared anywhere in the object, at least what the decoder can find, and charges the larger of two bounds, whatever kind the frame declares, since a walk of the header segments can read a frame the decoder does not (the decoder reads one byte past some segments' end, so a frame mark that straddles it is Debar's and not the decoder's): the progressive bound, a walk over every block for each of the first 101 scan marks and a row of units for each; and the sequential bound, the smaller of a walk over every block for each scan mark and, over all its scans, a restart interval of units for each scan mark and restart mark, a row of units for each scan mark and four blocks for each byte (the most a byte of coded data decodes). All of it is charged before the one call into the decoder, which decodes the whole picture at once, so a JPEG that would decode in less than its charge is still cut by the scan time limit, and the scan names `limits.scan-time`;
- any other loop whose count the input controls, found while building each format (strips in a TIFF, extension blocks in a GIF, compressed text and profile chunks a PNG decoder inflates), with its own share;
- TIFF: a share per directory entry, per chunk read, and per chunk that starts a decoder of its own (Deflate and JPEG); a JPEG chunk is bounded and charged, before it is decoded, for the largest frame any start-of-frame mark in its bytes declares within the second JPEG decoder's 16,384-pixel sides (its coefficients for every component over the padded picture, its output and the blocks of the larger of the progressive and sequential bounds), so the bound holds whichever frame the decoder takes, and a chunk with no such mark needs no frame memory; and an LZW chunk is walked by Debar before it is decoded, counting its clear codes, each of which rebuilds the decoder's table, so a chunk of clear codes is charged for every one;
- every format: a share per encoded byte handed to its decoder, charged as each block is handed over, for the work bytes do without giving pixels (for PNG, text chunks are the dearest; for GIF, an LZW clear code).

Each share is a constant measured on the slowest supported runner on adversarial fixtures (the largest picture per byte, 100 scans, the most strips), as the program-work charge was. A requirement proves the formula: over the fixtures and the fuzz corpus, no decode's measured instructions exceed its charge at the rate the scan time limit's unit stands for. Uncharged work over an input-controlled size is unbounded, so a loop the formula misses fails that requirement, and the format does not merge until it is charged.

The pixels are charged once the header is read and checked against the size bound, so a picture past that bound is refused before it is charged; the bytes are charged as they are handed to the decoder. The limit is reached before a decode's pixels, or between blocks of its bytes. A hash the time limit cannot pay for is a hash whose detection is lost, as when the limit is reached at any other stage. A decoder that loops inside its own code is what the fuzz targets and the cost requirement hunt for; the `daemon.scan-wall-time` watchdog stays the last line, as for every module.

### Only when a signature can observe it

An object is decoded only when the image holds an image fuzzy hash subsignature in a signature group the object's kind selects, and the databases' switches for image hashing and for that kind are on. With no such signature loaded, no image is decoded and nothing is charged. The pinned databases hold 109, so with them every image object is decoded, except in a raw-only scan (`raw-only`): it runs no format module and matches each object whole as its own bytes, so it decodes no picture and records none as not scanned (ARCHITECTURE.md, "Not records").

### Fuzz targets

One per decoder path, in `fuzz/` beside the others: `picture_png`, `picture_gif`, `picture_jpeg`, `picture_bmp` and `picture_tiff` (which reaches the second JPEG decoder and the fax decoder) are built. `picture_bmp` and `picture_tiff` are also differential: the fuzz workspace links the image crate itself, BMP and TIFF only, which no Debar program does, and each compares Debar's fingerprint and cause with the image crate's whole-picture decode of the same bytes. Each runs the whole fact from bytes to hash under small limits and asserts the bounds (no allocation past step 2, charge never exceeded), with seeds from the study's fixtures. The PNG and GIF targets run the decoders without the panic catch, so a panic is a finding; the JPEG and TIFF targets keep it ("Panics" above), and the TIFF target silences only panics raised in the tiff, zune and fax sources.

## Settings

Every value a person might want to change, under the names the settings table uses (`crates/interfaces/src/settings_table.rs`). Debar's word for the compiled databases is "image", so the user-facing names say **picture**. Each joins the settings table, `debar settings` and the documentation in the slice that first uses it.

| Entry | What it means | Default, and why | Unit | When it is reached |
| --- | --- | --- | --- | --- |
| `memory.picture` (new) | The most memory decoding one picture to compute its fingerprint may hold at once: the band of rows being shrunk, or the whole picture where its format gives no rows, with what its decoder holds beside it. | **2 GiB**: Debar's largest need for any picture the reference fingerprints (1.84 GiB, a progressive CMYK JPEG at the 512 MiB picture bound, "Memory" above, with a small object), rounded up, so that no picture the reference fingerprints is declined unless its held object is large: the object counts three times, so a four-component JPEG at the bound with an object of about 70 MiB passes it. It is a ceiling, not a reservation: a typical picture needs about a MiB, a streamed one under 4 MiB at any practical width, and nothing is held between pictures. Counted in the scan's peak like every memory setting. | bytes, or `unbounded` | That picture is not decoded and has no fingerprint; the scan names `memory.picture` among the limits reached, so a file with nothing detected is not wholly scanned. The rest of the scan goes on. |
| `matching.picture-hashes` (new) | Whether pictures are decoded to compute the fingerprint that some signatures test. | **On**: those signatures are part of the databases loaded unchanged (Constitution §1), and the scanner whose interface the compatibility package translates has it on by default. A compatibility package maps that scanner's options for image scanning and image fingerprints onto it. | switch | Off: no picture is decoded. Each picture a loaded signature could test is named as not scanned with cause `setting`, naming this entry, so a file with nothing detected is not wholly scanned. `matching.programs` off names the programs it skips in the same way once #454 lands; until then it names none (`specs/signature-programs.lazyspec.md`). |
| `limits.scan-time` (existing) | The work one scan may do; each picture's decoding is charged to it before it runs. | Unchanged. | its existing units | As today: the picture is not decoded and the limit is named. |

**Not settings, and why:**

- **A bound on picture dimensions or pixels.** The memory and the work a picture costs are what matter, and `memory.picture` and `limits.scan-time` bound exactly those, so a pixel bound would be a third way to decline the same pictures, and one that could decline a picture both of them would admit. What a picture's size does decide is fixed by the signatures: a picture over the reference's own size bound (512 MiB of decoded picture, about 256 MiB for TIFF) has no fingerprint under the signatures' rules, and making that a setting would let Debar fingerprint pictures no signature was written against (Constitution §2).
- **The fingerprint's shape** (32 × 32, the 8 × 8 coefficients, the filter, the bit order), **the JPEG decoder's 100-scan limit** and the decoders' own refusals: what the signatures observe (Constitution §2), so fixed.
- **The charge's shares per byte, pixel and scan**: constants of the charge, like its other rates (ARCHITECTURE.md, "Settings and memory": "Not settings").
- **The number of rows held while shrinking**: a consequence of the arithmetic, at most 8, not a choice.
- **`memory.decoder`**: not used. The decoded picture, the rows being shrunk and what the decoders hold are bounded by `memory.picture` alone, so the byte store's retirement of `memory.decoder` (ROADMAP.md, the byte store's step 2) leaves pictures bounded as they are.

## Reports

Every image Debar does not hash, when the image holds a signature that could observe its hash, is a record (`what` = `fact`, naming the image hash), so a file with nothing detected is not wholly scanned in native mode, never nothing found:

| Why there is no hash | Cause | Native verdict with nothing detected | Comparison report |
| --- | --- | --- | --- |
| Its picture needs more than `memory.picture` has left, or more work than `limits.scan-time` has left | the limit reached, naming its setting (`picture` for `memory.picture`) | not wholly scanned, the setting named | nothing found; the reference hashes it |
| `matching.picture-hashes` is off | `setting`, naming the setting | not wholly scanned, the setting named | nothing found; the reference hashes it |
| A PNG, GIF, TIFF or BMP failed on damaged data, a JPEG of more than 100 scans, or a decoder panicked | `damage`, with a `broken-structure` finding | not wholly scanned | nothing found, as the reference |
| A variant the decoder does not read (12-bit, arithmetic or lossless JPEG; palette, YCbCr or old-JPEG TIFF), or a picture over the reference's own size bound (step 2) | `unsupported` | not wholly scanned | nothing found, as the reference |
| The databases' engine switch for image fingerprints, or for that kind, is off | `not-built`, as for other content the databases switch off (`docs/beyond-the-reference.md`) | not wholly scanned | nothing found, as the reference |
| No format: bytes the decoder's magic does not recognise (JPEG 2000 of the `Graphics` kind, a `GIF` mark of another version) | none | as the rest of the scan | nothing found, as the reference |

The last row has no record: the object is not a picture any decoder recognises, so its encoded bytes are the object, as for any content whose decoding gives only pixels (ARCHITECTURE.md, "Not records"), and no signature can observe a hash the reference never computes. A damaged JPEG is not in the table: it decodes to a picture, which is hashed. A picture that cannot be fingerprinted leaves its file not wholly scanned with the reason named; its bytes are still matched by every other signature.

Compatibility mode reports as the reference does: no alert for any of these, except what the broken-media heuristic would say, which Debar does not build here. Debar keeps the behaviour with that heuristic off, and the heuristic's piece, when built, adds its gate.

## Requirements

They are written, through `/lazyspec`, in `specs/picture-fingerprints.lazyspec.md`, married to `acceptance/tests/picture_fingerprints_lazyspec.rs`, each in the slice that makes it true. PNG and GIF hold every one of them. What each later slice adds to them:

- **A Picture's Fingerprint Is Matched By The Signatures That Test It**: a picture of the new format, top-level and inside a ZIP.
- **Every Picture The Reference Fingerprints Is Fingerprinted At The Default Settings**: the new format's study fixtures, and the study's cost cases (a 13,000 × 13,000 PNG, an 11,500 × 11,500 GIF screen, a 23,000 × 23,000 grey JPEG), each giving the reference's fingerprint.
- **A Picture Is Fingerprinted From Its First Frame Whatever Follows It**: an animated PNG and a multi-page TIFF.
- **A Picture Is Fingerprinted Only When Its Bytes Are A Format It Is Typed As**: a BMP fingerprinted as `Graphics`; a JPEG 2000 file and an `MM` mark that is not TIFF get no fingerprint and no record.
- **A Damaged Picture Gives The Fingerprint Of What Decodes, Or None**: a truncated or corrupt JPEG its partly grey picture's fingerprint, a truncated TIFF or BMP none, a JPEG of 100 scans a fingerprint and one of 101 none.
- **A Streamed Picture Holds Memory For Its Width, Not Its Height**: a greyscale PNG of 65,535 × 8,192, declared in a few hundred bytes and within the 512 MiB refusal, decoded holding under 4 MiB.
- **Decoding A Picture Never Costs More Than It Is Charged**: the new format's adversarial fixtures (largest picture per byte, most progressive scans, most strips).
- **A Picture Debar Does Not Fingerprint Leaves Its File Not Wholly Scanned**: the new format's causes, its `not-built` case leaving.

`docs/not-scanned.md` held a section for each format not yet built, and has none now that the last has landed; `docs/beyond-the-reference.md` gains an entry only if point 6 makes Debar detect more than one of the reference's builds.

## Evidence from the comparison harness

The study's fixture generator produces the fixtures; the harness runs them through the reference and Debar and compares hashes and detections. Needed, per format, before that format's slice merges:

- **Well-formed variants**: every colour type and bit depth the format allows (greyscale, palette, RGB, RGBA, 16-bit; JPEG 4:4:4, 4:2:2, 4:2:0, greyscale, CMYK and YCCK, baseline, progressive, restart intervals; GIF interlaced, transparent, animated; TIFF per built compression and photometric; BMP per bit depth and RLE), at sizes from 1 × 1 to above 32 × 32 in each dimension, including 32 × 32 exactly and sizes below 32 on one side.
- **Damaged variants**: truncated at several points, corrupt compressed data, bad checksums, a frame larger than its screen, a missing end marker, trailing bytes.
- **Placement**: each as a top-level file and as a member of a ZIP, an Office Open XML document, an OLE2 document and a mail, since the signatures' names point there.
- **Real lures**: for each pinned signature whose sample can be obtained lawfully, the image it was written from (none is in the study folder yet), so that how many of the 109 Debar detects is measured, not assumed.
- **The platform question**: the study holds the reference's results on amd64 and arm64; the open case is an AVX2 host, which the study measures when one is available, and Debar's CI measures for Debar.
- **The bounds**: the study's cost cases, which Debar must decode at its defaults, with the reference's hash, holding the memory the table above computes.

Debar's side reports each object's hash in the comparison report, so a difference shows as a hash, not only as a detection missing.

## Build order

Each slice is one pull request a reviewer can check end to end, after this design is approved.

1. **The record** (built). With no decoding yet, every image object, when a loaded signature could observe its hash, gets the `not-built` record, so files stop reading as nothing found. It closes the reporting half of #325 at once and is small.
2. **The steps after decoding, PNG and GIF** (built). The `debar-image-decoding` crate with the dependency, its bans, its layer and its unsafe reviews; Debar's grey, resampling, DCT and bits proved bit for bit against the pinned crates; PNG decoded row by row through the reader into the streamed resampling (and interlaced PNG into the grey picture), bounded by `memory.picture` and charged, with its fuzz target and fixtures; the hash handed to matching. PNG first because it is the most common lure format and its decoder the simplest to bound; GIF beside it, since its decoder gives rows the same way.
3. **JPEG** (built), with the per-scan charge and its fuzz target; the AVX2 measurement of point 6 is pending until CI records it.
4. **BMP** (built), with Debar's own row reader and its differential fuzz target against the image crate's decoder.
5. **TIFF** (built), with its compressions (the second JPEG decoder and the fax decoder among them) and the damaged-Deflate check of the `miniz_oxide` difference.

The slices after 1 can run in parallel once slice 2 has merged the crate and the post-decode steps, each in its own worktree; they share only the crate's one entry point and the charge formula's shape.
