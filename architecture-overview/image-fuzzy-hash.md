# Image fuzzy hash

How Debar computes the fact that image fuzzy hash subsignatures test (issue #325, roadmap piece 6). It is a design for approval: nothing here is built. What it promises is written as requirements in `specs/` by the slices that build it (below). Every statement about what the reference scanner does, and every figure behind a default, has its evidence in the study folder's note "Image fuzzy hash exactly" (`image-fuzzy-hash.md` in the format's `knowledge/`, with the image sections of `format-modules-other.md`), cited below by its section letters; this file says only what Debar does and why.

## What exists, and what is missing

The signature-format part already compiles every image fuzzy hash subsignature into the image (a sorted table per signature group), and matching already counts one, once per report window, when the scan hands it an object's hash (`debar-matching`, `PatternRequest::image_fuzzy_hash`). The scan core hands it `None` for every object. So a signature that tests an image's hash never matches, and nothing reports that: an image the databases could have detected reads as nothing found (`docs/not-scanned.md`, "Image hashes").

The pinned databases hold 109 such signatures, each a single subsignature with the expression `0`, half with the any-kind target and half with the graphics target. Their names point at lure images inside Office documents, so the images that matter arrive mostly as members of archives and documents, not as files on their own.

What is missing is one fact: the 64-bit hash of an image object.

## What a signature observes

This is the contract with the signatures (Constitution §2). Debar must produce exactly this, quirks included; everything else (memory, speed, errors, structure) is Debar's to do better.

1. **Which objects have a hash.** An object whose kind is one of the five image kinds (`Graphics`, `Gif`, `Png`, `Jpeg`, `Tiff`), when the databases' engine switches for image hashing and for that kind are on, at any depth: every extracted object is typed afresh, so a picture in a ZIP, an Office document, a PDF's JPEG stream, a gzip file or a web page's `data:` URI is hashed like a file (note A3). No other object ever has one, whatever its bytes, and a hash is never inherited from a parent. A hash is computed from the object's whole bytes, from its first byte; bytes after the picture are ignored.
2. **Which bytes decode.** The format is chosen from the object's leading bytes by the decoder's own magic, which agrees with the object's kind or finds no format at all; it never picks a different one (note A2). So five decoders matter: PNG, GIF, JPEG, TIFF and BMP (the one `Graphics` format that decodes). An object of an image kind whose bytes the decoder's magic does not recognise, a JPEG 2000 file or a `GIF` mark with an unknown version, gets no hash.
3. **What is hashed.** The first picture of the object: the first frame of a GIF placed on its logical screen, the default image of a PNG, the first page of a TIFF; no orientation tag, colour profile or gamma is applied, and alpha is dropped without compositing, so a transparent pixel's hidden colour counts (notes B, C1). Its pixels are taken to 8-bit RGB with any alpha dropped, to 8-bit grey with fixed coefficients and rounding, shrunk to 32 × 32 by a Lanczos filter of radius 3, transformed by a two-dimensional DCT of type II, and the top-left 8 × 8 coefficients are compared with their median, each coefficient strictly above it giving a 1 bit, packed into 8 bytes in a fixed bit and byte order. The 16 hexadecimal digits of a signature are those 8 bytes. Each step's exact arithmetic (types, rounding, the filter's support and normalisation, the sine the filter is built from, the DCT's algorithm and twiddles, the median of an even count, the bit order) is in note C, and Debar reproduces it to the bit.
4. **When there is no hash.** A decode that fails for any reason, damaged data, an unsupported variant (12-bit, arithmetic-coded or lossless JPEG; palette or YCbCr TIFF; old-style JPEG, Group 3 or ZSTD TIFF compression), a JPEG of more than 100 scans, a picture over the decoder's own allocation bound, or an internal failure, leaves the object with no hash, and the signature cannot match. Nothing else about the scan changes: the object's bytes are still matched as usual, and no detection or alert comes from the failure itself (note E). PNG, GIF, TIFF and BMP give no picture from damaged data; a truncated or corrupt JPEG does, its missing rows grey, and that picture is hashed (note B4).
5. **How it counts.** One hit per report window of the object, in every pass, already built. Only `0` or `0>0` tests it robustly, and every pinned signature uses `0`.
6. **The same everywhere.** The hash must not depend on the machine (Constitution §16). The reference's amd64 and arm64 builds agree on every case measured, its JPEG decoder's vector and scalar paths included, and its single floating-point library call (the filter's sine) gives the same value on both for every argument the filter can pass (note D). One path is not yet measured: the JPEG decoder's AVX2 code, read as identical. Debar's CI runs on an AVX2 x86_64 runner and an arm64 one, so the platform requirement (below) measures it; should it differ, Debar runs one path on every platform and the difference is recorded in the study folder.

## Options for the decoders

The hash is only as exact as the decoded pixels: a JPEG decoder whose inverse DCT or upsampling rounds differently moves pixels by one level and flips bits near the median. Damaged files matter most, because hostile files are damaged on purpose.

| | Same hash on damaged files (§2) | Safety (§8, §18) | Size | Verdict |
| --- | --- | --- | --- | --- |
| **The decoder crates whose output the signatures observe, pinned at exactly those versions**, built with only the formats the five kinds reach | Same code, so the same pixels, failures and partial pictures by construction; the comparison harness confirms it | Maintained, fuzzed upstream (OSS-Fuzz), pure Rust; their `unsafe` reviewed and recorded; panics caught at one place | Several crates, no new C code, MIT or Apache-2.0 | **Chosen** |
| The same crates at their latest versions | Fixes upstream change what damaged files decode to: each a difference a signature can observe, found only by the harness | Same | Same | Rejected: a bump would be a §2 change, so versions move only with the study pin |
| Debar's own decoders for PNG, GIF, BMP, JPEG and TIFF | Each must reproduce another library's rounding and its handling of every kind of damage, JPEG most of all (its inverse DCT, upsampling, colour conversion and the progressive and restart paths), and TIFF's many compressions | Safe Rust of our own, fuzzed | Several thousand lines, most of them a JPEG decoder | Rejected: "Depend with care" prefers a maintained crate unless it cannot produce what the signatures observe, and here the crate is the definition of what they observe |
| A C library such as libjpeg-turbo or libpng | Different pixels from the definition; not the same hash | C code in the process | Large | Rejected |

**What Debar writes itself** is everything after decoding, where the steps are short, fixed and arithmetic, and where owning them keeps the memory and the work bounded and charged (below): the conversion to RGB and to grey, done in place; the 32 × 32 resampling, which needs only one 32-row band of floats, never a second copy of the picture; the 32-point DCT, a fixed split-radix network with fifteen constant twiddles; and the bits. Two details decide whether this is exact:

- **The filter's sine.** The resampling weights call the C library's single-precision sine, and the reference's library gives the same value on both architectures for every argument the filter can pass (note D). Rust's `f32::sin` is whatever library Debar links, which a static or musl build changes. So Debar carries its own sine, reproducing that library's results over exactly that domain, as it carries its own `pow` for icons; a one-off exhaustive comparison over all 2.18 × 10⁹ arguments, the study's probe, proves it, and a sampled test keeps it.
- **Order of operations.** Every sum runs in the order note C gives, in `f32`, with no fused multiply-add (Rust never contracts one on its own).

Each step is proved by the study's fixtures through the comparison harness, and by a test that runs Debar's steps beside the pinned crates' own pipeline on generated pictures, the crates linked as a dev-dependency only. If writing the DCT or the resampling to the bit proves harder than note C suggests, the fallback is the image crate's resampling and the DCT crate at their pinned versions, reviewed like the decoders. *(Decision 2.)*

### The dependency and its blast radius

- **Crates and versions.** `image` 0.25.9 with default features off and only `png`, `gif`, `jpeg`, `tiff` and `bmp`, which reaches `png` 0.18.0 (inflating with `fdeflate` 0.3.7), `gif` 0.14.1 (`weezl` 0.1.10), `zune-jpeg` 0.5.8, and `tiff` 0.10.3 with its default compressions (LZW, Deflate, PackBits, JPEG through `zune-jpeg` 0.4.21, CCITT Group 4 through `fax` 0.2.6), each at the version note H names; all were published months before the 14-day floor, and the licences are MIT, Apache-2.0 or a choice including them (`cargo deny` checks each at the build). Leaving the other formats and the thread-pool feature out changes no hash (note H) and keeps decoding on the scan's worker (Constitution §16). The colour-management crate `image` always links is reached on this path only to compute coefficients the conversions never use (note C1).
- **Versions held by the study pin.** Cargo's 14-day rule and exact `=` pins already stop silent bumps. The decoder versions move only when the study pin moves (Constitution §6), with the harness's fixtures run again.
- **Second versions.** Two shared crates would be linked twice, which `deny.toml` forbids today: `miniz_oxide` 0.8 (the PNG crate's encoder, never called on this path; its decoder inflates with `fdeflate`), and `zune-jpeg` 0.4 with `zune-core` 0.4 (JPEG inside TIFF). `deny.toml` gains a `skip` for exactly those versions, with the reason. TIFF's Deflate goes through `flate2`, which resolves to the 1.1.11 Debar already pins and so to `miniz_oxide` 0.9.1, not the reference's 0.8.9; a conforming inflater gives the same bytes and a damaged strip fails either way (note H, inferred), and the TIFF slice's damaged Deflate fixtures check it.
- **Who may link it.** One new crate, `debar-image-decoding`, in the format-modules layer, is the only crate that depends on the image crate; `deny.toml` bans the image crate and each format crate with that crate as their only wrapper, and `xtask/src/layers.rs` places it in the format-modules layer, used only by `debar-formats`. No platform gate is involved: the crates decode from a reader and a buffer Debar gives them and reach nothing outside the process, which the existing bans (no `libc`, no `rand`, no threads) already prove.
- **Unsafe code.** Each crate with `unsafe` gets its review in `unsafe-reviews.toml` before it merges (Constitution §18; `cargo xtask dependencies` fails without one). The JPEG crates' vector paths (AVX2 chosen at run time on x86_64, NEON on aarch64) are the largest part; `fdeflate`, `weezl`, `bytemuck` and the image crate's own buffer casts are the rest.
- **Panics.** Debar's code never panics, but a dependency may on hostile input. The one call into the decoder runs inside `std::panic::catch_unwind` (Debar's release profile unwinds, and keeps doing so while this catch exists), in `debar-image-decoding` and nowhere else, and a caught panic is a decode that failed (point 4): no hash, as the reference treats it, and a record (below). Debar's own steps after decoding cannot panic, unlike the reference's, which run outside its catch (note E). Every panic a fuzz target finds is still a defect, filed upstream and worked around: the fuzz targets run the decoders without the catch, so the fuzzer sees it.

## Bounded and charged

Every scanned byte is hostile (Constitution §8). The reference's only bounds are 512 MiB on the decoded picture (about half that for TIFF), BMP's 65,535-pixel sides and JPEG's 100 scans; within them a 35-byte GIF costs 1 GiB and two seconds, and a 64 KB greyscale PNG 2.5 GiB and 27 seconds, because the conversions after decoding allocate copies the decoder's bound does not count, and nothing reads the clock meanwhile (notes A5, B1, F). Debar bounds each decode before it starts, from the picture's header, and charges it to the scan time limit.

### Before anything is allocated

1. **The header first.** The decoder for the format is opened and reads only its header: width, height and the colour type it will produce (for GIF, the logical screen, always RGBA). Opening reads a bounded prefix of the object.
2. **Memory.** A picture whose decode needs more than what remains of `memory.decoder` is not decoded. The need is a formula per format: the decoded picture (width × height × bytes per pixel, the arithmetic checked, an overflow "too large"), plus what that decoder holds beside it, measured per format (a progressive JPEG's coefficients, for one). The decoders are also given limits no looser than this, so an allocation the header did not predict fails inside the decoder.
3. **Work.** Debar computes the decode's charge (below), and a decode the remaining scan time cannot pay for is not started.

A picture refused at step 2 or 3 is a limit reached (below), never a decode attempted and abandoned.

### Memory

The decoded picture is the one large allocation, in one buffer, because the JPEG decoder produces the whole picture at once and the resampling's vertical pass reads every row. It is counted against `memory.decoder`, the setting that already bounds a decoder's history, a RAR window and a UPX working image, in the same scope as those, beside `memory.produced-bytes`. Debar's steps after decoding convert to grey in place, so the picture is never held twice, and add one band of width × 32 floats and a few KiB.

The object's bytes reach the decoder through a reader over the object (the input gate for a file, the byte store for a produced object), so an image inside an archive is not copied for the decoder's sake; each read is a logical read, charged and counted like any other. A decoder that buffers its whole input itself (the JPEG decoder does) has that buffer counted in its formula.

A test proves the bound: over every fixture and the fuzz corpus, the peak heap of a decode, measured with `cap` as the memory requirements are, never passes what step 2 admitted.

**Decompression bombs.** A picture that declares huge dimensions over a few bytes is refused at step 2 before any allocation, at any setting short of `unbounded`. One that declares modest dimensions cannot make the decoder produce more: the output buffer is sized from the header.

### Work

Decoding is charged like every other decode ("Every Stage That Works On Scanned Content Counts Against The Scan Time Limit"), but before it runs, because the decoder is called once and returns once. The charge is a formula per format over what the header and the object's length give:

- every format: a share per byte of the object read, and a share per decoded pixel, covering decoding, conversion, resampling and the DCT;
- JPEG: a share per block per scan, since each scan of a progressive picture walks its blocks again, and a scan can be a few bytes. The decoder refuses more than 100 scans (note B4); Debar counts them first by walking the JPEG's markers itself, a walk bounded by the object's length and charged per byte, so a baseline picture is not charged as if it had 100;
- any other loop whose count the input controls, found while building each format (strips in a TIFF, extension blocks in a GIF, compressed text and profile chunks a PNG decoder inflates), with its own share.

Each share is a constant measured on the slowest supported runner on adversarial fixtures (the largest picture per byte, 100 scans, the most strips), as the program-work charge was. A requirement proves the formula: over the fixtures and the fuzz corpus, no decode's measured instructions exceed its charge at the rate the scan time limit's unit stands for. Uncharged work over an input-controlled size is unbounded, so a loop the formula misses fails that requirement, and the format does not merge until it is charged.

Charged up front, the limit is reached before a decode, never during one. The verdict is the reference's: a hash the time limit cannot pay for is a hash whose detection the reference loses too, since it finishes the hash and then stops before the lookup (note A5). A decoder that loops inside its own code is what the fuzz targets and the cost requirement hunt for; the `daemon.scan-wall-time` watchdog stays the last line, as for every module.

### Only when a signature can observe it

An object is decoded only when the image holds an image fuzzy hash subsignature in a signature group the object's kind selects, and the databases' switches for image hashing and for that kind are on. With no such signature loaded, no image is decoded and nothing is charged. The pinned databases hold 109, so with them every image object is decoded.

### Fuzz targets

One per decoder path, in `fuzz/` beside the others: `image_png`, `image_gif`, `image_jpeg`, `image_tiff` (which reaches the second JPEG decoder and the fax decoder), `image_bmp`, each running the whole fact from bytes to hash under small limits and asserting the bounds (no allocation past step 2, charge never exceeded), with seeds from the study's fixtures, and `jpeg_marker_walk` for Debar's own walk. They run the decoders without the panic catch, so a panic is a finding.

## Settings, limits and reports

**No new setting.** `memory.decoder` bounds the decoded picture (its description and sizing text say so), and `limits.scan-time` its work. No pixel or dimension setting of its own: the memory a picture needs is what matters, and one setting per resource keeps the settings small. No switch turns the hash off in native mode: the databases' engine switches already can, and an operator who wants no image decoded loads no image hash signatures. A compatibility package that maps the reference's image options onto native mode needs a switch; that package adds it when it maps format switches, not here.

**Default.** `memory.decoder` stays 64 MiB. That holds an 8-bit greyscale picture of about 60 million pixels, RGB of about 20 million (a 5,000 × 4,000 photograph), RGBA or any GIF screen of about 15 million, and 16-bit RGBA of about 7 million, less what the decoder holds beside it. The reference decodes up to 512 MiB of picture (about 256 MiB for TIFF), at a cost of up to 2.5 GiB (note F). A picture between the two is hashed by the reference and declined by Debar at the default, named, and hashed once `memory.decoder` is raised. *(Decision 3.)*

**Reports.** Every image Debar does not hash, when the image holds a signature that could observe its hash, is a record (`what` = `fact`, naming the image hash), so a file with nothing detected is not wholly scanned in native mode, never nothing found:

| Why there is no hash | Cause | Native verdict with nothing detected | Comparison report |
| --- | --- | --- | --- |
| Not built yet (until slice 1 below lands, and for each format until its slice lands) | `not-built` | not wholly scanned | nothing found |
| Its picture needs more than `memory.decoder` has left, or more work than `limits.scan-time` has left | `setting`, naming the setting | not wholly scanned, the limit named | nothing found; the reference hashes it |
| A PNG, GIF, TIFF or BMP failed on damaged data, a JPEG of more than 100 scans, or a decoder panicked | `damage`, with a `broken-structure` finding | not wholly scanned | nothing found, as the reference |
| A variant the decoder does not read (12-bit, arithmetic or lossless JPEG; palette, YCbCr or old-JPEG TIFF), or a picture over the reference's own 512 MiB bound with `memory.decoder` raised past it | `unsupported` | not wholly scanned | nothing found, as the reference |
| No format: bytes the decoder's magic does not recognise (JPEG 2000 of the `Graphics` kind, a `GIF` mark of another version), or the databases' switch for its kind is off | none | as the rest of the scan | nothing found, as the reference |

The last row has no record: the object is not a picture any decoder recognises, so its encoded bytes are the object, as for any content whose decoding gives only pixels (ARCHITECTURE.md, "Not records"), and no signature can observe a hash the reference never computes. A damaged JPEG is not in the table: it decodes to a picture, which is hashed as the reference hashes it. *(Decision 4: whether the damage and unsupported rows leave a file not wholly scanned, as the table proposes, or give only a finding.)*

Compatibility mode reports as the reference does: no alert for any of these, except what the broken-media heuristic would say, which Debar does not build here. With that heuristic on, the reference parses each image first and hashes none whose parse fails or alerts; Debar keeps the default (heuristic off) behaviour, and the heuristic's piece, when built, adds that gate.

## Requirements

The build writes them, through `/lazyspec`, into a new `specs/image-fuzzy-hashes.lazyspec.md` married to `crates/scan/tests/image_fuzzy_hashes_lazyspec.rs` (or the acceptance crate where the comparison fixtures need the release binary), each in the slice that makes it true:

- **An Image's Fuzzy Hash Is Matched By The Signatures That Test It**: an image of each supported format, top-level and inside a ZIP, an Office document and a mail, is detected by a signature carrying its hash; the same image changed by one pixel level where its hash changes is not; the count is one per report window.
- **An Image Is Hashed From Its First Picture Whatever Follows It**: an animated GIF, an animated PNG, a multi-page TIFF and an image with appended bytes give the hash of their first picture.
- **An Image Is Hashed Only When Its Bytes Are A Format It Is Typed As**: a BMP is hashed as `Graphics`; a JPEG 2000 file, a `GIF` mark of an unknown version and an `MM` mark that is not TIFF get no hash and no record.
- **A Damaged Image Gives The Hash Of What Decodes, Or None**: the study's damaged fixtures give exactly the reference's result: a truncated or corrupt JPEG its partly grey picture's hash, a truncated PNG, GIF, TIFF or BMP none, a JPEG of 100 scans a hash and one of 101 none.
- **An Image's Hash Is The Same On Every Platform**: the fixtures give the same hashes on CI's x86_64 runner, which has AVX2, and its arm64 runner, and Debar's filter sine equals the study's recorded values.
- **An Image Larger Than memory.decoder Allows Is Not Decoded, And The Limit Is Named**: dimensions refused before any allocation; a picture of 65,535 × 65,535 declared in a few hundred bytes is refused within a small fixed allocation.
- **Decoding An Image Never Costs More Than It Is Charged**: the cost requirement above, per format, with the adversarial fixtures named (largest picture per byte, most progressive scans, most strips).
- **An Image Is Decoded Only When A Loaded Signature Tests Its Hash**: with no image hash signature loaded, an image costs what it costs today.
- **An Image Debar Does Not Hash Leaves Its File Not Wholly Scanned**: one case per cause in the report table above, the verdict and the record named.

`docs/not-scanned.md` "Image hashes" changes with each slice, and leaves the page when the last format lands; `docs/beyond-the-reference.md` gains an entry only if point 6 makes Debar detect more than one of the reference's builds.

## Evidence from the comparison harness

The study's fixture generator and its recorded run (named in the note's header) produce the fixtures, 85 cases today; the harness runs them through the reference and Debar and compares hashes and detections. Needed, per format, before that format's slice merges:

- **Well-formed variants**: every colour type and bit depth the format allows (greyscale, palette, RGB, RGBA, 16-bit; JPEG 4:4:4, 4:2:2, 4:2:0, greyscale, CMYK and YCCK, baseline, progressive, restart intervals; GIF interlaced, transparent, animated; TIFF per built compression and photometric; BMP per bit depth and RLE), at sizes from 1 × 1 to above 32 × 32 in each dimension, including 32 × 32 exactly and sizes below 32 on one side.
- **Damaged variants**: truncated at several points, corrupt compressed data, bad checksums, a frame larger than its screen, a missing end marker, trailing bytes.
- **Placement**: each as a top-level file and as a member of a ZIP, an Office Open XML document, an OLE2 document and a mail, since the signatures' names point there.
- **Real lures**: for each pinned signature whose sample can be obtained lawfully, the image it was written from (none is in the study folder yet), so that how many of the 109 Debar detects is measured, not assumed.
- **The platform question**: the reference's amd64 and arm64 builds already agree on all 85 (note D); the open case is an AVX2 host, which the study measures when one is available, and Debar's CI measures for Debar.
- **The bounds**: the study's cost cases (note F), which Debar must refuse at its default and decode, with the reference's hash, at a raised `memory.decoder`.

Debar's side reports each object's hash in the comparison report, so a difference shows as a hash, not only as a detection missing.

## Build order

Each slice is one pull request a reviewer can check end to end, after this design is approved.

1. **The record.** With no decoding yet, every image object, when a loaded signature could observe its hash, gets the `not-built` record, so files stop reading as nothing found. It closes the reporting half of #325 at once and is small.
2. **The steps after decoding, and PNG.** The `debar-image-decoding` crate with the dependency, its bans, its layer and its unsafe reviews; Debar's grey, resampling, DCT and bits proved bit for bit against the pinned crates; PNG decoded through the reader, bounded and charged, with its fuzz target and fixtures; the hash handed to matching. PNG first because it is the most common lure format and its decoder the simplest to bound.
3. **JPEG**, with the marker walk, the per-scan charge, the AVX2 measurement of point 6 and its fuzz targets.
4. **GIF and BMP**, together: both small.
5. **TIFF**, with its compressions (the second JPEG decoder and the fax decoder among them) and the damaged-Deflate check of the `miniz_oxide` difference.

The slices after 1 can run in parallel once slice 2 has merged the crate and the post-decode steps, each in its own worktree; they share only the crate's one entry point and the charge formula's shape.

## What needs a decision

1. **The dependency.** Use `image` 0.25.9 and the format crates it reaches, at exactly the versions whose output the signatures observe, default features off, behind one new crate, with their unsafe code reviewed, and with `deny.toml` skips for `miniz_oxide` 0.8 and `zune-jpeg`/`zune-core` 0.4. Recommended, against writing our own decoders, because only the same decoders give the same pixels on damaged files, and a JPEG decoder of our own would be most of the work.
2. **Post-decode steps.** Debar's own conversion, resampling, DCT and bit packing, with its own filter sine proved exhaustively against the study's values (recommended: small, bounded in memory and charged by us, no FFT crate linked, the same on every libc), or the image crate's resampling and the DCT crate as well (less to prove, but `f32::sin` then follows the linked C library, and their copies of the picture break the memory bound).
3. **`memory.decoder` for pictures.** Keep 64 MiB (recommended: the lures these signatures target are small, a declined picture is named, never silent, and an operator who needs large photographs hashed raises it), or raise the default towards the reference's 512 MiB, at that cost to every scan's peak.
4. **Damaged and unsupported images in native mode.** Leave the file not wholly scanned (recommended: a hash a signature could have tested was not computed, and saying so is the product's promise), or give only the `broken-structure` finding, so that a file whose only flaw is a damaged PNG or a 12-bit JPEG reads nothing found. Damaged JPEGs, the common case in the wild, are hashed either way.
