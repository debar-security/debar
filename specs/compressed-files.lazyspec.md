> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Compressed files

What a scan finds inside a gzip, bzip2 or xz file, as a user of the supported signature format observes it.

## A Gzip File's Content Is Scanned As One Object

- The content of every member, one after another, is one object one level below the file, typed from its bytes.
- A detection in the content is reported on that object.

## A Damaged Gzip File Is Scanned As What It Decodes To Before The Damage

- A member whose data is corrupt, cut short, or whose check value or length is wrong ends the content where its decoding stopped.
- No later member is decoded.
- A file whose first header is damaged has no content object.

## A Bzip2 File's Content Is Scanned As One Object

- The content of its first stream is one object one level below the file, typed from its bytes.
- A block marked as randomised, as early versions of bzip2 could write, is decoded as any other.

## A Damaged Bzip2 File Is Scanned As The Whole 8,192-Byte Pieces Decoded Before The Damage

- When a block is corrupt, its check value is wrong or the file ends early, the content is the 8,192-byte pieces completed before then.

## An Xz File's Content Is Scanned As One Object

- The content of every stream, one after another, is one object one level below the file, typed from its bytes.
- Zero padding between streams is passed over.
- Blocks filtered by delta, x86, PowerPC, IA-64, ARM, ARM-Thumb or SPARC are decoded through their filters.
- Where a multiple of 262,144 bytes into the file falls between two streams, at the end of one, at the start of the next or in the zeros between them, the later one is not part of that object; the streams before it are.
- A detection in the content is reported on that object.

## Every Later Stream Of A Bzip2 Or Xz File Is Scanned As Extra Content

- When a bzip2 file goes on with another stream behind its first one, or an xz file with one its content object leaves out, the content of every stream, one after another, is a second object one level below the file, scanned after it as extra content (`specs/extra-content.lazyspec.md`).
- Zeros between two streams are passed over, however many they are.
- A later stream that is damaged ends that object where its decoding stopped, and the file names `damaged-structure`.
- When the later streams hold no byte, there is no second object.
- `debar comparison-report` leaves the second object out.

## Bytes Behind The Last Stream Of A Gzip, Bzip2 Or Xz File Are Named

- A file whose last stream is followed by bytes that are neither zeros nor another stream names `damaged-structure`, and with no detection is `incomplete`, wherever those bytes start and however many zeros come before them.
- A file whose last stream is followed by zeros alone names nothing for them; an xz file's zeros must be a multiple of four bytes, as its format says.

## An Xz Block Referring Back Further Than 64 MiB Is Decoded Whole

- A block with no filter before LZMA2, or one delta, x86, PowerPC, IA-64, ARM, ARM-Thumb or SPARC filter, whose content refers back further than 64 MiB within its declared dictionary of at most 1 GiB, is decoded whole and its content scanned, with no limit reached.
- Its history is read back from its content as the scan keeps it, so `memory.decoder` does not bound it, and it is decoded whole alike at any value of `memory.produced-bytes`, 0B among them.

## A Damaged Xz File Is Scanned Only When The Damage Follows A Block's End In The Same 262,144 Bytes

- When a block's check value, its padding, the next block's header, the index, the footer or what follows the stream is damaged, the content decoded so far is scanned if that damage ends within the same 262,144-byte piece of the file as the last block decoded.
- Otherwise, and whenever the file ends early, a block's data is corrupt or the first stream's header is damaged, the content is not scanned.
- A block whose dictionary is over 1 GiB, or whose filters are not among those decoded, is damage at its header.

## A Compressed File Whose Content Is Over A Size Limit Has Its Content Skipped

- Content larger than the file-size limit, or than what remains of the scan-size limit, is not scanned.
- The limit is reported when limit alerts are asked for.
