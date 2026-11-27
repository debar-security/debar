> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Compressed files

What a scan finds inside a gzip or bzip2 file, as a user of the supported signature format observes it.

## A Gzip File's Content Is Scanned As One Object

- The content of every member, one after another, is one object one level below the file, typed from its bytes.
- A detection in the content is reported on that object.

## A Damaged Gzip File Is Scanned As What It Decodes To Before The Damage

- A member whose data is corrupt, cut short, or whose check value or length is wrong ends the content where its decoding stopped.
- No later member is decoded.
- A file whose first header is damaged has no content object.

## A Bzip2 File's Content Is Scanned As One Object

- The content of its first stream is one object one level below the file, typed from its bytes.
- Anything after the first stream is not decoded.

## A Damaged Bzip2 File Is Scanned As The Whole 8,192-Byte Pieces Decoded Before The Damage

- When a block is corrupt, its check value is wrong or the file ends early, the content is the 8,192-byte pieces completed before then.

## A Compressed File Whose Content Is Over A Size Limit Has Its Content Skipped

- Content larger than the file-size limit, or than what remains of the scan-size limit, is not scanned.
- The limit is reported when limit alerts are asked for.
