> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Flash files

What a scan finds inside a compressed Flash (SWF) file, as a user of the supported signature format observes it.

## A Compressed Flash File's Content Is Scanned As An Uncompressed Flash File

- A Flash file starting `CWS` (zlib) or `ZWS` (LZMA) has one object one level below it, typed from its bytes.
- That object is `FWS`, the file's version byte and its declared length as written, followed by the decompressed body.
- The file's own bytes are matched as a Flash file too.
- An uncompressed Flash file, starting `FWS`, has no object below it.

## A Zlib-Compressed Flash File's Body Is Everything Its Stream Inflates To

- The zlib stream starts at offset 8; the declared length neither cuts nor pads the body.
- Bytes after the end of the stream are not part of the body.
- A stream that is damaged or ends early gives what was inflated before; a damaged stream that inflated nothing gives no object.
- A file of 8 bytes, or a stream that inflates to nothing without damage, gives the 8 header bytes alone.
- A file shorter than 8 bytes gives no object.

## An LZMA-Compressed Flash File's Body Ends At Its Declared Length

- The 5 property bytes are at offset 12, after a 4-byte compressed length that is not used, and the data follows them.
- The body ends at the declared length, at the end marker, or where the data ends, whichever comes first.
- A declared length of zero takes the body's length from the 8 bytes after the properties, and the data follows them.
- Properties the decoder refuses, or a dictionary over 1 GiB, give no object.
- A file of 12 bytes or fewer gives no object; one with fewer than 5 property bytes or no data gives the 8 header bytes alone.
- Corrupt data ends the body at the last whole 8,192 bytes decoded before it; with none, there is no object.

## A Compressed Flash File's Body Is Cut To Fit The Size Limits

- The body is decoded in pieces of at most 8,192 bytes, and the object keeps the pieces that leave it within the file-size limit and what remains of the scan-size limit.
- The limit is reported when limit alerts are asked for.
