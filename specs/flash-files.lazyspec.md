> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Flash files

What a scan finds inside a Flash (SWF) file, as a user of the supported signature format observes it.

## A Compressed Flash File's Content Is Scanned As An Uncompressed Flash File

- A Flash file starting `CWS` (zlib) or `ZWS` (LZMA) has one object one level below it, typed from its bytes.
- That object is `FWS`, the file's version byte and its declared length as written, followed by the decompressed body.
- The file's own bytes are matched as a Flash file too.
- An uncompressed Flash file, starting `FWS`, has no object below it but the files it carries ("A File Another Flash File Carries Is Scanned As An Object Of Its Own In Native Mode").
- With a switch line turning Flash reading off, a compressed Flash file has no object below it and names `compressed-flash-file` as not scanned, so with nothing detected it is not wholly scanned; an uncompressed one names nothing, unless it carries a file.

## A Zlib-Compressed Flash File's Body Is Everything Its Stream Inflates To

- The zlib stream starts at offset 8; the declared length neither cuts nor pads the body.
- Bytes after the end of the stream are not part of the body.
- A stream that is damaged or ends early gives what was inflated before; a damaged stream that inflated nothing gives no object.
- Where a stream ends early, output its decoder still holds when a step leaves no data in hand is not part of the body.
- A file of 8 bytes, or a stream that inflates to nothing without damage, gives the 8 header bytes alone.
- A file shorter than 8 bytes gives no object.

## An LZMA-Compressed Flash File's Body Ends At Its Declared Length

- The 5 property bytes are at offset 12, after a 4-byte compressed length that is not used, and the data follows them.
- Properties the decoder refuses, or a dictionary over 1 GiB, give no object, whether or not data follows them.
- A file of 12 bytes or fewer gives no object; one with fewer than 5 property bytes, or with valid properties and no data, gives the 8 header bytes alone.
- The body ends at the declared length, at the end marker, or where the data ends, whichever comes first; an end marker the range coder does not end at zero after still keeps everything decoded before it.
- Where the data ends, a symbol is decoded only when every byte its decoding reads is present, together with the byte the range coder reads after its last bit when it needs one.
- A declared length of zero takes the body's length from the 8 bytes after the properties, and the data follows them.

## Corrupt LZMA Data In A Flash File Keeps The Body Decoded Before Its Decoding Pass

- Data is corrupt where its first byte is not zero, where a repeated match comes before any byte is decoded, or where a match reaches back past the bytes decoded so far or past the dictionary, taken as at least 4,096 bytes.
- The body keeps what was decoded before the pass the corruption falls in; with nothing kept, there is no object.
- A pass begins with each decoding step, at each multiple of the dictionary's length in the body, and with each symbol decoded from fewer than 20 bytes of data in hand or from bytes held over from the previous read.

## A Compressed Flash File's Body Is Cut To Fit The Size Limits

- The body is decoded in steps, from data read 8,192 bytes at a time from offset 8 (zlib) or 12 (LZMA), a read made only once the data in hand is used up.
- A zlib step inflates the data in hand into at most 8,192 bytes. A step whose room fills at the end of a symbol still decodes the next one, holding its output for the next step.
- An LZMA step decodes into at most 8,192 bytes, or into what remains of the declared length, and stops early when the data in hand holds no further whole symbol, whose bytes are then held over and joined to the next read.
- The object keeps the steps that leave it within the file-size limit and what remains of the scan-size limit; the step that would pass one is left out, with every step after it.
- The limit is reported when limit alerts are asked for.

## An LZMA-Compressed Flash File Is Decoded Whole However Far Back Its Matches Refer

- A body whose matches refer back no further than its declared dictionary, of at most 1 GiB, is decoded whole, with no limit reached.
- Its history is read back from the content as the scan keeps it, so `memory.decoder` does not bound it, and it is decoded whole alike at any value of `memory.produced-bytes`, 0B among them.

## A File Another Flash File Carries Is Scanned As An Object Of Its Own In Native Mode

- The data of each `DefineBinaryData` tag, which a Flash program loads or reads when it runs, is an object one level below the uncompressed Flash file holding the tag, typed from its bytes: another Flash file, compressed or not, a document, a program or an archive is opened as any other.
- The tag is found wherever it stands among the file's tags, those within a `DefineSprite` tag, or within one in another, included, whatever bytes stand between a sprite's end tag and the end its length states, and a file carried in a carried file is found at any depth `limits.depth` allows.
- The bytes of the file holding the tag are matched as before.
- What a tag carries is extra content (`specs/extra-content.lazyspec.md`): a limit that leaves it out is named, and a comparison report leaves it out unless given `--unproved-extra-content`.
- A `DefineSprite` tag within 64 others is an object as it stands, and names `damaged-structure`.
- A tag whose data the end of the file cuts gives what is there, which may be nothing, and names `damaged-structure`; one too short to carry a file carries none; any other tag reaching past the end of the file ends the search and names nothing, for no reader of the format finds a tag behind it.
- With a switch line turning Flash reading off, an uncompressed Flash file that carries a file names `files-in-flash-file` as not scanned.
