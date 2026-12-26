> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# BinHex files

What a scan finds in a BinHex 4.0 file, as a user of the supported signature format observes it. The file starts with the line `(This file must be converted with BinHex 4.0)`, and a stream of text between two colons holds a header and two forks of one Macintosh file, the data fork and the resource fork, each followed by a check.

## The Two Forks Of A BinHex File Are Each Scanned As One Object

- The data fork and then the resource fork are each one object one level below the file, typed from its bytes. A resource fork under 5 bytes is passed over.
- This holds for a file that is itself a member of an archive.
- It holds whatever the line ends, with runs compressed or written out, and however long the forks.

## A BinHex File Cut Short Or Damaged Is Scanned As Far As It Goes

- A stream that ends within a fork gives that fork as far as it goes, and the forks before it whole.
- A character that does not belong in the stream does not keep what is decoded before it from being scanned in native mode.

## What The Reference Scanner Leaves Unread Of A BinHex File Is Scanned In Native Mode

- This holds for the forks before the damage, a stream further down the file, bytes behind the forks, a stream that follows a line of text, and a stream whose header does not hold.
- Each is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.

## Damage In A BinHex File Is Named

- `damaged-structure` is named where a check fails, a stream is cut short, a header does not hold or other bytes than zeros follow the forks.
- It is named where the file holds any text outside a whole stream that is neither the notice nor blank, such as a line of prose or a checksum beside the streams, or a stream that lost its first colon and cannot be read whole. The streams beside it are scanned all the same.
- One changed character in place of a colon is not named where every fork of the stream is still read whole.
- A file with one byte changed or cut anywhere is never reported clean unless both forks were scanned.

## A BinHex Fork Declared Longer Than The Largest File Names That Limit

- `file-size` is named, and the scan is not wholly scanned.
- A resource fork declared too long does not keep the data fork from being scanned.

## A Whole BinHex File With Nothing Detected Is Clean

- This holds for a file of one stream or several, with nothing between and around them but spaces, blank lines, zeros and the notice, and for a file that holds only the notice.
- What is blank is not scanned a second time.
- A mail message that holds nothing else to name is clean too when such a file is attached to it or is all of its text, in base64 or not, in a message forwarded or in a mailbox.
- With BinHex files switched off in the database's configuration, the file is named `binhex-file` and is not opened.
