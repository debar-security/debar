> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Plain text

What signatures for text, and signatures for any kind of file, see of a text file beyond its own bytes, as a user of the supported signature format observes it.

## Text Is Matched Through Its Normalised Text

- A text file's normalised text is its bytes with letters lowercased, each run of whitespace written as one space, and control bytes and bytes at or above `0x80` left out.
- Signatures for text and signatures for any kind of file are matched against the normalised text, and a detection there is reported on the text file.
- A signature for text is not matched against the text file's own bytes.
- An offset in a signature counts from the start of the normalised text.

## A Hash Of The Normalised Text Detects The Text File

- A hash signature listing the normalised text's hash and size is reported on the text file.

## A Database That Trusts The Normalised Text Drops What Is Found There Only Where It Is Hashed

- Where a database lists the hash of a text's normalised text as a false positive, and not the text's own, what signatures find in the normalised text is not reported as long as a loaded signature for text places a body from the end of the file (`EOF-`), or starts a signature program. A potentially unwanted signature counts only where such signatures are asked for.
- With no such signature loaded, everything found in the normalised text is reported.
- What is found in the text's own bytes is reported in both cases, and nothing is reported where the text's own hash is listed.

## Whitespace Starts Afresh Every 131,072 Bytes Plus The Longest Part Of A Signature For Text

- The run of whitespace in progress ends after every 131,072 bytes of text, plus the length of the longest part of any signature for text, so a run across that point is written as two spaces.

## Text Of Any Size limits.file-size Admits Is Matched Through Its Normalised Text

- `debar scan` at its default settings detects what only the normalised text shows in a text file as large as `limits.file-size`, and such a file with nothing to detect is `clean`.
- Raising `limits.file-size` alone does the same for the larger files it admits.

## The Comparison Report Does Not Normalise Text Larger Than 20 MiB

- In `debar comparison-report`, a text file of more than 20 MiB is matched only through its own bytes, and `normalised-text-size` is named among its limits; one of exactly 20 MiB is also matched through its normalised text.

## Text Found To Be A Web Page Is Not Matched Through Normalised Text

- A text file retyped as HTML while its own bytes are matched has no normalised text matched.
