> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Encoded scripts

What a scan finds in scripts written by Microsoft's Script Encoder, as a user of the supported signature format observes it. A block of encoded text is `#@~^`, the number of its characters in base64, the characters, their checksum in base64 and `^#~@`. A `.vbe` or `.jse` file starts with one; web pages, ASP pages, HTAs, WSF files and scriptlets hold them between other text.

## An Encoded Script File Is Scanned As A Page Holding Its Decoded Script

- A file that starts with `#@~^` gives one object one level below it: `<script>`, the decoded text of its first block and `</script>`, typed from its bytes. A detection in it is reported on it.
- `@!`, `@*`, `@$`, `@#` and `@&` are decoded to `<`, `>`, `@`, a carriage return and a line feed, and line ends between encoded characters are left out.
- A byte at or above `0x80` and the byte after it are kept as they are, and count as one character.
- What follows the block in the same piece of 8,191 bytes stands behind the decoded text, before `</script>`.
- A block that says it has no characters gives `<script></script>`.

## Each Encoded Block, Wherever It Stands, Is Scanned As Its Script Alone In Native Mode As Extra Content

- That is each block of an encoded script file, of a text in UTF-8, UTF-16 or a one-byte code page, of a web page, of an XML document and of binary data, however many there are: an object holding the text the block encodes and nothing else, typed from its bytes.
- The text of a block in UTF-16 is written in UTF-8.
- Bytes at or above `0x80` are split into characters in each way a program that runs such scripts may split them: each byte alone, as the lead bytes of code pages 932, 1361, and 936, 949 and 950 pair them, as UTF-8, GB 18030 or EUC-JP does, and each with the byte after it. A character counts as the UTF-16 units it takes.
- Each of these readings that ends where the block states gives its script, and each different script is scanned.
- A block inside the text another block encodes is decoded in its turn, once for each script of the block that holds it, down to `limits.depth`.
- A comparison report leaves it out unless given `--unproved-extra-content`.

## An Encoded Block That Is Not As Its Format Defines Is Named As Damaged

- `damaged-structure` is named among the limits reached, and the scan is not wholly scanned, where a block is cut short, ends elsewhere than the length it states says, holds a character the encoder does not write, or is broken off by another block, and where a `#@~^` in a file that starts with one has no length in base64 after it.
- So is a block one of these readings ends as it states while another goes on behind that end, where an escaped character, another end or a mark inside a character follows.
- So is a block of more than one script that stands in extra content, such as in the script of another block: there the first of them is scanned.
- What was decoded before the damage is scanned.
- A checksum that is not the decoded text's names nothing: the text is whole.
- A text or page that holds `#@~^` without a length in base64 after it names nothing.

## Encoded Scripts Are Named As Not Scanned Where The Databases Switch Their Decoding Off

- An encoded script file, and a text or a web page that holds a block, is named `encoded-script`, and the scan is not wholly scanned.
