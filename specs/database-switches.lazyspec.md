> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Database switches

What a line of a `.cfg` database file, which turns a part of scanning on or off, does to a scan.

## A Switch Line That Has A Page's Own Bytes Matched Has Them Matched Beside Its Views

- With a line turning off `DOCUMENT` bit `0x10`, the bytes of a file typed as HTML are matched as they stand, by signatures for web pages and signatures for any kind of file, and so are its views.

## A Switch Line Against Decoding Named References Leaves Them As They Are Written

- With a line turning off `PHISHING` bit `0x2`, a named character reference such as `&eacute;` stays in the page without comments as it is written, lowercased.
- A numeric reference is still decoded, one of `0x80` or more to the lowest byte of its value.

## A Switch Line Against Decoding Named References Has A Wide Page But A Little-Endian One Read As No Page

- With a line turning off `PHISHING` bit `0x2`, a web page in big-endian UTF-16 or in UTF-32 is matched through no view of a page, but as any file with its first bytes: as its own bytes, and as text where they show text, as a byte-order mark does but for big-endian UTF-32.
- A page in little-endian UTF-16 is matched through the views of a page all the same.

## A Switch Line Against The Options Of Regular Expressions Has Them Matched Without Their Options

- With a line turning off `PCRE` bit `0x2`, the flags `i`, `s`, `m`, `x`, `U`, `E` and `A` of a regular expression change nothing.
- The flags `g`, `r` and `e` still hold.
- An expression that cannot be read without its flags fails the compile.

## A Switch Line Against Repeated Matches Has A Regular Expression Count One At Most

- With a line turning off `PCRE` bit `0x4`, a regular expression with the flag `g` counts one match at most.

## A Switch Holds For Every Database In The Folder, Whichever File Is Read First

- A line that changes how web pages or regular expressions are matched changes it for the signatures of every file.
- A line that turns off the checks of links in mail, or all signature programs, turns off what was read before its file as well as what is read after it.
- Of two lines that set the same switches, the one read last holds.
- What was passed over while its switch was off, a list of addresses, a certificate rule or a signature program, stays out when a later line turns the switch on again.

## A Switch Line That Turns On A Check Debar Does Not Make Is Not Supported

- A line turning on a check that is off by default and that Debar does not make, `PE` bit `0x80` or `OTHER` bit `0x40`, is a signature Debar does not support: an operator's own fails the compile, naming the file.
- With `--skip-unsupported-signatures` it compiles, the compiler names the file, and the line's other switches hold.

## Content A Switch Line Leaves Unopened Is Named With The Switch As The Cause

- With a line turning off a kind of archive, OLE2, PDF or mail, a file of that kind is matched as its own bytes alone, whether scanned by itself, held in another file or found at an offset in one. Text a line stops from being read as mail is matched as text.
- With a line turning off LZW, a PDF's streams are decoded up to their `LZWDecode` filter.
- Debar names what it left in a `not-scanned` finding, with `what` the kind of content, `cause` `database-switch` and `switch` the switch, such as `archive-rar`, so with nothing detected the file is `incomplete`.
- A disk image with several partition tables is opened by those whose switch is on. Each other table is named, as `mbr-partition-table`, `gpt-partition-table` or `apple-partition-map`, whatever kind of file the image starts as.
- Content Debar does not open whatever the switches keeps the cause `not-built`.

## A View A Switch Line Leaves Out Is Named With The Switch As The Cause

- With a line turning off `DOCUMENT` bit `0x8`, a text is matched as its own bytes and not as normalised text, and names `normalised-text`.
- With a line turning off `DOCUMENT` bit `0x20`, a page's normalised scripts are not matched, and a page holding a script names `web-page-scripts`.

## With Web Pages Switched Off A Page Is Matched As Its Own Bytes

- With a line turning off `DOCUMENT` bit `0x1`, the bytes of a file typed as HTML are matched by signatures for web pages and signatures for any kind of file, none of its views are made, and it names `web-page` as not scanned.
- Text found to hold a page is matched as text, and names `web-page`.

## The Signatures A Switch Line Keeps From Detecting Are Counted In Every Result

- With a line turning off `PCRE` bit `0x1`, no regular expression matches.
- Every scan result then counts the signatures holding one in `signatures_left_out`, with `cause` `database-switch`; the compile is not refused.
- So it does for the signatures that test an icon, the hashes of an executable's sections, the lists of monitored addresses, the certificate rules and the signature programs, each with its own switch turned off.

## With The Check Of A PDF's Names Switched Off It Is Not Made

- With a line turning off `OTHER` bit `0x100`, a PDF is not reported for its obfuscated names, and nothing is named.

## A Compile Says Which Switches Change What Debar Finds, One Line Each

- For each switch a line turns off that makes Debar scan less, or match differently, the compile prints one line naming the switch, the file and the line that set it, and which of the two it does.
- Matching differently is what the switches of a page's own bytes, of named references and of the options and repeats of regular expressions do.
- The account lists each in `switched_off`.
- A line that a later one turns back on, a line outside the functionality level, and a switch for something Debar does not do are not named.
