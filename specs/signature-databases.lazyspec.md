> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Signature databases

What becomes of the databases a user loads: every line accounted for, and the image they compile to.

## Every Line Of Every Pinned Database File Is Accounted For And None Is Left Uncompiled

- Compiling the pinned databases accounts for every line of every file in them, file by file, with one outcome per line.
- No line of any kind of file is left not yet compiled.

## Every Hash Signature Line In The Pinned Databases Is Accounted For In The Image

- Each hash signature line is compiled, left out because its functionality-level range excludes the reference scanner's level, dropped by an ignore list, or shadowed by a line with the same hash and size whose name is reported instead. None is unsupported.
- The image holds one entry for each compiled hash signature line.

## The Same Databases Always Compile To The Same Image, Byte For Byte

- Compiling the same databases twice gives identical images.
- The images compiled on amd64 and on arm64 are identical.

## Every Extended Signature Line In The Pinned Databases Is Accounted For In The Image

- Every extended signature line has one outcome: compiled, outside the functionality level, ignored, a comment, its target not loaded, or never reporting.
- Every loaded line is compiled, whatever its target and offset. None is unsupported.
- The image holds one pattern signature for each compiled line.

## Every File-Type Line In The Pinned Databases Is Accounted For In The Image

- Every line of the file-type database has one outcome: compiled, outside the functionality level, a comment, or of a kind the signature format does not use.
- Every loaded line is compiled.
- The image holds one type magic for each compiled magic line and one type recognition signature for each compiled recognition line.

## A File-Type Database None Of Whose Entries Loads Fails The Compile

- A file-type database that is empty, or holds only comments, entries outside the functionality level or entries of a kind the signature format does not use, fails the compile, naming the file.
- No image is written.

## Databases That Hold No Signature Fail The Compile

- A folder that is empty, or holds only files that are no database, fails the compile.
- So does a folder whose databases load nothing that detects: comments, signatures outside the functionality level, for an unknown target or dropped by an ignore list, and lists of false positives, ignored names, file types or engine switches.
- So does a folder holding only hashes that a false positive of the same hash cancels, or only signature programs proven to report nothing.
- A folder whose every signature that can detect needs a setting that is off by default, such as `matching.potentially-unwanted`, compiles, and the compiler names the setting.
- The refusal names the folder and what was found in it.
- No image is written.

## A Folder Of Databases Holding Anything But Files Fails The Compile

- A symbolic link, a folder or any other entry that is not a file fails the compile, naming it and what it is, whatever else the folder holds.
- No image is written.

## A File Named Almost Like A Database Fails The Compile, And Any Other Left Unread Is Named

- A file whose name holds a database's extension but does not end with it, such as `own.ndb.txt`, `own.ndb.gz` or `own.ndb` with a space after it, fails the compile, naming it, whatever else the folder holds. No image is written.
- A file whose name holds no database's extension, such as `README.txt`, is not read, and the compiler names it.
- A container's detached signature is neither refused nor named.

## An Image That Holds No Signature Is Refused

- Debar refuses an image that holds no signature, naming the image, and scans nothing.

## An Operator's Own Signature That Debar Does Not Support Fails The Compile

- A database of a kind Debar does not support, such as YARA rules, fails the compile, and so does a signature in a supported database that uses something Debar does not support, such as a conditional group in a regular expression.
- So does a signature program that uses a call Debar does not answer yet or an operation it does not support yet, that is attached to a place Debar runs no program at yet (a PDF, an ELF or Mach-O executable, any file before its kind is known, or the loading of the databases), or whose trigger Debar does not match yet, in a file of its own or in an unsigned container. It does so whether `matching.unsigned-programs` is on or off, since a setting of a scan does not change what an image holds.
- So does a signature program of a format, or that declares calls or values of the engine, beyond those Debar knows.
- A signature program outside the functionality level, or proven inert, does not.
- The refusal names each such file, what it holds, how many lines are concerned and, for a signature program, the calls and places not built yet that it needs.
- No image is written.
- With `--skip-unsupported-signatures` the image is compiled without them, and the compiler names each such file and its account lists it in `signatures_left_out`.
- Every scan result, whatever its verdict, then gives in `signatures_left_out` how many files and lines were left out, the first three files, and where the full list is.
- A signature program left out is still named, as a program that does not run, by the scan of a file on which its trigger matches or that holds an object whose scan reaches its hook, unless its trigger is what Debar does not match yet or it is beyond what Debar knows.
- With it, databases that hold no other signature still fail the compile.
- A YARA file that holds only comments leaves nothing out and does not fail the compile.

## A Signature The Signature Format Loads But Never Reports Does Not Fail The Compile

- A signature whose name is not UTF-8 text, one for an unknown target and one with an unknown attribute never detect, and the others in the file are compiled.
- The account counts each.

## A Number In A Database Line Is Read As The Signature Format Reads It

- A field that holds a whole number may start with zeros, and an empty one is 0.
- Such a field takes digits alone: a sign, a space or any other character in it fails the compile, naming the file and line.
- A number too large for 32 bits keeps its lowest 32 bits. One that takes digits alone reads as 4,294,967,295 when it is too large for 63 bits, and one that may carry a sign when it is too large for 64.
- A signature's offset, a size or a position of 4,294,967,295 stands for any; a file magic's offset of 4,294,967,295 is that offset.
- The numbers of a byte range, a count in a logical expression, a section and a size range may also carry a sign or spaces before them.
- A number in a logical expression ends at the first character that is no digit, spaces included, and what follows it up to the next operator is not read.
- An engine switch's value is hexadecimal after `0x`, and may carry a sign or spaces before its digits.

## A Malformed Extended Signature Line Fails The Compile

- A line with too few or too many fields, an empty name, a malformed level, target, offset or body fails the compile, naming the file and line.
- No image is written.

## Every Logical Signature Line In The Pinned Databases Is Accounted For In The Image

- Every logical signature line has one outcome: compiled, outside the functionality level, ignored, a comment, its target not loaded, or not loaded for an unknown attribute or type.
- Every loaded line is compiled, its regular-expression, byte-comparison and image fuzzy hash subsignatures included, and regular expressions with backreferences, lookaround or atomic groups among them.
- The image holds one logical signature for each compiled line.

## A Malformed Logical Signature Line Fails The Compile

- A line with too few fields, a malformed expression, a subsignature count that disagrees with the expression, a malformed attribute, no target or a malformed subsignature fails the compile, naming the file and line.
- No image is written.

## Every Container Signature Line In The Pinned Databases Is Accounted For In The Image

- Every container signature line has one outcome: compiled, outside the functionality level, ignored, or a comment.
- Every loaded line is compiled. None is unsupported.
- The image holds one container signature for each compiled line.

## A Malformed Container Signature Line Fails The Compile

- A line with fewer than 10 or more than 12 fields, an unknown container type, a malformed size, position, encrypted flag, functionality level or entry name expression fails the compile, naming the file and line.
- No image is written.

## A Basic Signature Detects Its Body Anywhere In An Object Of Any Kind

- Each line of a `.db` file is a name, an equals sign and a body, which may hold every wildcard the body of an extended signature may hold.
- The name ends at the first equals sign, so it may hold colons and spaces.
- A line whose body starts with an equals sign never detects, does not fail the compile, and is counted in the account as not loaded.

## The Signatures Of An .sdb File Are Extended Signatures And Beside One Web Pages Are Matched As They Are Written Too

- A `.sdb` file holds lines of the form of an `.ndb` file, and they detect as those do.
- With one of its signatures loaded, every signature for an object of any kind and for a web page is matched against a page's own bytes, comments and capitals included, as well as against its normalised forms.
- A page that starts late in a long text is then matched as normalised text too.
- A `.sdb` file that loads no signature changes nothing.

## Beside An .sdb File What Is Found Inside Another File Is Still Scanned

- With a signature of a `.sdb` file loaded, a ZIP behind plain text is opened and its member scanned, as it is without the file.

## An Archive Entry Signature Detects A ZIP Or RAR Entry By What Its Header States

- Each line of a `.zmd` file is tested against each entry of a ZIP, and each line of a `.rmd` file against each entry of a RAR, by the entry's name, original and compressed size, encryption, position and stated CRC-32.
- A line matches when every condition it states holds; `*` stands for any.
- For a RAR 5 file that states a BLAKE2sp digest, the first four bytes of the digest stand for the CRC-32; one that states neither is compared by the value the latest file before it stated.
- The compression method and the depth a line gives are checked for their form and decide nothing.
- A line with a size above 2147483647 or an encryption flag above 2 never detects, does not fail the compile, and is counted in the account as never reporting.

## A Malformed Basic Or Archive Entry Signature Line Fails The Compile

- A basic signature line without an equals sign, a name or a body, and one with a malformed body, fails the compile, naming the file and line.
- An archive entry signature line with other than nine fields, no name, a size, position, encrypted flag, method or depth that is not a number, a malformed CRC-32 or a malformed entry name expression fails the compile, naming the file and line.
- An empty file of these kinds fails the compile, naming the file.
- No image is written.

## Every Certificate Rule, Icon Signature And URL Rule In The Pinned Databases Is Compiled Into The Image

- All 30 certificate rules compile, 8 trusting and 22 blocking a certificate.
- All 222 icon signatures compile, into 22 groups of the first kind and 19 of the second.
- All 263 monitored and 185 allowed URL rules compile.
- The image holds one entry for each compiled line.

## Every Engine Switch In The Pinned Databases Is Evaluated At The Functionality Level

- A switch line takes effect only when the functionality level lies within its range.
- None of the 21 pinned switch lines takes effect, so the image records every engine feature at its default.

## Every Signature Program In The Pinned Databases Is Verified And Compiled Into The Image

- The 82 programs whose level range holds the functionality level pass every load-time check and compile; the other 3 are left out.
- A program's trigger compiles as a logical signature that triggers the program instead of reporting a detection.
- Each program records whether it came from a signed container.

## The Compiler's Account Names Every Compiled Signature Program Runnable, Inert, Or Says What It Waits For

- 80 of the 82 compiled programs are runnable, the eight attached to Windows executables and `6327695.cbc` (`Eicar-Signature`) among them.
- The two PDF hook programs, `3986206.cbc` and `3986212.cbc`, are inert.
- The image carries the code of exactly the runnable programs.
- None of them waits for anything.
- A program of any other database that waits is counted in `not_yet_runnable`, and the image does not carry its code. Its entry in `programs` gives `state` `not yet runnable`, `container` the database file, `identifier` the program, and in `awaits` each thing it waits for as a `kind` (`call`, `place`, `operation`, `layout`, `trigger`, `format` or `engine-value`) and a `name`: that of a call Debar knows, and for a call or value beyond those it knows the highest number the program declares and the highest Debar knows.
- None of the pinned databases' signatures is listed in `signatures_left_out`.

## A Signature Program Whose Proof Of Inertness Would Pass Its Bound Is Not Proven Inert

- The proofs that the programs of one database file are inert take at most `update.program-proof-database-steps` steps together, 67,108,864 by default.
- One program's proof takes at most 1/64 of them, and 1/262,144 of them for each instruction of the program, so no program takes what the others need; it holds at most 1/1,024 as many known values at once.
- `debar-compiler` takes them as `--program-proof-database-steps`, the setting's default when not given.
- A program whose proof would pass any of them is not proven inert, so the account does not list it as inert.
- A hook program with no trigger that is not proven inert is named in a `not-scanned` finding when the scan of an object reaches its hook, so a PDF on which nothing is detected is `incomplete`.

## Every Pinned Database Is Verified By Its Digital Signature

- Each pinned database is recorded as verified by its detached signature.
- Each member it loads matches the size and SHA-256 its signed index lists.

## A Database Whose Digital Signature Does Not Verify Is Refused

- A signed container changed after signing fails the compile, naming the file, whether or not its detached signature is beside it.
- No image is written.

## A Database Signed With An Expired Certificate Fails The Compile Unless --allow-expired-database-certificates Is Given

- A database is refused when the certificate that signed it, or any above it up to the publisher's root, has expired or is not valid yet at the moment of the compile. The message names the file, the certificate's dates, the time the clock gave, the option, and the setting of `debar update`. No image is written.
- The signature in such a database's header does not stand in for the certificate.
- With `--allow-expired-database-certificates` it compiles, and the compiler and its account name it, its certificate's dates and the time the clock gave. The image is the one compiled while the certificates were valid, byte for byte, so a scan knows nothing of the dates.
- With the option, a database whose signature does not verify is refused all the same.
- A database with no certificate, signed only in its header, compiles at any moment.

## A Malformed Certificate, Icon, URL-Rule Or Switch Line, Or A Malformed Signature Program, Fails The Compile

- The compile fails, naming the file and, for a line, its number.
- No image is written.

## A Compiled Image Is Written So That No One May Change It In Place

- The compiler writes the image under another name and moves it into place whole.
- The image it leaves is readable by every user and writable by none.
- Without a system call filter, a compile that ends without an image leaves no unfinished file beside the image or the account.
- Under a system call filter, a compile that ends without an image names each unfinished file it leaves, for whoever ran it to remove.

## An Image Someone Else Could Change While Debar Uses It Is Refused

- Debar refuses an image that any user may write, naming the image, and scans nothing.
- Debar refuses an image owned by a user other than the one it runs as or the administrator, naming the image, and scans nothing, unless it maps the image in place from a shared folder written only by the updater, where the image's owner must own its folder instead; on a local filesystem the declaration of such a folder changes nothing.
