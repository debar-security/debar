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
- An `.ioc` file in an encoding Debar does not read is such a file.
- A YARA file that holds only comments leaves nothing out and does not fail the compile.

## A Signature The Signature Format Loads But Never Reports Does Not Fail The Compile

- A signature whose name is not UTF-8 text, one for an unknown target and one with an unknown attribute never detect, and the others in the file are compiled.
- So does a container signature for mail that no part of a message can match: one that asks for an encrypted part, for a position other than 0, or for two sizes that are never the same.
- The account counts each, and lists the line of each that never reports.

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

## An Extended Signature For One Kind Of File May Be Two Plain Bytes

- A body of two plain bytes loads and detects in a line for any target but 0.
- For Windows executables it loads only anywhere in the file, at an offset with a range, or in the version information. At one position it fails the compile, as it does at every offset for target 0.

## Every Logical Signature Line In The Pinned Databases Is Accounted For In The Image

- Every logical signature line has one outcome: compiled, outside the functionality level, ignored, a comment, its target not loaded, or not loaded for an unknown attribute or type.
- Every loaded line is compiled, its regular-expression, byte-comparison and image fuzzy hash subsignatures included, and regular expressions with backreferences, lookaround or atomic groups among them.
- The image holds one logical signature for each compiled line.

## A Malformed Logical Signature Line Fails The Compile

- A line with too few fields, a malformed expression, a subsignature count that disagrees with the expression, a malformed attribute, no target or a malformed subsignature fails the compile, naming the file and line.
- Negated alternatives, `!(aa|bb)`, in a body with a modifier are malformed. A negated boundary, such as `!(B)`, is not.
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

## The Hashes In An .ioc File Detect The Files They Name

- An `.ioc` file is an OpenIOC document. An indicator in it that states the MD5, SHA-1 or SHA-256 of a file, in its context or by the type of its content, detects each file with that hash, of any size.
- The signature's name is the document's file name, with an underscore for each space and other character no name may hold, a dot and the hash as written.
- Whether an indicator is negated or must hold together with others changes nothing, and an ignore list does not leave it out.
- Indicators of any other kind are not loaded, and the account counts them.
- The compiler names each document it reads no hash from. A folder that holds nothing else fails the compile.

## An .ioc File Is Read In The Encoding It Declares

- Without a declaration it is read as UTF-8, UTF-16 or UTF-32, by its first bytes. One that declares an encoding whose bytes include those of ASCII is read in it, under each name the signature format knows for it, in any capitals.
- A byte that is part of another character is no markup there, though alone it would be: in Shift JIS, Big5, GBK, GB 18030, Unified Hangul and Johab the second byte of a character may be such a one, and in ISO-2022 each byte while a set of two-byte characters is in use.
- One that declares an ISO-2022 encoding or UTF-7 is read in it, behind a byte order mark of UTF-8 too. In UTF-7 an encoded character counts as the character it stands for.
- One whose first bytes are a declaration in EBCDIC is read in the EBCDIC code page it declares, and in that of the United States when it declares none.
- Different characters beyond ASCII stay different, so names that differ only in them do too. In ISO-2022 a character that several character sets hold is the same one in whichever it is written.
- A byte that is no character of a single-byte encoding, and a sequence outside the ranges of an encoding with pairs, is damage where it stands. A pair within those ranges that has no character is read on past.
- A document in ASCII that declares an EBCDIC code page is damaged from its start, and so is one in EBCDIC that declares an encoding which is not EBCDIC, except UTF-8 and UTF-16: it is then read in the code page of the United States.
- One that declares an encoding Debar does not know is not supported, behind a byte order mark of UTF-8 too, and the refusal names it.

## What An .ioc File Declares In Its Document Type Definition Counts And Nothing Outside It Is Fetched

- Entities, defaults of attributes and defaults that declare a prefix are read, those a parameter entity of the document holds among them.
- A parameter entity that stands outside the document is passed over, and what follows it is read.
- An entity nobody declared is passed over and the rest of the value read where a declaration outside may exist: in a document that names an outside definition, or uses a parameter entity it declares, and does not say it is standalone. In any other it is damage.

## Entities In An .ioc File Are Expanded Within Fixed Bounds

- An entity, or a parameter entity, more than 40 deep within others ends the reading as damage does.
- Parameter entities that add more text than the document is long, or more than 64 KiB to a shorter one, end it too.
- An attribute whose value is longer than 256 bytes, each run of spaces counted as two at most, names no hash; no value that names one is longer than 18.
- None of these bounds, nor the 257 elements, is a setting. The scanner the format was written for reads no document past 40 or 257, so a higher bound would find nothing more, and it would let a file of a few hundred bytes hold the compile's memory and time. Each document of a folder may add its 64 KiB, so that part of the time grows with the number of documents.

## A Damaged .ioc File Is Read Up To The Damage And Every Result Says So

- The hashes before the first damage detect, and the compile is not refused.
- An element with 257 around it is such damage, and so is an attribute or a hash that decides a detection and has no value Debar can tell, such as an attribute with an entity from outside the document, or either of them with an `&` that starts no reference.
- An entity the document names in a hash is no damage, one from outside the document neither: what stands before it is read as the hash, so `HASH&x;` detects, and where that is no hash, none is loaded there.
- The compiler names the file, the line and the damage, and the account lists them in `damaged`.
- Every scan result, whatever its verdict, counts the lines not read in `signatures_left_out`, with `cause` `damaged`.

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

## A Line Of An Import Table Hash File Holds A Hash, A Length And A Name

- A line of a `.imp` file is a hash, a length and a name, then the lowest and the highest functionality level where they are given. `*` stands for any length, at every level.
- A line with fewer than 3 or more than 5 fields, a hash that is not 32, 40 or 64 hexadecimal digits, a length that is not a number from 1 to 4294967294, or no name fails the compile, naming the file and line, and so does an empty file. No image is written.

## A Security Catalogue Makes The Programs And Files It Lists Trusted

- A `.cat` file is a Windows security catalogue: a signed list of digests. When its signer is trusted to sign programs by the certificate rules of the folder, as the signer of an executable is, each Windows executable it lists by the SHA-1 or SHA-256 that an executable's own signature would cover is trusted, and so is each file it lists, as a cabinet is, by the SHA-1 or SHA-256 of all its bytes.
- A trusted executable is not scanned. The detections of a trusted file, and of what is inside it, are not reported.
- An executable that carries a signature of its own which trusts it to nobody is trusted by a catalogue all the same.
- A rule that trusts counts for a catalogue when it stands in a `.crb` file of the folder, whatever the names of the files, or in `daily.cvd` or `daily.cld`. In any other container it does not: the scanner the format was written for may read the catalogue first, and then detects. A rule that blocks counts wherever it stands in the folder.
- Its signer is judged as the signer of an executable is. A signer for any purpose does not count when one of two rules for its authority allows signing programs alone and the other time stamps alone, nor does one below an intermediate certificate that does not name itself an authority.
- The certificates inside a catalogue trust nothing beyond the catalogue: neither an executable signed with one of them nor another catalogue.
- A folder that holds nothing but a catalogue and its rules holds no signature, and fails the compile.

## An Executable A Security Catalogue Lists Is Trusted Within The Limits Of Trust By Signature

- An executable whose certificate table holds more than its signature, or something a signature detects, is scanned as any other, and so is one whose own signature embeds a certificate a rule blocks.
- With `matching.certificate-trust` off no catalogue trusts anything.
- With `limits.certificate-trust-work` too low to digest an executable, it is scanned as any other.

## A Security Catalogue That Does Not Verify Trusts Nothing And Is Named

- A catalogue that is no catalogue, is cut short, was changed after it was signed, whose signer no rule trusts to sign programs, that holds a certificate a rule blocks, or that lies in a container, trusts nothing.
- So does one whose signer's certificate has expired, or is not valid yet, when the databases are compiled, unless a countersignature by a stamper the rules trust says it was signed while the certificate was valid. No setting allows it, `--allow-expired-database-certificates` neither.
- So does one whose signer only a rule in such a container trusts, and the reason says where the rule belongs.
- The compile goes on. The compiler names the file and the reason, and the account lists both in `security_catalogues_not_trusted`.
- No scan result counts it among the signatures left out, since nothing goes undetected without it.

## An Entry A Security Catalogue Lists In A Form Debar Does Not Read Ends What It Trusts

- An entry for something other than an executable or a cabinet, such as an installer package, one with a digest other than SHA-1 or SHA-256, or a damaged one, ends the reading. What the catalogue lists before it is trusted, and nothing from there on.
- The compiler names the file, the number of the entry and the reason, and the account lists them in `security_catalogues_not_trusted`.

## Verifying A Security Catalogue Is Bounded By update.security-catalogue-steps

- Verifying and reading one catalogue takes at most `update.security-catalogue-steps` steps, 67,108,864 by default. One that would take more trusts nothing and is named as one that does not verify is.
- `debar-compiler` takes them as `--security-catalogue-steps`, the setting's default when not given.

## The Last Entry Of An Ignore List For A Name Says Which Of Its Signatures Are Left Out

- An entry with a name alone, or with the older form of three fields, leaves out every signature line of that name. One with a name and the MD5 of a line leaves out that line of that name alone.
- Of several entries for one name, in one file or in several, the last read holds.
- An entry whose name is followed by anything but an MD5 fails the compile, naming the file and line, and so does an entry without an MD5 after one with an MD5 in the same file.

## An Unsigned Container Loads Whole Whether A Plain Tar Or Any Number Of Gzip Streams

- The content of a `.cud` file is a tar archive, whatever its first member is, or gzip streams one after the other that unpack to one. Every signature in it loads.
- All its streams together unpack to 4 GiB at most, and a damaged stream after a whole one fails the compile.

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
